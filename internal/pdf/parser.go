package pdf

import (
	"bytes"
	"compress/zlib"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// XRefEntry describes the location of an indirect PDF object.
// Contains no pointers so []XRefEntry is allocated in Go's GC noscan span.
type XRefEntry struct {
	Offset  int
	Gen     int32
	Type    int8 // 0=free, 1=uncompressed, 2=in object stream
	Present bool
}

// Document represents a parsed PDF ready for incremental updates or signature extraction.
type Document struct {
	Raw            []byte
	StartXRef      int
	UsesXRefStream bool
	Size           int
	RootRef        int
	Objects        []XRefEntry
	TrailerDict    map[string]string
	objStmCache    map[int]map[int][]byte
}

func (d *Document) setObj(num int, e XRefEntry) {
	if num < 0 || num > 10_000_000 {
		return
	}
	if num >= len(d.Objects) {
		newCap := max(num+1, len(d.Objects)*2)
		grown := make([]XRefEntry, num+1, newCap)
		copy(grown, d.Objects)
		d.Objects = grown
	}
	if !d.Objects[num].Present {
		e.Present = true
		d.Objects[num] = e
	}
}

func (d *Document) getObj(num int) (XRefEntry, bool) {
	if num < 0 || num >= len(d.Objects) {
		return XRefEntry{}, false
	}
	e := d.Objects[num]
	return e, e.Present
}

// ExtractedSignature holds a signature extracted from a PDF document.
type ExtractedSignature struct {
	ObjNum         int
	FieldName      string
	Filter         string
	SubFilter      string
	Name           string
	Reason         string
	Location       string
	ContactInfo    string
	SigningTimeRaw string
	ByteRange      [4]int
	Contents       []byte
	SignedSlices   [][]byte // Zero-copy views into Document.Raw for the two ByteRange segments
	CoversWholePDF bool
}

// DSSData holds validation data extracted from a PDF /DSS dictionary.
type DSSData struct {
	Certs [][]byte
	OCSPs [][]byte
	CRLs  [][]byte
}

// Parse parses a PDF document's xref structure, trailer, and object map.
func Parse(data []byte) (*Document, error) {
	if !bytes.Contains(data[:min(len(data), 1024)], []byte("%PDF-")) {
		return nil, errors.New("pdf: missing %PDF- header")
	}

	startXRef, err := findStartXRef(data)
	if err != nil {
		return nil, err
	}

	doc := &Document{
		Raw:       data,
		StartXRef: startXRef,
	}

	visited := make(map[int]bool)
	offset := startXRef
	isFirst := true

	for offset > 0 {
		if visited[offset] {
			break
		}
		visited[offset] = true

		if offset >= len(data) {
			return nil, fmt.Errorf("pdf: xref offset %d out of bounds", offset)
		}

		// Skip leading whitespace at offset
		pos := skipWS(data, offset)
		var trailerDict map[string]string
		var usesStream bool

		if pos+4 <= len(data) && string(data[pos:pos+4]) == "xref" {
			trailerDict, err = doc.parseClassicXRef(pos)
			if err != nil {
				return nil, fmt.Errorf("pdf: parse classic xref at %d: %w", offset, err)
			}
			usesStream = false
		} else {
			trailerDict, err = doc.parseXRefStream(pos)
			if err != nil {
				return nil, fmt.Errorf("pdf: parse xref stream at %d: %w", offset, err)
			}
			usesStream = true
		}

		if isFirst {
			if _, encrypted := trailerDict["Encrypt"]; encrypted {
				return nil, errors.New("pdf: encrypted PDFs are not supported")
			}
			doc.UsesXRefStream = usesStream
			doc.TrailerDict = trailerDict
			if sizeStr, ok := trailerDict["Size"]; ok {
				if s, err := strconv.Atoi(strings.TrimSpace(sizeStr)); err == nil {
					doc.Size = s
				}
			}
			if rootStr, ok := trailerDict["Root"]; ok {
				if ref, err := parseIndirectRef(rootStr); err == nil {
					doc.RootRef = ref
				}
			}
			isFirst = false
		}

		// Follow /Prev if present
		prevOffset := 0
		if prevStr, ok := trailerDict["Prev"]; ok {
			if p, err := strconv.Atoi(strings.TrimSpace(prevStr)); err == nil {
				prevOffset = p
			}
		}
		// Also check /XRefStm in hybrid-reference PDFs
		if xrefStmStr, ok := trailerDict["XRefStm"]; ok {
			if xs, err := strconv.Atoi(strings.TrimSpace(xrefStmStr)); err == nil && !visited[xs] {
				visited[xs] = true
				_, _ = doc.parseXRefStream(skipWS(data, xs))
			}
		}
		offset = prevOffset
	}

	if doc.RootRef == 0 {
		return nil, errors.New("pdf: /Root catalog reference not found in trailer")
	}
	if doc.Size == 0 {
		doc.Size = len(doc.Objects)
	}

	return doc, nil
}

func findStartXRef(data []byte) (int, error) {
	tailStart := max(0, len(data)-4096)
	tail := data[tailStart:]
	idx := bytes.LastIndex(tail, []byte("startxref"))
	if idx < 0 {
		return 0, errors.New("pdf: startxref not found")
	}
	rest := tail[idx+len("startxref"):]
	fields := strings.Fields(string(rest))
	if len(fields) == 0 {
		return 0, errors.New("pdf: missing offset after startxref")
	}
	off, err := strconv.Atoi(fields[0])
	if err != nil {
		return 0, fmt.Errorf("pdf: invalid startxref offset %q: %w", fields[0], err)
	}
	return off, nil
}

func (d *Document) parseClassicXRef(pos int) (map[string]string, error) {
	// Advance past "xref"
	pos += 4
	data := d.Raw

	for {
		pos = skipWS(data, pos)
		if pos >= len(data) {
			return nil, errors.New("unexpected EOF in xref table")
		}
		if pos+7 <= len(data) && string(data[pos:pos+7]) == "trailer" {
			pos += 7
			break
		}
		// Read subsection header: startObj count (zero-alloc)
		lineEnd := nextLineEnd(data, pos)
		headerLine := data[pos:lineEnd]
		startObj, count, ok := parseTwoInts(headerLine)
		pos = skipLineBreak(data, lineEnd)
		if !ok || count > 1_000_000 {
			return nil, fmt.Errorf("invalid xref subsection header: %q", string(headerLine))
		}
		if needed := startObj + count; needed > len(d.Objects) && needed <= 10_000_000 {
			grown := make([]XRefEntry, needed)
			copy(grown, d.Objects)
			d.Objects = grown
		}
		for i := 0; i < count; i++ {
			pos = skipWS(data, pos)
			le := nextLineEnd(data, pos)
			line := data[pos:le]
			pos = skipLineBreak(data, le)
			off, gen, flag, ok := parseXRefLine(line)
			if !ok {
				continue
			}
			objNum := startObj + i
			if flag == 'n' {
				d.setObj(objNum, XRefEntry{Type: 1, Offset: off, Gen: int32(gen)})
			} else {
				d.setObj(objNum, XRefEntry{Type: 0, Offset: off, Gen: int32(gen)})
			}
		}
	}

	pos = skipWS(data, pos)
	dictBytes, _, err := extractDict(data, pos)
	if err != nil {
		return nil, fmt.Errorf("extract trailer dict: %w", err)
	}
	return ParseDict(dictBytes), nil
}

func (d *Document) parseXRefStream(pos int) (map[string]string, error) {
	dict, streamData, err := parseIndirectStreamAt(d.Raw, pos)
	if err != nil {
		return nil, err
	}
	decoded, err := decodeStream(dict, streamData)
	if err != nil {
		return nil, fmt.Errorf("decode xref stream: %w", err)
	}

	wStr, ok := dict["W"]
	if !ok {
		return nil, errors.New("xref stream missing /W")
	}
	wVals := parseIntArray(wStr)
	if len(wVals) != 3 {
		return nil, fmt.Errorf("xref stream /W must have 3 elements, got %v", wVals)
	}
	rowSize := wVals[0] + wVals[1] + wVals[2]
	if rowSize <= 0 {
		return nil, errors.New("invalid /W row size")
	}

	size := 0
	if s, ok := dict["Size"]; ok {
		size, _ = strconv.Atoi(strings.TrimSpace(s))
	}

	var indexPairs []int
	if idxStr, ok := dict["Index"]; ok {
		indexPairs = parseIntArray(idxStr)
	} else {
		indexPairs = []int{0, size}
	}

	cursor := 0
	for p := 0; p+1 < len(indexPairs); p += 2 {
		startObj := indexPairs[p]
		count := indexPairs[p+1]
		for i := 0; i < count; i++ {
			if cursor+rowSize > len(decoded) {
				break
			}
			f1 := readBigEndianInt(decoded[cursor:cursor+wVals[0]], 1) // default type=1 if w[0]==0
			cursor += wVals[0]
			f2 := readBigEndianInt(decoded[cursor:cursor+wVals[1]], 0)
			cursor += wVals[1]
			f3 := readBigEndianInt(decoded[cursor:cursor+wVals[2]], 0)
			cursor += wVals[2]

			objNum := startObj + i
			d.setObj(objNum, XRefEntry{Type: int8(f1), Offset: f2, Gen: int32(f3)})
		}
	}

	return dict, nil
}

// GetObjectRaw returns the raw bytes of an indirect object's value (without "<n> <g> obj" and "endobj").
func (d *Document) GetObjectRaw(objNum int) ([]byte, error) {
	entry, ok := d.getObj(objNum)
	if !ok || entry.Type == 0 {
		return nil, fmt.Errorf("pdf: object %d not found", objNum)
	}
	if entry.Type == 1 {
		return extractIndirectObjectBody(d.Raw, entry.Offset)
	}
	if entry.Type == 2 {
		stmObjs, err := d.loadObjStm(entry.Offset)
		if err != nil {
			return nil, err
		}
		body, ok := stmObjs[objNum]
		if !ok {
			return nil, fmt.Errorf("pdf: object %d not found in ObjStm %d", objNum, entry.Offset)
		}
		return body, nil
	}
	return nil, fmt.Errorf("pdf: unsupported xref entry type %d", entry.Type)
}

// GetObjectDict parses an indirect object as a PDF dictionary.
func (d *Document) GetObjectDict(objNum int) (map[string]string, error) {
	raw, err := d.GetObjectRaw(objNum)
	if err != nil {
		return nil, err
	}
	pos := skipWS(raw, 0)
	dictBytes, _, err := extractDict(raw, pos)
	if err != nil {
		return nil, fmt.Errorf("pdf: object %d is not a dict: %w", objNum, err)
	}
	return ParseDict(dictBytes), nil
}

// GetStreamBytes returns the decoded stream bytes of an indirect stream object.
func (d *Document) GetStreamBytes(objNum int) ([]byte, error) {
	entry, ok := d.getObj(objNum)
	if !ok || entry.Type != 1 {
		return nil, fmt.Errorf("pdf: stream object %d not found", objNum)
	}
	dict, streamData, err := parseIndirectStreamAt(d.Raw, skipWS(d.Raw, entry.Offset))
	if err != nil {
		return nil, err
	}
	return decodeStream(dict, streamData)
}

func (d *Document) loadObjStm(stmNum int) (map[int][]byte, error) {
	if d.objStmCache != nil {
		if cached, ok := d.objStmCache[stmNum]; ok {
			return cached, nil
		}
	}
	entry, ok := d.getObj(stmNum)
	if !ok || entry.Type != 1 {
		return nil, fmt.Errorf("pdf: ObjStm %d not found", stmNum)
	}
	dict, streamData, err := parseIndirectStreamAt(d.Raw, skipWS(d.Raw, entry.Offset))
	if err != nil {
		return nil, err
	}
	decoded, err := decodeStream(dict, streamData)
	if err != nil {
		return nil, fmt.Errorf("pdf: decode ObjStm %d: %w", stmNum, err)
	}
	n, _ := strconv.Atoi(strings.TrimSpace(dict["N"]))
	first, _ := strconv.Atoi(strings.TrimSpace(dict["First"]))
	if first > len(decoded) {
		return nil, fmt.Errorf("pdf: ObjStm %d /First out of bounds", stmNum)
	}

	headerFields := strings.Fields(string(decoded[:first]))
	type pair struct{ num, off int }
	pairs := make([]pair, 0, n)
	for i := 0; i < n && 2*i+1 < len(headerFields); i++ {
		num, _ := strconv.Atoi(headerFields[2*i])
		off, _ := strconv.Atoi(headerFields[2*i+1])
		pairs = append(pairs, pair{num: num, off: off})
	}

	res := make(map[int][]byte, len(pairs))
	for i, p := range pairs {
		start := first + p.off
		end := len(decoded)
		if i+1 < len(pairs) {
			end = first + pairs[i+1].off
		}
		if start <= end && end <= len(decoded) {
			res[p.num] = bytes.TrimSpace(decoded[start:end])
		}
	}
	if d.objStmCache == nil {
		d.objStmCache = make(map[int]map[int][]byte)
	}
	d.objStmCache[stmNum] = res
	return res, nil
}

// PageRef returns the indirect object number for a single 1-based page number
// without parsing every /Page dictionary in large multi-page PDFs.
func (d *Document) PageRef(pageNum int) (int, error) {
	if pageNum < 1 {
		return 0, fmt.Errorf("pdf: invalid page number %d", pageNum)
	}
	rootDict, err := d.GetObjectDict(d.RootRef)
	if err != nil {
		return 0, fmt.Errorf("pdf: read root catalog: %w", err)
	}
	pagesRef, err := parseIndirectRef(rootDict["Pages"])
	if err != nil {
		return 0, fmt.Errorf("pdf: root missing /Pages ref: %w", err)
	}
	remaining := pageNum
	visited := make(map[int]bool)
	ref, err := d.findPageN(pagesRef, &remaining, visited)
	if err != nil {
		return 0, err
	}
	if ref == 0 {
		return 0, fmt.Errorf("pdf: page %d out of range", pageNum)
	}
	return ref, nil
}

func (d *Document) findPageN(objNum int, remaining *int, visited map[int]bool) (int, error) {
	if visited[objNum] {
		return 0, nil
	}
	visited[objNum] = true
	dict, err := d.GetObjectDict(objNum)
	if err != nil {
		return 0, err
	}
	if strings.TrimSpace(dict["Type"]) == "/Page" {
		*remaining--
		if *remaining == 0 {
			return objNum, nil
		}
		return 0, nil
	}
	// /Pages node: skip entire subtree if /Count is smaller than remaining
	if cntStr, ok := dict["Count"]; ok {
		if cnt, err := strconv.Atoi(strings.TrimSpace(cntStr)); err == nil && cnt > 0 && *remaining > cnt {
			*remaining -= cnt
			return 0, nil
		}
	}
	kidsRaw := dict["Kids"]
	if ref, err := parseIndirectRef(kidsRaw); err == nil {
		if raw, err := d.GetObjectRaw(ref); err == nil {
			kidsRaw = string(raw)
		}
	}
	kids := parseRefArray(kidsRaw)
	// Fast path: flat /Pages tree where /Count == len(kids) (standard in most PDFs)
	if cntStr, ok := dict["Count"]; ok {
		if cnt, err := strconv.Atoi(strings.TrimSpace(cntStr)); err == nil && cnt == len(kids) && *remaining <= len(kids) {
			cand := kids[*remaining-1]
			if cDict, err := d.GetObjectDict(cand); err == nil && strings.TrimSpace(cDict["Type"]) == "/Page" {
				*remaining = 0
				return cand, nil
			}
		}
	}
	for _, kidRef := range kids {
		ref, err := d.findPageN(kidRef, remaining, visited)
		if err != nil {
			return 0, err
		}
		if ref != 0 {
			return ref, nil
		}
	}
	return 0, nil
}

// PageRefs returns the ordered list of indirect object numbers for every page in the PDF.
func (d *Document) PageRefs() ([]int, error) {
	rootDict, err := d.GetObjectDict(d.RootRef)
	if err != nil {
		return nil, fmt.Errorf("pdf: read root catalog: %w", err)
	}
	pagesRef, err := parseIndirectRef(rootDict["Pages"])
	if err != nil {
		return nil, fmt.Errorf("pdf: root missing /Pages ref: %w", err)
	}
	var pages []int
	visited := make(map[int]bool)
	if err := d.collectPages(pagesRef, &pages, visited); err != nil {
		return nil, err
	}
	return pages, nil
}

func (d *Document) collectPages(objNum int, out *[]int, visited map[int]bool) error {
	if visited[objNum] {
		return nil
	}
	visited[objNum] = true
	dict, err := d.GetObjectDict(objNum)
	if err != nil {
		return err
	}
	typ := strings.TrimSpace(dict["Type"])
	if typ == "/Page" {
		*out = append(*out, objNum)
		return nil
	}
	// /Pages node
	kidsRaw := dict["Kids"]
	if ref, err := parseIndirectRef(kidsRaw); err == nil {
		raw, err := d.GetObjectRaw(ref)
		if err == nil {
			kidsRaw = string(raw)
		}
	}
	for _, kidRef := range parseRefArray(kidsRaw) {
		if err := d.collectPages(kidRef, out, visited); err != nil {
			return err
		}
	}
	return nil
}

// CountAcroFormFields returns the number of fields currently registered in /AcroForm /Fields
// without scanning all objects in the PDF.
func (d *Document) CountAcroFormFields() int {
	rootDict, err := d.GetObjectDict(d.RootRef)
	if err != nil {
		return 0
	}
	afVal, ok := rootDict["AcroForm"]
	if !ok {
		return 0
	}
	var afDict map[string]string
	if afRef, err := parseIndirectRef(afVal); err == nil {
		afDict, _ = d.GetObjectDict(afRef)
	} else {
		afDict = ParseDict([]byte(afVal))
	}
	if afDict == nil {
		return 0
	}
	fieldsRaw := afDict["Fields"]
	if fRef, err := parseIndirectRef(fieldsRaw); err == nil {
		if raw, err := d.GetObjectRaw(fRef); err == nil {
			fieldsRaw = string(raw)
		}
	}
	return len(parseRefArray(fieldsRaw))
}

// ExtractSignatures finds and extracts all signature dictionaries in the PDF.
func (d *Document) ExtractSignatures() ([]ExtractedSignature, error) {
	var sigs []ExtractedSignature
	seenObj := make(map[int]bool)
	hasAcroForm := false

	// 1. Walk /AcroForm /Fields to preserve field names (O(fields), avoids scanning all PDF objects)
	rootDict, err := d.GetObjectDict(d.RootRef)
	if err == nil {
		if afVal, ok := rootDict["AcroForm"]; ok {
			hasAcroForm = true
			var afDict map[string]string
			if afRef, err := parseIndirectRef(afVal); err == nil {
				afDict, _ = d.GetObjectDict(afRef)
			} else {
				afDict = ParseDict([]byte(afVal))
			}
			if afDict != nil {
				fieldsRaw := afDict["Fields"]
				if fRef, err := parseIndirectRef(fieldsRaw); err == nil {
					if raw, err := d.GetObjectRaw(fRef); err == nil {
						fieldsRaw = string(raw)
					}
				}
				for _, fieldRef := range parseRefArray(fieldsRaw) {
					fDict, err := d.GetObjectDict(fieldRef)
					if err != nil {
						continue
					}
					vVal, ok := fDict["V"]
					if !ok {
						continue
					}
					sigObjNum, err := parseIndirectRef(vVal)
					if err != nil || seenObj[sigObjNum] {
						continue
					}
					sigDict, err := d.GetObjectDict(sigObjNum)
					if err != nil {
						continue
					}
					if sig, ok := d.buildExtractedSig(sigObjNum, decodePDFString(fDict["T"]), sigDict); ok {
						seenObj[sigObjNum] = true
						sigs = append(sigs, sig)
					}
				}
			}
		}
	}

	// 2. Fallback scan only if no /AcroForm was present (with fast /Sig byte pre-check)
	if !hasAcroForm {
		for objNum, entry := range d.Objects {
			if !entry.Present || seenObj[objNum] {
				continue
			}
			raw, err := d.GetObjectRaw(objNum)
			if err != nil || !bytes.Contains(raw, []byte("/Sig")) || !bytes.Contains(raw, []byte("/ByteRange")) {
				continue
			}
			pos := skipWS(raw, 0)
			dictBytes, _, err := extractDict(raw, pos)
			if err != nil {
				continue
			}
			dict := ParseDict(dictBytes)
			if strings.TrimSpace(dict["Type"]) == "/Sig" && dict["ByteRange"] != "" && dict["Contents"] != "" {
				if sig, ok := d.buildExtractedSig(objNum, "", dict); ok {
					seenObj[objNum] = true
					sigs = append(sigs, sig)
				}
			}
		}
	}

	return sigs, nil
}

func (d *Document) buildExtractedSig(objNum int, fieldName string, dict map[string]string) (ExtractedSignature, bool) {
	brVals := parseIntArray(dict["ByteRange"])
	if len(brVals) != 4 {
		return ExtractedSignature{}, false
	}
	br := [4]int{brVals[0], brVals[1], brVals[2], brVals[3]}
	if br[0] < 0 || br[1] < 0 || br[2] < 0 || br[3] < 0 ||
		br[0]+br[1] > len(d.Raw) || br[2]+br[3] > len(d.Raw) {
		return ExtractedSignature{}, false
	}

	contentsHex := strings.TrimSpace(dict["Contents"])
	contents, err := decodeHexString(contentsHex)
	if err != nil || len(contents) == 0 {
		return ExtractedSignature{}, false
	}

	signedSlices := [][]byte{
		d.Raw[br[0] : br[0]+br[1]],
		d.Raw[br[2] : br[2]+br[3]],
	}

	return ExtractedSignature{
		ObjNum:         objNum,
		FieldName:      fieldName,
		Filter:         strings.TrimPrefix(strings.TrimSpace(dict["Filter"]), "/"),
		SubFilter:      strings.TrimPrefix(strings.TrimSpace(dict["SubFilter"]), "/"),
		Name:           decodePDFString(dict["Name"]),
		Reason:         decodePDFString(dict["Reason"]),
		Location:       decodePDFString(dict["Location"]),
		ContactInfo:    decodePDFString(dict["ContactInfo"]),
		SigningTimeRaw: decodePDFString(dict["M"]),
		ByteRange:      br,
		Contents:       contents,
		SignedSlices:   signedSlices,
		CoversWholePDF: br[0] == 0 && (br[2]+br[3] == len(d.Raw)),
	}, true
}

// ExtractDSS reads the /DSS (Document Security Store) dictionary from the PDF catalog if present.
func (d *Document) ExtractDSS() (*DSSData, error) {
	rootDict, err := d.GetObjectDict(d.RootRef)
	if err != nil {
		return nil, err
	}
	dssVal, ok := rootDict["DSS"]
	if !ok {
		return nil, nil
	}
	var dssDict map[string]string
	if ref, err := parseIndirectRef(dssVal); err == nil {
		dssDict, err = d.GetObjectDict(ref)
		if err != nil {
			return nil, err
		}
	} else {
		dssDict = ParseDict([]byte(dssVal))
	}

	out := &DSSData{}
	readStreamArray := func(key string) [][]byte {
		raw, ok := dssDict[key]
		if !ok {
			return nil
		}
		if arrRef, err := parseIndirectRef(raw); err == nil {
			if b, err := d.GetObjectRaw(arrRef); err == nil {
				raw = string(b)
			}
		}
		var res [][]byte
		for _, ref := range parseRefArray(raw) {
			if b, err := d.GetStreamBytes(ref); err == nil && len(b) > 0 {
				res = append(res, b)
			}
		}
		return res
	}

	out.Certs = readStreamArray("Certs")
	out.OCSPs = readStreamArray("OCSPs")
	out.CRLs = readStreamArray("CRLs")
	return out, nil
}

// DetectShadowAttack inspects any post-signing incremental updates after sig's ByteRange
// by comparing the signed revision (Raw[:revEnd]) against the final document.
// Legitimate post-signing updates (such as /DSS + /VRI for PAdES-B-LT or additional
// /FT /Sig signature widgets) are permitted; modifications to /Pages, page /Contents,
// content streams, /Resources, /MediaBox, or non-signature overlay annotations are flagged.
func (d *Document) DetectShadowAttack(sig ExtractedSignature) (bool, string) {
	if sig.CoversWholePDF {
		return false, ""
	}
	revEnd := sig.ByteRange[2] + sig.ByteRange[3]
	if revEnd <= 0 || revEnd >= len(d.Raw) {
		return false, ""
	}

	// Fast O(modified) check: find objects whose latest definition lives after revEnd.
	// On a 500-page PDF with a /DSS update, only ~5 objects live after revEnd!
	var modifiedObjs []int
	for objNum, entry := range d.Objects {
		if entry.Present && entry.Type == 1 && entry.Offset >= revEnd {
			modifiedObjs = append(modifiedObjs, objNum)
		}
	}
	if len(modifiedObjs) == 0 {
		return false, ""
	}

	signedDoc, err := Parse(d.Raw[:revEnd])
	if err != nil {
		return true, fmt.Sprintf("unable to parse signed revision for shadow-attack check: %v", err)
	}

	// 1. Catalog /Pages reference must not be swapped
	signedRoot, err1 := signedDoc.GetObjectDict(signedDoc.RootRef)
	finalRoot, err2 := d.GetObjectDict(d.RootRef)
	if err1 != nil || err2 != nil {
		return true, "failed to read catalog dictionaries"
	}
	if strings.TrimSpace(signedRoot["Pages"]) != strings.TrimSpace(finalRoot["Pages"]) {
		return true, "post-signing update replaced /Root /Pages tree"
	}

	// Fast path: check ONLY objects that existed before revEnd and were overwritten after revEnd.
	// Brand-new objects (objNum >= signedDoc.Size) cannot overwrite existing pages/streams unless
	// referenced by a modified /Root, /Pages, or /Page object.
	var overwrittenExisting []int
	for _, objNum := range modifiedObjs {
		if objNum == d.RootRef {
			continue
		}
		if prev, existed := signedDoc.getObj(objNum); existed && prev.Type != 0 {
			overwrittenExisting = append(overwrittenExisting, objNum)
		}
	}
	if len(overwrittenExisting) == 0 {
		// Only /Root (with unchanged /Pages) and brand-new objects (e.g. /DSS, /VRI, certs, OCSPs) were added!
		return false, ""
	}

	// Inspect each overwritten existing object
	for _, objNum := range overwrittenExisting {
		sp, err1 := signedDoc.GetObjectDict(objNum)
		fp, err2 := d.GetObjectDict(objNum)
		if err1 != nil || err2 != nil {
			// Overwrote an existing non-dict or stream object (e.g., page content stream!)
			return true, fmt.Sprintf("post-signing update overwrote existing object %d", objNum)
		}
		typ := strings.TrimSpace(sp["Type"])
		switch typ {
		case "/Pages":
			return true, fmt.Sprintf("post-signing update modified /Pages node %d", objNum)
		case "/Page":
			for _, key := range []string{"Contents", "Resources", "MediaBox", "CropBox", "Rotate"} {
				if strings.TrimSpace(sp[key]) != strings.TrimSpace(fp[key]) {
					return true, fmt.Sprintf("post-signing update modified page object %d /%s", objNum, key)
				}
			}
			// Verify any newly added annotations on this page are strictly /FT /Sig signature widgets
			if strings.TrimSpace(sp["Annots"]) != strings.TrimSpace(fp["Annots"]) {
				oldSet := make(map[int]bool)
				for _, r := range resolveRefList(signedDoc, sp["Annots"]) {
					oldSet[r] = true
				}
				for _, r := range resolveRefList(d, fp["Annots"]) {
					if oldSet[r] {
						continue
					}
					annDict, err := d.GetObjectDict(r)
					if err != nil {
						return true, fmt.Sprintf("post-signing update added unreadable annotation %d on page %d", r, objNum)
					}
					if strings.TrimSpace(annDict["Subtype"]) != "/Widget" || strings.TrimSpace(annDict["FT"]) != "/Sig" {
						return true, fmt.Sprintf("post-signing update added non-signature annotation (%s) on page %d", annDict["Subtype"], objNum)
					}
				}
			}
		default:
			// Existing /AcroForm or /DSS updates are allowed; anything else (e.g. content stream) is suspicious
			if _, isStream := sp["Length"]; isStream {
				return true, fmt.Sprintf("post-signing update overwrote existing stream object %d", objNum)
			}
		}
	}

	return false, ""
}

// parseTwoInts parses two whitespace-separated non-negative ASCII integers without allocations.
func parseTwoInts(line []byte) (a, b int, ok bool) {
	i := 0
	n := len(line)
	for i < n && isWS(line[i]) {
		i++
	}
	if i >= n || !isDigit(line[i]) {
		return 0, 0, false
	}
	for i < n && isDigit(line[i]) {
		a = a*10 + int(line[i]-'0')
		i++
	}
	for i < n && isWS(line[i]) {
		i++
	}
	if i >= n || !isDigit(line[i]) {
		return 0, 0, false
	}
	for i < n && isDigit(line[i]) {
		b = b*10 + int(line[i]-'0')
		i++
	}
	return a, b, true
}

// parseXRefLine parses a classic 20-byte xref entry ("0000000123 00000 n") without allocations.
func parseXRefLine(line []byte) (off, gen int, flag byte, ok bool) {
	i := 0
	n := len(line)
	for i < n && isWS(line[i]) {
		i++
	}
	if i >= n || !isDigit(line[i]) {
		return 0, 0, 0, false
	}
	for i < n && isDigit(line[i]) {
		off = off*10 + int(line[i]-'0')
		i++
	}
	for i < n && isWS(line[i]) {
		i++
	}
	if i >= n || !isDigit(line[i]) {
		return 0, 0, 0, false
	}
	for i < n && isDigit(line[i]) {
		gen = gen*10 + int(line[i]-'0')
		i++
	}
	for i < n && isWS(line[i]) {
		i++
	}
	if i >= n {
		return 0, 0, 0, false
	}
	return off, gen, line[i], true
}

func resolveRefList(d *Document, raw string) []int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if ref, err := parseIndirectRef(raw); err == nil {
		if b, err := d.GetObjectRaw(ref); err == nil {
			raw = string(b)
		}
	}
	return parseRefArray(raw)
}

// --- Low-level PDF token / dictionary / stream helpers ---

func parseIndirectStreamAt(data []byte, pos int) (map[string]string, []byte, error) {
	if pos < 0 || pos >= len(data) {
		return nil, nil, fmt.Errorf("stream offset %d out of bounds", pos)
	}
	// Expect "<num> <gen> obj"
	objIdx := bytes.Index(data[pos:min(len(data), pos+64)], []byte("obj"))
	if objIdx < 0 {
		return nil, nil, errors.New("missing 'obj' keyword")
	}
	pos = skipWS(data, pos+objIdx+3)
	dictBytes, endDict, err := extractDict(data, pos)
	if err != nil {
		return nil, nil, err
	}
	dict := ParseDict(dictBytes)
	pos = skipWS(data, endDict)
	if pos+6 > len(data) || string(data[pos:pos+6]) != "stream" {
		return dict, nil, errors.New("missing 'stream' keyword")
	}
	pos += 6
	if pos < len(data) && data[pos] == '\r' {
		pos++
	}
	if pos < len(data) && data[pos] == '\n' {
		pos++
	}

	length := -1
	if lenStr, ok := dict["Length"]; ok {
		if l, err := strconv.Atoi(strings.TrimSpace(lenStr)); err == nil {
			length = l
		}
	}
	if length >= 0 && pos+length <= len(data) {
		return dict, data[pos : pos+length], nil
	}
	endStm := bytes.Index(data[pos:], []byte("endstream"))
	if endStm < 0 {
		return dict, nil, errors.New("missing 'endstream'")
	}
	streamBytes := bytes.TrimRight(data[pos:pos+endStm], "\r\n")
	return dict, streamBytes, nil
}

func extractIndirectObjectBody(data []byte, offset int) ([]byte, error) {
	if offset < 0 || offset >= len(data) {
		return nil, fmt.Errorf("offset %d out of bounds", offset)
	}
	pos := skipWS(data, offset)
	objIdx := bytes.Index(data[pos:min(len(data), pos+64)], []byte("obj"))
	if objIdx < 0 {
		return nil, fmt.Errorf("missing 'obj' at offset %d", offset)
	}
	bodyStart := skipWS(data, pos+objIdx+3)
	endIdx := bytes.Index(data[bodyStart:], []byte("endobj"))
	if endIdx < 0 {
		return nil, fmt.Errorf("missing 'endobj' for object at %d", offset)
	}
	return bytes.TrimSpace(data[bodyStart : bodyStart+endIdx]), nil
}

func decodeStream(dict map[string]string, data []byte) ([]byte, error) {
	filter := strings.TrimSpace(dict["Filter"])
	if filter == "" {
		return data, nil
	}
	if strings.Contains(filter, "/FlateDecode") {
		r, err := zlib.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("zlib open: %w", err)
		}
		defer r.Close()
		out, err := io.ReadAll(r)
		if err != nil {
			return nil, fmt.Errorf("zlib read: %w", err)
		}
		// Handle PNG predictors in /DecodeParms if present (common in XRef streams)
		if dpRaw, ok := dict["DecodeParms"]; ok {
			dp := ParseDict([]byte(dpRaw))
			predictor, _ := strconv.Atoi(strings.TrimSpace(dp["Predictor"]))
			columns, _ := strconv.Atoi(strings.TrimSpace(dp["Columns"]))
			if predictor >= 10 && columns > 0 {
				out, err = unfilterPNG(out, columns)
				if err != nil {
					return nil, err
				}
			}
		}
		return out, nil
	}
	return data, nil
}

func unfilterPNG(data []byte, columns int) ([]byte, error) {
	stride := columns + 1
	if len(data)%stride != 0 {
		return data, nil
	}
	rows := len(data) / stride
	out := make([]byte, rows*columns)
	prev := make([]byte, columns)

	for r := 0; r < rows; r++ {
		filterType := data[r*stride]
		row := data[r*stride+1 : (r+1)*stride]
		dst := out[r*columns : (r+1)*columns]
		switch filterType {
		case 0: // None
			copy(dst, row)
		case 1: // Sub
			for i := 0; i < columns; i++ {
				var left byte
				if i > 0 {
					left = dst[i-1]
				}
				dst[i] = row[i] + left
			}
		case 2: // Up
			for i := 0; i < columns; i++ {
				dst[i] = row[i] + prev[i]
			}
		case 3: // Average
			for i := 0; i < columns; i++ {
				var left int
				if i > 0 {
					left = int(dst[i-1])
				}
				dst[i] = row[i] + byte((left+int(prev[i]))/2)
			}
		case 4: // Paeth
			for i := 0; i < columns; i++ {
				var a, c byte
				if i > 0 {
					a = dst[i-1]
					c = prev[i-1]
				}
				b := prev[i]
				dst[i] = row[i] + paethPredictor(a, b, c)
			}
		default:
			copy(dst, row)
		}
		copy(prev, dst)
	}
	return out, nil
}

func paethPredictor(a, b, c byte) byte {
	ia, ib, ic := int(a), int(b), int(c)
	p := ia + ib - ic
	pa := absInt(p - ia)
	pb := absInt(p - ib)
	pc := absInt(p - ic)
	if pa <= pb && pa <= pc {
		return a
	}
	if pb <= pc {
		return b
	}
	return c
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// extractDict extracts a balanced << ... >> dictionary starting at pos.
func extractDict(data []byte, pos int) ([]byte, int, error) {
	pos = skipWS(data, pos)
	if pos+2 > len(data) || data[pos] != '<' || data[pos+1] != '<' {
		return nil, pos, errors.New("expected '<<'")
	}
	start := pos
	depth := 0
	inParen := 0
	for i := pos; i < len(data); i++ {
		c := data[i]
		if inParen > 0 {
			if c == '\\' && i+1 < len(data) {
				i++
				continue
			}
			if c == '(' {
				inParen++
			} else if c == ')' {
				inParen--
			}
			continue
		}
		if c == '(' {
			inParen = 1
			continue
		}
		if c == '%' {
			for i < len(data) && data[i] != '\n' && data[i] != '\r' {
				i++
			}
			continue
		}
		if c == '<' && i+1 < len(data) && data[i+1] == '<' {
			depth++
			i++
		} else if c == '>' && i+1 < len(data) && data[i+1] == '>' {
			depth--
			i++
			if depth == 0 {
				return data[start : i+1], i + 1, nil
			}
		}
	}
	return nil, pos, errors.New("unterminated '<<' dictionary")
}

// ParseDict parses a top-level PDF dictionary `<< /Key Value ... >>` into a map[key]rawValue.
func ParseDict(data []byte) map[string]string {
	res := make(map[string]string, 8)
	pos := skipWS(data, 0)
	if pos+2 <= len(data) && data[pos] == '<' && data[pos+1] == '<' {
		pos += 2
	}
	end := len(data)
	for end >= 2 && isWS(data[end-1]) {
		end--
	}
	if end >= 2 && data[end-2] == '>' && data[end-1] == '>' {
		end -= 2
	}

	for pos < end {
		pos = skipWSAndComments(data, pos, end)
		if pos >= end {
			break
		}
		if data[pos] != '/' {
			pos++
			continue
		}
		// Read key name
		keyStart := pos + 1
		pos++
		for pos < end && !isDelimOrWS(data[pos]) {
			pos++
		}
		key := string(data[keyStart:pos])
		pos = skipWSAndComments(data, pos, end)
		if pos >= end {
			break
		}
		val, nextPos := readPDFValue(data, pos, end)
		res[key] = strings.TrimSpace(val)
		pos = nextPos
	}
	return res
}

func readPDFValue(data []byte, pos, end int) (string, int) {
	if pos >= end {
		return "", pos
	}
	c := data[pos]
	switch {
	case c == '<' && pos+1 < end && data[pos+1] == '<':
		b, next, err := extractDict(data[:end], pos)
		if err != nil {
			return "", end
		}
		return string(b), next
	case c == '<':
		closeIdx := bytes.IndexByte(data[pos:end], '>')
		if closeIdx < 0 {
			return string(data[pos:end]), end
		}
		return string(data[pos : pos+closeIdx+1]), pos + closeIdx + 1
	case c == '(':
		depth := 0
		for i := pos; i < end; i++ {
			if data[i] == '\\' && i+1 < end {
				i++
				continue
			}
			if data[i] == '(' {
				depth++
			} else if data[i] == ')' {
				depth--
				if depth == 0 {
					return string(data[pos : i+1]), i + 1
				}
			}
		}
		return string(data[pos:end]), end
	case c == '[':
		depth := 0
		inParen := 0
		for i := pos; i < end; i++ {
			if inParen > 0 {
				if data[i] == '\\' && i+1 < end {
					i++
					continue
				}
				if data[i] == '(' {
					inParen++
				} else if data[i] == ')' {
					inParen--
				}
				continue
			}
			if data[i] == '(' {
				inParen = 1
			} else if data[i] == '[' {
				depth++
			} else if data[i] == ']' {
				depth--
				if depth == 0 {
					return string(data[pos : i+1]), i + 1
				}
			}
		}
		return string(data[pos:end]), end
	case c == '/':
		start := pos
		pos++
		for pos < end && !isDelimOrWS(data[pos]) {
			pos++
		}
		return string(data[start:pos]), pos
	default:
		// Scalar or indirect ref ("12 0 R")
		start := pos
		for pos < end && !isDelimOrWS(data[pos]) {
			pos++
		}
		tok1 := string(data[start:pos])
		// Check if followed by "<gen> R"
		p2 := skipWSAndComments(data, pos, end)
		if p2 < end && isDigit(data[p2]) {
			t2Start := p2
			for p2 < end && isDigit(data[p2]) {
				p2++
			}
			p3 := skipWSAndComments(data, p2, end)
			if p3 < end && data[p3] == 'R' && (p3+1 >= end || isDelimOrWS(data[p3+1])) {
				return tok1 + " " + string(data[t2Start:p2]) + " R", p3 + 1
			}
		}
		return tok1, pos
	}
}

func parseIndirectRef(s string) (int, error) {
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) == 3 && fields[2] == "R" {
		return strconv.Atoi(fields[0])
	}
	return 0, fmt.Errorf("not an indirect ref: %q", s)
}

func parseRefArray(s string) []int {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	fields := strings.Fields(s)
	var refs []int
	for i := 0; i+2 < len(fields); i++ {
		if fields[i+2] == "R" {
			if n, err := strconv.Atoi(fields[i]); err == nil {
				refs = append(refs, n)
				i += 2
			}
		}
	}
	return refs
}

func parseIntArray(s string) []int {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	fields := strings.Fields(s)
	var out []int
	for _, f := range fields {
		if n, err := strconv.Atoi(f); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func decodeHexString(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "<")
	s = strings.TrimSuffix(s, ">")
	var clean strings.Builder
	for _, r := range s {
		if !isWS(byte(r)) {
			clean.WriteRune(r)
		}
	}
	hexStr := clean.String()
	if len(hexStr)%2 == 1 {
		hexStr += "0"
	}
	return hex.DecodeString(hexStr)
}

func decodePDFString(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' {
		inner := s[1 : len(s)-1]
		var out strings.Builder
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
				switch inner[i] {
				case 'n':
					out.WriteByte('\n')
				case 'r':
					out.WriteByte('\r')
				case 't':
					out.WriteByte('\t')
				default:
					out.WriteByte(inner[i])
				}
			} else {
				out.WriteByte(inner[i])
			}
		}
		return out.String()
	}
	if len(s) >= 2 && s[0] == '<' && s[len(s)-1] == '>' {
		if b, err := decodeHexString(s); err == nil {
			// Handle UTF-16BE BOM if present
			if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
				var runes []rune
				for i := 2; i+1 < len(b); i += 2 {
					runes = append(runes, rune(uint16(b[i])<<8|uint16(b[i+1])))
				}
				return string(runes)
			}
			return string(b)
		}
	}
	return s
}

func readBigEndianInt(b []byte, defaultVal int) int {
	if len(b) == 0 {
		return defaultVal
	}
	v := 0
	for _, c := range b {
		v = (v << 8) | int(c)
	}
	return v
}

func skipWS(data []byte, pos int) int {
	if pos < 0 {
		pos = 0
	}
	for pos < len(data) && isWS(data[pos]) {
		pos++
	}
	return pos
}

func skipWSAndComments(data []byte, pos, end int) int {
	for pos < end {
		if isWS(data[pos]) {
			pos++
			continue
		}
		if data[pos] == '%' {
			for pos < end && data[pos] != '\n' && data[pos] != '\r' {
				pos++
			}
			continue
		}
		break
	}
	return pos
}

func nextLineEnd(data []byte, pos int) int {
	for pos < len(data) && data[pos] != '\r' && data[pos] != '\n' {
		pos++
	}
	return pos
}

func skipLineBreak(data []byte, pos int) int {
	if pos < len(data) && data[pos] == '\r' {
		pos++
	}
	if pos < len(data) && data[pos] == '\n' {
		pos++
	}
	return pos
}

func isWS(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == 0
}

func isDelimOrWS(c byte) bool {
	return isWS(c) || c == '(' || c == ')' || c == '<' || c == '>' || c == '[' || c == ']' || c == '{' || c == '}' || c == '/' || c == '%'
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}
