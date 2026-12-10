package pdf

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
)

const DefaultContentsSize = 16384 // 16 KiB raw CMS (32768 hex chars)

var (
	defaultZeroHexPad = bytes.Repeat([]byte{'0'}, DefaultContentsSize*2)
	tailBufPool       = sync.Pool{
		New: func() any {
			b := bytes.NewBuffer(make([]byte, 0, DefaultContentsSize*2+4096))
			return b
		},
	}
)

func writeZeroHex(buf *bytes.Buffer, n int) {
	if n <= len(defaultZeroHexPad) {
		buf.Write(defaultZeroHexPad[:n])
		return
	}
	for n > 0 {
		chunk := min(n, len(defaultZeroHexPad))
		buf.Write(defaultZeroHexPad[:chunk])
		n -= chunk
	}
}

// SignaturePlaceholderOptions configures the PDF incremental update for a new signature.
type SignaturePlaceholderOptions struct {
	FieldName    string
	Name         string
	Reason       string
	Location     string
	ContactInfo  string
	SigningTime  time.Time
	SubFilter    string // default "ETSI.CAdES.detached"
	ContentsSize int    // raw bytes reserved for CMS (default 16384)
	Visible      *VisibleAppearance
}

// PreparedPDF holds a PDF with a signature placeholder and finalized ByteRange,
// ready to be hashed and have its CMS signature embedded.
type PreparedPDF struct {
	Bytes            []byte
	ByteRange        [4]int
	ContentsStart    int // offset of '<'
	ContentsEnd      int // offset right after '>'
	MaxContentsBytes int
}

// SignedSlices returns zero-copy views of the two ByteRange slices.
func (p *PreparedPDF) SignedSlices() [][]byte {
	return [][]byte{
		p.Bytes[p.ByteRange[0] : p.ByteRange[0]+p.ByteRange[1]],
		p.Bytes[p.ByteRange[2] : p.ByteRange[2]+p.ByteRange[3]],
	}
}

// WriteSignedBytesTo streams both ByteRange slices into w without allocating a combined buffer.
func (p *PreparedPDF) WriteSignedBytesTo(w io.Writer) {
	_, _ = w.Write(p.Bytes[p.ByteRange[0] : p.ByteRange[0]+p.ByteRange[1]])
	_, _ = w.Write(p.Bytes[p.ByteRange[2] : p.ByteRange[2]+p.ByteRange[3]])
}

// SignedBytes returns the exact concatenation of the two ByteRange slices
// over which the CMS messageDigest must be computed.
func (p *PreparedPDF) SignedBytes() []byte {
	out := make([]byte, 0, p.ByteRange[1]+p.ByteRange[3])
	out = append(out, p.Bytes[p.ByteRange[0]:p.ByteRange[0]+p.ByteRange[1]]...)
	out = append(out, p.Bytes[p.ByteRange[2]:p.ByteRange[2]+p.ByteRange[3]]...)
	return out
}

// PrepareSignature appends an incremental update with a PAdES signature placeholder
// and patches the /ByteRange so the document is ready to be signed.
func PrepareSignature(doc *Document, opts SignaturePlaceholderOptions) (*PreparedPDF, error) {
	if doc == nil {
		return nil, errors.New("pdf: document is nil")
	}
	subFilter := opts.SubFilter
	if subFilter == "" {
		subFilter = "ETSI.CAdES.detached"
	}
	contentsSize := opts.ContentsSize
	if contentsSize <= 0 {
		contentsSize = DefaultContentsSize
	}

	pageNum := 1
	if opts.Visible != nil && opts.Visible.Page > 0 {
		pageNum = opts.Visible.Page
	}
	targetPageRef, err := doc.PageRef(pageNum)
	if err != nil {
		return nil, fmt.Errorf("pdf: resolve page %d: %w", pageNum, err)
	}

	nextObj := doc.Size
	allocObj := func() int {
		n := nextObj
		nextObj++
		return n
	}

	// Determine unique field name without scanning all PDF objects
	fieldName := opts.FieldName
	if fieldName == "" {
		fieldName = fmt.Sprintf("Signature%d", doc.CountAcroFormFields()+1)
	}

	sigObjNum := allocObj()
	widgetObjNum := allocObj()

	// Optional visible appearance objects
	var appObjs *AppearanceObjects
	rectStr := "[0 0 0 0]"
	apStr := ""
	if opts.Visible != nil {
		va := *opts.Visible
		if va.Width <= 0 {
			va.Width = 200
		}
		if va.Height <= 0 {
			va.Height = 70
		}
		if va.SignerName == "" {
			va.SignerName = opts.Name
		}
		if va.Reason == "" {
			va.Reason = opts.Reason
		}
		if va.Location == "" {
			va.Location = opts.Location
		}
		if va.SigningTime.IsZero() {
			va.SigningTime = opts.SigningTime
		}
		appObjs, err = BuildAppearance(va, allocObj)
		if err != nil {
			return nil, err
		}
		rectStr = fmt.Sprintf("[%.2f %.2f %.2f %.2f]", va.X, va.Y, va.X+va.Width, va.Y+va.Height)
		apStr = fmt.Sprintf(" /AP << /N %d 0 R >>", appObjs.FormObjNum)
	}

	// Prepare updated /Page dictionary (preserving existing entries & /Annots)
	pageDict, err := doc.GetObjectDict(targetPageRef)
	if err != nil {
		return nil, fmt.Errorf("pdf: read page %d dict: %w", pageNum, err)
	}
	existingAnnots := ""
	if annRaw, ok := pageDict["Annots"]; ok {
		if annRef, err := parseIndirectRef(annRaw); err == nil {
			if raw, err := doc.GetObjectRaw(annRef); err == nil {
				annRaw = string(raw)
			}
		}
		annRaw = strings.TrimSpace(annRaw)
		annRaw = strings.TrimPrefix(annRaw, "[")
		annRaw = strings.TrimSuffix(annRaw, "]")
		existingAnnots = strings.TrimSpace(annRaw)
	}
	if existingAnnots != "" {
		pageDict["Annots"] = fmt.Sprintf("[%s %d 0 R]", existingAnnots, widgetObjNum)
	} else {
		pageDict["Annots"] = fmt.Sprintf("[%d 0 R]", widgetObjNum)
	}

	// Prepare updated /Root (Catalog) dictionary with /AcroForm
	rootDict, err := doc.GetObjectDict(doc.RootRef)
	if err != nil {
		return nil, fmt.Errorf("pdf: read catalog dict: %w", err)
	}
	var acroDict map[string]string
	if afVal, ok := rootDict["AcroForm"]; ok {
		if afRef, err := parseIndirectRef(afVal); err == nil {
			acroDict, _ = doc.GetObjectDict(afRef)
		} else {
			acroDict = ParseDict([]byte(afVal))
		}
	}
	if acroDict == nil {
		acroDict = make(map[string]string)
	}
	existingFields := ""
	if fRaw, ok := acroDict["Fields"]; ok {
		if fRef, err := parseIndirectRef(fRaw); err == nil {
			if raw, err := doc.GetObjectRaw(fRef); err == nil {
				fRaw = string(raw)
			}
		}
		fRaw = strings.TrimSpace(fRaw)
		fRaw = strings.TrimPrefix(fRaw, "[")
		fRaw = strings.TrimSuffix(fRaw, "]")
		existingFields = strings.TrimSpace(fRaw)
	}
	if existingFields != "" {
		acroDict["Fields"] = fmt.Sprintf("[%s %d 0 R]", existingFields, widgetObjNum)
	} else {
		acroDict["Fields"] = fmt.Sprintf("[%d 0 R]", widgetObjNum)
	}
	acroDict["SigFlags"] = "3"
	rootDict["AcroForm"] = serializeDict(acroDict)

	// Start building incremental update buffer (pre-sized to avoid reallocations on large PDFs)
	var buf bytes.Buffer
	buf.Grow(len(doc.Raw) + contentsSize*2 + 8192)
	buf.Write(doc.Raw)
	if len(doc.Raw) > 0 && doc.Raw[len(doc.Raw)-1] != '\n' {
		buf.WriteByte('\n')
	}

	offsets := make(map[int]int)
	writeObj := func(num int, body []byte) {
		offsets[num] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n", num)
		buf.Write(body)
		buf.WriteString("\nendobj\n")
	}

	// Write updated Catalog and Page
	writeObj(doc.RootRef, []byte(serializeDict(rootDict)))
	writeObj(targetPageRef, []byte(serializeDict(pageDict)))

	// Write visible appearance objects if any
	if appObjs != nil {
		for _, extra := range appObjs.ExtraObjs {
			writeObj(extra.ObjNum, extra.Body)
		}
		writeObj(appObjs.FormObjNum, appObjs.FormBody)
	}

	// Write Widget Annotation
	widgetBody := fmt.Sprintf("<< /Type /Annot /Subtype /Widget /FT /Sig /T (%s) /V %d 0 R /P %d 0 R /F 132 /Rect %s%s >>",
		escapePDFText(fieldName), sigObjNum, targetPageRef, rectStr, apStr)
	writeObj(widgetObjNum, []byte(widgetBody))

	// Write Signature Dictionary with fixed-width ByteRange and Contents placeholders
	brPlaceholder := "[0 0000000000 0000000000 0000000000]"
	offsets[sigObjNum] = buf.Len()
	fmt.Fprintf(&buf, "%d 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /%s ", sigObjNum, subFilter)
	if opts.Name != "" {
		fmt.Fprintf(&buf, "/Name (%s) ", escapePDFText(opts.Name))
	}
	if opts.Reason != "" {
		fmt.Fprintf(&buf, "/Reason (%s) ", escapePDFText(opts.Reason))
	}
	if opts.Location != "" {
		fmt.Fprintf(&buf, "/Location (%s) ", escapePDFText(opts.Location))
	}
	if opts.ContactInfo != "" {
		fmt.Fprintf(&buf, "/ContactInfo (%s) ", escapePDFText(opts.ContactInfo))
	}
	if !opts.SigningTime.IsZero() {
		fmt.Fprintf(&buf, "/M (%s) ", formatPDFDate(opts.SigningTime))
	}
	buf.WriteString("/ByteRange ")
	brOffset := buf.Len()
	buf.WriteString(brPlaceholder)
	buf.WriteString(" /Contents ")
	contentsStart := buf.Len()
	buf.WriteByte('<')
	writeZeroHex(&buf, contentsSize*2)
	buf.WriteByte('>')
	contentsEnd := buf.Len()
	buf.WriteString(" >>\nendobj\n")

	// Write incremental XRef (matching original PDF's xref style)
	writeIncrementalXRef(&buf, doc, offsets, nextObj)

	outBytes := buf.Bytes()
	br := [4]int{0, contentsStart, contentsEnd, len(outBytes) - contentsEnd}
	actualBR := fmt.Sprintf("[%d %d %d %d]", br[0], br[1], br[2], br[3])
	if len(actualBR) > len(brPlaceholder) {
		return nil, fmt.Errorf("pdf: ByteRange %q exceeds placeholder length %d", actualBR, len(brPlaceholder))
	}
	paddedBR := actualBR + strings.Repeat(" ", len(brPlaceholder)-len(actualBR))
	copy(outBytes[brOffset:brOffset+len(brPlaceholder)], paddedBR)

	return &PreparedPDF{
		Bytes:            outBytes,
		ByteRange:        br,
		ContentsStart:    contentsStart,
		ContentsEnd:      contentsEnd,
		MaxContentsBytes: contentsSize,
	}, nil
}

// PreparedTail holds ONLY the incremental update tail (~34 KiB) alongside a zero-copy
// reference to the original PDF bytes, enabling streaming signing with O(1) memory
// regardless of input PDF size.
type PreparedTail struct {
	Original          []byte
	Tail              []byte
	ByteRange         [4]int
	TailContentsStart int // offset of '<' inside Tail
	TailContentsEnd   int // offset right after '>' inside Tail
	MaxContentsBytes  int
	pooledBuf         *bytes.Buffer
}

// Release returns the internal pooled tail buffer for reuse.
// Callers must not use PreparedTail after calling Release.
func (p *PreparedTail) Release() {
	if p != nil && p.pooledBuf != nil {
		if p.pooledBuf.Cap() <= 1<<20 { // cap pool growth at 1 MiB
			p.pooledBuf.Reset()
			tailBufPool.Put(p.pooledBuf)
		}
		p.pooledBuf = nil
		p.Tail = nil
	}
}

// WriteSignedBytesTo streams Original + both ByteRange segments of Tail directly into w.
func (p *PreparedTail) WriteSignedBytesTo(w io.Writer) {
	_, _ = w.Write(p.Original)
	_, _ = w.Write(p.Tail[:p.TailContentsStart])
	_, _ = w.Write(p.Tail[p.TailContentsEnd:])
}

// EmbedAndWriteTo embeds cmsDER into Tail and streams Original + Tail directly to w
// without copying Original in memory.
func (p *PreparedTail) EmbedAndWriteTo(w io.Writer, cmsDER []byte) error {
	if len(cmsDER) == 0 {
		return errors.New("pdf: empty CMS signature")
	}
	if len(cmsDER) > p.MaxContentsBytes {
		return fmt.Errorf("pdf: CMS signature size %d exceeds reserved slot %d", len(cmsDER), p.MaxContentsBytes)
	}
	writeHexUpper(p.Tail[p.TailContentsStart+1:], cmsDER)
	if _, err := w.Write(p.Original); err != nil {
		return err
	}
	_, err := w.Write(p.Tail)
	return err
}

// PrepareSignatureTail builds only the incremental update tail without copying doc.Raw.
func PrepareSignatureTail(doc *Document, opts SignaturePlaceholderOptions) (*PreparedTail, error) {
	if doc == nil {
		return nil, errors.New("pdf: document is nil")
	}
	subFilter := opts.SubFilter
	if subFilter == "" {
		subFilter = "ETSI.CAdES.detached"
	}
	contentsSize := opts.ContentsSize
	if contentsSize <= 0 {
		contentsSize = DefaultContentsSize
	}

	pageNum := 1
	if opts.Visible != nil && opts.Visible.Page > 0 {
		pageNum = opts.Visible.Page
	}
	targetPageRef, err := doc.PageRef(pageNum)
	if err != nil {
		return nil, fmt.Errorf("pdf: resolve page %d: %w", pageNum, err)
	}

	nextObj := doc.Size
	allocObj := func() int {
		n := nextObj
		nextObj++
		return n
	}

	fieldName := opts.FieldName
	if fieldName == "" {
		fieldName = fmt.Sprintf("Signature%d", doc.CountAcroFormFields()+1)
	}

	sigObjNum := allocObj()
	widgetObjNum := allocObj()

	var appObjs *AppearanceObjects
	rectStr := "[0 0 0 0]"
	apStr := ""
	if opts.Visible != nil {
		va := *opts.Visible
		if va.Width <= 0 {
			va.Width = 200
		}
		if va.Height <= 0 {
			va.Height = 70
		}
		if va.SignerName == "" {
			va.SignerName = opts.Name
		}
		if va.Reason == "" {
			va.Reason = opts.Reason
		}
		if va.Location == "" {
			va.Location = opts.Location
		}
		if va.SigningTime.IsZero() {
			va.SigningTime = opts.SigningTime
		}
		appObjs, err = BuildAppearance(va, allocObj)
		if err != nil {
			return nil, err
		}
		rectStr = fmt.Sprintf("[%.2f %.2f %.2f %.2f]", va.X, va.Y, va.X+va.Width, va.Y+va.Height)
		apStr = fmt.Sprintf(" /AP << /N %d 0 R >>", appObjs.FormObjNum)
	}

	pageDict, err := doc.GetObjectDict(targetPageRef)
	if err != nil {
		return nil, fmt.Errorf("pdf: read page %d dict: %w", pageNum, err)
	}
	existingAnnots := ""
	if annRaw, ok := pageDict["Annots"]; ok {
		if annRef, err := parseIndirectRef(annRaw); err == nil {
			if raw, err := doc.GetObjectRaw(annRef); err == nil {
				annRaw = string(raw)
			}
		}
		annRaw = strings.TrimSpace(annRaw)
		annRaw = strings.TrimPrefix(annRaw, "[")
		annRaw = strings.TrimSuffix(annRaw, "]")
		existingAnnots = strings.TrimSpace(annRaw)
	}
	if existingAnnots != "" {
		pageDict["Annots"] = fmt.Sprintf("[%s %d 0 R]", existingAnnots, widgetObjNum)
	} else {
		pageDict["Annots"] = fmt.Sprintf("[%d 0 R]", widgetObjNum)
	}

	rootDict, err := doc.GetObjectDict(doc.RootRef)
	if err != nil {
		return nil, fmt.Errorf("pdf: read catalog dict: %w", err)
	}
	var acroDict map[string]string
	if afVal, ok := rootDict["AcroForm"]; ok {
		if afRef, err := parseIndirectRef(afVal); err == nil {
			acroDict, _ = doc.GetObjectDict(afRef)
		} else {
			acroDict = ParseDict([]byte(afVal))
		}
	}
	if acroDict == nil {
		acroDict = make(map[string]string)
	}
	existingFields := ""
	if fRaw, ok := acroDict["Fields"]; ok {
		if fRef, err := parseIndirectRef(fRaw); err == nil {
			if raw, err := doc.GetObjectRaw(fRef); err == nil {
				fRaw = string(raw)
			}
		}
		fRaw = strings.TrimSpace(fRaw)
		fRaw = strings.TrimPrefix(fRaw, "[")
		fRaw = strings.TrimSuffix(fRaw, "]")
		existingFields = strings.TrimSpace(fRaw)
	}
	if existingFields != "" {
		acroDict["Fields"] = fmt.Sprintf("[%s %d 0 R]", existingFields, widgetObjNum)
	} else {
		acroDict["Fields"] = fmt.Sprintf("[%d 0 R]", widgetObjNum)
	}
	acroDict["SigFlags"] = "3"
	rootDict["AcroForm"] = serializeDict(acroDict)

	baseLen := len(doc.Raw)
	tail := tailBufPool.Get().(*bytes.Buffer)
	tail.Reset()
	if needed := contentsSize*2 + 4096; tail.Cap() < needed {
		tail.Grow(needed)
	}
	if baseLen > 0 && doc.Raw[baseLen-1] != '\n' {
		tail.WriteByte('\n')
	}

	offsets := make(map[int]int, 8)
	writeObj := func(num int, body []byte) {
		offsets[num] = baseLen + tail.Len()
		fmt.Fprintf(tail, "%d 0 obj\n", num)
		tail.Write(body)
		tail.WriteString("\nendobj\n")
	}

	writeObj(doc.RootRef, []byte(serializeDict(rootDict)))
	writeObj(targetPageRef, []byte(serializeDict(pageDict)))

	if appObjs != nil {
		for _, extra := range appObjs.ExtraObjs {
			writeObj(extra.ObjNum, extra.Body)
		}
		writeObj(appObjs.FormObjNum, appObjs.FormBody)
	}

	widgetBody := fmt.Sprintf("<< /Type /Annot /Subtype /Widget /FT /Sig /T (%s) /V %d 0 R /P %d 0 R /F 132 /Rect %s%s >>",
		escapePDFText(fieldName), sigObjNum, targetPageRef, rectStr, apStr)
	writeObj(widgetObjNum, []byte(widgetBody))

	brPlaceholder := "[0 0000000000 0000000000 0000000000]"
	offsets[sigObjNum] = baseLen + tail.Len()
	fmt.Fprintf(tail, "%d 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /%s ", sigObjNum, subFilter)
	if opts.Name != "" {
		fmt.Fprintf(tail, "/Name (%s) ", escapePDFText(opts.Name))
	}
	if opts.Reason != "" {
		fmt.Fprintf(tail, "/Reason (%s) ", escapePDFText(opts.Reason))
	}
	if opts.Location != "" {
		fmt.Fprintf(tail, "/Location (%s) ", escapePDFText(opts.Location))
	}
	if opts.ContactInfo != "" {
		fmt.Fprintf(tail, "/ContactInfo (%s) ", escapePDFText(opts.ContactInfo))
	}
	if !opts.SigningTime.IsZero() {
		fmt.Fprintf(tail, "/M (%s) ", formatPDFDate(opts.SigningTime))
	}
	tail.WriteString("/ByteRange ")
	brTailOff := tail.Len()
	tail.WriteString(brPlaceholder)
	tail.WriteString(" /Contents ")
	tailContentsStart := tail.Len()
	tail.WriteByte('<')
	writeZeroHex(tail, contentsSize*2)
	tail.WriteByte('>')
	tailContentsEnd := tail.Len()
	tail.WriteString(" >>\nendobj\n")

	writeIncrementalXRefAt(tail, doc, offsets, nextObj, baseLen)

	tailBytes := tail.Bytes()
	totalLen := baseLen + len(tailBytes)
	contentsStart := baseLen + tailContentsStart
	contentsEnd := baseLen + tailContentsEnd
	br := [4]int{0, contentsStart, contentsEnd, totalLen - contentsEnd}
	actualBR := fmt.Sprintf("[%d %d %d %d]", br[0], br[1], br[2], br[3])
	if len(actualBR) > len(brPlaceholder) {
		tail.Reset()
		tailBufPool.Put(tail)
		return nil, fmt.Errorf("pdf: ByteRange %q exceeds placeholder length %d", actualBR, len(brPlaceholder))
	}
	paddedBR := actualBR + strings.Repeat(" ", len(brPlaceholder)-len(actualBR))
	copy(tailBytes[brTailOff:brTailOff+len(brPlaceholder)], paddedBR)

	return &PreparedTail{
		Original:          doc.Raw,
		Tail:              tailBytes,
		ByteRange:         br,
		TailContentsStart: tailContentsStart,
		TailContentsEnd:   tailContentsEnd,
		MaxContentsBytes:  contentsSize,
		pooledBuf:         tail,
	}, nil
}

// EmbedSignature writes the DER-encoded CMS signature into a fresh copy of the prepared PDF.
func EmbedSignature(prepared *PreparedPDF, cmsDER []byte) ([]byte, error) {
	if prepared == nil {
		return nil, errors.New("pdf: prepared PDF is nil")
	}
	if len(cmsDER) == 0 {
		return nil, errors.New("pdf: empty CMS signature")
	}
	if len(cmsDER) > prepared.MaxContentsBytes {
		return nil, fmt.Errorf("pdf: CMS signature size %d exceeds reserved slot %d", len(cmsDER), prepared.MaxContentsBytes)
	}

	out := make([]byte, len(prepared.Bytes))
	copy(out, prepared.Bytes)
	writeHexUpper(out[prepared.ContentsStart+1:], cmsDER)
	return out, nil
}

// EmbedSignatureInPlace writes the DER-encoded CMS signature directly into prepared.Bytes
// without allocating a second full copy of the PDF. Callers must not reuse prepared afterwards.
func EmbedSignatureInPlace(prepared *PreparedPDF, cmsDER []byte) ([]byte, error) {
	if prepared == nil {
		return nil, errors.New("pdf: prepared PDF is nil")
	}
	if len(cmsDER) == 0 {
		return nil, errors.New("pdf: empty CMS signature")
	}
	if len(cmsDER) > prepared.MaxContentsBytes {
		return nil, fmt.Errorf("pdf: CMS signature size %d exceeds reserved slot %d", len(cmsDER), prepared.MaxContentsBytes)
	}

	writeHexUpper(prepared.Bytes[prepared.ContentsStart+1:], cmsDER)
	return prepared.Bytes, nil
}

const upperHex = "0123456789ABCDEF"

func writeHexUpper(dst, src []byte) {
	for i, b := range src {
		dst[i*2] = upperHex[b>>4]
		dst[i*2+1] = upperHex[b&0x0f]
	}
}

// AppendDSS appends a PDF incremental update containing the /DSS (Document Security Store)
// and /VRI (Validation Related Information) dictionaries for PAdES-B-LT.
func AppendDSS(doc *Document, sigDER []byte, certs, ocsps, crls [][]byte) ([]byte, error) {
	if doc == nil {
		return nil, errors.New("pdf: document is nil")
	}

	nextObj := doc.Size
	allocObj := func() int {
		n := nextObj
		nextObj++
		return n
	}

	rootDict, err := doc.GetObjectDict(doc.RootRef)
	if err != nil {
		return nil, fmt.Errorf("pdf: read root catalog for DSS: %w", err)
	}

	// Preserve existing /DSS arrays if any
	var existingDSS map[string]string
	if dssVal, ok := rootDict["DSS"]; ok {
		if ref, err := parseIndirectRef(dssVal); err == nil {
			existingDSS, _ = doc.GetObjectDict(ref)
		} else {
			existingDSS = ParseDict([]byte(dssVal))
		}
	}

	var buf bytes.Buffer
	buf.Grow(len(doc.Raw) + 8192)
	buf.Write(doc.Raw)
	if len(doc.Raw) > 0 && doc.Raw[len(doc.Raw)-1] != '\n' {
		buf.WriteByte('\n')
	}

	offsets := make(map[int]int)
	writeObj := func(num int, body []byte) {
		offsets[num] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n", num)
		buf.Write(body)
		buf.WriteString("\nendobj\n")
	}

	writeStreamObj := func(raw []byte) int {
		num := allocObj()
		var sb bytes.Buffer
		fmt.Fprintf(&sb, "<< /Length %d >>\nstream\n", len(raw))
		sb.Write(raw)
		sb.WriteString("\nendstream")
		writeObj(num, sb.Bytes())
		return num
	}

	var certRefs, ocspRefs, crlRefs []int
	for _, c := range certs {
		if len(c) > 0 {
			certRefs = append(certRefs, writeStreamObj(c))
		}
	}
	for _, o := range ocsps {
		if len(o) > 0 {
			ocspRefs = append(ocspRefs, writeStreamObj(o))
		}
	}
	for _, r := range crls {
		if len(r) > 0 {
			crlRefs = append(crlRefs, writeStreamObj(r))
		}
	}

	mergeRefs := func(key string, added []int) string {
		var existing []int
		if existingDSS != nil {
			if raw, ok := existingDSS[key]; ok {
				if ref, err := parseIndirectRef(raw); err == nil {
					if b, err := doc.GetObjectRaw(ref); err == nil {
						raw = string(b)
					}
				}
				existing = parseRefArray(raw)
			}
		}
		all := append(existing, added...)
		if len(all) == 0 {
			return ""
		}
		var parts []string
		for _, r := range all {
			parts = append(parts, fmt.Sprintf("%d 0 R", r))
		}
		return "[" + strings.Join(parts, " ") + "]"
	}

	dssDict := make(map[string]string)
	if v := mergeRefs("Certs", certRefs); v != "" {
		dssDict["Certs"] = v
	}
	if v := mergeRefs("OCSPs", ocspRefs); v != "" {
		dssDict["OCSPs"] = v
	}
	if v := mergeRefs("CRLs", crlRefs); v != "" {
		dssDict["CRLs"] = v
	}

	// Build /VRI entry keyed by uppercase SHA-1 hex of the signature DER bytes
	if len(sigDER) > 0 {
		vriMap := make(map[string]string)
		if existingDSS != nil {
			if vriRaw, ok := existingDSS["VRI"]; ok {
				if ref, err := parseIndirectRef(vriRaw); err == nil {
					if m, err := doc.GetObjectDict(ref); err == nil {
						vriMap = m
					}
				} else {
					vriMap = ParseDict([]byte(vriRaw))
				}
			}
		}
		sum := sha1.Sum(sigDER)
		vriKey := strings.ToUpper(hex.EncodeToString(sum[:]))
		entry := make(map[string]string)
		if len(certRefs) > 0 {
			entry["Cert"] = formatRefArray(certRefs)
		}
		if len(ocspRefs) > 0 {
			entry["OCSP"] = formatRefArray(ocspRefs)
		}
		if len(crlRefs) > 0 {
			entry["CRL"] = formatRefArray(crlRefs)
		}
		entry["TU"] = fmt.Sprintf("(%s)", formatPDFDate(time.Now().UTC()))
		vriEntryObj := allocObj()
		writeObj(vriEntryObj, []byte(serializeDict(entry)))
		vriMap[vriKey] = fmt.Sprintf("%d 0 R", vriEntryObj)
		dssDict["VRI"] = serializeDict(vriMap)
	}

	dssObjNum := allocObj()
	writeObj(dssObjNum, []byte(serializeDict(dssDict)))

	rootDict["DSS"] = fmt.Sprintf("%d 0 R", dssObjNum)
	writeObj(doc.RootRef, []byte(serializeDict(rootDict)))

	writeIncrementalXRef(&buf, doc, offsets, nextObj)
	return buf.Bytes(), nil
}

func writeIncrementalXRef(buf *bytes.Buffer, doc *Document, offsets map[int]int, nextObj int) {
	writeIncrementalXRefAt(buf, doc, offsets, nextObj, 0)
}

func writeIncrementalXRefAt(buf *bytes.Buffer, doc *Document, offsets map[int]int, nextObj int, baseOffset int) {
	if doc.UsesXRefStream {
		writeXRefStreamAt(buf, doc, offsets, nextObj, baseOffset)
		return
	}
	writeClassicXRefAt(buf, doc, offsets, nextObj, baseOffset)
}

func writeClassicXRefAt(buf *bytes.Buffer, doc *Document, offsets map[int]int, nextObj int, baseOffset int) {
	xrefPos := baseOffset + buf.Len()
	buf.WriteString("xref\n")

	nums := make([]int, 0, len(offsets))
	for n := range offsets {
		nums = append(nums, n)
	}
	sort.Ints(nums)

	// Group contiguous object numbers into subsections
	for i := 0; i < len(nums); {
		start := nums[i]
		end := start
		j := i + 1
		for j < len(nums) && nums[j] == end+1 {
			end = nums[j]
			j++
		}
		count := end - start + 1
		fmt.Fprintf(buf, "%d %d\n", start, count)
		for k := i; k < j; k++ {
			fmt.Fprintf(buf, "%010d 00000 n \n", offsets[nums[k]])
		}
		i = j
	}

	trailer := make(map[string]string)
	trailer["Size"] = fmt.Sprintf("%d", nextObj)
	trailer["Root"] = fmt.Sprintf("%d 0 R", doc.RootRef)
	trailer["Prev"] = fmt.Sprintf("%d", doc.StartXRef)
	if info, ok := doc.TrailerDict["Info"]; ok {
		trailer["Info"] = info
	}
	if id, ok := doc.TrailerDict["ID"]; ok {
		trailer["ID"] = id
	}

	buf.WriteString("trailer\n")
	buf.WriteString(serializeDict(trailer))
	fmt.Fprintf(buf, "\nstartxref\n%d\n%%%%EOF\n", xrefPos)
}

func writeXRefStreamAt(buf *bytes.Buffer, doc *Document, offsets map[int]int, nextObj int, baseOffset int) {
	xrefObjNum := nextObj
	newSize := nextObj + 1
	xrefPos := baseOffset + buf.Len()
	offsets[xrefObjNum] = xrefPos

	nums := make([]int, 0, len(offsets))
	for n := range offsets {
		nums = append(nums, n)
	}
	sort.Ints(nums)

	// Build /Index and uncompressed W=[1 4 2] binary entries
	var indexParts []string
	var streamBuf bytes.Buffer
	for i := 0; i < len(nums); {
		start := nums[i]
		end := start
		j := i + 1
		for j < len(nums) && nums[j] == end+1 {
			end = nums[j]
			j++
		}
		count := end - start + 1
		indexParts = append(indexParts, fmt.Sprintf("%d %d", start, count))
		for k := i; k < j; k++ {
			off := offsets[nums[k]]
			streamBuf.WriteByte(1) // type 1: uncompressed object
			streamBuf.WriteByte(byte(off >> 24))
			streamBuf.WriteByte(byte(off >> 16))
			streamBuf.WriteByte(byte(off >> 8))
			streamBuf.WriteByte(byte(off))
			streamBuf.WriteByte(0) // gen high
			streamBuf.WriteByte(0) // gen low
		}
		i = j
	}

	rawStream := streamBuf.Bytes()
	dict := map[string]string{
		"Type":   "/XRef",
		"Size":   fmt.Sprintf("%d", newSize),
		"Root":   fmt.Sprintf("%d 0 R", doc.RootRef),
		"Prev":   fmt.Sprintf("%d", doc.StartXRef),
		"W":      "[1 4 2]",
		"Index":  "[" + strings.Join(indexParts, " ") + "]",
		"Length": fmt.Sprintf("%d", len(rawStream)),
	}
	if info, ok := doc.TrailerDict["Info"]; ok {
		dict["Info"] = info
	}
	if id, ok := doc.TrailerDict["ID"]; ok {
		dict["ID"] = id
	}

	fmt.Fprintf(buf, "%d 0 obj\n%s\nstream\n", xrefObjNum, serializeDict(dict))
	buf.Write(rawStream)
	buf.WriteString("\nendstream\nendobj\n")
	fmt.Fprintf(buf, "startxref\n%d\n%%%%EOF\n", xrefPos)
}

func serializeDict(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	sb.WriteString("<<")
	for _, k := range keys {
		fmt.Fprintf(&sb, " /%s %s", k, m[k])
	}
	sb.WriteString(" >>")
	return sb.String()
}

func formatRefArray(refs []int) string {
	parts := make([]string, len(refs))
	for i, r := range refs {
		parts[i] = fmt.Sprintf("%d 0 R", r)
	}
	return "[" + strings.Join(parts, " ") + "]"
}

func formatPDFDate(t time.Time) string {
	utc := t.UTC()
	return fmt.Sprintf("D:%sZ00'00'", utc.Format("20060102150405"))
}
