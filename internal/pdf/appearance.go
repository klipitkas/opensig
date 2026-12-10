package pdf

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"strings"
	"sync"
	"time"
)

var zlibWriterPool = sync.Pool{
	New: func() any {
		return zlib.NewWriter(nil)
	},
}

// VisibleAppearance configures a visible signature stamp on a PDF page.
type VisibleAppearance struct {
	Page        int     // 1-based page number (default 1)
	X           float64 // lower-left X in points
	Y           float64 // lower-left Y in points
	Width       float64 // width in points (default 200)
	Height      float64 // height in points (default 70)
	SignerName  string
	Reason      string
	Location    string
	SigningTime time.Time
	CustomText  string
	ImageBytes  []byte // Optional PNG or JPEG image
}

// AppearanceObjects holds the PDF object bodies needed for a visible signature.
type AppearanceObjects struct {
	FormObjNum  int
	FormBody    []byte
	ExtraObjs   []ExtraObject
}

// ExtraObject is an additional indirect PDF object (e.g., image XObject or SMask).
type ExtraObject struct {
	ObjNum int
	Body   []byte
}

// BuildAppearance constructs the Form XObject (and optional Image/SMask XObjects)
// for a visible PDF signature stamp.
func BuildAppearance(app VisibleAppearance, allocObj func() int) (*AppearanceObjects, error) {
	w := app.Width
	if w <= 0 {
		w = 200
	}
	h := app.Height
	if h <= 0 {
		h = 70
	}

	res := &AppearanceObjects{
		FormObjNum: allocObj(),
	}

	var xobjResources string
	hasImage := false
	if len(app.ImageBytes) > 0 {
		imgObjNum, extras, err := buildImageXObject(app.ImageBytes, allocObj)
		if err != nil {
			return nil, fmt.Errorf("pdf: appearance image: %w", err)
		}
		res.ExtraObjs = append(res.ExtraObjs, extras...)
		xobjResources = fmt.Sprintf(" /XObject << /Im1 %d 0 R >>", imgObjNum)
		hasImage = true
	}

	// Build content stream
	var cs bytes.Buffer
	// Light background + subtle border
	cs.WriteString("q\n")
	cs.WriteString("0.97 0.98 0.99 rg\n")
	fmt.Fprintf(&cs, "0 0 %.2f %.2f re f\n", w, h)
	cs.WriteString("0.20 0.35 0.58 RG 1 w\n")
	fmt.Fprintf(&cs, "0.5 0.5 %.2f %.2f re S\n", w-1, h-1)

	textLeft := 8.0
	if hasImage {
		imgBoxW := w * 0.32
		if imgBoxW > h-12 {
			imgBoxW = h - 12
		}
		if imgBoxW < 16 {
			imgBoxW = 16
		}
		imgX := 6.0
		imgY := (h - imgBoxW) / 2.0
		cs.WriteString("q\n")
		fmt.Fprintf(&cs, "%.2f 0 0 %.2f %.2f %.2f cm\n", imgBoxW, imgBoxW, imgX, imgY)
		cs.WriteString("/Im1 Do\n")
		cs.WriteString("Q\n")
		textLeft = imgX + imgBoxW + 8.0
	}

	// Prepare text lines
	var lines []struct {
		text string
		bold bool
	}
	if app.CustomText != "" {
		for _, ln := range strings.Split(app.CustomText, "\n") {
			lines = append(lines, struct {
				text string
				bold bool
			}{text: ln, bold: false})
		}
	} else {
		signer := app.SignerName
		if signer == "" {
			signer = "Digitally Signed"
		}
		lines = append(lines, struct {
			text string
			bold bool
		}{text: "Digitally signed by " + signer, bold: true})

		if !app.SigningTime.IsZero() {
			lines = append(lines, struct {
				text string
				bold bool
			}{text: "Date: " + app.SigningTime.UTC().Format("2006-01-02 15:04:05 UTC"), bold: false})
		}
		if app.Reason != "" {
			lines = append(lines, struct {
				text string
				bold bool
			}{text: "Reason: " + app.Reason, bold: false})
		}
		if app.Location != "" {
			lines = append(lines, struct {
				text string
				bold bool
			}{text: "Location: " + app.Location, bold: false})
		}
	}

	// Compute font size to fit nicely inside box height
	availH := h - 12.0
	lineCount := float64(max(1, len(lines)))
	fontSize := 9.0
	lineSpacing := fontSize * 1.35
	if lineSpacing*lineCount > availH {
		lineSpacing = availH / lineCount
		fontSize = lineSpacing / 1.35
		if fontSize < 5.0 {
			fontSize = 5.0
		}
	}

	yStart := h - 8.0 - fontSize
	cs.WriteString("0.10 0.14 0.22 rg\n")
	for i, ln := range lines {
		y := yStart - float64(i)*lineSpacing
		if y < 4 {
			break
		}
		fontName := "/F1"
		if ln.bold {
			fontName = "/F2"
		}
		cs.WriteString("BT\n")
		fmt.Fprintf(&cs, "%s %.2f Tf\n", fontName, fontSize)
		fmt.Fprintf(&cs, "%.2f %.2f Td\n", textLeft, y)
		fmt.Fprintf(&cs, "(%s) Tj\n", escapePDFText(ln.text))
		cs.WriteString("ET\n")
	}
	cs.WriteString("Q\n")

	streamBytes := cs.Bytes()
	var form bytes.Buffer
	fmt.Fprintf(&form, "<< /Type /XObject /Subtype /Form /FormType 1 /BBox [0 0 %.2f %.2f] "+
		"/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> "+
		"/F2 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> >>%s >> "+
		"/Length %d >>\nstream\n",
		w, h, xobjResources, len(streamBytes))
	form.Write(streamBytes)
	form.WriteString("\nendstream")

	res.FormBody = form.Bytes()
	return res, nil
}

func buildImageXObject(imgBytes []byte, allocObj func() int) (int, []ExtraObject, error) {
	img, format, err := image.Decode(bytes.NewReader(imgBytes))
	if err != nil {
		return 0, nil, fmt.Errorf("decode image: %w", err)
	}
	bounds := img.Bounds()
	w, h := bounds.Dx(), bounds.Dy()
	imgObjNum := allocObj()

	// Fast path for JPEG: embed directly with /DCTDecode
	if format == "jpeg" {
		var buf bytes.Buffer
		fmt.Fprintf(&buf, "<< /Type /XObject /Subtype /Image /Width %d /Height %d "+
			"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length %d >>\nstream\n",
			w, h, len(imgBytes))
		buf.Write(imgBytes)
		buf.WriteString("\nendstream")
		return imgObjNum, []ExtraObject{{ObjNum: imgObjNum, Body: buf.Bytes()}}, nil
	}

	// PNG or other image: extract RGB + optional alpha SMask, compress with FlateDecode
	rgb := make([]byte, 0, w*h*3)
	alpha := make([]byte, 0, w*h)
	hasAlpha := false
	for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			r, g, b, a := img.At(x, y).RGBA()
			rgb = append(rgb, byte(r>>8), byte(g>>8), byte(b>>8))
			a8 := byte(a >> 8)
			alpha = append(alpha, a8)
			if a8 != 255 {
				hasAlpha = true
			}
		}
	}

	compRGB, err := flateCompress(rgb)
	if err != nil {
		return 0, nil, err
	}

	var extras []ExtraObject
	smaskRef := ""
	if hasAlpha {
		compAlpha, err := flateCompress(alpha)
		if err != nil {
			return 0, nil, err
		}
		smaskObjNum := allocObj()
		var sm bytes.Buffer
		fmt.Fprintf(&sm, "<< /Type /XObject /Subtype /Image /Width %d /Height %d "+
			"/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode /Length %d >>\nstream\n",
			w, h, len(compAlpha))
		sm.Write(compAlpha)
		sm.WriteString("\nendstream")
		extras = append(extras, ExtraObject{ObjNum: smaskObjNum, Body: sm.Bytes()})
		smaskRef = fmt.Sprintf(" /SMask %d 0 R", smaskObjNum)
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "<< /Type /XObject /Subtype /Image /Width %d /Height %d "+
		"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode%s /Length %d >>\nstream\n",
		w, h, smaskRef, len(compRGB))
	buf.Write(compRGB)
	buf.WriteString("\nendstream")
	extras = append(extras, ExtraObject{ObjNum: imgObjNum, Body: buf.Bytes()})

	return imgObjNum, extras, nil
}

func flateCompress(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := zlibWriterPool.Get().(*zlib.Writer)
	w.Reset(&buf)
	_, err := w.Write(data)
	closeErr := w.Close()
	w.Reset(nil)
	zlibWriterPool.Put(w)
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return buf.Bytes(), nil
}

func escapePDFText(s string) string {
	var out strings.Builder
	for _, r := range s {
		if r < 32 || r > 126 {
			out.WriteByte(' ')
			continue
		}
		switch r {
		case '(', ')', '\\':
			out.WriteByte('\\')
			out.WriteRune(r)
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}
