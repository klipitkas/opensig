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
	FormObjNum int
	FormBody   []byte
	ExtraObjs  []ExtraObject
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
	var ratio float64
	if len(app.ImageBytes) > 0 {
		imgObjNum, extras, aspect, err := buildImageXObject(app.ImageBytes, allocObj)
		if err != nil {
			return nil, fmt.Errorf("pdf: appearance image: %w", err)
		}
		res.ExtraObjs = append(res.ExtraObjs, extras...)
		xobjResources = fmt.Sprintf(" /XObject << /Im1 %d 0 R >>", imgObjNum)
		ratio = aspect
	}

	// Keep the seal and type proportional when callers resize the field.
	var cs bytes.Buffer
	scale := min(w/250, h/90)
	width, height := w/scale, h/scale
	fmt.Fprintf(&cs, "q %.8f 0 0 %.8f 0 0 cm\n", scale, scale)
	fmt.Fprintf(&cs, "0.95 0.97 1 rg 0 0 %.2f %.2f re f\n", width, height)
	fmt.Fprintf(&cs, "0.67 0.77 0.96 RG 0.7 w 0.35 0.35 %.2f %.2f re S\n", width-.7, height-.7)
	fmt.Fprintf(&cs, "0.13 0.32 0.83 rg 0 0 3 %.2f re f\n", height)
	fmt.Fprintf(&cs, "1 0 0 1 0 %.2f cm\n", (height-90)/2)

	left := 71.0
	if ratio > 0 {
		// Preserve the original aspect ratio inside the image column.
		box := min(width*.31, height-16)
		iw, ih := box, box
		if ratio > 1 {
			ih /= ratio
		} else {
			iw *= ratio
		}
		fmt.Fprintf(&cs, "q %.2f 0 0 %.2f %.2f %.2f cm /Im1 Do Q\n", iw, ih, 10+(box-iw)/2, 45-ih/2)
		left = box + 18
	} else {
		// Engraved circular seal with a fountain pen nib. It indicates signing,
		// not a validation verdict, which can change after the PDF is issued.
		cs.WriteString("q 1 0 0 1 36 45 cm 0.13 0.32 0.83 RG 0.13 0.32 0.83 rg\n")
		cs.WriteString("1 w 21 0 m 21 11.6 11.6 21 0 21 c -11.6 21 -21 11.6 -21 0 c -21 -11.6 -11.6 -21 0 -21 c 11.6 -21 21 -11.6 21 0 c f\n")
		cs.WriteString("1.7 w 1 J [0 3.14] 0 d 24 0 m 24 13.25 13.25 24 0 24 c -13.25 24 -24 13.25 -24 0 c -24 -13.25 -13.25 -24 0 -24 c 13.25 -24 24 -13.25 24 0 c S\n")
		cs.WriteString("[] 0 d 1 1 1 rg 0 14 m -9 0 l -5 -8 l 5 -8 l 9 0 l h f -5 -12 10 2 re f\n")
		cs.WriteString("1.4 w 0 14 m 0 1 l S 0.13 0.32 0.83 rg -2 1 m -2 3.7 2 3.7 2 1 c 2 -1.7 -2 -1.7 -2 1 c f Q\n")
	}

	const ink = "0.07 0.13 0.25"
	const muted = "0.23 0.31 0.45"
	line := func(y, size float64, font int, color, text string) {
		// Fit long names and metadata without discarding the end of the line.
		units := 0.0
		for _, c := range text {
			switch {
			case strings.ContainsRune(" ilI.,:;'|!", c):
				units += .34
			case strings.ContainsRune("MWmw@%", c):
				units += 1.02
			case c >= 'A' && c <= 'Z':
				units += .8
			default:
				units += .62
			}
		}
		size = min(size, (width-left-9)/max(1, units))
		fmt.Fprintf(&cs, "%s rg BT /F%d %.3f Tf %.2f %.2f Td (%s) Tj ET\n", color, font, size, left, y, escapePDFText(text))
	}
	if app.CustomText != "" {
		lines := strings.Split(app.CustomText, "\n")
		spacing := min(15.0, (height-12)/float64(len(lines)))
		for i, ln := range lines {
			y := 45 + (float64(len(lines)-1)/2-float64(i)-.25)*spacing
			line(y, spacing*.72, 1, ink, ln)
		}
	} else {
		var details []string
		if !app.SigningTime.IsZero() {
			details = append(details, app.SigningTime.UTC().Format("02 Jan 2006   15:04:05 UTC"))
		}
		if app.Reason != "" {
			details = append(details, "Reason: "+app.Reason)
		}
		if app.Location != "" {
			details = append(details, "Location: "+app.Location)
		}
		y := 55 + 6*float64(len(details))
		if app.SignerName != "" {
			line(y, 8, 2, "0.13 0.32 0.83", "DIGITALLY SIGNED BY")
			line(y-18, 15, 2, ink, app.SignerName)
		} else {
			line(y-10, 13, 2, ink, "Digitally signed")
		}
		for i, detail := range details {
			line(y-33-12*float64(i), 9, 1, muted, detail)
		}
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

func buildImageXObject(imgBytes []byte, allocObj func() int) (int, []ExtraObject, float64, error) {
	img, format, err := image.Decode(bytes.NewReader(imgBytes))
	if err != nil {
		return 0, nil, 0, fmt.Errorf("decode image: %w", err)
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
		return imgObjNum, []ExtraObject{{ObjNum: imgObjNum, Body: buf.Bytes()}}, float64(w) / float64(h), nil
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
		return 0, nil, 0, err
	}

	var extras []ExtraObject
	smaskRef := ""
	if hasAlpha {
		compAlpha, err := flateCompress(alpha)
		if err != nil {
			return 0, nil, 0, err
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

	return imgObjNum, extras, float64(w) / float64(h), nil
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
