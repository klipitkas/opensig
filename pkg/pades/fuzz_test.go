package pades_test

import (
	"context"
	"testing"

	"github.com/klipitkas/opensig/internal/cms"
	"github.com/klipitkas/opensig/internal/pdf"
	"github.com/klipitkas/opensig/pkg/pades"
)

func FuzzPDFParse(f *testing.F) {
	f.Add(makeClassicPDF(1))
	f.Add(makeClassicPDF(2))
	f.Add(makeXRefStreamPDF())
	f.Add([]byte("%PDF-1.7\nstartxref\n0\n%%EOF\n"))
	f.Add([]byte("%PDF-1.4\n1 0 obj\n<< /Encrypt 2 0 R >>\nendobj\nstartxref\n9\n%%EOF\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}
		doc, err := pdf.Parse(data)
		if err != nil {
			return
		}
		_, _ = doc.PageRef(1)
		_ = doc.CountAcroFormFields()
		_, _ = doc.ExtractDSS()
		sigs, err := doc.ExtractSignatures()
		if err == nil {
			for _, s := range sigs {
				_, _ = doc.DetectShadowAttack(s)
			}
		}
	})
}

func FuzzValidate(f *testing.F) {
	f.Add(makeClassicPDF(1))
	f.Add(makeXRefStreamPDF())
	f.Add([]byte("%PDF-1.4\n%%EOF"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}
		_, _ = pades.Validate(context.Background(), data, pades.ValidateOptions{
			CheckRevocation:     true,
			AllowLiveRevocation: false,
		})
	})
}

func FuzzCMSVerify(f *testing.F) {
	f.Add([]byte{0x30, 0x00}, []byte("hello"))
	f.Add([]byte{0x30, 0x09, 0x06, 0x05, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x05, 0x00}, []byte("pdf"))

	f.Fuzz(func(t *testing.T, der, content []byte) {
		if len(der) > 256<<10 || len(content) > 256<<10 {
			return
		}
		_, _ = cms.Verify(der, content)
	})
}
