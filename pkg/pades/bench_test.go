package pades_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"testing"

	"github.com/klipitkas/opensig/pkg/pades"
)

// makeLargePDF creates a valid multi-page PDF with ~sizeBytes of content stream data
// to benchmark real-world PDF scaling (e.g., 1MB or 10MB documents).
func makeLargePDF(pages int, payloadPerPage int) []byte {
	var buf bytes.Buffer
	buf.Grow(pages*(payloadPerPage+128) + 4096)
	buf.WriteString("%PDF-1.4\n")
	offsets := make(map[int]int, 3+pages*2)
	writeObj := func(num int, body []byte) {
		offsets[num] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n", num)
		buf.Write(body)
		buf.WriteString("\nendobj\n")
	}

	writeObj(1, []byte("<< /Type /Catalog /Pages 2 0 R >>"))
	var kidRefs []string
	for i := 0; i < pages; i++ {
		kidRefs = append(kidRefs, fmt.Sprintf("%d 0 R", 3+i*2))
	}
	writeObj(2, []byte(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", joinSpace(kidRefs), pages)))

	// Reusable page content payload
	payload := bytes.Repeat([]byte("% benchmark padding line for realistic PDF size\n"), max(1, payloadPerPage/48))
	streamBody := fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(payload), string(payload))
	streamBytes := []byte(streamBody)

	for i := 0; i < pages; i++ {
		pageObj := 3 + i*2
		contentObj := 4 + i*2
		writeObj(pageObj, []byte(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents %d 0 R >>", contentObj)))
		writeObj(contentObj, streamBytes)
	}

	xrefPos := buf.Len()
	size := 3 + pages*2
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", size)
	for i := 1; i < size; i++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", size, xrefPos)
	return buf.Bytes()
}

func BenchmarkSign_B_SmallPDF(b *testing.B) {
	t := &testing.T{}
	pki := newTestPKI(t)
	defer pki.ocspServer.Close()
	defer pki.crlServer.Close()
	defer pki.aiaServer.Close()
	defer pki.tsaServer.Close()

	rsaSigner, rsaCert := pki.issueSigner(t, "Bench RSA", 9001, "rsa2048", false, false, false)
	ecSigner, ecCert := pki.issueSigner(t, "Bench EC", 9002, "ecdsa256", false, false, false)
	smallPDF := makeClassicPDF(1)

	b.Run("RSA2048", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := pades.Sign(context.Background(), smallPDF, pades.SignOptions{
				Level: pades.LevelB, Signer: rsaSigner, Certificate: rsaCert, Chain: []*x509.Certificate{pki.interCert},
			}); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("RSA2048-PSS", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := pades.Sign(context.Background(), smallPDF, pades.SignOptions{
				Level: pades.LevelB, Signer: rsaSigner, Certificate: rsaCert, Chain: []*x509.Certificate{pki.interCert}, UseRSAPSS: true,
			}); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("ECDSA256", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := pades.Sign(context.Background(), smallPDF, pades.SignOptions{
				Level: pades.LevelB, Signer: ecSigner, Certificate: ecCert, Chain: []*x509.Certificate{pki.interCert},
			}); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("ECDSA256-VisiblePNG", func(b *testing.B) {
		pngBytes := makeTestPNG()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := pades.Sign(context.Background(), smallPDF, pades.SignOptions{
				Level: pades.LevelB, Signer: ecSigner, Certificate: ecCert, Chain: []*x509.Certificate{pki.interCert},
				Visible: &pades.VisibleOptions{Page: 1, X: 40, Y: 40, Width: 220, Height: 80, ImageBytes: pngBytes},
			}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkSignAndValidate_PDFScaling(b *testing.B) {
	t := &testing.T{}
	pki := newTestPKI(t)
	defer pki.ocspServer.Close()
	defer pki.crlServer.Close()
	defer pki.aiaServer.Close()
	defer pki.tsaServer.Close()

	ecSigner, ecCert := pki.issueSigner(t, "Bench Scale", 9003, "ecdsa256", true, false, false)

	sizes := []struct {
		name           string
		pages          int
		payloadPerPage int
	}{
		{"1p_1KB", 1, 256},
		{"100p_1MB", 100, 10000},
		{"500p_10MB", 500, 20000},
	}

	for _, sz := range sizes {
		pdfData := makeLargePDF(sz.pages, sz.payloadPerPage)
		b.Run("Sign_B_"+sz.name, func(b *testing.B) {
			b.SetBytes(int64(len(pdfData)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := pades.Sign(context.Background(), pdfData, pades.SignOptions{
					Level: pades.LevelB, Signer: ecSigner, Certificate: ecCert, Chain: []*x509.Certificate{pki.interCert},
				}); err != nil {
					b.Fatal(err)
				}
			}
		})

		b.Run("SignToWriter_B_"+sz.name, func(b *testing.B) {
			b.SetBytes(int64(len(pdfData)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := pades.SignToWriter(context.Background(), pdfData, io.Discard, pades.SignOptions{
					Level: pades.LevelB, Signer: ecSigner, Certificate: ecCert, Chain: []*x509.Certificate{pki.interCert},
				}); err != nil {
					b.Fatal(err)
				}
			}
		})

		signedLT, err := pades.Sign(context.Background(), pdfData, pades.SignOptions{
			Level: pades.LevelLT, Signer: ecSigner, Certificate: ecCert, Chain: []*x509.Certificate{pki.interCert},
			TSA: &pades.TSAConfig{URL: pki.tsaServer.URL, HTTPClient: pki.tsaServer.Client()}, HTTPClient: pki.tsaServer.Client(),
		})
		if err != nil {
			b.Fatal(err)
		}

		b.Run("Validate_LT_"+sz.name, func(b *testing.B) {
			b.SetBytes(int64(len(signedLT)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				rep, err := pades.Validate(context.Background(), signedLT, pades.ValidateOptions{
					TrustRoots: pki.rootPool, CheckRevocation: true,
				})
				if err != nil || !rep.Valid {
					b.Fatalf("validate failed: err=%v rep=%+v", err, rep)
				}
			}
		})
	}
}

func BenchmarkSign_Parallel_ECDSA256(b *testing.B) {
	t := &testing.T{}
	pki := newTestPKI(t)
	defer pki.ocspServer.Close()
	defer pki.crlServer.Close()
	defer pki.aiaServer.Close()
	defer pki.tsaServer.Close()

	ecSigner, ecCert := pki.issueSigner(t, "Bench Parallel", 9004, "ecdsa256", false, false, false)
	pdfData := makeClassicPDF(1)

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := pades.Sign(context.Background(), pdfData, pades.SignOptions{
				Level: pades.LevelB, Signer: ecSigner, Certificate: ecCert, Chain: []*x509.Certificate{pki.interCert},
			}); err != nil {
				b.Error(err)
			}
		}
	})
}
