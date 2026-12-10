package pades

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/klipitkas/opensig/internal/cms"
	"github.com/klipitkas/opensig/internal/pdf"
	"github.com/klipitkas/opensig/internal/revocation"
)

// Extend upgrades an already-signed PDF to PAdES-B-LT by collecting the certificate
// chains, OCSP responses, and CRLs for all embedded signatures (and their timestamps)
// and appending a PDF Document Security Store (/DSS) + /VRI incremental update.
func Extend(ctx context.Context, pdfBytes []byte, opts ExtendOptions) ([]byte, error) {
	level := opts.Level
	if level == "" {
		level = LevelLT
	}
	if level != LevelLT {
		return nil, fmt.Errorf("pades: Extend only supports upgrading to %s (got %s)", LevelLT, level)
	}

	doc, err := pdf.Parse(pdfBytes)
	if err != nil {
		return nil, fmt.Errorf("pades: parse PDF: %w", err)
	}
	sigs, err := doc.ExtractSignatures()
	if err != nil {
		return nil, fmt.Errorf("pades: extract signatures: %w", err)
	}
	if len(sigs) == 0 {
		return nil, errors.New("pades: cannot extend unsigned PDF (no signatures found)")
	}

	var allCerts []*x509.Certificate
	var lastSigDER []byte

	for _, sig := range sigs {
		ver, err := cms.VerifySlices(sig.Contents, sig.SignedSlices)
		if err != nil {
			return nil, fmt.Errorf("pades: verify signature %q before extend: %w", sig.FieldName, err)
		}
		if !ver.DigestMatch || !ver.SignatureValid {
			return nil, fmt.Errorf("pades: cannot extend invalid signature %q", sig.FieldName)
		}
		allCerts = append(allCerts, ver.Certificates...)
		if ver.Timestamp != nil {
			allCerts = append(allCerts, ver.Timestamp.Certificates...)
		}
		lastSigDER = trimASN1DER(sig.Contents)
	}

	vd, _ := revocation.Collect(ctx, allCerts, opts.ExtraCerts, opts.HTTPClient)
	return pdf.AppendDSS(doc, lastSigDER, vd.Certs, vd.OCSPs, vd.CRLs)
}

// trimASN1DER returns the exact DER-encoded ASN.1 element without trailing PDF zero padding.
func trimASN1DER(padded []byte) []byte {
	var rv asn1.RawValue
	if _, err := asn1.Unmarshal(padded, &rv); err == nil && len(rv.FullBytes) > 0 {
		return rv.FullBytes
	}
	return padded
}
