package pades

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/klipitkas/opensig/internal/cms"
	"github.com/klipitkas/opensig/internal/pdf"
	"github.com/klipitkas/opensig/internal/revocation"
	"github.com/klipitkas/opensig/internal/tsa"
)

// Sign signs a PDF document according to PAdES-B-B, PAdES-B-T, or PAdES-B-LT.
// It is pure and concurrency-safe: input pdfBytes is never mutated.
func Sign(ctx context.Context, pdfBytes []byte, opts SignOptions) ([]byte, error) {
	if opts.Signer == nil {
		return nil, errors.New("pades: Signer is required")
	}
	if opts.Certificate == nil {
		return nil, errors.New("pades: Certificate is required")
	}
	level := opts.Level
	if level == "" {
		level = LevelB
	}
	if (level == LevelT || level == LevelLT) && (opts.TSA == nil || opts.TSA.URL == "") {
		return nil, fmt.Errorf("pades: TSA URL is required for %s", level)
	}

	prep, err := PrepareSign(pdfBytes, PrepareOptions{
		Certificate:   opts.Certificate,
		Chain:         opts.Chain,
		HashAlgorithm: opts.HashAlgorithm,
		UseRSAPSS:     opts.UseRSAPSS,
		FieldName:     opts.FieldName,
		Name:          opts.Name,
		Reason:        opts.Reason,
		Location:      opts.Location,
		ContactInfo:   opts.ContactInfo,
		SigningTime:   opts.SigningTime,
		Visible:       opts.Visible,
		ContentsSize:  opts.ContentsSize,
	})
	if err != nil {
		return nil, err
	}

	var signerOpts crypto.SignerOpts = prep.HashAlgorithm
	if opts.UseRSAPSS {
		signerOpts = &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       prep.HashAlgorithm,
		}
	}
	sigBytes, err := opts.Signer.Sign(rand.Reader, prep.DigestToSign, signerOpts)
	if err != nil {
		return nil, fmt.Errorf("pades: sign digest: %w", err)
	}

	return completeSignInternal(ctx, prep, sigBytes, CompleteOptions{
		Level:      level,
		TSA:        opts.TSA,
		HTTPClient: opts.HTTPClient,
	}, true)
}

// SignToWriter signs a PDF document and streams the signed PDF directly to w.
// For PAdES-B-B and PAdES-B-T, this avoids copying pdfBytes in memory entirely
// (O(1) ~40 KiB RAM even for 100 MB PDFs).
func SignToWriter(ctx context.Context, pdfBytes []byte, w io.Writer, opts SignOptions) error {
	if w == nil {
		return errors.New("pades: writer is required")
	}
	if opts.Signer == nil {
		return errors.New("pades: Signer is required")
	}
	if opts.Certificate == nil {
		return errors.New("pades: Certificate is required")
	}
	level := opts.Level
	if level == "" {
		level = LevelB
	}
	if level == LevelLT {
		signed, err := Sign(ctx, pdfBytes, opts)
		if err != nil {
			return err
		}
		_, err = w.Write(signed)
		return err
	}
	if level == LevelT && (opts.TSA == nil || opts.TSA.URL == "") {
		return fmt.Errorf("pades: TSA URL is required for %s", level)
	}

	hashAlg := opts.HashAlgorithm
	if hashAlg == 0 {
		hashAlg = crypto.SHA256
	}
	doc, err := pdf.Parse(pdfBytes)
	if err != nil {
		return fmt.Errorf("pades: parse PDF: %w", err)
	}
	sigTime := opts.SigningTime
	if sigTime.IsZero() {
		sigTime = time.Now().UTC()
	}
	name := opts.Name
	if name == "" {
		name = opts.Certificate.Subject.CommonName
	}
	var vis *pdf.VisibleAppearance
	if opts.Visible != nil {
		vis = &pdf.VisibleAppearance{
			Page:        opts.Visible.Page,
			X:           opts.Visible.X,
			Y:           opts.Visible.Y,
			Width:       opts.Visible.Width,
			Height:      opts.Visible.Height,
			SignerName:  name,
			Reason:      opts.Reason,
			Location:    opts.Location,
			SigningTime: sigTime,
			CustomText:  opts.Visible.CustomText,
			ImageBytes:  opts.Visible.ImageBytes,
		}
	}

	tail, err := pdf.PrepareSignatureTail(doc, pdf.SignaturePlaceholderOptions{
		FieldName:    opts.FieldName,
		Name:         name,
		Reason:       opts.Reason,
		Location:     opts.Location,
		ContactInfo:  opts.ContactInfo,
		SigningTime:  sigTime,
		SubFilter:    "ETSI.CAdES.detached",
		ContentsSize: opts.ContentsSize,
		Visible:      vis,
	})
	if err != nil {
		return fmt.Errorf("pades: prepare PDF tail: %w", err)
	}
	defer tail.Release()

	h := hashAlg.New()
	tail.WriteSignedBytesTo(h)
	contentDigest := h.Sum(nil)

	prepCMS, err := cms.Prepare(cms.BuildParams{
		ContentDigest: contentDigest,
		HashAlgorithm: hashAlg,
		Cert:          opts.Certificate,
		Chain:         opts.Chain,
		UseRSAPSS:     opts.UseRSAPSS,
	})
	if err != nil {
		return fmt.Errorf("pades: prepare CMS: %w", err)
	}

	var signerOpts crypto.SignerOpts = hashAlg
	if opts.UseRSAPSS {
		signerOpts = &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       hashAlg,
		}
	}
	sigBytes, err := opts.Signer.Sign(rand.Reader, prepCMS.DigestToSign, signerOpts)
	if err != nil {
		return fmt.Errorf("pades: sign digest: %w", err)
	}

	var tsToken []byte
	if level == LevelT {
		tsaClient := &tsa.Client{
			URL:        opts.TSA.URL,
			Username:   opts.TSA.Username,
			Password:   opts.TSA.Password,
			Headers:    opts.TSA.Headers,
			HTTPClient: opts.TSA.HTTPClient,
		}
		if tsaClient.HTTPClient == nil {
			tsaClient.HTTPClient = opts.HTTPClient
		}
		tsToken, err = tsaClient.Request(ctx, sigBytes, hashAlg)
		if err != nil {
			return fmt.Errorf("pades: request timestamp: %w", err)
		}
	}

	cmsDER, err := cms.Complete(prepCMS, sigBytes, tsToken)
	if err != nil {
		return fmt.Errorf("pades: complete CMS: %w", err)
	}

	return tail.EmbedAndWriteTo(w, cmsDER)
}

// PrepareSign executes step 1 of 2-step external signing: it builds the PDF incremental
// update with a signature placeholder, computes the ByteRange hash, and builds the
// PAdES-compliant CMS SignedAttributes (including ESS signing-certificate-v2).
// Callers then sign PreparedSignature.DigestToSign externally (e.g. AWS KMS, HSM, smart card)
// and pass the raw signature bytes to CompleteSign.
func PrepareSign(pdfBytes []byte, opts PrepareOptions) (*PreparedSignature, error) {
	if opts.Certificate == nil {
		return nil, errors.New("pades: Certificate is required")
	}
	hashAlg := opts.HashAlgorithm
	if hashAlg == 0 {
		hashAlg = crypto.SHA256
	}
	if !hashAlg.Available() {
		return nil, fmt.Errorf("pades: hash algorithm %v not available", hashAlg)
	}

	doc, err := pdf.Parse(pdfBytes)
	if err != nil {
		return nil, fmt.Errorf("pades: parse PDF: %w", err)
	}

	sigTime := opts.SigningTime
	if sigTime.IsZero() {
		sigTime = time.Now().UTC()
	}

	name := opts.Name
	if name == "" {
		name = opts.Certificate.Subject.CommonName
	}

	var vis *pdf.VisibleAppearance
	if opts.Visible != nil {
		vis = &pdf.VisibleAppearance{
			Page:        opts.Visible.Page,
			X:           opts.Visible.X,
			Y:           opts.Visible.Y,
			Width:       opts.Visible.Width,
			Height:      opts.Visible.Height,
			SignerName:  name,
			Reason:      opts.Reason,
			Location:    opts.Location,
			SigningTime: sigTime,
			CustomText:  opts.Visible.CustomText,
			ImageBytes:  opts.Visible.ImageBytes,
		}
	}

	prepPDF, err := pdf.PrepareSignature(doc, pdf.SignaturePlaceholderOptions{
		FieldName:    opts.FieldName,
		Name:         name,
		Reason:       opts.Reason,
		Location:     opts.Location,
		ContactInfo:  opts.ContactInfo,
		SigningTime:  sigTime,
		SubFilter:    "ETSI.CAdES.detached",
		ContentsSize: opts.ContentsSize,
		Visible:      vis,
	})
	if err != nil {
		return nil, fmt.Errorf("pades: prepare PDF: %w", err)
	}

	h := hashAlg.New()
	prepPDF.WriteSignedBytesTo(h)
	contentDigest := h.Sum(nil)

	prepCMS, err := cms.Prepare(cms.BuildParams{
		ContentDigest: contentDigest,
		HashAlgorithm: hashAlg,
		Cert:          opts.Certificate,
		Chain:         opts.Chain,
		UseRSAPSS:     opts.UseRSAPSS,
	})
	if err != nil {
		return nil, fmt.Errorf("pades: prepare CMS: %w", err)
	}

	return &PreparedSignature{
		DigestToSign:  prepCMS.DigestToSign,
		HashAlgorithm: hashAlg,
		PreparedPDF:   prepPDF,
		PreparedCMS:   prepCMS,
	}, nil
}

// CompleteSign executes step 2 of 2-step external signing: it optionally fetches an
// RFC 3161 timestamp (for LevelT / LevelLT), assembles the CMS SignedData, embeds it
// into the PDF, and (for LevelLT) appends the /DSS + /VRI incremental update.
func CompleteSign(ctx context.Context, prep *PreparedSignature, signatureBytes []byte, opts CompleteOptions) ([]byte, error) {
	return completeSignInternal(ctx, prep, signatureBytes, opts, false)
}

func completeSignInternal(ctx context.Context, prep *PreparedSignature, signatureBytes []byte, opts CompleteOptions, inPlace bool) ([]byte, error) {
	if prep == nil || prep.PreparedPDF == nil || prep.PreparedCMS == nil {
		return nil, errors.New("pades: prepared signature state is incomplete")
	}
	if len(signatureBytes) == 0 {
		return nil, errors.New("pades: signature bytes are required")
	}

	level := opts.Level
	if level == "" {
		level = LevelB
	}

	var tsToken []byte
	if level == LevelT || level == LevelLT {
		if opts.TSA == nil || opts.TSA.URL == "" {
			return nil, fmt.Errorf("pades: TSA URL is required for %s", level)
		}
		tsaClient := &tsa.Client{
			URL:        opts.TSA.URL,
			Username:   opts.TSA.Username,
			Password:   opts.TSA.Password,
			Headers:    opts.TSA.Headers,
			HTTPClient: opts.TSA.HTTPClient,
		}
		if tsaClient.HTTPClient == nil {
			tsaClient.HTTPClient = opts.HTTPClient
		}
		var err error
		tsToken, err = tsaClient.Request(ctx, signatureBytes, prep.HashAlgorithm)
		if err != nil {
			return nil, fmt.Errorf("pades: request timestamp: %w", err)
		}
	}

	cmsDER, err := cms.Complete(prep.PreparedCMS, signatureBytes, tsToken)
	if err != nil {
		return nil, fmt.Errorf("pades: complete CMS: %w", err)
	}

	var signedPDF []byte
	if inPlace {
		signedPDF, err = pdf.EmbedSignatureInPlace(prep.PreparedPDF, cmsDER)
	} else {
		signedPDF, err = pdf.EmbedSignature(prep.PreparedPDF, cmsDER)
	}
	if err != nil {
		return nil, fmt.Errorf("pades: embed CMS: %w", err)
	}

	if level == LevelLT {
		// Collect validation data for signer chain AND TSA chain (if any)
		allCerts := []*x509.Certificate{prep.PreparedCMS.Params.Cert}
		allCerts = append(allCerts, prep.PreparedCMS.Params.Chain...)

		// Also extract TSA certs from the verified CMS so their revocation info is included in /DSS
		if ver, err := cms.VerifySlices(cmsDER, prep.PreparedPDF.SignedSlices()); err == nil && ver.Timestamp != nil {
			allCerts = append(allCerts, ver.Timestamp.Certificates...)
		}

		vd, _ := revocation.Collect(ctx, allCerts, nil, opts.HTTPClient)
		doc, err := pdf.Parse(signedPDF)
		if err != nil {
			return nil, fmt.Errorf("pades: re-parse signed PDF for DSS: %w", err)
		}
		signedPDF, err = pdf.AppendDSS(doc, cmsDER, vd.Certs, vd.OCSPs, vd.CRLs)
		if err != nil {
			return nil, fmt.Errorf("pades: append DSS: %w", err)
		}
	}

	return signedPDF, nil
}
