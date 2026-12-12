package pades

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/klipitkas/opensig/internal/cms"
	"github.com/klipitkas/opensig/internal/pdf"
	"github.com/klipitkas/opensig/internal/revocation"
)

// Validate verifies all PAdES signatures embedded in a PDF document.
func Validate(ctx context.Context, pdfBytes []byte, opts ValidateOptions) (*ValidationReport, error) {
	doc, err := pdf.Parse(pdfBytes)
	if err != nil {
		return nil, fmt.Errorf("pades: parse PDF: %w", err)
	}

	sigs, err := doc.ExtractSignatures()
	if err != nil {
		return nil, fmt.Errorf("pades: extract signatures: %w", err)
	}

	dss, _ := doc.ExtractDSS()

	report := &ValidationReport{
		SignatureCount: len(sigs),
		HasDSS:         dss != nil,
		Signatures:     make([]SignatureValidation, 0, len(sigs)),
	}
	var dssCerts []*x509.Certificate
	var dssOCSPs, dssCRLs [][]byte
	if dss != nil {
		report.DSSCertCount = len(dss.Certs)
		report.DSSOCSPCount = len(dss.OCSPs)
		report.DSSCRLCount = len(dss.CRLs)
		dssOCSPs = dss.OCSPs
		dssCRLs = dss.CRLs
		for _, raw := range dss.Certs {
			if c, err := x509.ParseCertificate(raw); err == nil {
				dssCerts = append(dssCerts, c)
			}
		}
	}

	if len(sigs) == 0 {
		report.Valid = false
		return report, nil
	}

	allValid := true
	for _, sig := range sigs {
		sv := validateOne(ctx, doc, pdfBytes, sig, dssCerts, dssOCSPs, dssCRLs, opts)
		if !sv.Valid {
			allValid = false
		}
		report.Signatures = append(report.Signatures, sv)
	}
	report.Valid = allValid
	return report, nil
}

func validateOne(
	ctx context.Context,
	doc *pdf.Document,
	pdfBytes []byte,
	sig pdf.ExtractedSignature,
	dssCerts []*x509.Certificate,
	dssOCSPs, dssCRLs [][]byte,
	opts ValidateOptions,
) SignatureValidation {
	sv := SignatureValidation{
		FieldName:          sig.FieldName,
		SubFilter:          sig.SubFilter,
		DetectedLevel:      LevelB,
		CoversWholePDF:     sig.CoversWholePDF,
		CoversRevision:     checkRevisionCoverage(pdfBytes, sig.ByteRange),
		Reason:             sig.Reason,
		Location:           sig.Location,
		SigningTimeClaimed: sig.SigningTimeRaw,
	}

	if !sv.CoversRevision {
		sv.Errors = append(sv.Errors, "ByteRange does not cleanly cover a valid PDF revision")
	} else if !sv.CoversWholePDF {
		if shadow, detail := doc.DetectShadowAttack(sig); shadow {
			sv.ShadowAttackDetected = true
			sv.Errors = append(sv.Errors, fmt.Sprintf("shadow attack detected: %s", detail))
		}
	}

	ver, err := cms.VerifySlices(sig.Contents, sig.SignedSlices)
	if err != nil {
		sv.Errors = append(sv.Errors, fmt.Sprintf("CMS verification failed: %v", err))
		return sv
	}

	sv.DigestMatch = ver.DigestMatch
	sv.SignatureValid = ver.SignatureValid
	sv.DigestAlgorithm = hashName(ver.DigestAlgorithm)
	sv.Errors = append(sv.Errors, ver.Errors...)

	if sig.SubFilter == "ETSI.CAdES.detached" && ver.HasSigningCertV2 && ver.SigningCertV2Valid {
		sv.PAdESCompliant = true
	} else {
		if sig.SubFilter != "ETSI.CAdES.detached" {
			sv.Warnings = append(sv.Warnings, fmt.Sprintf("SubFilter is %q (PAdES requires ETSI.CAdES.detached)", sig.SubFilter))
		}
		if !ver.HasSigningCertV2 {
			sv.Warnings = append(sv.Warnings, "signing-certificate-v2 (ESSv2) attribute is missing")
		}
	}

	if ver.SignerCert != nil {
		sv.Signer = certToInfo(ver.SignerCert)
	}

	// Timestamp verification
	var refTime time.Time
	if !opts.ValidationTime.IsZero() {
		refTime = opts.ValidationTime
	}
	if ver.Timestamp != nil && ver.Timestamp.Present {
		ti := &TimestampInfo{
			Present:   true,
			Valid:     ver.Timestamp.Valid,
			Time:      ver.Timestamp.Time,
			PolicyOID: ver.Timestamp.PolicyOID,
			Error:     ver.Timestamp.Error,
		}
		if ver.Timestamp.TSACert != nil {
			ti.TSACert = certToInfo(ver.Timestamp.TSACert)
		}
		if !ver.Timestamp.Valid {
			sv.Errors = append(sv.Errors, fmt.Sprintf("invalid timestamp: %s", ver.Timestamp.Error))
		} else {
			// Verify TSA certificate chain & ExtKeyUsageTimeStamping against TrustRoots
			if ver.Timestamp.TSACert != nil {
				tsaInter := x509.NewCertPool()
				for _, c := range ver.Timestamp.Certificates {
					if !bytes.Equal(c.Raw, ver.Timestamp.TSACert.Raw) {
						tsaInter.AddCert(c)
					}
				}
				for _, c := range dssCerts {
					if !bytes.Equal(c.Raw, ver.Timestamp.TSACert.Raw) {
						tsaInter.AddCert(c)
					}
				}
				tsaCheckTime := ver.Timestamp.Time
				if !opts.ValidationTime.IsZero() {
					tsaCheckTime = opts.ValidationTime
				}
				tsaRoots := opts.TimestampRoots
				if tsaRoots == nil {
					tsaRoots = opts.TrustRoots
				}
				_, tsaErr := ver.Timestamp.TSACert.Verify(x509.VerifyOptions{
					Roots:         tsaRoots,
					Intermediates: tsaInter,
					CurrentTime:   tsaCheckTime,
					KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
				})
				if tsaErr != nil {
					ti.ChainTrusted = false
					ti.ChainError = tsaErr.Error()
					ti.Valid = false
					sv.Errors = append(sv.Errors, fmt.Sprintf("TSA certificate chain untrusted: %v", tsaErr))
				} else {
					ti.ChainTrusted = true
					sv.DetectedLevel = LevelT
					if refTime.IsZero() {
						refTime = ver.Timestamp.Time
					}
				}
			}
		}
		sv.Timestamp = ti
	}
	if refTime.IsZero() {
		refTime = time.Now().UTC()
	}

	// Build intermediate pool from CMS certs + DSS certs
	allCerts := make([]*x509.Certificate, 0, len(ver.Certificates)+len(dssCerts))
	intermediates := x509.NewCertPool()
	for _, c := range ver.Certificates {
		allCerts = append(allCerts, c)
		if ver.SignerCert == nil || !bytes.Equal(c.Raw, ver.SignerCert.Raw) {
			intermediates.AddCert(c)
		}
	}
	for _, c := range dssCerts {
		allCerts = append(allCerts, c)
		if ver.SignerCert == nil || !bytes.Equal(c.Raw, ver.SignerCert.Raw) {
			intermediates.AddCert(c)
		}
	}

	// Verify certificate chain against TrustRoots
	var verifiedChains [][]*x509.Certificate
	if ver.SignerCert != nil {
		verifyOpts := x509.VerifyOptions{
			Roots:         opts.TrustRoots,
			Intermediates: intermediates,
			CurrentTime:   refTime,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}
		chains, err := ver.SignerCert.Verify(verifyOpts)
		if err != nil {
			sv.ChainTrusted = false
			sv.ChainError = err.Error()
			sv.Errors = append(sv.Errors, fmt.Sprintf("certificate chain untrusted: %v", err))
		} else {
			sv.ChainTrusted = true
			verifiedChains = chains
		}
	}

	// Revocation checking (if requested OR if /DSS revocation data is present)
	shouldCheckRev := opts.CheckRevocation || len(dssOCSPs) > 0 || len(dssCRLs) > 0
	if shouldCheckRev && ver.SignerCert != nil {
		issuer := findIssuerCert(ver.SignerCert, allCerts, verifiedChains)
		revRes := revocation.CheckStatus(ctx, ver.SignerCert, issuer, dssOCSPs, dssCRLs, opts.AllowLiveRevocation, opts.HTTPClient)
		sv.Revocation = &revRes
		if revRes.Status == revocation.StatusRevoked {
			sv.Errors = append(sv.Errors, "signer certificate has been revoked")
		}
	}

	// Detect PAdES-B-LT: valid timestamp + /DSS validation material present
	if sv.DetectedLevel == LevelT && len(dssCerts) > 0 && (len(dssOCSPs) > 0 || len(dssCRLs) > 0) {
		sv.DetectedLevel = LevelLT
	}

	sv.Valid = sv.DigestMatch && sv.SignatureValid && sv.CoversRevision && !sv.ShadowAttackDetected && sv.ChainTrusted && len(sv.Errors) == 0
	return sv
}

func checkRevisionCoverage(pdfBytes []byte, br [4]int) bool {
	if br[0] != 0 {
		return false
	}
	revEnd := br[2] + br[3]
	if revEnd > len(pdfBytes) {
		return false
	}
	if revEnd == len(pdfBytes) {
		return true
	}
	// If there are bytes after this signature's revision, they must end with %%EOF
	// (a valid incremental update such as /DSS or a subsequent signature).
	tail := bytes.TrimSpace(pdfBytes[revEnd:])
	return len(tail) == 0 || bytes.HasSuffix(tail, []byte("%%EOF"))
}

func findIssuerCert(leaf *x509.Certificate, pool []*x509.Certificate, verifiedChains [][]*x509.Certificate) *x509.Certificate {
	for _, chain := range verifiedChains {
		if len(chain) >= 2 {
			return chain[1]
		}
	}
	for _, c := range pool {
		if bytes.Equal(c.Raw, leaf.Raw) {
			continue
		}
		if bytes.Equal(c.RawSubject, leaf.RawIssuer) {
			if leaf.CheckSignatureFrom(c) == nil {
				return c
			}
		}
	}
	return nil
}

func certToInfo(c *x509.Certificate) *CertificateInfo {
	sum := sha256.Sum256(c.Raw)
	return &CertificateInfo{
		Subject:      c.Subject.String(),
		CommonName:   c.Subject.CommonName,
		Issuer:       c.Issuer.String(),
		SerialNumber: strings.ToUpper(c.SerialNumber.Text(16)),
		NotBefore:    c.NotBefore.UTC(),
		NotAfter:     c.NotAfter.UTC(),
		SHA256:       strings.ToUpper(hex.EncodeToString(sum[:])),
	}
}

func hashName(h crypto.Hash) string {
	switch h {
	case crypto.SHA256:
		return "SHA-256"
	case crypto.SHA384:
		return "SHA-384"
	case crypto.SHA512:
		return "SHA-512"
	case crypto.SHA1:
		return "SHA-1"
	default:
		return fmt.Sprintf("unknown(%d)", h)
	}
}
