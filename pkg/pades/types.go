package pades

import (
	"crypto"
	"crypto/x509"
	"net/http"
	"time"

	"github.com/klipitkas/opensig/internal/cms"
	"github.com/klipitkas/opensig/internal/pdf"
	"github.com/klipitkas/opensig/internal/revocation"
)

// Level represents the PAdES Baseline signature level (ETSI EN 319 142-1).
type Level string

const (
	LevelB  Level = "PAdES-B-B"
	LevelT  Level = "PAdES-B-T"
	LevelLT Level = "PAdES-B-LT"
)

// ParseLevel parses user-friendly level names ("b", "b-b", "pades-b-b", "t", "lt", etc.).
func ParseLevel(s string) (Level, bool) {
	switch s {
	case "b", "B", "b-b", "B-B", "pades-b", "pades-b-b", "PAdES-B-B", "PAdES_BASELINE_B":
		return LevelB, true
	case "t", "T", "b-t", "B-T", "pades-t", "pades-b-t", "PAdES-B-T", "PAdES_BASELINE_T":
		return LevelT, true
	case "lt", "LT", "b-lt", "B-LT", "pades-lt", "pades-b-lt", "PAdES-B-LT", "PAdES_BASELINE_LT":
		return LevelLT, true
	default:
		return "", false
	}
}

// TSAConfig configures an RFC 3161 Time Stamping Authority client.
type TSAConfig struct {
	URL        string
	Username   string
	Password   string
	Headers    map[string]string
	HTTPClient *http.Client
}

// VisibleOptions configures a visible signature stamp on a PDF page.
type VisibleOptions struct {
	Page       int     `json:"page"`   // 1-based page number (default 1)
	X          float64 `json:"x"`      // lower-left X in points
	Y          float64 `json:"y"`      // lower-left Y in points
	Width      float64 `json:"width"`  // width in points (default 200)
	Height     float64 `json:"height"` // height in points (default 70)
	CustomText string  `json:"custom_text,omitempty"`
	ImageBytes []byte  `json:"-"` // Optional PNG or JPEG logo/signature image
}

// SignOptions configures PAdES PDF signing (B-B, B-T, or B-LT).
type SignOptions struct {
	Level         Level
	Signer        crypto.Signer
	Certificate   *x509.Certificate
	Chain         []*x509.Certificate
	HashAlgorithm crypto.Hash // default crypto.SHA256
	UseRSAPSS     bool        // Use RSA-PSS (id-RSASSA-PSS) for RSA keys (required by newer EU QTSPs)
	FieldName     string
	Name          string
	Reason        string
	Location      string
	ContactInfo   string
	SigningTime   time.Time // default time.Now().UTC()
	Visible       *VisibleOptions
	TSA           *TSAConfig
	HTTPClient    *http.Client
	ContentsSize  int // reserved bytes for CMS (default 16384)
}

// PrepareOptions configures step 1 of 2-step external signing (e.g., KMS/HSM/smart card).
type PrepareOptions struct {
	Certificate   *x509.Certificate
	Chain         []*x509.Certificate
	HashAlgorithm crypto.Hash
	UseRSAPSS     bool
	FieldName     string
	Name          string
	Reason        string
	Location      string
	ContactInfo   string
	SigningTime   time.Time
	Visible       *VisibleOptions
	ContentsSize  int
}

// CompleteOptions configures step 2 of 2-step external signing.
type CompleteOptions struct {
	Level      Level // LevelB, LevelT, or LevelLT
	TSA        *TSAConfig
	HTTPClient *http.Client
}

// PreparedSignature holds the state between PrepareSign and CompleteSign.
type PreparedSignature struct {
	DigestToSign  []byte           // Hash of SignedAttrs (send this to KMS/HSM to sign)
	HashAlgorithm crypto.Hash      // Hash algorithm used for DigestToSign
	PreparedPDF   *pdf.PreparedPDF // PDF with placeholder ByteRange
	PreparedCMS   *cms.PreparedCMS // SignedAttrs ready for signature assembly
}

// ExtendOptions configures upgrading an existing signed PDF to PAdES-B-LT.
type ExtendOptions struct {
	Level      Level // currently LevelLT
	ExtraCerts []*x509.Certificate
	HTTPClient *http.Client
}

// ValidateOptions configures PDF signature validation.
type ValidateOptions struct {
	TimestampRoots      *x509.CertPool // Optional timestamp-only trust pool. Defaults to TrustRoots.
	TrustRoots          *x509.CertPool // Custom trusted root CAs (if nil, uses system roots)
	CheckRevocation     bool           // Check OCSP/CRL in /DSS (and live if AllowLiveRevocation is true)
	AllowLiveRevocation bool           // Allow network OCSP/CRL lookups if not present in /DSS
	ValidationTime      time.Time      // Reference time (default: timestamp time if valid, else time.Now())
	HTTPClient          *http.Client
}

// ValidationReport is the full validation result for a PDF document.
type ValidationReport struct {
	Valid          bool                  `json:"valid"`
	SignatureCount int                   `json:"signature_count"`
	HasDSS         bool                  `json:"has_dss"`
	DSSCertCount   int                   `json:"dss_cert_count"`
	DSSOCSPCount   int                   `json:"dss_ocsp_count"`
	DSSCRLCount    int                   `json:"dss_crl_count"`
	Signatures     []SignatureValidation `json:"signatures"`
}

// SignatureValidation describes the validation result for a single PDF signature.
type SignatureValidation struct {
	FieldName          string                  `json:"field_name"`
	SubFilter          string                  `json:"sub_filter"`
	DetectedLevel      Level                   `json:"detected_level"`
	Valid              bool                    `json:"valid"`
	DigestMatch        bool                    `json:"digest_match"`
	SignatureValid     bool                    `json:"signature_valid"`
	PAdESCompliant     bool                    `json:"pades_compliant"`
	CoversWholePDF       bool                    `json:"covers_whole_pdf"`
	CoversRevision       bool                    `json:"covers_revision"`
	ShadowAttackDetected bool                    `json:"shadow_attack_detected"`
	ChainTrusted         bool                    `json:"chain_trusted"`
	ChainError         string                  `json:"chain_error,omitempty"`
	DigestAlgorithm    string                  `json:"digest_algorithm"`
	Reason             string                  `json:"reason,omitempty"`
	Location           string                  `json:"location,omitempty"`
	SigningTimeClaimed string                  `json:"signing_time_claimed,omitempty"`
	Signer             *CertificateInfo        `json:"signer,omitempty"`
	Timestamp          *TimestampInfo          `json:"timestamp,omitempty"`
	Revocation         *revocation.CheckResult `json:"revocation,omitempty"`
	Errors             []string                `json:"errors,omitempty"`
	Warnings           []string                `json:"warnings,omitempty"`
}

// CertificateInfo summarizes an X.509 certificate in a validation report.
type CertificateInfo struct {
	Subject      string    `json:"subject"`
	CommonName   string    `json:"common_name"`
	Issuer       string    `json:"issuer"`
	SerialNumber string    `json:"serial_number"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	SHA256       string    `json:"sha256"`
}

// TimestampInfo summarizes an embedded RFC 3161 timestamp in a validation report.
type TimestampInfo struct {
	Present      bool             `json:"present"`
	Valid        bool             `json:"valid"`
	ChainTrusted bool             `json:"chain_trusted"`
	ChainError   string           `json:"chain_error,omitempty"`
	Time         time.Time        `json:"time,omitempty"`
	PolicyOID    string           `json:"policy_oid,omitempty"`
	TSACert      *CertificateInfo `json:"tsa_cert,omitempty"`
	Error        string           `json:"error,omitempty"`
}
