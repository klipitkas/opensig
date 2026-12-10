package tsa

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"

	"github.com/klipitkas/opensig/internal/netutil"
)

var (
	OIDSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	OIDSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	OIDSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	OIDSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}

	OIDTSTInfo = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
)

// Client requests RFC 3161 timestamps from a Time Stamping Authority (TSA).
type Client struct {
	URL        string
	Username   string
	Password   string
	HTTPClient *http.Client
	PolicyOID  asn1.ObjectIdentifier
	Headers    map[string]string
}

// MessageImprint represents RFC 3161 MessageImprint.
type MessageImprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

// TimeStampReq represents RFC 3161 TimeStampReq.
type TimeStampReq struct {
	Version        int
	MessageImprint MessageImprint
	ReqPolicy      asn1.ObjectIdentifier `asn1:"optional"`
	Nonce          *big.Int              `asn1:"optional"`
	CertReq        bool                  `asn1:"optional"`
}

// PKIStatusInfo represents RFC 3161 PKIStatusInfo.
type PKIStatusInfo struct {
	Status       int
	StatusString []string       `asn1:"optional,utf8"`
	FailInfo     asn1.BitString `asn1:"optional"`
}

// TimeStampResp represents RFC 3161 TimeStampResp.
type TimeStampResp struct {
	Status         PKIStatusInfo
	TimeStampToken asn1.RawValue `asn1:"optional"`
}

// TSTInfo represents RFC 3161 TSTInfo.
type TSTInfo struct {
	Version        int
	Policy         asn1.ObjectIdentifier
	MessageImprint MessageImprint
	SerialNumber   *big.Int
	GenTime        time.Time `asn1:"generalized"`
	Accuracy       Accuracy  `asn1:"optional"`
	Ordering       bool      `asn1:"optional,default:false"`
	Nonce          *big.Int  `asn1:"optional"`
}

// Accuracy represents optional TSTInfo accuracy.
type Accuracy struct {
	Seconds int `asn1:"optional"`
	Millis  int `asn1:"tag:0,optional"`
	Micros  int `asn1:"tag:1,optional"`
}

// HashOID returns the ASN.1 OID for a crypto.Hash.
func HashOID(h crypto.Hash) (asn1.ObjectIdentifier, error) {
	switch h {
	case crypto.SHA256:
		return OIDSHA256, nil
	case crypto.SHA384:
		return OIDSHA384, nil
	case crypto.SHA512:
		return OIDSHA512, nil
	case crypto.SHA1:
		return OIDSHA1, nil
	default:
		return nil, fmt.Errorf("unsupported hash algorithm: %v", h)
	}
}

// HashFromOID maps an ASN.1 digest OID to a crypto.Hash.
func HashFromOID(oid asn1.ObjectIdentifier) (crypto.Hash, error) {
	switch {
	case oid.Equal(OIDSHA256):
		return crypto.SHA256, nil
	case oid.Equal(OIDSHA384):
		return crypto.SHA384, nil
	case oid.Equal(OIDSHA512):
		return crypto.SHA512, nil
	case oid.Equal(OIDSHA1):
		return crypto.SHA1, nil
	default:
		return 0, fmt.Errorf("unsupported hash OID: %s", oid.String())
	}
}

// Request sends a TimeStampReq for the given raw data (which is hashed using hashAlg)
// and returns the DER-encoded TimeStampToken (CMS ContentInfo).
func (c *Client) Request(ctx context.Context, data []byte, hashAlg crypto.Hash) ([]byte, error) {
	if c == nil || c.URL == "" {
		return nil, errors.New("tsa: URL is required")
	}
	if err := netutil.ValidateURLScheme(c.URL); err != nil {
		return nil, fmt.Errorf("tsa: %w", err)
	}
	if hashAlg == 0 {
		hashAlg = crypto.SHA256
	}
	oid, err := HashOID(hashAlg)
	if err != nil {
		return nil, err
	}
	h := hashAlg.New()
	h.Write(data)
	digest := h.Sum(nil)

	nonceBytes := make([]byte, 8)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, fmt.Errorf("tsa: generate nonce: %w", err)
	}
	nonce := new(big.Int).SetBytes(nonceBytes)

	reqASN1 := TimeStampReq{
		Version: 1,
		MessageImprint: MessageImprint{
			HashAlgorithm: pkix.AlgorithmIdentifier{
				Algorithm:  oid,
				Parameters: asn1.NullRawValue,
			},
			HashedMessage: digest,
		},
		ReqPolicy: c.PolicyOID,
		Nonce:     nonce,
		CertReq:   true,
	}

	reqDER, err := asn1.Marshal(reqASN1)
	if err != nil {
		return nil, fmt.Errorf("tsa: marshal request: %w", err)
	}

	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = netutil.SharedSafeClient
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(reqDER))
	if err != nil {
		return nil, fmt.Errorf("tsa: create HTTP request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/timestamp-query")
	httpReq.Header.Set("Accept", "application/timestamp-reply")
	if c.Username != "" || c.Password != "" {
		httpReq.SetBasicAuth(c.Username, c.Password)
	}
	for k, v := range c.Headers {
		httpReq.Header.Set(k, v)
	}

	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("tsa: HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, fmt.Errorf("tsa: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("tsa: HTTP %d: %s", resp.StatusCode, string(bytes.TrimSpace(body)))
	}

	var tsResp TimeStampResp
	if _, err := asn1.Unmarshal(body, &tsResp); err != nil {
		return nil, fmt.Errorf("tsa: unmarshal response: %w", err)
	}
	if tsResp.Status.Status != 0 && tsResp.Status.Status != 1 {
		return nil, fmt.Errorf("tsa: rejected with status %d (%v)", tsResp.Status.Status, tsResp.Status.StatusString)
	}
	if len(tsResp.TimeStampToken.FullBytes) == 0 {
		return nil, errors.New("tsa: empty timeStampToken in response")
	}

	return tsResp.TimeStampToken.FullBytes, nil
}

// ParseTSTInfo parses a DER-encoded TSTInfo structure.
func ParseTSTInfo(der []byte) (*TSTInfo, error) {
	var info TSTInfo
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		return nil, fmt.Errorf("tsa: unmarshal TSTInfo: %w", err)
	}
	return &info, nil
}
