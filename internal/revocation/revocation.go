package revocation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/klipitkas/opensig/internal/netutil"
)

// ValidationData holds DER-encoded certificates, OCSP responses, and CRLs
// to be embedded in a PDF Document Security Store (/DSS) for PAdES-B-LT.
type ValidationData struct {
	Certs [][]byte
	OCSPs [][]byte
	CRLs  [][]byte
}

// Status represents certificate revocation status.
type Status string

const (
	StatusGood    Status = "good"
	StatusRevoked Status = "revoked"
	StatusUnknown Status = "unknown"
)

// CheckResult describes the outcome of checking a certificate's revocation status.
type CheckResult struct {
	Status     Status     `json:"status"`
	Source     string     `json:"source"`
	ProducedAt *time.Time `json:"produced_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	Error      string     `json:"error,omitempty"`
}

// Collect gathers the full certificate chain (via AIA if needed), OCSP responses,
// and CRLs for the provided certificates so they can be embedded in a PDF /DSS.
func Collect(ctx context.Context, certs []*x509.Certificate, extra []*x509.Certificate, httpClient *http.Client) (*ValidationData, []string) {
	if httpClient == nil {
		httpClient = netutil.SharedSafeClient
	}
	vd := &ValidationData{}
	var warnings []string

	certMap := make(map[string]*x509.Certificate)
	var ordered []*x509.Certificate
	addCert := func(c *x509.Certificate) {
		if c == nil {
			return
		}
		key := string(c.Raw)
		if _, exists := certMap[key]; exists {
			return
		}
		certMap[key] = c
		ordered = append(ordered, c)
		vd.Certs = append(vd.Certs, c.Raw)
	}

	for _, c := range certs {
		addCert(c)
	}
	for _, c := range extra {
		addCert(c)
	}

	// Resolve missing issuers via AIA (bounded to prevent loops)
	for i := 0; i < len(ordered) && len(ordered) < 20; i++ {
		c := ordered[i]
		if isSelfSigned(c) {
			continue
		}
		if findIssuer(c, ordered) != nil {
			continue
		}
		for _, aiaURL := range c.IssuingCertificateURL {
			fetched, err := fetchCert(ctx, httpClient, aiaURL)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("AIA fetch %s: %v", aiaURL, err))
				continue
			}
			addCert(fetched)
		}
	}

	seenOCSP := make(map[string]bool)
	seenCRL := make(map[string]bool)

	for _, c := range ordered {
		if isSelfSigned(c) {
			continue
		}
		issuer := findIssuer(c, ordered)
		if issuer == nil {
			continue
		}

		// Try OCSP first
		gotOCSP := false
		for _, ocspURL := range c.OCSPServer {
			respDER, resp, err := fetchOCSP(ctx, httpClient, ocspURL, c, issuer)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("OCSP %s for %s: %v", ocspURL, c.Subject.CommonName, err))
				continue
			}
			if resp != nil && !seenOCSP[string(respDER)] {
				seenOCSP[string(respDER)] = true
				vd.OCSPs = append(vd.OCSPs, respDER)
				gotOCSP = true
				break
			}
		}

		// Fetch CRL if OCSP wasn't available (or as fallback)
		if !gotOCSP {
			for _, crlURL := range c.CRLDistributionPoints {
				crlDER, err := fetchCRL(ctx, httpClient, crlURL)
				if err != nil {
					warnings = append(warnings, fmt.Sprintf("CRL %s for %s: %v", crlURL, c.Subject.CommonName, err))
					continue
				}
				if !seenCRL[string(crlDER)] {
					seenCRL[string(crlDER)] = true
					vd.CRLs = append(vd.CRLs, crlDER)
					break
				}
			}
		}
	}

	return vd, warnings
}

// CheckStatus checks a certificate's revocation status using embedded /DSS data first,
// and optionally falling back to live OCSP/CRL queries if allowLive is true.
func CheckStatus(ctx context.Context, cert, issuer *x509.Certificate, dssOCSPs, dssCRLs [][]byte, allowLive bool, httpClient *http.Client) CheckResult {
	if cert == nil || issuer == nil {
		return CheckResult{Status: StatusUnknown, Source: "none"}
	}

	// 1. Check embedded DSS OCSP responses
	for _, raw := range dssOCSPs {
		resp, err := ocsp.ParseResponseForCert(raw, cert, issuer)
		if err != nil {
			continue
		}
		return ocspResult(resp, "dss-ocsp")
	}

	// 2. Check embedded DSS CRLs
	for _, raw := range dssCRLs {
		rl, err := x509.ParseRevocationList(raw)
		if err != nil {
			continue
		}
		if err := rl.CheckSignatureFrom(issuer); err != nil {
			continue
		}
		return crlResult(rl, cert, "dss-crl")
	}

	if !allowLive {
		return CheckResult{Status: StatusUnknown, Source: "none"}
	}

	if httpClient == nil {
		httpClient = netutil.SharedSafeClient
	}

	// 3. Live OCSP
	for _, ocspURL := range cert.OCSPServer {
		_, resp, err := fetchOCSP(ctx, httpClient, ocspURL, cert, issuer)
		if err == nil && resp != nil {
			return ocspResult(resp, "live-ocsp")
		}
	}

	// 4. Live CRL
	for _, crlURL := range cert.CRLDistributionPoints {
		raw, err := fetchCRL(ctx, httpClient, crlURL)
		if err != nil {
			continue
		}
		rl, err := x509.ParseRevocationList(raw)
		if err != nil {
			continue
		}
		if err := rl.CheckSignatureFrom(issuer); err != nil {
			continue
		}
		return crlResult(rl, cert, "live-crl")
	}

	return CheckResult{Status: StatusUnknown, Source: "none"}
}

func ocspResult(resp *ocsp.Response, source string) CheckResult {
	producedAt := resp.ProducedAt
	switch resp.Status {
	case ocsp.Good:
		return CheckResult{Status: StatusGood, Source: source, ProducedAt: &producedAt}
	case ocsp.Revoked:
		revAt := resp.RevokedAt
		return CheckResult{Status: StatusRevoked, Source: source, ProducedAt: &producedAt, RevokedAt: &revAt}
	default:
		return CheckResult{Status: StatusUnknown, Source: source, ProducedAt: &producedAt}
	}
}

func crlResult(rl *x509.RevocationList, cert *x509.Certificate, source string) CheckResult {
	producedAt := rl.ThisUpdate
	for _, entry := range rl.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			revAt := entry.RevocationTime
			return CheckResult{Status: StatusRevoked, Source: source, ProducedAt: &producedAt, RevokedAt: &revAt}
		}
	}
	return CheckResult{Status: StatusGood, Source: source, ProducedAt: &producedAt}
}

func fetchOCSP(ctx context.Context, client *http.Client, url string, cert, issuer *x509.Certificate) ([]byte, *ocsp.Response, error) {
	cacheKey := ocspCacheKey(url, cert)
	if cached, ok := defaultCache.getBytes(cacheKey); ok {
		if parsed, err := ocsp.ParseResponseForCert(cached, cert, issuer); err == nil {
			return cached, parsed, nil
		}
	}
	reqDER, err := ocsp.CreateRequest(cert, issuer, &ocsp.RequestOptions{Hash: crypto.SHA256})
	if err != nil {
		return nil, nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(reqDER))
	if err != nil {
		return nil, nil, err
	}
	httpReq.Header.Set("Content-Type", "application/ocsp-request")
	httpReq.Header.Set("Accept", "application/ocsp-response")

	httpResp, err := client.Do(httpReq)
	if err != nil {
		return nil, nil, err
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("HTTP %d", httpResp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))
	if err != nil {
		return nil, nil, err
	}
	parsed, err := ocsp.ParseResponseForCert(body, cert, issuer)
	if err != nil {
		return nil, nil, err
	}
	if parsed.Status == ocsp.Good {
		defaultCache.putBytes(cacheKey, body, clampTTL(parsed.NextUpdate, maxOCSPCacheTTL))
	}
	return body, parsed, nil
}

func fetchCRL(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	cacheKey := "crl:" + url
	if cached, ok := defaultCache.getBytes(cacheKey); ok {
		return cached, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, err
	}
	// Support PEM-encoded CRLs too
	if block, _ := pem.Decode(body); block != nil {
		body = block.Bytes
	}
	rl, err := x509.ParseRevocationList(body)
	if err != nil {
		return nil, err
	}
	defaultCache.putBytes(cacheKey, body, clampTTL(rl.NextUpdate, maxCRLCacheTTL))
	return body, nil
}

func fetchCert(ctx context.Context, client *http.Client, url string) (*x509.Certificate, error) {
	cacheKey := "aia:" + url
	if cached, ok := defaultCache.getCert(cacheKey); ok {
		return cached, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(body); block != nil {
		body = block.Bytes
	}
	cert, err := x509.ParseCertificate(body)
	if err != nil {
		return nil, err
	}
	defaultCache.putCert(cacheKey, cert, maxAIACacheTTL)
	return cert, nil
}

func isSelfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawIssuer, c.RawSubject) {
		return false
	}
	return c.CheckSignatureFrom(c) == nil
}

func findIssuer(c *x509.Certificate, pool []*x509.Certificate) *x509.Certificate {
	for _, cand := range pool {
		if cand == c {
			continue
		}
		if bytes.Equal(c.RawIssuer, cand.RawSubject) {
			if c.CheckSignatureFrom(cand) == nil {
				return cand
			}
		}
	}
	return nil
}
