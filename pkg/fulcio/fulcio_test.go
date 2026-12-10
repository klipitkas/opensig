package fulcio_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/klipitkas/opensig/pkg/fulcio"
	"github.com/klipitkas/opensig/pkg/pades"
)

func makeMockJWT(claims map[string]any) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	b, _ := json.Marshal(claims)
	pay := base64.RawURLEncoding.EncodeToString(b)
	return hdr + "." + pay + ".mocksignature"
}

func makeMinimalPDF() []byte {
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	o1 := buf.Len()
	buf.WriteString("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
	o2 := buf.Len()
	buf.WriteString("2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n")
	o3 := buf.Len()
	buf.WriteString("3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n")
	xref := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 4\n0000000000 65535 f \n%010d 00000 n \n%010d 00000 n \n%010d 00000 n \n", o1, o2, o3)
	fmt.Fprintf(&buf, "trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", xref)
	return buf.Bytes()
}

func TestSignKeyless_MockFulcioV2(t *testing.T) {
	// Create mock Fulcio Root CA
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Mock Fulcio Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	rootPool := x509.NewCertPool()
	rootPool.AddCert(caCert)

	expectedEmail := "alice@example.com"

	// Mock Fulcio v2 HTTP server that verifies Proof-of-Possession and mints a 10-minute cert
	mockFulcio := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/signingCert" || r.Method != http.MethodPost {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		var req struct {
			Credentials struct {
				OIDCIdentityToken string `json:"oidcIdentityToken"`
			} `json:"credentials"`
			PublicKeyRequest struct {
				PublicKey struct {
					Content string `json:"content"`
				} `json:"publicKey"`
				ProofOfPossession string `json:"proofOfPossession"`
			} `json:"publicKeyRequest"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		blk, _ := pem.Decode([]byte(req.PublicKeyRequest.PublicKey.Content))
		if blk == nil {
			http.Error(w, "bad pubkey PEM", http.StatusBadRequest)
			return
		}
		pubAny, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ecPub := pubAny.(*ecdsa.PublicKey)
		popBytes, err := base64.StdEncoding.DecodeString(req.PublicKeyRequest.ProofOfPossession)
		if err != nil {
			http.Error(w, "bad pop base64", http.StatusBadRequest)
			return
		}
		h := sha256.Sum256([]byte(expectedEmail))
		if !ecdsa.VerifyASN1(ecPub, h[:], popBytes) {
			http.Error(w, "invalid proof of possession", http.StatusUnauthorized)
			return
		}

		// Issue 10-minute short-lived keyless certificate
		leafTmpl := &x509.Certificate{
			SerialNumber:   big.NewInt(999),
			Subject:        pkix.Name{CommonName: expectedEmail},
			EmailAddresses: []string{expectedEmail},
			NotBefore:      time.Now().UTC().Add(-time.Minute),
			NotAfter:       time.Now().UTC().Add(10 * time.Minute),
			KeyUsage:       x509.KeyUsageDigitalSignature,
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, ecPub, caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		leafPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"signedCertificateEmbeddedSct": map[string]any{
				"chain": map[string]any{
					"certificates": []string{leafPEM, caPEM},
				},
			},
		})
	}))
	defer mockFulcio.Close()

	jwt := makeMockJWT(map[string]any{
		"sub":            "github|alice",
		"email":          expectedEmail,
		"email_verified": true,
	})

	signed, err := fulcio.SignKeyless(context.Background(), makeMinimalPDF(), fulcio.KeylessOptions{
		FulcioURL:  mockFulcio.URL,
		OIDCToken:  jwt,
		Level:      pades.LevelB,
		Reason:     "Keyless Sigstore Test",
		Visible:    &pades.VisibleOptions{Page: 1, X: 40, Y: 40, Width: 220, Height: 70},
		HTTPClient: mockFulcio.Client(),
	})
	if err != nil {
		t.Fatalf("SignKeyless failed: %v", err)
	}

	rep, err := pades.Validate(context.Background(), signed, pades.ValidateOptions{
		TrustRoots: rootPool,
	})
	if err != nil || !rep.Valid {
		t.Fatalf("Validate keyless PDF failed: err=%v rep=%+v", err, rep)
	}
	if rep.Signatures[0].Signer.CommonName != expectedEmail {
		t.Errorf("expected signer CN=%q, got %q", expectedEmail, rep.Signatures[0].Signer.CommonName)
	}
}
