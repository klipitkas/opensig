package server_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klipitkas/opensig/internal/server"
	"github.com/klipitkas/opensig/pkg/pades"
)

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

func makeSelfSignedPEM(t *testing.T) (*rsa.PrivateKey, []byte, []byte, *x509.CertPool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "API Test Signer"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return key, certPEM, keyPEM, pool
}

func TestServer_HealthAndOpenAPI(t *testing.T) {
	srv := server.New(server.Config{})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("healthz failed: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	resp2, err := http.Get(ts.URL + "/openapi.yaml")
	if err != nil || resp2.StatusCode != 200 {
		t.Fatalf("openapi failed: err=%v status=%v", err, resp2)
	}
	body, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if !bytes.Contains(body, []byte("openapi: 3.1.0")) {
		t.Fatalf("unexpected openapi spec: %s", string(body))
	}
}

func TestServer_SignAndValidate(t *testing.T) {
	_, certPEM, keyPEM, pool := makeSelfSignedPEM(t)
	srv := server.New(server.Config{DefaultTrustRoots: pool})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. POST /v1/sign with visible stamp
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("file", "doc.pdf")
	_, _ = fw.Write(makeMinimalPDF())
	cw, _ := mw.CreateFormFile("cert", "cert.pem")
	_, _ = cw.Write(certPEM)
	kw, _ := mw.CreateFormFile("key", "key.pem")
	_, _ = kw.Write(keyPEM)
	_ = mw.WriteField("level", "b")
	_ = mw.WriteField("visible", "true")
	_ = mw.WriteField("reason", "HTTP API test")
	_ = mw.Close()

	resp, err := http.Post(ts.URL+"/v1/sign", mw.FormDataContentType(), &body)
	if err != nil {
		t.Fatalf("POST /v1/sign: %v", err)
	}
	signedPDF, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(signedPDF))
	}

	// 2. POST /v1/validate
	var vbody bytes.Buffer
	vmw := multipart.NewWriter(&vbody)
	vfw, _ := vmw.CreateFormFile("file", "signed.pdf")
	_, _ = vfw.Write(signedPDF)
	_ = vmw.Close()

	vresp, err := http.Post(ts.URL+"/v1/validate", vmw.FormDataContentType(), &vbody)
	if err != nil {
		t.Fatalf("POST /v1/validate: %v", err)
	}
	defer vresp.Body.Close()
	if vresp.StatusCode != http.StatusOK {
		t.Fatalf("validate status %d", vresp.StatusCode)
	}
	var report pades.ValidationReport
	if err := json.NewDecoder(vresp.Body).Decode(&report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if !report.Valid || report.SignatureCount != 1 {
		t.Fatalf("expected valid report, got %+v", report)
	}
}

// TestServer_TwoStepSingleUseRace verifies that 20 concurrent /v1/complete requests
// racing on the same prepared session result in EXACTLY ONE 200 OK and 19 404 Not Found
// (directly matching SigningConcurrency.tla InvSingleUse).
func TestServer_TwoStepSingleUseRace(t *testing.T) {
	key, certPEM, _, pool := makeSelfSignedPEM(t)
	srv := server.New(server.Config{DefaultTrustRoots: pool})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Step 1: POST /v1/prepare
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("file", "doc.pdf")
	_, _ = fw.Write(makeMinimalPDF())
	cw, _ := mw.CreateFormFile("cert", "cert.pem")
	_, _ = cw.Write(certPEM)
	_ = mw.Close()

	resp, err := http.Post(ts.URL+"/v1/prepare", mw.FormDataContentType(), &body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("prepare failed: err=%v resp=%v", err, resp)
	}
	var prepResp struct {
		SessionID    string `json:"session_id"`
		DigestBase64 string `json:"digest_base64"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&prepResp)
	_ = resp.Body.Close()

	digest, _ := base64.StdEncoding.DecodeString(prepResp.DigestBase64)
	sigBytes, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest)
	if err != nil {
		t.Fatalf("sign digest: %v", err)
	}

	reqPayload, _ := json.Marshal(map[string]string{
		"session_id":       prepResp.SessionID,
		"signature_base64": base64.StdEncoding.EncodeToString(sigBytes),
		"level":            "b",
	})

	// Step 2: 20 goroutines race to complete the same session
	const racers = 20
	var okCount, notFoundCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})

	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			r, err := http.Post(ts.URL+"/v1/complete", "application/json", bytes.NewReader(reqPayload))
			if err != nil {
				return
			}
			_, _ = io.ReadAll(r.Body)
			_ = r.Body.Close()
			switch r.StatusCode {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusNotFound:
				notFoundCount.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if okCount.Load() != 1 || notFoundCount.Load() != racers-1 {
		t.Fatalf("InvSingleUse violated: ok=%d notFound=%d (want 1 and %d)", okCount.Load(), notFoundCount.Load(), racers-1)
	}
}

func TestServer_ProdSecurityDefaults(t *testing.T) {
	_, certPEM, keyPEM, pool := makeSelfSignedPEM(t)
	srv := server.New(server.Config{
		DefaultTrustRoots: pool,
		MaxSessions:       2,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Demo routes must return 404 in prod config
	resp, err := http.Get(ts.URL + "/v1/demo/sample.pdf")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for demo route in prod, got %d", resp.StatusCode)
	}

	// 2. Custom tsa_url must be rejected with 400 in prod (SSRF guard)
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("file", "doc.pdf")
	_, _ = fw.Write(makeMinimalPDF())
	cw, _ := mw.CreateFormFile("cert", "cert.pem")
	_, _ = cw.Write(certPEM)
	kw, _ := mw.CreateFormFile("key", "key.pem")
	_, _ = kw.Write(keyPEM)
	_ = mw.WriteField("level", "t")
	_ = mw.WriteField("tsa_url", "http://169.254.169.254/latest/meta-data/")
	_ = mw.Close()

	sresp, err := http.Post(ts.URL+"/v1/sign", mw.FormDataContentType(), &body)
	if err != nil {
		t.Fatal(err)
	}
	_ = sresp.Body.Close()
	if sresp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for custom tsa_url in prod, got %d", sresp.StatusCode)
	}

	// 3. MaxSessions cap returns 429 on 3rd prepare
	for i := 0; i < 3; i++ {
		var pb bytes.Buffer
		pmw := multipart.NewWriter(&pb)
		pfw, _ := pmw.CreateFormFile("file", "doc.pdf")
		_, _ = pfw.Write(makeMinimalPDF())
		pcw, _ := pmw.CreateFormFile("cert", "cert.pem")
		_, _ = pcw.Write(certPEM)
		_ = pmw.Close()
		pr, err := http.Post(ts.URL+"/v1/prepare", pmw.FormDataContentType(), &pb)
		if err != nil {
			t.Fatal(err)
		}
		_ = pr.Body.Close()
		if i < 2 && pr.StatusCode != http.StatusOK {
			t.Fatalf("prepare %d expected 200, got %d", i, pr.StatusCode)
		}
		if i == 2 && pr.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("prepare %d expected 429, got %d", i, pr.StatusCode)
		}
	}
}
