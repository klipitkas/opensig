//go:build demo

package server_test

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/klipitkas/opensig/internal/server"
	"github.com/klipitkas/opensig/pkg/pades"
)

func TestServer_DemoKitEndToEnd_LT(t *testing.T) {
	srv := server.New(server.Config{EnableDemo: true})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	getBytes := func(path string) []byte {
		r, err := http.Get(ts.URL + path)
		if err != nil || r.StatusCode != 200 {
			t.Fatalf("GET %s failed: err=%v resp=%v", path, err, r)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return b
	}

	pdfBytes := getBytes("/v1/demo/sample.pdf")
	p12Bytes := getBytes("/v1/demo/signer.p12")
	caBytes := getBytes("/v1/demo/ca.pem")

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("file", "sample.pdf")
	_, _ = fw.Write(pdfBytes)
	pw, _ := mw.CreateFormFile("p12", "signer.p12")
	_, _ = pw.Write(p12Bytes)
	_ = mw.WriteField("password", "demo")
	_ = mw.WriteField("level", "lt")
	_ = mw.WriteField("tsa_url", ts.URL+"/v1/demo/tsa")
	_ = mw.WriteField("visible", "true")
	_ = mw.WriteField("x", "50")
	_ = mw.WriteField("y", "95")
	_ = mw.WriteField("width", "250")
	_ = mw.WriteField("height", "90")
	_ = mw.Close()

	resp, err := http.Post(ts.URL+"/v1/sign", mw.FormDataContentType(), &body)
	if err != nil {
		t.Fatalf("POST /v1/sign demo: %v", err)
	}
	signed, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("demo sign status %d: %s", resp.StatusCode, string(signed))
	}

	var vbody bytes.Buffer
	vmw := multipart.NewWriter(&vbody)
	vfw, _ := vmw.CreateFormFile("file", "signed.pdf")
	_, _ = vfw.Write(signed)
	vcw, _ := vmw.CreateFormFile("ca", "ca.pem")
	_, _ = vcw.Write(caBytes)
	_ = vmw.WriteField("check_revocation", "true")
	_ = vmw.Close()

	vresp, err := http.Post(ts.URL+"/v1/validate", vmw.FormDataContentType(), &vbody)
	if err != nil || vresp.StatusCode != 200 {
		t.Fatalf("demo validate failed: err=%v resp=%v", err, vresp)
	}
	defer vresp.Body.Close()
	var rep pades.ValidationReport
	if err := json.NewDecoder(vresp.Body).Decode(&rep); err != nil {
		t.Fatal(err)
	}
	if !rep.Valid || !rep.HasDSS || rep.DSSOCSPCount == 0 || rep.Signatures[0].DetectedLevel != pades.LevelLT {
		t.Fatalf("expected valid PAdES-B-LT demo report, got %+v", rep)
	}
}
