//go:build demo

package server

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"testing"
)

func TestDemoTimestampDefaults(t *testing.T) {
	s := New(Config{EnableDemo: true})
	if got, err := s.resolveTSAURL(""); err != nil || got != "http://timestamp.digicert.com" {
		t.Fatalf("unexpected demo TSA %q, %v", got, err)
	}
	for _, cfg := range []Config{{}, {EnableDemo: true, DefaultTSAURL: "https://example.test/tsa"}} {
		got, err := New(cfg).resolveTSAURL("")
		if err != nil || got != cfg.DefaultTSAURL {
			t.Fatalf("default overridden: %q, %v", got, err)
		}
	}
	// Check the published DigiCert Trusted Root G4 fingerprint without network access.
	block, rest := pem.Decode(demoTSARoot)
	if block == nil || len(rest) != 0 || fmt.Sprintf("%x", sha256.Sum256(block.Bytes)) != "552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988" {
		t.Fatal("unexpected demo timestamp root")
	}
	r := httptest.NewRequest("GET", "http://localhost/v1/demo/ca.pem", nil)
	w := httptest.NewRecorder()
	s.handleDemoCA(w, r)
	ca := w.Body.Bytes()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("missing demo CA")
	}
	before := roots.Clone()
	tsRoots := s.demoTimestampRoots(r, ca, roots)
	if !roots.Equal(before) || tsRoots == nil || tsRoots.Equal(roots) {
		t.Fatal("timestamp trust must be separate from signer trust")
	}
	if s.demoTimestampRoots(r, demoTSARoot, roots) != nil {
		t.Fatal("custom trust bundle should not be extended")
	}
}
