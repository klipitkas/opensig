//go:build demo

package server

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"
	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/klipitkas/opensig/internal/cms"
	"github.com/klipitkas/opensig/internal/tsa"
)

type demoKit struct {
	once      sync.Once
	initErr   error
	baseURL   string
	rootCert  *x509.Certificate
	rootPEM   []byte
	interCert *x509.Certificate
	interKey  *rsa.PrivateKey
	tsaCert   *x509.Certificate
	tsaKey    *rsa.PrivateKey
	signerKey *rsa.PrivateKey
	signerCrt *x509.Certificate
	p12Bytes  []byte
	samplePDF []byte
}

func (d *demoKit) ensure(baseURL string) error {
	d.once.Do(func() {
		d.baseURL = baseURL
		d.initErr = d.init(baseURL)
	})
	return d.initErr
}

func (d *demoKit) init(baseURL string) error {
	now := time.Now().UTC()

	// 1. Root CA
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "opensig Demo Root CA", Organization: []string{"opensig PAdES Demo"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return err
	}
	d.rootCert, _ = x509.ParseCertificate(rootDER)
	d.rootPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})

	// 2. Intermediate CA
	interKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	d.interKey = interKey
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "opensig Demo Intermediate CA", Organization: []string{"opensig PAdES Demo"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, d.rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		return err
	}
	d.interCert, _ = x509.ParseCertificate(interDER)

	// 3. Demo TSA Certificate
	tsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	d.tsaKey = tsaKey
	tsaTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "opensig Demo TSA", Organization: []string{"opensig PAdES Demo"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}
	tsaDER, err := x509.CreateCertificate(rand.Reader, tsaTmpl, d.interCert, &tsaKey.PublicKey, interKey)
	if err != nil {
		return err
	}
	d.tsaCert, _ = x509.ParseCertificate(tsaDER)

	// 4. Demo Signer Certificate (with local OCSP URL for PAdES-B-LT!)
	signerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	d.signerKey = signerKey
	signerTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject: pkix.Name{
			CommonName:   "Jane Doe (Demo Signer)",
			Organization: []string{"opensig PAdES Demo"},
			Country:      []string{"EU"},
		},
		NotBefore:  now.Add(-time.Hour),
		NotAfter:   now.Add(365 * 24 * time.Hour),
		KeyUsage:   x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		OCSPServer: []string{baseURL + "/v1/demo/ocsp"},
	}
	signerDER, err := x509.CreateCertificate(rand.Reader, signerTmpl, d.interCert, &signerKey.PublicKey, interKey)
	if err != nil {
		return err
	}
	d.signerCrt, _ = x509.ParseCertificate(signerDER)

	d.p12Bytes, err = pkcs12.Modern.Encode(signerKey, d.signerCrt, []*x509.Certificate{d.interCert}, "demo")
	if err != nil {
		return err
	}

	d.samplePDF = buildDemoContractPDF()
	return nil
}

func (s *Server) registerDemoRoutes() {
	if !s.cfg.EnableDemo {
		return
	}
	s.mux.HandleFunc("GET /v1/demo/sample.pdf", s.handleDemoPDF)
	s.mux.HandleFunc("GET /v1/demo/signer.p12", s.handleDemoP12)
	s.mux.HandleFunc("GET /v1/demo/ca.pem", s.handleDemoCA)
	s.mux.HandleFunc("POST /v1/demo/tsa", s.demo.handleTSA)
	s.mux.HandleFunc("POST /v1/demo/ocsp", s.demo.handleOCSP)
}

func (s *Server) demoEnabled() bool {
	return s.cfg.EnableDemo
}

func demoBaseURL(r *http.Request) string {
	if pub := strings.TrimRight(os.Getenv("OPENSIG_PUBLIC_URL"), "/"); pub != "" {
		return pub
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *Server) handleDemoPDF(w http.ResponseWriter, r *http.Request) {
	if err := s.demo.ensure(demoBaseURL(r)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `inline; filename="demo-agreement.pdf"`)
	_, _ = w.Write(s.demo.samplePDF)
}

func (s *Server) handleDemoP12(w http.ResponseWriter, r *http.Request) {
	if err := s.demo.ensure(demoBaseURL(r)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-pkcs12")
	w.Header().Set("Content-Disposition", `attachment; filename="demo-signer.p12"`)
	_, _ = w.Write(s.demo.p12Bytes)
}

func (s *Server) handleDemoCA(w http.ResponseWriter, r *http.Request) {
	if err := s.demo.ensure(demoBaseURL(r)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="demo-root-ca.pem"`)
	_, _ = w.Write(s.demo.rootPEM)
}

func (d *demoKit) handleTSA(w http.ResponseWriter, r *http.Request) {
	if err := d.ensure(demoBaseURL(r)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var tsReq tsa.TimeStampReq
	if _, err := asn1.Unmarshal(body, &tsReq); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	tstInfo := tsa.TSTInfo{
		Version:        1,
		Policy:         asn1.ObjectIdentifier{1, 2, 3, 4, 5},
		MessageImprint: tsReq.MessageImprint,
		SerialNumber:   big.NewInt(time.Now().UnixNano()),
		GenTime:        time.Now().UTC().Truncate(time.Second),
		Nonce:          tsReq.Nonce,
	}
	tstDER, err := asn1.Marshal(tstInfo)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	h := crypto.SHA256.New()
	h.Write(tstDER)
	sig, err := rsa.SignPKCS1v15(rand.Reader, d.tsaKey, crypto.SHA256, h.Sum(nil))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	digestAlg := pkix.AlgorithmIdentifier{Algorithm: tsa.OIDSHA256, Parameters: asn1.NullRawValue}
	sigAlg := pkix.AlgorithmIdentifier{Algorithm: cms.OIDSHA256WithRSA, Parameters: asn1.NullRawValue}

	var certBuf bytes.Buffer
	certBuf.Write(d.tsaCert.Raw)
	certBuf.Write(d.interCert.Raw)

	octetTST, _ := asn1.Marshal(tstDER)
	sd := cms.SignedData{
		Version:          3,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{digestAlg},
		EncapContentInfo: cms.EncapsulatedContentInfo{
			ContentType: tsa.OIDTSTInfo,
			Content: asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        0,
				IsCompound: true,
				Bytes:      octetTST,
			},
		},
		Certificates: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      certBuf.Bytes(),
		},
		SignerInfos: []cms.SignerInfo{{
			Version: 1,
			SID: cms.IssuerAndSerialNumber{
				Issuer:       asn1.RawValue{FullBytes: d.tsaCert.RawIssuer},
				SerialNumber: d.tsaCert.SerialNumber,
			},
			DigestAlgorithm:    digestAlg,
			SignatureAlgorithm: sigAlg,
			Signature:          sig,
		}},
	}
	sdDER, _ := asn1.Marshal(sd)
	ci := cms.ContentInfo{
		ContentType: cms.OIDSignedData,
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      sdDER,
		},
	}
	tokDER, _ := asn1.Marshal(ci)
	respDER, _ := asn1.Marshal(tsa.TimeStampResp{
		Status:         tsa.PKIStatusInfo{Status: 0},
		TimeStampToken: asn1.RawValue{FullBytes: tokDER},
	})
	w.Header().Set("Content-Type", "application/timestamp-reply")
	_, _ = w.Write(respDER)
}

func (d *demoKit) handleOCSP(w http.ResponseWriter, r *http.Request) {
	if err := d.ensure(demoBaseURL(r)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req, err := ocsp.ParseRequest(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	tmpl := ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: req.SerialNumber,
		ThisUpdate:   time.Now().UTC().Add(-time.Minute),
		NextUpdate:   time.Now().UTC().Add(24 * time.Hour),
	}
	respDER, err := ocsp.CreateResponse(d.interCert, d.interCert, tmpl, d.interKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	_, _ = w.Write(respDER)
}

// buildDemoContractPDF generates a clean, readable 1-page PDF contract with
// a dedicated signature box region at (50, 90) so visible stamps look crisp.
func buildDemoContractPDF() []byte {
	var cs bytes.Buffer
	// Header banner
	cs.WriteString("0.11 0.17 0.28 rg\n0 715 612 77 re f\n")
	cs.WriteString("1 1 1 rg\nBT /F2 20 Tf 50 755 Td (ELECTRONIC SIGNATURE DEMO AGREEMENT) Tj ET\n")
	cs.WriteString("0.78 0.85 0.95 rg\nBT /F1 10 Tf 50 735 Td (PAdES Baseline B-B / B-T / B-LT Compliance Test Document) Tj ET\n")

	// Body text
	cs.WriteString("0.12 0.15 0.20 rg\n")
	lines := []struct {
		y    int
		font string
		size int
		text string
	}{
		{675, "/F2", 13, "1. Purpose of This Document"},
		{655, "/F1", 10, "This sample PDF was generated by the opensig pure-Go PAdES service so you can test"},
		{640, "/F1", 10, "digital signing, RFC 3161 timestamping, /DSS long-term validation, and tamper detection."},
		{605, "/F2", 13, "2. Supported PAdES Baseline Levels"},
		{585, "/F1", 10, "- PAdES-B-B : Detached CMS (ETSI.CAdES.detached) + ESS signing-certificate-v2."},
		{570, "/F1", 10, "- PAdES-B-T : Embeds a cryptographic RFC 3161 trusted timestamp over the signature."},
		{555, "/F1", 10, "- PAdES-B-LT: Embeds full certificate chains and OCSP/CRL revocation data in /DSS + /VRI."},
		{520, "/F2", 13, "3. Integrity Guarantee"},
		{500, "/F1", 10, "Any modification to a single byte inside the signed ByteRange invalidates the signature"},
		{485, "/F1", 10, "immediately upon verification. Incremental /DSS updates preserve earlier signed bytes."},
		{205, "/F2", 11, "Authorized Electronic Signature:"},
	}
	for _, ln := range lines {
		fmt.Fprintf(&cs, "BT %s %d Tf 50 %d Td (%s) Tj ET\n", ln.font, ln.size, ln.y, ln.text)
	}

	// Dashed placeholder box for visible signature stamp (matches default x=50, y=95, w=250, h=90)
	cs.WriteString("0.75 0.80 0.86 RG 1 w [4 3] 0 d\n50 95 250 90 re S\n[] 0 d\n")
	cs.WriteString("0.55 0.60 0.68 rg\nBT /F1 9 Tf 62 135 Td (Signature stamp will appear here) Tj ET\n")

	// Footer
	cs.WriteString("0.85 0.88 0.92 RG 0.5 w\n50 55 m 562 55 l S\n")
	cs.WriteString("0.45 0.50 0.58 rg\nBT /F1 8 Tf 50 40 Td (Generated locally by opensig PAdES — ETSI EN 319 142-1) Tj ET\n")

	stream := cs.Bytes()
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	offsets := make(map[int]int)
	writeObj := func(num int, body string) {
		offsets[num] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", num, body)
	}

	writeObj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	writeObj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	writeObj(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>")
	writeObj(4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	writeObj(5, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
	writeObj(6, fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream), string(stream)))

	xrefPos := buf.Len()
	buf.WriteString("xref\n0 7\n0000000000 65535 f \n")
	for i := 1; i <= 6; i++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", xrefPos)
	return buf.Bytes()
}
