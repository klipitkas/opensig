//go:build demo

package server

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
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

// DigiCert Trusted Root G4 from https://cacerts.digicert.com/DigiCertTrustedRootG4.crt
// Used only for timestamp verification with the built-in demo CA.
//
//go:embed digicert-g4.pem
var demoTSARoot []byte

const publicDemoTSA = "http://timestamp.digicert.com"

func (s *Server) registerDemoRoutes() {
	if !s.cfg.EnableDemo {
		return
	}
	if s.cfg.DefaultTSAURL == "" {
		s.cfg.DefaultTSAURL = publicDemoTSA
		s.demoTSALabel = publicDemoTSA
	}
	s.demoTimestampRoots = func(r *http.Request, ca []byte, roots *x509.CertPool) *x509.CertPool {
		if s.demo.ensure(demoBaseURL(r)) != nil || !bytes.Equal(ca, s.demo.rootPEM) {
			return nil
		}
		pool := roots.Clone()
		pool.AppendCertsFromPEM(demoTSARoot)
		return pool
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

// The two approval areas match the default and co-sign positions in the studio.
func buildDemoContractPDF() []byte {
	var cs bytes.Buffer
	const (
		ink   = "0.07 0.13 0.25"
		blue  = "0.12 0.30 0.82"
		muted = "0.30 0.37 0.48"
	)
	// All copy is fixed ASCII. F1/F2 are Helvetica, F3 is Times Roman.
	text := func(x, y, font, size int, color, value string) {
		fmt.Fprintf(&cs, "%s rg BT /F%d %d Tf %d %d Td (%s) Tj ET\n", color, font, size, x, y, value)
	}
	rule := func(y int) {
		fmt.Fprintf(&cs, "0.81 0.85 0.92 RG 0.6 w 50 %d m 565 %d l S\n", y, y)
	}

	// A vector ribbon printed into the letterhead, clipped at the page edge.
	cs.WriteString("q 0 606 612 186 re W n 0.94 0.96 1 rg 0 606 612 186 re f\n")
	cs.WriteString("0.29 0.51 0.97 RG 0.65 w\n")
	for i := 0; i < 42; i++ {
		fmt.Fprintf(&cs, "380 %d m 488 %d 518 %d 638 %d c S\n", 824+i*2, 780-i*5, 555+i*6, 615+i*2)
	}
	cs.WriteString("Q\n")
	cs.WriteString("0.12 0.30 0.82 rg 50 738 m 59 757 l 66 757 l 57 738 l h f 61 738 m 70 757 l 77 757 l 68 738 l h f\n")
	text(84, 740, 2, 17, ink, "Forma Studio")
	text(50, 674, 3, 33, ink, "Design services agreement")
	text(51, 640, 2, 9, blue, "PROJECT   /   FS-026")
	text(174, 640, 1, 10, muted, "Harbor House    /    Visual identity")

	text(50, 570, 2, 9, blue, "CLIENT")
	text(50, 549, 2, 14, ink, "Harbor House")
	text(50, 531, 1, 10, muted, "Athens, Greece")
	text(315, 570, 2, 9, blue, "DESIGNER")
	text(315, 549, 2, 14, ink, "Forma Studio")
	text(315, 531, 1, 10, muted, "Copenhagen, Denmark")
	rule(509)

	section := func(y int, number, title, first, second string) {
		text(50, y, 2, 10, blue, number)
		text(82, y, 2, 13, ink, title)
		text(82, y-19, 1, 11, muted, first)
		text(82, y-35, 1, 11, muted, second)
	}
	section(478, "01", "Scope of work",
		"Forma Studio will create a visual identity for Harbor House, including a primary logo,",
		"a color palette and a short guide to using the identity in print and online.")
	section(401, "02", "Delivery and review",
		"The studio will present two concepts within ten business days of signing. Harbor House",
		"will select one concept for refinement. The fee includes two rounds of revisions.")
	section(324, "03", "Fees and ownership",
		"The project fee is EUR 4,800. Half is due on signing and the balance on delivery.",
		"Harbor House will own the final artwork once the studio receives payment in full.")
	rule(256)
	text(50, 225, 2, 14, ink, "Project approval")
	text(50, 201, 1, 10, muted, "For Harbor House")
	text(315, 201, 1, 10, muted, "For Forma Studio")
	for _, x := range []int{50, 315} {
		fmt.Fprintf(&cs, "q 0.97 0.98 1 rg 0.69 0.76 0.89 RG 0.7 w [3 3] 0 d %d.5 95.5 249 89 re B Q\n", x)
		text(x+79, 137, 1, 10, muted, "Electronic signature")
	}
	rule(63)
	text(50, 42, 2, 9, blue, "opensig")
	text(99, 42, 1, 9, muted, "Sample agreement for testing only")
	text(511, 42, 1, 9, muted, "Page 1 of 1")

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
	writeObj(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 7 0 R >> >> /Contents 6 0 R >>")
	writeObj(4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	writeObj(5, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
	writeObj(6, fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream), string(stream)))

	writeObj(7, "<< /Type /Font /Subtype /Type1 /BaseFont /Times-Roman >>")
	xrefPos := buf.Len()
	buf.WriteString("xref\n0 8\n0000000000 65535 f \n")
	for i := 1; i <= 7; i++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size 8 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", xrefPos)
	return buf.Bytes()
}
