package pades_test

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/klipitkas/opensig/internal/cms"
	"github.com/klipitkas/opensig/internal/revocation"
	"github.com/klipitkas/opensig/internal/tsa"
	"github.com/klipitkas/opensig/pkg/pades"
)

// --- Test PKI & Local TSA / OCSP / CRL / AIA Infrastructure ---

type testPKI struct {
	rootCert *x509.Certificate
	rootKey  *rsa.PrivateKey
	rootPool *x509.CertPool

	interCert *x509.Certificate
	interKey  *rsa.PrivateKey

	tsaCert *x509.Certificate
	tsaKey  *rsa.PrivateKey

	ocspServer *httptest.Server
	crlServer  *httptest.Server
	aiaServer  *httptest.Server
	tsaServer  *httptest.Server

	revokedMu sync.RWMutex
	revoked   map[string]time.Time
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	p := &testPKI{
		revoked: make(map[string]time.Time),
	}

	var err error
	p.rootKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen root key: %v", err)
	}
	now := time.Now().UTC()
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA", Organization: []string{"esig Test"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &p.rootKey.PublicKey, p.rootKey)
	if err != nil {
		t.Fatalf("create root cert: %v", err)
	}
	p.rootCert, _ = x509.ParseCertificate(rootDER)
	p.rootPool = x509.NewCertPool()
	p.rootPool.AddCert(p.rootCert)

	p.interKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen inter key: %v", err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA", Organization: []string{"esig Test"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, p.rootCert, &p.interKey.PublicKey, p.rootKey)
	if err != nil {
		t.Fatalf("create inter cert: %v", err)
	}
	p.interCert, _ = x509.ParseCertificate(interDER)

	// TSA cert
	p.tsaKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen tsa key: %v", err)
	}
	tsaTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "Test RFC3161 TSA", Organization: []string{"esig Test"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}
	tsaDER, err := x509.CreateCertificate(rand.Reader, tsaTmpl, p.interCert, &p.tsaKey.PublicKey, p.interKey)
	if err != nil {
		t.Fatalf("create tsa cert: %v", err)
	}
	p.tsaCert, _ = x509.ParseCertificate(tsaDER)

	// Local AIA server
	p.aiaServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-cert")
		_, _ = w.Write(p.interCert.Raw)
	}))

	// Local OCSP server
	p.ocspServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req, err := ocsp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		status := ocsp.Good
		var revAt time.Time
		p.revokedMu.RLock()
		if rt, ok := p.revoked[req.SerialNumber.String()]; ok {
			status = ocsp.Revoked
			revAt = rt
		}
		p.revokedMu.RUnlock()

		tmpl := ocsp.Response{
			Status:       status,
			SerialNumber: req.SerialNumber,
			ThisUpdate:   time.Now().UTC().Add(-time.Minute),
			NextUpdate:   time.Now().UTC().Add(time.Hour),
			RevokedAt:    revAt,
		}
		respDER, err := ocsp.CreateResponse(p.interCert, p.interCert, tmpl, p.interKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(respDER)
	}))

	// Local CRL server
	p.crlServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.revokedMu.RLock()
		var entries []x509.RevocationListEntry
		for serStr, revAt := range p.revoked {
			sn, _ := new(big.Int).SetString(serStr, 10)
			entries = append(entries, x509.RevocationListEntry{
				SerialNumber:   sn,
				RevocationTime: revAt,
			})
		}
		p.revokedMu.RUnlock()

		rlTmpl := &x509.RevocationList{
			Number:                    big.NewInt(1),
			ThisUpdate:                time.Now().UTC().Add(-time.Minute),
			NextUpdate:                time.Now().UTC().Add(time.Hour),
			RevokedCertificateEntries: entries,
		}
		crlDER, err := x509.CreateRevocationList(rand.Reader, rlTmpl, p.interCert, p.interKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(crlDER)
	}))

	// Local RFC 3161 TSA server
	p.tsaServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var tsReq tsa.TimeStampReq
		if _, err := asn1.Unmarshal(body, &tsReq); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		tok, err := p.buildTimeStampToken(tsReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		resp := tsa.TimeStampResp{
			Status:         tsa.PKIStatusInfo{Status: 0},
			TimeStampToken: asn1.RawValue{FullBytes: tok},
		}
		respDER, err := asn1.Marshal(resp)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/timestamp-reply")
		_, _ = w.Write(respDER)
	}))

	t.Cleanup(func() {
		p.ocspServer.Close()
		p.crlServer.Close()
		p.aiaServer.Close()
		p.tsaServer.Close()
	})
	return p
}

func (p *testPKI) buildTimeStampToken(req tsa.TimeStampReq) ([]byte, error) {
	tstInfo := tsa.TSTInfo{
		Version:        1,
		Policy:         asn1.ObjectIdentifier{1, 2, 3, 4, 5},
		MessageImprint: req.MessageImprint,
		SerialNumber:   big.NewInt(time.Now().UnixNano()),
		GenTime:        time.Now().UTC().Truncate(time.Second),
		Nonce:          req.Nonce,
	}
	tstDER, err := asn1.Marshal(tstInfo)
	if err != nil {
		return nil, err
	}

	// Sign TSTInfo as CMS SignedData with eContentType = id-ct-TSTInfo
	h := crypto.SHA256.New()
	h.Write(tstDER)
	digest := h.Sum(nil)

	sig, err := rsa.SignPKCS1v15(rand.Reader, p.tsaKey, crypto.SHA256, digest)
	if err != nil {
		return nil, err
	}

	digestAlg := pkix.AlgorithmIdentifier{Algorithm: tsa.OIDSHA256, Parameters: asn1.NullRawValue}
	sigAlg := pkix.AlgorithmIdentifier{Algorithm: cms.OIDSHA256WithRSA, Parameters: asn1.NullRawValue}

	var certBuf bytes.Buffer
	certBuf.Write(p.tsaCert.Raw)
	certBuf.Write(p.interCert.Raw)

	octetTST, err := asn1.Marshal(tstDER)
	if err != nil {
		return nil, err
	}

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
				Issuer:       asn1.RawValue{FullBytes: p.tsaCert.RawIssuer},
				SerialNumber: p.tsaCert.SerialNumber,
			},
			DigestAlgorithm:    digestAlg,
			SignatureAlgorithm: sigAlg,
			Signature:          sig,
		}},
	}
	sdDER, err := asn1.Marshal(sd)
	if err != nil {
		return nil, err
	}
	ci := cms.ContentInfo{
		ContentType: cms.OIDSignedData,
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      sdDER,
		},
	}
	return asn1.Marshal(ci)
}

func (p *testPKI) issueSigner(t *testing.T, cn string, serial int64, keyType string, withOCSP, withCRL, expired bool) (crypto.Signer, *x509.Certificate) {
	t.Helper()
	var signer crypto.Signer
	var pub crypto.PublicKey
	var err error

	switch keyType {
	case "rsa2048":
		k, e := rsa.GenerateKey(rand.Reader, 2048)
		signer, pub, err = k, &k.PublicKey, e
	case "rsa4096":
		k, e := rsa.GenerateKey(rand.Reader, 4096)
		signer, pub, err = k, &k.PublicKey, e
	case "ecdsa256":
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		signer, pub, err = k, &k.PublicKey, e
	case "ecdsa384":
		k, e := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		signer, pub, err = k, &k.PublicKey, e
	default:
		t.Fatalf("unknown keyType: %s", keyType)
	}
	if err != nil {
		t.Fatalf("gen key %s: %v", keyType, err)
	}

	now := time.Now().UTC()
	notBefore := now.Add(-time.Hour)
	notAfter := now.Add(24 * time.Hour)
	if expired {
		notBefore = now.Add(-48 * time.Hour)
		notAfter = now.Add(-24 * time.Hour)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"esig Test"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		IssuingCertificateURL: []string{p.aiaServer.URL + "/inter.cer"},
	}
	if withOCSP {
		tmpl.OCSPServer = []string{p.ocspServer.URL}
	}
	if withCRL {
		tmpl.CRLDistributionPoints = []string{p.crlServer.URL + "/ca.crl"}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.interCert, pub, p.interKey)
	if err != nil {
		t.Fatalf("create signer cert: %v", err)
	}
	cert, _ := x509.ParseCertificate(der)
	return signer, cert
}

func (p *testPKI) revoke(serial *big.Int) {
	p.revokedMu.Lock()
	defer p.revokedMu.Unlock()
	p.revoked[serial.String()] = time.Now().UTC().Add(-time.Minute)
}

// --- Minimal Valid PDF Generators (Classic XRef + Modern PDF 1.5 XRef Stream) ---

func makeClassicPDF(pages int) []byte {
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	offsets := make(map[int]int)
	writeObj := func(num int, body string) {
		offsets[num] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", num, body)
	}

	writeObj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	var kidRefs []string
	for i := 0; i < pages; i++ {
		kidRefs = append(kidRefs, fmt.Sprintf("%d 0 R", 3+i))
	}
	writeObj(2, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", joinSpace(kidRefs), pages))
	for i := 0; i < pages; i++ {
		writeObj(3+i, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>")
	}

	xrefPos := buf.Len()
	size := 3 + pages
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", size)
	for i := 1; i < size; i++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", size, xrefPos)
	return buf.Bytes()
}

// makeXRefStreamPDF builds a PDF 1.5 document using compressed /ObjStm and /Type /XRef stream.
func makeXRefStreamPDF() []byte {
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.5\n")

	// Object 1 (Catalog), 2 (Pages), 3 (Page) inside compressed ObjStm 4
	obj1 := "<< /Type /Catalog /Pages 2 0 R >>"
	obj2 := "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"
	obj3 := "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"
	header := fmt.Sprintf("1 0 2 %d 3 %d ", len(obj1)+1, len(obj1)+1+len(obj2)+1)
	rawObjStm := []byte(header + obj1 + " " + obj2 + " " + obj3)

	var compObjStm bytes.Buffer
	zw := zlib.NewWriter(&compObjStm)
	_, _ = zw.Write(rawObjStm)
	_ = zw.Close()

	obj4Off := buf.Len()
	fmt.Fprintf(&buf, "4 0 obj\n<< /Type /ObjStm /N 3 /First %d /Filter /FlateDecode /Length %d >>\nstream\n",
		len(header), compObjStm.Len())
	buf.Write(compObjStm.Bytes())
	buf.WriteString("\nendstream\nendobj\n")

	xrefOff := buf.Len()
	// XRef stream obj 5 covering objects 0..5 with W=[1 4 2]
	var xstm bytes.Buffer
	putEntry := func(typ byte, f2 uint32, f3 uint16) {
		xstm.WriteByte(typ)
		xstm.WriteByte(byte(f2 >> 24))
		xstm.WriteByte(byte(f2 >> 16))
		xstm.WriteByte(byte(f2 >> 8))
		xstm.WriteByte(byte(f2))
		xstm.WriteByte(byte(f3 >> 8))
		xstm.WriteByte(byte(f3))
	}
	putEntry(0, 0, 65535)        // 0: free
	putEntry(2, 4, 0)            // 1: in ObjStm 4 idx 0
	putEntry(2, 4, 1)            // 2: in ObjStm 4 idx 1
	putEntry(2, 4, 2)            // 3: in ObjStm 4 idx 2
	putEntry(1, uint32(obj4Off), 0) // 4: ObjStm
	putEntry(1, uint32(xrefOff), 0) // 5: XRef stream

	fmt.Fprintf(&buf, "5 0 obj\n<< /Type /XRef /Size 6 /Root 1 0 R /W [1 4 2] /Length %d >>\nstream\n", xstm.Len())
	buf.Write(xstm.Bytes())
	buf.WriteString("\nendstream\nendobj\n")
	fmt.Fprintf(&buf, "startxref\n%d\n%%%%EOF\n", xrefOff)
	return buf.Bytes()
}

func makeTestPNG() []byte {
	img := image.NewNRGBA(image.Rect(0, 0, 16, 16))
	for y := 0; y < 16; y++ {
		for x := 0; x < 16; x++ {
			img.Set(x, y, color.NRGBA{R: 30, G: 90, B: 180, A: 200}) // semi-transparent alpha
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

func makeTestJPEG() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	for y := 0; y < 16; y++ {
		for x := 0; x < 16; x++ {
			img.Set(x, y, color.RGBA{R: 200, G: 60, B: 40, A: 255})
		}
	}
	var buf bytes.Buffer
	_ = jpeg.Encode(&buf, img, &jpeg.Options{Quality: 85})
	return buf.Bytes()
}

func joinSpace(ss []string) string {
	var b bytes.Buffer
	for i, s := range ss {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s)
	}
	return b.String()
}

// --- Tests ---

func TestSignAndValidate_PAdES_B_Algorithms(t *testing.T) {
	pki := newTestPKI(t)
	samplePDF := makeClassicPDF(1)

	cases := []struct {
		name    string
		keyType string
		hash    crypto.Hash
	}{
		{"RSA2048-SHA256", "rsa2048", crypto.SHA256},
		{"RSA2048-SHA384", "rsa2048", crypto.SHA384},
		{"RSA2048-SHA512", "rsa2048", crypto.SHA512},
		{"RSA4096-SHA256", "rsa4096", crypto.SHA256},
		{"ECDSA256-SHA256", "ecdsa256", crypto.SHA256},
		{"ECDSA384-SHA384", "ecdsa384", crypto.SHA384},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signer, cert := pki.issueSigner(t, "Alice "+tc.name, int64(100+i), tc.keyType, false, false, false)
			signed, err := pades.Sign(context.Background(), samplePDF, pades.SignOptions{
				Level:         pades.LevelB,
				Signer:        signer,
				Certificate:   cert,
				Chain:         []*x509.Certificate{pki.interCert},
				HashAlgorithm: tc.hash,
				Reason:        "Unit test " + tc.name,
				Location:      "Athens",
			})
			if err != nil {
				t.Fatalf("Sign failed: %v", err)
			}

			rep, err := pades.Validate(context.Background(), signed, pades.ValidateOptions{
				TrustRoots: pki.rootPool,
			})
			if err != nil {
				t.Fatalf("Validate failed: %v", err)
			}
			if !rep.Valid || rep.SignatureCount != 1 {
				t.Fatalf("expected valid report with 1 sig, got %+v", rep)
			}
			sig := rep.Signatures[0]
			if sig.DetectedLevel != pades.LevelB {
				t.Errorf("expected level %s, got %s", pades.LevelB, sig.DetectedLevel)
			}
			if !sig.PAdESCompliant || !sig.DigestMatch || !sig.SignatureValid || !sig.ChainTrusted || !sig.CoversWholePDF {
				t.Errorf("unexpected sig flags: %+v", sig)
			}
		})
	}
}

func TestSignAndValidate_PAdES_T(t *testing.T) {
	pki := newTestPKI(t)
	signer, cert := pki.issueSigner(t, "Bob B-T", 201, "rsa2048", false, false, false)

	signed, err := pades.Sign(context.Background(), makeClassicPDF(1), pades.SignOptions{
		Level:       pades.LevelT,
		Signer:      signer,
		Certificate: cert,
		Chain:       []*x509.Certificate{pki.interCert},
		TSA:         &pades.TSAConfig{URL: pki.tsaServer.URL, HTTPClient: pki.tsaServer.Client()},
		HTTPClient:  pki.tsaServer.Client(),
	})
	if err != nil {
		t.Fatalf("Sign B-T failed: %v", err)
	}

	rep, err := pades.Validate(context.Background(), signed, pades.ValidateOptions{
		TrustRoots: pki.rootPool,
	})
	if err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if !rep.Valid {
		t.Fatalf("expected valid B-T report, got %+v", rep)
	}
	sig := rep.Signatures[0]
	if sig.DetectedLevel != pades.LevelT {
		t.Errorf("expected %s, got %s", pades.LevelT, sig.DetectedLevel)
	}
	if sig.Timestamp == nil || !sig.Timestamp.Present || !sig.Timestamp.Valid {
		t.Errorf("expected valid timestamp, got %+v", sig.Timestamp)
	}
}

func TestSignAndValidate_PAdES_LT_OCSP_Offline(t *testing.T) {
	pki := newTestPKI(t)
	signer, cert := pki.issueSigner(t, "Carol LT-OCSP", 301, "ecdsa256", true, false, false)

	signed, err := pades.Sign(context.Background(), makeClassicPDF(1), pades.SignOptions{
		Level:       pades.LevelLT,
		Signer:      signer,
		Certificate: cert,
		// Omit interCert intentionally to also test AIA chain resolution!
		TSA:        &pades.TSAConfig{URL: pki.tsaServer.URL, HTTPClient: pki.tsaServer.Client()},
		HTTPClient: pki.tsaServer.Client(),
	})
	if err != nil {
		t.Fatalf("Sign B-LT failed: %v", err)
	}

	// Validate completely OFFLINE (AllowLiveRevocation: false)
	rep, err := pades.Validate(context.Background(), signed, pades.ValidateOptions{
		TrustRoots:          pki.rootPool,
		CheckRevocation:     true,
		AllowLiveRevocation: false,
	})
	if err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if !rep.Valid || !rep.HasDSS || rep.DSSOCSPCount == 0 {
		t.Fatalf("expected valid B-LT with DSS OCSP, got %+v", rep)
	}
	sig := rep.Signatures[0]
	if sig.DetectedLevel != pades.LevelLT {
		t.Errorf("expected %s, got %s", pades.LevelLT, sig.DetectedLevel)
	}
	if sig.Revocation == nil || sig.Revocation.Status != revocation.StatusGood || sig.Revocation.Source != "dss-ocsp" {
		t.Errorf("expected dss-ocsp good revocation, got %+v", sig.Revocation)
	}
}

func TestSignAndValidate_PAdES_LT_CRL_Offline(t *testing.T) {
	pki := newTestPKI(t)
	signer, cert := pki.issueSigner(t, "Dave LT-CRL", 302, "rsa2048", false, true, false)

	signed, err := pades.Sign(context.Background(), makeClassicPDF(1), pades.SignOptions{
		Level:       pades.LevelLT,
		Signer:      signer,
		Certificate: cert,
		Chain:       []*x509.Certificate{pki.interCert},
		TSA:         &pades.TSAConfig{URL: pki.tsaServer.URL, HTTPClient: pki.tsaServer.Client()},
		HTTPClient:  pki.tsaServer.Client(),
	})
	if err != nil {
		t.Fatalf("Sign B-LT CRL failed: %v", err)
	}

	rep, err := pades.Validate(context.Background(), signed, pades.ValidateOptions{
		TrustRoots:      pki.rootPool,
		CheckRevocation: true,
	})
	if err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if !rep.Valid || rep.DSSCRLCount == 0 {
		t.Fatalf("expected valid B-LT with DSS CRL, got %+v", rep)
	}
	if rep.Signatures[0].Revocation.Source != "dss-crl" || rep.Signatures[0].Revocation.Status != revocation.StatusGood {
		t.Errorf("expected dss-crl good, got %+v", rep.Signatures[0].Revocation)
	}
}

func TestExtend_T_To_LT(t *testing.T) {
	pki := newTestPKI(t)
	signer, cert := pki.issueSigner(t, "Eve Extend", 401, "rsa2048", true, false, false)

	signedT, err := pades.Sign(context.Background(), makeClassicPDF(1), pades.SignOptions{
		Level:       pades.LevelT,
		Signer:      signer,
		Certificate: cert,
		Chain:       []*x509.Certificate{pki.interCert},
		TSA:         &pades.TSAConfig{URL: pki.tsaServer.URL, HTTPClient: pki.tsaServer.Client()},
		HTTPClient:  pki.tsaServer.Client(),
	})
	if err != nil {
		t.Fatalf("Sign B-T: %v", err)
	}

	extended, err := pades.Extend(context.Background(), signedT, pades.ExtendOptions{
		Level:      pades.LevelLT,
		HTTPClient: pki.tsaServer.Client(),
	})
	if err != nil {
		t.Fatalf("Extend to B-LT: %v", err)
	}

	// Original bytes of signedT must be an exact prefix of extended!
	if !bytes.HasPrefix(extended, signedT) {
		t.Fatalf("Extend mutated original signed PDF bytes")
	}

	rep, err := pades.Validate(context.Background(), extended, pades.ValidateOptions{
		TrustRoots:      pki.rootPool,
		CheckRevocation: true,
	})
	if err != nil {
		t.Fatalf("Validate extended: %v", err)
	}
	if !rep.Valid || rep.Signatures[0].DetectedLevel != pades.LevelLT {
		t.Fatalf("expected valid PAdES-B-LT after extend, got %+v", rep)
	}
}

func TestMultipleSignatures(t *testing.T) {
	pki := newTestPKI(t)
	s1, c1 := pki.issueSigner(t, "Signer One", 501, "rsa2048", true, false, false)
	s2, c2 := pki.issueSigner(t, "Signer Two", 502, "ecdsa256", true, false, false)

	pdf1, err := pades.Sign(context.Background(), makeClassicPDF(2), pades.SignOptions{
		Level:       pades.LevelT,
		Signer:      s1,
		Certificate: c1,
		Chain:       []*x509.Certificate{pki.interCert},
		Reason:      "First approval",
		TSA:         &pades.TSAConfig{URL: pki.tsaServer.URL, HTTPClient: pki.tsaServer.Client()},
		HTTPClient:  pki.tsaServer.Client(),
	})
	if err != nil {
		t.Fatalf("Sign 1: %v", err)
	}

	pdf2, err := pades.Sign(context.Background(), pdf1, pades.SignOptions{
		Level:       pades.LevelLT,
		Signer:      s2,
		Certificate: c2,
		Chain:       []*x509.Certificate{pki.interCert},
		Reason:      "Final approval",
		TSA:         &pades.TSAConfig{URL: pki.tsaServer.URL, HTTPClient: pki.tsaServer.Client()},
		HTTPClient:  pki.tsaServer.Client(),
	})
	if err != nil {
		t.Fatalf("Sign 2: %v", err)
	}

	rep, err := pades.Validate(context.Background(), pdf2, pades.ValidateOptions{
		TrustRoots:      pki.rootPool,
		CheckRevocation: true,
	})
	if err != nil {
		t.Fatalf("Validate multi-sig: %v", err)
	}
	if !rep.Valid || rep.SignatureCount != 2 {
		t.Fatalf("expected 2 valid signatures, got %+v", rep)
	}
	for i, sv := range rep.Signatures {
		if !sv.Valid || !sv.DigestMatch || !sv.SignatureValid {
			t.Errorf("signature %d invalid: %+v", i, sv)
		}
	}
}

func TestVisibleSignatures_TextPNGJPEG_AndPage2(t *testing.T) {
	pki := newTestPKI(t)
	signer, cert := pki.issueSigner(t, "Visible Signer", 601, "rsa2048", false, false, false)

	cases := []struct {
		name string
		vis  *pades.VisibleOptions
		want string
	}{
		{
			name: "TextOnlyPage1",
			vis:  &pades.VisibleOptions{Page: 1, X: 40, Y: 40, Width: 220, Height: 80},
			want: "/Subtype /Form",
		},
		{
			name: "PNGWithAlphaPage2",
			vis:  &pades.VisibleOptions{Page: 2, X: 50, Y: 50, Width: 240, Height: 90, ImageBytes: makeTestPNG()},
			want: "/SMask",
		},
		{
			name: "JPEGPage1",
			vis:  &pades.VisibleOptions{Page: 1, X: 50, Y: 150, Width: 240, Height: 90, CustomText: "Approved\nDept A", ImageBytes: makeTestJPEG()},
			want: "/DCTDecode",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signed, err := pades.Sign(context.Background(), makeClassicPDF(2), pades.SignOptions{
				Level:       pades.LevelB,
				Signer:      signer,
				Certificate: cert,
				Chain:       []*x509.Certificate{pki.interCert},
				Reason:      "Visible stamp test",
				Location:    "EU",
				Visible:     tc.vis,
			})
			if err != nil {
				t.Fatalf("Sign visible %s: %v", tc.name, err)
			}
			if !bytes.Contains(signed, []byte(tc.want)) {
				t.Errorf("expected signed PDF to contain %q", tc.want)
			}
			rep, err := pades.Validate(context.Background(), signed, pades.ValidateOptions{
				TrustRoots: pki.rootPool,
			})
			if err != nil || !rep.Valid {
				t.Fatalf("Validate visible %s failed: err=%v rep=%+v", tc.name, err, rep)
			}
		})
	}
}

func TestTwoStepExternalSigning(t *testing.T) {
	pki := newTestPKI(t)
	signer, cert := pki.issueSigner(t, "KMS Signer", 701, "ecdsa256", true, false, false)

	prep, err := pades.PrepareSign(makeClassicPDF(1), pades.PrepareOptions{
		Certificate:   cert,
		Chain:         []*x509.Certificate{pki.interCert},
		HashAlgorithm: crypto.SHA256,
		Reason:        "HSM Signed",
	})
	if err != nil {
		t.Fatalf("PrepareSign: %v", err)
	}

	// Simulate external KMS/HSM signing only prep.DigestToSign
	extSig, err := signer.Sign(rand.Reader, prep.DigestToSign, prep.HashAlgorithm)
	if err != nil {
		t.Fatalf("external sign: %v", err)
	}

	signed, err := pades.CompleteSign(context.Background(), prep, extSig, pades.CompleteOptions{
		Level: pades.LevelLT,
		TSA:        &pades.TSAConfig{URL: pki.tsaServer.URL, HTTPClient: pki.tsaServer.Client()},
		HTTPClient: pki.tsaServer.Client(),
	})
	if err != nil {
		t.Fatalf("CompleteSign: %v", err)
	}

	rep, err := pades.Validate(context.Background(), signed, pades.ValidateOptions{
		TrustRoots:      pki.rootPool,
		CheckRevocation: true,
	})
	if err != nil || !rep.Valid || rep.Signatures[0].DetectedLevel != pades.LevelLT {
		t.Fatalf("Validate 2-step failed: err=%v rep=%+v", err, rep)
	}
}

func TestModernXRefStreamPDF(t *testing.T) {
	pki := newTestPKI(t)
	signer, cert := pki.issueSigner(t, "XRefStream Signer", 801, "rsa2048", true, false, false)

	modernPDF := makeXRefStreamPDF()
	signed, err := pades.Sign(context.Background(), modernPDF, pades.SignOptions{
		Level:       pades.LevelLT,
		Signer:      signer,
		Certificate: cert,
		Chain:       []*x509.Certificate{pki.interCert},
		Visible:     &pades.VisibleOptions{Page: 1, X: 36, Y: 36, Width: 200, Height: 70},
		TSA:         &pades.TSAConfig{URL: pki.tsaServer.URL, HTTPClient: pki.tsaServer.Client()},
		HTTPClient:  pki.tsaServer.Client(),
	})
	if err != nil {
		t.Fatalf("Sign XRefStream PDF: %v", err)
	}

	rep, err := pades.Validate(context.Background(), signed, pades.ValidateOptions{
		TrustRoots:      pki.rootPool,
		CheckRevocation: true,
	})
	if err != nil || !rep.Valid || rep.Signatures[0].DetectedLevel != pades.LevelLT {
		t.Fatalf("Validate XRefStream PDF failed: err=%v rep=%+v", err, rep)
	}
}

func TestPKCS12AndPEMLoading(t *testing.T) {
	pki := newTestPKI(t)
	signer, cert := pki.issueSigner(t, "PKCS12 User", 901, "rsa2048", false, false, false)

	p12Bytes, err := pkcs12.Modern.Encode(signer, cert, []*x509.Certificate{pki.interCert}, "secret123")
	if err != nil {
		t.Fatalf("encode p12: %v", err)
	}
	creds, err := pades.LoadPKCS12(p12Bytes, "secret123")
	if err != nil {
		t.Fatalf("LoadPKCS12: %v", err)
	}
	if creds.Certificate.Subject.CommonName != "PKCS12 User" || len(creds.Chain) != 1 {
		t.Fatalf("unexpected PKCS12 creds: %+v", creds)
	}

	// PEM test
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.interCert.Raw})...)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(signer)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pemCreds, err := pades.LoadPEM(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("LoadPEM: %v", err)
	}
	if pemCreds.Certificate.Subject.CommonName != "PKCS12 User" || len(pemCreds.Chain) != 1 {
		t.Fatalf("unexpected PEM creds: %+v", pemCreds)
	}
}

// --- Negative & Security Tests ---

func TestValidate_TamperedDocument(t *testing.T) {
	pki := newTestPKI(t)
	signer, cert := pki.issueSigner(t, "Tamper Test", 1001, "rsa2048", false, false, false)

	signed, err := pades.Sign(context.Background(), makeClassicPDF(1), pades.SignOptions{
		Level:       pades.LevelB,
		Signer:      signer,
		Certificate: cert,
		Chain:       []*x509.Certificate{pki.interCert},
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Mutate a byte in the original PDF header/content inside ByteRange
	tampered := append([]byte(nil), signed...)
	idx := bytes.Index(tampered, []byte("/MediaBox [0 0 612 792]"))
	if idx < 0 {
		t.Fatal("could not locate MediaBox to tamper")
	}
	tampered[idx+15] = '7' // change 612 -> 712

	rep, err := pades.Validate(context.Background(), tampered, pades.ValidateOptions{
		TrustRoots: pki.rootPool,
	})
	if err != nil {
		t.Fatalf("Validate tampered: %v", err)
	}
	if rep.Valid || rep.Signatures[0].DigestMatch {
		t.Fatalf("expected tampered document to fail DigestMatch, got %+v", rep)
	}
}

func TestValidate_RevokedCertificates_OCSP_And_CRL(t *testing.T) {
	pki := newTestPKI(t)

	t.Run("RevokedOCSP", func(t *testing.T) {
		signer, cert := pki.issueSigner(t, "Revoked OCSP", 1101, "rsa2048", true, false, false)
		pki.revoke(cert.SerialNumber)

		signed, err := pades.Sign(context.Background(), makeClassicPDF(1), pades.SignOptions{
			Level:       pades.LevelLT,
			Signer:      signer,
			Certificate: cert,
			Chain:       []*x509.Certificate{pki.interCert},
			TSA:         &pades.TSAConfig{URL: pki.tsaServer.URL, HTTPClient: pki.tsaServer.Client()},
		HTTPClient:  pki.tsaServer.Client(),
		})
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		rep, err := pades.Validate(context.Background(), signed, pades.ValidateOptions{
			TrustRoots:      pki.rootPool,
			CheckRevocation: true,
		})
		if err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if rep.Valid || rep.Signatures[0].Revocation.Status != revocation.StatusRevoked {
			t.Fatalf("expected revoked OCSP failure, got %+v", rep)
		}
	})

	t.Run("RevokedCRL", func(t *testing.T) {
		signer, cert := pki.issueSigner(t, "Revoked CRL", 1102, "rsa2048", false, true, false)
		pki.revoke(cert.SerialNumber)

		signed, err := pades.Sign(context.Background(), makeClassicPDF(1), pades.SignOptions{
			Level:       pades.LevelLT,
			Signer:      signer,
			Certificate: cert,
			Chain:       []*x509.Certificate{pki.interCert},
			TSA:         &pades.TSAConfig{URL: pki.tsaServer.URL, HTTPClient: pki.tsaServer.Client()},
		HTTPClient:  pki.tsaServer.Client(),
		})
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		rep, err := pades.Validate(context.Background(), signed, pades.ValidateOptions{
			TrustRoots:      pki.rootPool,
			CheckRevocation: true,
		})
		if err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if rep.Valid || rep.Signatures[0].Revocation.Status != revocation.StatusRevoked {
			t.Fatalf("expected revoked CRL failure, got %+v", rep)
		}
	})
}

func TestValidate_UntrustedAndExpired(t *testing.T) {
	pki := newTestPKI(t)
	otherPKI := newTestPKI(t)

	// Untrusted root
	signer, cert := pki.issueSigner(t, "Untrusted", 1201, "rsa2048", false, false, false)
	signed, err := pades.Sign(context.Background(), makeClassicPDF(1), pades.SignOptions{
		Level:       pades.LevelB,
		Signer:      signer,
		Certificate: cert,
		Chain:       []*x509.Certificate{pki.interCert},
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	rep, _ := pades.Validate(context.Background(), signed, pades.ValidateOptions{TrustRoots: otherPKI.rootPool})
	if rep.Valid || rep.Signatures[0].ChainTrusted {
		t.Fatalf("expected untrusted chain failure, got %+v", rep)
	}

	// Expired cert
	expSigner, expCert := pki.issueSigner(t, "Expired", 1202, "rsa2048", false, false, true)
	expSigned, err := pades.Sign(context.Background(), makeClassicPDF(1), pades.SignOptions{
		Level:       pades.LevelB,
		Signer:      expSigner,
		Certificate: expCert,
		Chain:       []*x509.Certificate{pki.interCert},
	})
	if err != nil {
		t.Fatalf("Sign expired: %v", err)
	}
	expRep, _ := pades.Validate(context.Background(), expSigned, pades.ValidateOptions{TrustRoots: pki.rootPool})
	if expRep.Valid || expRep.Signatures[0].ChainTrusted {
		t.Fatalf("expected expired cert failure, got %+v", expRep)
	}

	// Missing TSA error for B-T / B-LT
	if _, err := pades.Sign(context.Background(), makeClassicPDF(1), pades.SignOptions{
		Level:       pades.LevelT,
		Signer:      signer,
		Certificate: cert,
	}); err == nil {
		t.Fatal("expected error when signing B-T without TSA")
	}
}

func TestConcurrentSignAndValidate_RaceFree(t *testing.T) {
	pki := newTestPKI(t)
	signer, cert := pki.issueSigner(t, "Concurrent User", 1301, "ecdsa256", true, false, false)
	basePDF := makeClassicPDF(1)

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			signed, err := pades.Sign(context.Background(), basePDF, pades.SignOptions{
				Level:       pades.LevelLT,
				Signer:      signer,
				Certificate: cert,
				Chain:       []*x509.Certificate{pki.interCert},
				Reason:      fmt.Sprintf("Worker %d", id),
				TSA:         &pades.TSAConfig{URL: pki.tsaServer.URL, HTTPClient: pki.tsaServer.Client()},
		HTTPClient:  pki.tsaServer.Client(),
			})
			if err != nil {
				errs <- err
				return
			}
			rep, err := pades.Validate(context.Background(), signed, pades.ValidateOptions{
				TrustRoots:      pki.rootPool,
				CheckRevocation: true,
			})
			if err != nil {
				errs <- err
				return
			}
			if !rep.Valid || rep.Signatures[0].DetectedLevel != pades.LevelLT {
				errs <- fmt.Errorf("worker %d invalid report: %+v", id, rep)
			}
		}(i)
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent error: %v", err)
	}
}

// TestEverystateTraceConformance records a real execution trace of PAdES operations
// (Init -> SignB -> SignT -> ExtendLT -> TamperByteRange) and verifies conformance
// against specs/PAdESLifecycle.tla using everystate conform!
func TestEverystateTraceConformance(t *testing.T) {
	everystateBin := filepath.Join("..", "..", ".tools", "bin", "everystate")
	if _, err := os.Stat(everystateBin); err != nil {
		t.Skip("everystate binary not installed in .tools/bin/everystate")
	}

	pki := newTestPKI(t)
	s1, c1 := pki.issueSigner(t, "Trace S1", 1401, "rsa2048", true, false, false)
	s2, c2 := pki.issueSigner(t, "Trace S2", 1402, "ecdsa256", true, false, false)

	type sigRec struct {
		Level      string `json:"level"`
		CoveredRev int    `json:"coveredRev"`
		HasTS      bool   `json:"hasTS"`
		Revoked    bool   `json:"revoked"`
	}
	type traceState struct {
		RevCount   int      `json:"revCount"`
		Sigs       []sigRec `json:"sigs"`
		DSSPresent bool     `json:"dssPresent"`
		Tampered   bool     `json:"tampered"`
		OrigIntact bool     `json:"origIntact"`
	}

	type traceObs struct {
		Action string     `json:"action,omitempty"`
		State  traceState `json:"state"`
	}

	var trace []traceObs
	origPDF := makeClassicPDF(1)

	// State 0: Init
	trace = append(trace, traceObs{
		State: traceState{RevCount: 1, Sigs: []sigRec{}, DSSPresent: false, Tampered: false, OrigIntact: true},
	})

	// Step 1: SignB
	pdf1, err := pades.Sign(context.Background(), origPDF, pades.SignOptions{
		Level: pades.LevelB, Signer: s1, Certificate: c1, Chain: []*x509.Certificate{pki.interCert},
	})
	if err != nil {
		t.Fatalf("SignB: %v", err)
	}
	trace = append(trace, traceObs{
		Action: "SignB",
		State: traceState{
			RevCount:   2,
			Sigs:       []sigRec{{Level: "B-B", CoveredRev: 2, HasTS: false, Revoked: false}},
			DSSPresent: false,
			Tampered:   false,
			OrigIntact: bytes.HasPrefix(pdf1, origPDF),
		},
	})

	// Step 2: SignT
	pdf2, err := pades.Sign(context.Background(), pdf1, pades.SignOptions{
		Level: pades.LevelT, Signer: s2, Certificate: c2, Chain: []*x509.Certificate{pki.interCert},
		TSA:        &pades.TSAConfig{URL: pki.tsaServer.URL, HTTPClient: pki.tsaServer.Client()},
		HTTPClient: pki.tsaServer.Client(),
	})
	if err != nil {
		t.Fatalf("SignT: %v", err)
	}
	trace = append(trace, traceObs{
		Action: "SignT",
		State: traceState{
			RevCount: 3,
			Sigs: []sigRec{
				{Level: "B-B", CoveredRev: 2, HasTS: false, Revoked: false},
				{Level: "B-T", CoveredRev: 3, HasTS: true, Revoked: false},
			},
			DSSPresent: false,
			Tampered:   false,
			OrigIntact: bytes.HasPrefix(pdf2, origPDF),
		},
	})

	// Step 3: ExtendLT
	pdf3, err := pades.Extend(context.Background(), pdf2, pades.ExtendOptions{Level: pades.LevelLT, HTTPClient: pki.tsaServer.Client()})
	if err != nil {
		t.Fatalf("ExtendLT: %v", err)
	}
	rep3, err := pades.Validate(context.Background(), pdf3, pades.ValidateOptions{TrustRoots: pki.rootPool, CheckRevocation: true})
	if err != nil || !rep3.Valid || !rep3.HasDSS {
		t.Fatalf("Validate ExtendLT: err=%v rep=%+v", err, rep3)
	}
	trace = append(trace, traceObs{
		Action: "ExtendLT",
		State: traceState{
			RevCount: 4,
			Sigs: []sigRec{
				{Level: "B-B", CoveredRev: 2, HasTS: false, Revoked: false},
				{Level: "B-T", CoveredRev: 3, HasTS: true, Revoked: false},
			},
			DSSPresent: rep3.HasDSS,
			Tampered:   false,
			OrigIntact: bytes.HasPrefix(pdf3, origPDF),
		},
	})

	// Step 4: Tamper
	tampered := append([]byte(nil), pdf3...)
	idx := bytes.Index(tampered, []byte("/MediaBox [0 0 612 792]"))
	tampered[idx+15] = '9'
	rep4, _ := pades.Validate(context.Background(), tampered, pades.ValidateOptions{TrustRoots: pki.rootPool})
	if rep4.Valid {
		t.Fatal("tampered PDF unexpectedly validated")
	}
	trace = append(trace, traceObs{
		Action: "TamperByteRange",
		State: traceState{
			RevCount: 4,
			Sigs: []sigRec{
				{Level: "B-B", CoveredRev: 2, HasTS: false, Revoked: false},
				{Level: "B-T", CoveredRev: 3, HasTS: true, Revoked: false},
			},
			DSSPresent: true,
			Tampered:   true,
			OrigIntact: false,
		},
	})

	traceFile := filepath.Join(t.TempDir(), "pades_trace.jsonl")
	var lines bytes.Buffer
	for _, st := range trace {
		b, _ := json.Marshal(st)
		lines.Write(b)
		lines.WriteByte('\n')
	}
	if err := os.WriteFile(traceFile, lines.Bytes(), 0o644); err != nil {
		t.Fatalf("write trace: %v", err)
	}

	specPath := filepath.Join("..", "..", "specs", "PAdESLifecycle.tla")
	cmd := exec.Command(everystateBin, "conform", "-trace", traceFile, specPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("everystate conform failed: %v\n%s", err, string(out))
	}
}

func TestSignAndValidate_RSAPSS(t *testing.T) {
	pki := newTestPKI(t)
	signer, cert := pki.issueSigner(t, "RSA-PSS Signer", 1501, "rsa2048", true, false, false)

	for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA384} {
		signed, err := pades.Sign(context.Background(), makeClassicPDF(1), pades.SignOptions{
			Level:         pades.LevelLT,
			Signer:        signer,
			Certificate:   cert,
			Chain:         []*x509.Certificate{pki.interCert},
			HashAlgorithm: hash,
			UseRSAPSS:     true,
			TSA:           &pades.TSAConfig{URL: pki.tsaServer.URL, HTTPClient: pki.tsaServer.Client()},
			HTTPClient:    pki.tsaServer.Client(),
		})
		if err != nil {
			t.Fatalf("Sign RSA-PSS (%v): %v", hash, err)
		}
		rep, err := pades.Validate(context.Background(), signed, pades.ValidateOptions{
			TrustRoots:      pki.rootPool,
			CheckRevocation: true,
		})
		if err != nil || !rep.Valid || !rep.Signatures[0].SignatureValid || rep.Signatures[0].DetectedLevel != pades.LevelLT {
			t.Fatalf("Validate RSA-PSS (%v) failed: err=%v rep=%+v", hash, err, rep)
		}
	}
}

func TestValidate_DetectsShadowAttack(t *testing.T) {
	pki := newTestPKI(t)
	signer, cert := pki.issueSigner(t, "Shadow Victim", 1601, "rsa2048", false, false, false)

	signed, err := pades.Sign(context.Background(), makeClassicPDF(1), pades.SignOptions{
		Level:       pades.LevelB,
		Signer:      signer,
		Certificate: cert,
		Chain:       []*x509.Certificate{pki.interCert},
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Find startxref of the signed PDF to build a syntactically valid malicious incremental update
	idx := bytes.LastIndex(signed, []byte("startxref"))
	prevStartXRef := string(bytes.Fields(signed[idx+len("startxref"):])[0])

	// Append a Shadow Attack incremental update that replaces Page 1 (obj 3) with fake /Contents
	var evil bytes.Buffer
	evil.Write(signed)
	evilContentObj := 20
	evilContentOff := evil.Len()
	evil.WriteString("20 0 obj\n<< /Length 22 >>\nstream\nBT (FAKE CONTRACT) Tj ET\nendstream\nendobj\n")
	page3Off := evil.Len()
	evil.WriteString("3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 20 0 R >>\nendobj\n")
	xrefOff := evil.Len()
	fmt.Fprintf(&evil, "xref\n3 1\n%010d 00000 n \n%d 1\n%010d 00000 n \ntrailer\n<< /Size 21 /Root 1 0 R /Prev %s >>\nstartxref\n%d\n%%%%EOF\n",
		page3Off, evilContentObj, evilContentOff, prevStartXRef, xrefOff)

	rep, err := pades.Validate(context.Background(), evil.Bytes(), pades.ValidateOptions{
		TrustRoots: pki.rootPool,
	})
	if err != nil {
		t.Fatalf("Validate shadow attack: %v", err)
	}
	if rep.Valid {
		t.Fatalf("expected Shadow Attack PDF to be INVALID, got %+v", rep)
	}
	if !rep.Signatures[0].DigestMatch {
		t.Errorf("expected DigestMatch=true (original bytes untouched) in shadow attack")
	}
	if !rep.Signatures[0].ShadowAttackDetected {
		t.Errorf("expected ShadowAttackDetected=true, got %+v", rep.Signatures[0])
	}
}

func TestSignToWriter_Validates(t *testing.T) {
	pki := newTestPKI(t)
	signer, cert := pki.issueSigner(t, "Stream Signer", 1701, "ecdsa256", false, false, false)

	var out bytes.Buffer
	err := pades.SignToWriter(context.Background(), makeClassicPDF(2), &out, pades.SignOptions{
		Level:       pades.LevelT,
		Signer:      signer,
		Certificate: cert,
		Chain:       []*x509.Certificate{pki.interCert},
		Visible:     &pades.VisibleOptions{Page: 2, X: 40, Y: 40, Width: 200, Height: 70},
		TSA:         &pades.TSAConfig{URL: pki.tsaServer.URL, HTTPClient: pki.tsaServer.Client()},
		HTTPClient:  pki.tsaServer.Client(),
	})
	if err != nil {
		t.Fatalf("SignToWriter: %v", err)
	}
	rep, err := pades.Validate(context.Background(), out.Bytes(), pades.ValidateOptions{
		TrustRoots: pki.rootPool,
	})
	if err != nil || !rep.Valid || rep.Signatures[0].DetectedLevel != pades.LevelT {
		t.Fatalf("Validate SignToWriter failed: err=%v rep=%+v", err, rep)
	}
}
