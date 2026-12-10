package cms

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"time"

	"github.com/klipitkas/opensig/internal/tsa"
)

var (
	OIDSignedData              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	OIDData                    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	OIDAttributeContentType    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	OIDAttributeMessageDigest  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	OIDAttributeSigningTime    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	OIDAttributeSigningCertV2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	OIDAttributeSigningCertV1  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	OIDAttributeTimeStampToken = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}

	OIDRSAEncryption           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	OIDMGF1                    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	OIDRSASSAPSS               = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	OIDSHA256WithRSA           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	OIDSHA384WithRSA           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	OIDSHA512WithRSA           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	OIDSHA1WithRSA             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	OIDECDSAWithSHA256         = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	OIDECDSAWithSHA384         = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	OIDECDSAWithSHA512         = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	OIDECDSAWithSHA1           = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}

	constContentTypeAttrDER []byte
)

func init() {
	constContentTypeAttrDER, _ = marshalAttr(OIDAttributeContentType, OIDData)
}

// ContentInfo represents CMS ContentInfo (RFC 5652).
type ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

// SignedData represents CMS SignedData (RFC 5652).
type SignedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContentInfo EncapsulatedContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      []SignerInfo  `asn1:"set"`
}

// EncapsulatedContentInfo represents CMS EncapsulatedContentInfo.
type EncapsulatedContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

// SignerInfo represents CMS SignerInfo (RFC 5652).
type SignerInfo struct {
	Version            int
	SID                IssuerAndSerialNumber
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

// IssuerAndSerialNumber identifies a signer certificate.
type IssuerAndSerialNumber struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

// Attribute represents a CMS attribute.
type Attribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

// SigningCertificateV2 represents RFC 5035 SigningCertificateV2.
type SigningCertificateV2 struct {
	Certs []ESSCertIDv2
}

// ESSCertIDv2 represents RFC 5035 ESSCertIDv2.
type ESSCertIDv2 struct {
	HashAlgorithm pkix.AlgorithmIdentifier `asn1:"optional"`
	CertHash      []byte
	IssuerSerial  IssuerSerial `asn1:"optional"`
}

// IssuerSerial represents RFC 5035 IssuerSerial.
type IssuerSerial struct {
	Issuer       []asn1.RawValue
	SerialNumber *big.Int
}

// BuildParams configures CMS SignedData creation.
type BuildParams struct {
	ContentDigest []byte
	HashAlgorithm crypto.Hash
	Cert          *x509.Certificate
	Chain         []*x509.Certificate
	UseRSAPSS     bool
}

type pssParameters struct {
	Hash       pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
	MGF        pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
	SaltLength int                      `asn1:"explicit,tag:2"`
}

// PreparedCMS holds intermediate signed attributes ready for external signing.
type PreparedCMS struct {
	Params         BuildParams
	SignedAttrsSet []byte // DER-encoded SET (tag 0x31) to be hashed & signed
	SignedAttrsTag []byte // DER-encoded [0] IMPLICIT (tag 0xA0) for SignerInfo
	DigestToSign   []byte // Hash(SignedAttrsSet)
}

// Prepare builds the PAdES-compliant signed attributes (contentType, messageDigest,
// signing-certificate-v2) and computes the digest that must be signed by the private key.
func Prepare(params BuildParams) (*PreparedCMS, error) {
	if params.Cert == nil {
		return nil, errors.New("cms: signer certificate is required")
	}
	if len(params.ContentDigest) == 0 {
		return nil, errors.New("cms: content digest is required")
	}
	if params.HashAlgorithm == 0 {
		params.HashAlgorithm = crypto.SHA256
	}

	// 1. contentType attribute (pre-marshaled constant)
	ctAttr := constContentTypeAttrDER

	// 2. messageDigest attribute
	mdAttr, err := marshalAttr(OIDAttributeMessageDigest, params.ContentDigest)
	if err != nil {
		return nil, fmt.Errorf("cms: marshal messageDigest: %w", err)
	}

	// 3. signing-certificate-v2 (ESSv2, mandatory for PAdES-B-B)
	essAttr, err := marshalSigningCertV2(params.Cert, params.HashAlgorithm)
	if err != nil {
		return nil, fmt.Errorf("cms: marshal signingCertificateV2: %w", err)
	}

	// DER SET OF requires sorting elements by ascending encoded byte order.
	attrs := [][]byte{ctAttr, mdAttr, essAttr}
	sort.Slice(attrs, func(i, j int) bool {
		return bytes.Compare(attrs[i], attrs[j]) < 0
	})

	var inner bytes.Buffer
	for _, a := range attrs {
		inner.Write(a)
	}

	signedAttrsSet := wrapASN1(0x31, inner.Bytes()) // SET OF
	signedAttrsTag := wrapASN1(0xA0, inner.Bytes()) // [0] IMPLICIT

	h := params.HashAlgorithm.New()
	h.Write(signedAttrsSet)
	digestToSign := h.Sum(nil)

	return &PreparedCMS{
		Params:         params,
		SignedAttrsSet: signedAttrsSet,
		SignedAttrsTag: signedAttrsTag,
		DigestToSign:   digestToSign,
	}, nil
}

// Sign creates a complete DER-encoded CMS ContentInfo (SignedData) using the given crypto.Signer.
// If timestampToken is non-nil, it is attached as an unsigned signatureTimeStampToken attribute (PAdES-B-T).
func Sign(params BuildParams, signer crypto.Signer, timestampFunc func(sigBytes []byte) ([]byte, error)) ([]byte, error) {
	prep, err := Prepare(params)
	if err != nil {
		return nil, err
	}
	sigBytes, err := signer.Sign(rand.Reader, prep.DigestToSign, params.HashAlgorithm)
	if err != nil {
		return nil, fmt.Errorf("cms: sign digest: %w", err)
	}
	var tsToken []byte
	if timestampFunc != nil {
		tsToken, err = timestampFunc(sigBytes)
		if err != nil {
			return nil, fmt.Errorf("cms: timestamp: %w", err)
		}
	}
	return Complete(prep, sigBytes, tsToken)
}

// Complete assembles the final DER-encoded CMS ContentInfo from a PreparedCMS,
// raw signature bytes (e.g. from KMS/HSM or local signer), and an optional RFC 3161 TimeStampToken.
func Complete(prep *PreparedCMS, signatureBytes []byte, timestampToken []byte) ([]byte, error) {
	if prep == nil {
		return nil, errors.New("cms: prepared state is nil")
	}
	if len(signatureBytes) == 0 {
		return nil, errors.New("cms: signature bytes are empty")
	}
	hashAlg := prep.Params.HashAlgorithm
	if hashAlg == 0 {
		hashAlg = crypto.SHA256
	}
	hashOID, err := tsa.HashOID(hashAlg)
	if err != nil {
		return nil, err
	}
	sigAlg, err := signatureAlgorithmIdentifier(prep.Params.Cert.PublicKey, hashAlg, prep.Params.UseRSAPSS)
	if err != nil {
		return nil, err
	}

	digestAlg := pkix.AlgorithmIdentifier{
		Algorithm:  hashOID,
		Parameters: asn1.NullRawValue,
	}

	// Build certificate set: signer cert + chain (deduplicated without string map allocations)
	totalCertBytes := len(prep.Params.Cert.Raw)
	for _, c := range prep.Params.Chain {
		if c != nil {
			totalCertBytes += len(c.Raw)
		}
	}
	var certBuf bytes.Buffer
	certBuf.Grow(totalCertBytes)
	added := make([][]byte, 0, 1+len(prep.Params.Chain))
	addCert := func(c *x509.Certificate) {
		if c == nil {
			return
		}
		for _, prev := range added {
			if bytes.Equal(prev, c.Raw) {
				return
			}
		}
		added = append(added, c.Raw)
		certBuf.Write(c.Raw)
	}
	addCert(prep.Params.Cert)
	for _, c := range prep.Params.Chain {
		addCert(c)
	}

	si := SignerInfo{
		Version: 1,
		SID: IssuerAndSerialNumber{
			Issuer:       asn1.RawValue{FullBytes: prep.Params.Cert.RawIssuer},
			SerialNumber: prep.Params.Cert.SerialNumber,
		},
		DigestAlgorithm:    digestAlg,
		SignedAttrs:        asn1.RawValue{FullBytes: prep.SignedAttrsTag},
		SignatureAlgorithm: sigAlg,
		Signature:          signatureBytes,
	}

	if len(timestampToken) > 0 {
		tsAttr, err := marshalRawAttr(OIDAttributeTimeStampToken, timestampToken)
		if err != nil {
			return nil, fmt.Errorf("cms: marshal timestamp attribute: %w", err)
		}
		si.UnsignedAttrs = asn1.RawValue{FullBytes: wrapASN1(0xA1, tsAttr)}
	}

	sd := SignedData{
		Version:          1,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{digestAlg},
		EncapContentInfo: EncapsulatedContentInfo{
			ContentType: OIDData,
		},
		Certificates: asn1.RawValue{FullBytes: wrapASN1(0xA0, certBuf.Bytes())},
		SignerInfos:  []SignerInfo{si},
	}

	sdDER, err := asn1.Marshal(sd)
	if err != nil {
		return nil, fmt.Errorf("cms: marshal SignedData: %w", err)
	}

	ci := ContentInfo{
		ContentType: OIDSignedData,
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      sdDER,
		},
	}
	return asn1.Marshal(ci)
}

// VerifyResult contains the detailed outcome of verifying a CMS signature.
type VerifyResult struct {
	Valid                bool
	DigestMatch          bool
	SignatureValid       bool
	HasSigningCertV2     bool
	SigningCertV2Valid   bool
	DigestAlgorithm      crypto.Hash
	SignerCert           *x509.Certificate
	Certificates         []*x509.Certificate
	SignatureBytes       []byte
	SigningTimeAttr      *time.Time
	Timestamp            *TimestampVerifyResult
	Errors               []string
}

// TimestampVerifyResult contains the verification result of an embedded RFC 3161 timestamp.
type TimestampVerifyResult struct {
	Present        bool
	Valid          bool
	ImprintMatch   bool
	SignatureValid bool
	Time           time.Time
	PolicyOID      string
	TSACert        *x509.Certificate
	Certificates   []*x509.Certificate
	Error          string
}

// Verify parses and cryptographically verifies a detached CMS SignedData signature
// against the given signed content bytes.
func Verify(cmsDER []byte, signedContent []byte) (*VerifyResult, error) {
	return VerifySlices(cmsDER, [][]byte{signedContent})
}

// VerifySlices parses and cryptographically verifies a detached CMS SignedData signature
// against the concatenation of signedSlices without copying them into a single buffer.
func VerifySlices(cmsDER []byte, signedSlices [][]byte) (*VerifyResult, error) {
	res := &VerifyResult{}

	// Trim trailing zero padding (PDF /Contents is zero-padded)
	sd, err := parseSignedData(cmsDER)
	if err != nil {
		return nil, err
	}

	certs, err := parseCertificates(sd.Certificates)
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("parse certificates: %v", err))
	}
	res.Certificates = certs

	if len(sd.SignerInfos) == 0 {
		return nil, errors.New("cms: no SignerInfo present")
	}
	si := sd.SignerInfos[0]
	res.SignatureBytes = si.Signature

	hashAlg, err := tsa.HashFromOID(si.DigestAlgorithm.Algorithm)
	if err != nil {
		return nil, fmt.Errorf("cms: signer digest algorithm: %w", err)
	}
	res.DigestAlgorithm = hashAlg

	// Match signer certificate by IssuerAndSerialNumber
	signerCert := findCertByIssuerSerial(certs, si.SID.Issuer.FullBytes, si.SID.SerialNumber)
	if signerCert == nil {
		res.Errors = append(res.Errors, "signer certificate not found in CMS Certificates")
		return res, nil
	}
	res.SignerCert = signerCert

	// Parse signed attributes
	if len(si.SignedAttrs.FullBytes) == 0 {
		res.Errors = append(res.Errors, "signed attributes missing (required for PAdES)")
		return res, nil
	}

	signedAttrs, err := parseAttributes(si.SignedAttrs.Bytes)
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("parse signed attributes: %v", err))
		return res, nil
	}

	// 1. Verify messageDigest
	var expectedDigest []byte
	for _, a := range signedAttrs {
		if a.Type.Equal(OIDAttributeMessageDigest) {
			var md []byte
			if _, err := asn1.Unmarshal(a.Values.Bytes, &md); err == nil {
				expectedDigest = md
			}
		} else if a.Type.Equal(OIDAttributeSigningTime) {
			var t time.Time
			if _, err := asn1.Unmarshal(a.Values.Bytes, &t); err == nil {
				res.SigningTimeAttr = &t
			}
		} else if a.Type.Equal(OIDAttributeSigningCertV2) {
			res.HasSigningCertV2 = true
			if err := verifySigningCertV2(a.Values.Bytes, signerCert); err != nil {
				res.Errors = append(res.Errors, fmt.Sprintf("signing-certificate-v2: %v", err))
			} else {
				res.SigningCertV2Valid = true
			}
		}
	}

	h := hashAlg.New()
	for _, s := range signedSlices {
		h.Write(s)
	}
	actualDigest := h.Sum(nil)

	if len(expectedDigest) == 0 {
		res.Errors = append(res.Errors, "messageDigest attribute missing")
	} else if bytes.Equal(expectedDigest, actualDigest) {
		res.DigestMatch = true
	} else {
		res.Errors = append(res.Errors, "messageDigest mismatch (document may have been modified)")
	}

	// 2. Verify cryptographic signature over SignedAttrs (re-tagged as SET 0x31)
	signedAttrsForVerify := wrapASN1(0x31, si.SignedAttrs.Bytes)
	x509SigAlg, err := mapX509SignatureAlgorithm(signerCert.PublicKey, si.SignatureAlgorithm.Algorithm, hashAlg)
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("signature algorithm: %v", err))
	} else if err := signerCert.CheckSignature(x509SigAlg, signedAttrsForVerify, si.Signature); err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("cryptographic signature invalid: %v", err))
	} else {
		res.SignatureValid = true
	}

	// 3. Check unsigned attributes for RFC 3161 signatureTimeStampToken (PAdES-B-T)
	if len(si.UnsignedAttrs.Bytes) > 0 {
		unsignedAttrs, err := parseAttributes(si.UnsignedAttrs.Bytes)
		if err == nil {
			for _, a := range unsignedAttrs {
				if a.Type.Equal(OIDAttributeTimeStampToken) {
					tsRes := verifyTimeStampToken(a.Values.Bytes, si.Signature)
					res.Timestamp = tsRes
					break
				}
			}
		}
	}

	res.Valid = res.DigestMatch && res.SignatureValid && len(res.Errors) == 0
	return res, nil
}

// verifyTimeStampToken verifies an RFC 3161 TimeStampToken against the raw signature bytes.
func verifyTimeStampToken(tokenDER []byte, targetData []byte) *TimestampVerifyResult {
	res := &TimestampVerifyResult{Present: true}

	sd, err := parseSignedData(tokenDER)
	if err != nil {
		res.Error = fmt.Sprintf("parse timestamp SignedData: %v", err)
		return res
	}

	certs, _ := parseCertificates(sd.Certificates)
	res.Certificates = certs

	if !sd.EncapContentInfo.ContentType.Equal(tsa.OIDTSTInfo) {
		res.Error = fmt.Sprintf("unexpected timestamp content type: %s", sd.EncapContentInfo.ContentType)
		return res
	}

	var tstInfoBytes []byte
	if _, err := asn1.Unmarshal(sd.EncapContentInfo.Content.Bytes, &tstInfoBytes); err != nil {
		res.Error = fmt.Sprintf("unmarshal TSTInfo octet string: %v", err)
		return res
	}

	tstInfo, err := tsa.ParseTSTInfo(tstInfoBytes)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Time = tstInfo.GenTime
	res.PolicyOID = tstInfo.Policy.String()

	// Verify messageImprint matches targetData
	imprintHash, err := tsa.HashFromOID(tstInfo.MessageImprint.HashAlgorithm.Algorithm)
	if err != nil {
		res.Error = fmt.Sprintf("timestamp hash algorithm: %v", err)
		return res
	}
	h := imprintHash.New()
	h.Write(targetData)
	if bytes.Equal(h.Sum(nil), tstInfo.MessageImprint.HashedMessage) {
		res.ImprintMatch = true
	} else {
		res.Error = "timestamp messageImprint does not match signature"
		return res
	}

	// Verify TSA's CMS signature over tstInfoBytes
	if len(sd.SignerInfos) == 0 {
		res.Error = "timestamp has no SignerInfo"
		return res
	}
	si := sd.SignerInfos[0]
	tsaCert := findCertByIssuerSerial(certs, si.SID.Issuer.FullBytes, si.SID.SerialNumber)
	if tsaCert == nil {
		res.Error = "TSA certificate not found in timestamp token"
		return res
	}
	res.TSACert = tsaCert

	siHash, err := tsa.HashFromOID(si.DigestAlgorithm.Algorithm)
	if err != nil {
		res.Error = fmt.Sprintf("TSA digest algorithm: %v", err)
		return res
	}

	var dataToVerify []byte
	if len(si.SignedAttrs.Bytes) > 0 {
		// Check messageDigest inside TSA's signedAttrs matches hash(tstInfoBytes)
		attrs, err := parseAttributes(si.SignedAttrs.Bytes)
		if err != nil {
			res.Error = fmt.Sprintf("parse TSA signed attrs: %v", err)
			return res
		}
		var tsaMD []byte
		for _, a := range attrs {
			if a.Type.Equal(OIDAttributeMessageDigest) {
				_, _ = asn1.Unmarshal(a.Values.Bytes, &tsaMD)
			}
		}
		th := siHash.New()
		th.Write(tstInfoBytes)
		if !bytes.Equal(tsaMD, th.Sum(nil)) {
			res.Error = "TSA signedAttrs messageDigest mismatch"
			return res
		}
		dataToVerify = wrapASN1(0x31, si.SignedAttrs.Bytes)
	} else {
		dataToVerify = tstInfoBytes
	}

	x509Alg, err := mapX509SignatureAlgorithm(tsaCert.PublicKey, si.SignatureAlgorithm.Algorithm, siHash)
	if err != nil {
		res.Error = fmt.Sprintf("TSA signature algorithm: %v", err)
		return res
	}
	if err := tsaCert.CheckSignature(x509Alg, dataToVerify, si.Signature); err != nil {
		res.Error = fmt.Sprintf("TSA signature invalid: %v", err)
		return res
	}

	res.SignatureValid = true
	res.Valid = res.ImprintMatch && res.SignatureValid
	return res
}

// parseSignedData parses a DER-encoded ContentInfo containing SignedData.
func parseSignedData(der []byte) (*SignedData, error) {
	var ci ContentInfo
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		return nil, fmt.Errorf("cms: unmarshal ContentInfo: %w", err)
	}
	if !ci.ContentType.Equal(OIDSignedData) {
		return nil, fmt.Errorf("cms: expected SignedData OID, got %s", ci.ContentType)
	}
	var sd SignedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, fmt.Errorf("cms: unmarshal SignedData: %w", err)
	}
	return &sd, nil
}

func parseCertificates(raw asn1.RawValue) ([]*x509.Certificate, error) {
	if len(raw.Bytes) == 0 {
		return nil, nil
	}
	var certs []*x509.Certificate
	rest := raw.Bytes
	for len(rest) > 0 {
		var rv asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &rv)
		if err != nil {
			return certs, err
		}
		cert, err := x509.ParseCertificate(rv.FullBytes)
		if err != nil {
			continue
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func parseAttributes(raw []byte) ([]Attribute, error) {
	var attrs []Attribute
	rest := raw
	for len(rest) > 0 {
		var a Attribute
		var err error
		rest, err = asn1.Unmarshal(rest, &a)
		if err != nil {
			return attrs, err
		}
		attrs = append(attrs, a)
	}
	return attrs, nil
}

func findCertByIssuerSerial(certs []*x509.Certificate, rawIssuer []byte, serial *big.Int) *x509.Certificate {
	for _, c := range certs {
		if bytes.Equal(c.RawIssuer, rawIssuer) && c.SerialNumber.Cmp(serial) == 0 {
			return c
		}
	}
	return nil
}

func verifySigningCertV2(raw []byte, signerCert *x509.Certificate) error {
	var scv2 SigningCertificateV2
	if _, err := asn1.Unmarshal(raw, &scv2); err != nil {
		return fmt.Errorf("unmarshal: %w", err)
	}
	if len(scv2.Certs) == 0 {
		return errors.New("no ESSCertIDv2 entries")
	}
	entry := scv2.Certs[0]
	hashAlg := crypto.SHA256
	if len(entry.HashAlgorithm.Algorithm) > 0 {
		var err error
		hashAlg, err = tsa.HashFromOID(entry.HashAlgorithm.Algorithm)
		if err != nil {
			return err
		}
	}
	h := hashAlg.New()
	h.Write(signerCert.Raw)
	if !bytes.Equal(h.Sum(nil), entry.CertHash) {
		return errors.New("certHash does not match signer certificate")
	}
	return nil
}

func marshalSigningCertV2(cert *x509.Certificate, hashAlg crypto.Hash) ([]byte, error) {
	h := hashAlg.New()
	h.Write(cert.Raw)
	certHash := h.Sum(nil)

	// GeneralName directoryName is [4] EXPLICIT Name
	dirName := asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        4,
		IsCompound: true,
		Bytes:      cert.RawIssuer,
	}

	entry := ESSCertIDv2{
		CertHash: certHash,
		IssuerSerial: IssuerSerial{
			Issuer:       []asn1.RawValue{dirName},
			SerialNumber: cert.SerialNumber,
		},
	}
	// RFC 5035: omit hashAlgorithm when it is the default (SHA-256)
	if hashAlg != crypto.SHA256 {
		oid, err := tsa.HashOID(hashAlg)
		if err != nil {
			return nil, err
		}
		entry.HashAlgorithm = pkix.AlgorithmIdentifier{
			Algorithm:  oid,
			Parameters: asn1.NullRawValue,
		}
	}

	scv2 := SigningCertificateV2{
		Certs: []ESSCertIDv2{entry},
	}
	return marshalAttr(OIDAttributeSigningCertV2, scv2)
}

func marshalAttr(oid asn1.ObjectIdentifier, val any) ([]byte, error) {
	valDER, err := asn1.Marshal(val)
	if err != nil {
		return nil, err
	}
	return marshalRawAttr(oid, valDER)
}

func marshalRawAttr(oid asn1.ObjectIdentifier, valDER []byte) ([]byte, error) {
	attr := Attribute{
		Type:   oid,
		Values: asn1.RawValue{FullBytes: wrapASN1(0x31, valDER)},
	}
	return asn1.Marshal(attr)
}

func signatureAlgorithmIdentifier(pub crypto.PublicKey, hashAlg crypto.Hash, useRSAPSS bool) (pkix.AlgorithmIdentifier, error) {
	switch pub.(type) {
	case *rsa.PublicKey:
		if useRSAPSS {
			hashOID, err := tsa.HashOID(hashAlg)
			if err != nil {
				return pkix.AlgorithmIdentifier{}, err
			}
			hashAlgID := pkix.AlgorithmIdentifier{Algorithm: hashOID, Parameters: asn1.NullRawValue}
			hashAlgDER, err := asn1.Marshal(hashAlgID)
			if err != nil {
				return pkix.AlgorithmIdentifier{}, err
			}
			params := pssParameters{
				Hash: hashAlgID,
				MGF: pkix.AlgorithmIdentifier{
					Algorithm:  OIDMGF1,
					Parameters: asn1.RawValue{FullBytes: hashAlgDER},
				},
				SaltLength: hashAlg.Size(),
			}
			paramsDER, err := asn1.Marshal(params)
			if err != nil {
				return pkix.AlgorithmIdentifier{}, err
			}
			return pkix.AlgorithmIdentifier{
				Algorithm:  OIDRSASSAPSS,
				Parameters: asn1.RawValue{FullBytes: paramsDER},
			}, nil
		}
		var oid asn1.ObjectIdentifier
		switch hashAlg {
		case crypto.SHA256:
			oid = OIDSHA256WithRSA
		case crypto.SHA384:
			oid = OIDSHA384WithRSA
		case crypto.SHA512:
			oid = OIDSHA512WithRSA
		default:
			return pkix.AlgorithmIdentifier{}, fmt.Errorf("cms: unsupported RSA hash: %v", hashAlg)
		}
		return pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.NullRawValue}, nil
	case *ecdsa.PublicKey:
		var oid asn1.ObjectIdentifier
		switch hashAlg {
		case crypto.SHA256:
			oid = OIDECDSAWithSHA256
		case crypto.SHA384:
			oid = OIDECDSAWithSHA384
		case crypto.SHA512:
			oid = OIDECDSAWithSHA512
		default:
			return pkix.AlgorithmIdentifier{}, fmt.Errorf("cms: unsupported ECDSA hash: %v", hashAlg)
		}
		return pkix.AlgorithmIdentifier{Algorithm: oid}, nil
	default:
		return pkix.AlgorithmIdentifier{}, fmt.Errorf("cms: unsupported public key type %T", pub)
	}
}

func mapX509SignatureAlgorithm(pub crypto.PublicKey, sigOID asn1.ObjectIdentifier, hashAlg crypto.Hash) (x509.SignatureAlgorithm, error) {
	switch {
	case sigOID.Equal(OIDSHA256WithRSA):
		return x509.SHA256WithRSA, nil
	case sigOID.Equal(OIDSHA384WithRSA):
		return x509.SHA384WithRSA, nil
	case sigOID.Equal(OIDSHA512WithRSA):
		return x509.SHA512WithRSA, nil
	case sigOID.Equal(OIDSHA1WithRSA):
		return x509.SHA1WithRSA, nil
	case sigOID.Equal(OIDECDSAWithSHA256):
		return x509.ECDSAWithSHA256, nil
	case sigOID.Equal(OIDECDSAWithSHA384):
		return x509.ECDSAWithSHA384, nil
	case sigOID.Equal(OIDECDSAWithSHA512):
		return x509.ECDSAWithSHA512, nil
	case sigOID.Equal(OIDECDSAWithSHA1):
		return x509.ECDSAWithSHA1, nil
	case sigOID.Equal(OIDRSASSAPSS):
		switch hashAlg {
		case crypto.SHA256:
			return x509.SHA256WithRSAPSS, nil
		case crypto.SHA384:
			return x509.SHA384WithRSAPSS, nil
		case crypto.SHA512:
			return x509.SHA512WithRSAPSS, nil
		}
	case sigOID.Equal(OIDRSAEncryption):
		switch hashAlg {
		case crypto.SHA256:
			return x509.SHA256WithRSA, nil
		case crypto.SHA384:
			return x509.SHA384WithRSA, nil
		case crypto.SHA512:
			return x509.SHA512WithRSA, nil
		case crypto.SHA1:
			return x509.SHA1WithRSA, nil
		}
	}
	// Fallback based on public key type + digest algorithm
	switch pub.(type) {
	case *rsa.PublicKey:
		switch hashAlg {
		case crypto.SHA256:
			return x509.SHA256WithRSA, nil
		case crypto.SHA384:
			return x509.SHA384WithRSA, nil
		case crypto.SHA512:
			return x509.SHA512WithRSA, nil
		}
	case *ecdsa.PublicKey:
		switch hashAlg {
		case crypto.SHA256:
			return x509.ECDSAWithSHA256, nil
		case crypto.SHA384:
			return x509.ECDSAWithSHA384, nil
		case crypto.SHA512:
			return x509.ECDSAWithSHA512, nil
		}
	}
	return 0, fmt.Errorf("unsupported signature algorithm OID %s", sigOID)
}

// wrapASN1 encodes a DER TLV (tag + length + value).
func wrapASN1(tag byte, value []byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(tag)
	l := len(value)
	if l < 128 {
		buf.WriteByte(byte(l))
	} else {
		var lenBytes []byte
		for n := l; n > 0; n >>= 8 {
			lenBytes = append([]byte{byte(n & 0xff)}, lenBytes...)
		}
		buf.WriteByte(0x80 | byte(len(lenBytes)))
		buf.Write(lenBytes)
	}
	buf.Write(value)
	return buf.Bytes()
}
