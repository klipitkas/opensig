package pades

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// Credentials holds a parsed signing key, leaf certificate, and optional intermediate chain.
type Credentials struct {
	Signer      crypto.Signer
	Certificate *x509.Certificate
	Chain       []*x509.Certificate
}

// LoadPKCS12 decodes a PKCS#12 (.p12 / .pfx) bundle using software.sslmate.com/src/go-pkcs12.
func LoadPKCS12(p12Data []byte, password string) (*Credentials, error) {
	privKey, leaf, caCerts, err := pkcs12.DecodeChain(p12Data, password)
	if err != nil {
		return nil, fmt.Errorf("pades: decode PKCS#12: %w", err)
	}
	signer, ok := privKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("pades: private key %T does not implement crypto.Signer", privKey)
	}
	if leaf == nil {
		return nil, errors.New("pades: PKCS#12 contains no leaf certificate")
	}
	return &Credentials{
		Signer:      signer,
		Certificate: leaf,
		Chain:       caCerts,
	}, nil
}

// LoadPEM loads a PEM-encoded certificate (or certificate chain) and private key (PKCS#8, PKCS#1 RSA, or SEC1 EC).
func LoadPEM(certPEM, keyPEM []byte) (*Credentials, error) {
	certs, err := ParseCertsPEM(certPEM)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("pades: no certificates found in PEM")
	}

	var keyBlock *pem.Block
	rest := keyPEM
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "PRIVATE KEY" || blk.Type == "RSA PRIVATE KEY" || blk.Type == "EC PRIVATE KEY" {
			keyBlock = blk
			break
		}
	}
	if keyBlock == nil {
		return nil, errors.New("pades: no private key block found in PEM")
	}

	var priv any
	switch keyBlock.Type {
	case "PRIVATE KEY":
		priv, err = x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	case "RSA PRIVATE KEY":
		priv, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	case "EC PRIVATE KEY":
		priv, err = x509.ParseECPrivateKey(keyBlock.Bytes)
	}
	if err != nil {
		return nil, fmt.Errorf("pades: parse private key: %w", err)
	}

	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("pades: private key %T does not implement crypto.Signer", priv)
	}

	var chain []*x509.Certificate
	if len(certs) > 1 {
		chain = certs[1:]
	}
	return &Credentials{
		Signer:      signer,
		Certificate: certs[0],
		Chain:       chain,
	}, nil
}

// ParseCertsPEM parses one or more PEM-encoded X.509 certificates.
func ParseCertsPEM(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := data
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("pades: parse PEM certificate: %w", err)
		}
		certs = append(certs, c)
	}
	return certs, nil
}

// LoadCertPoolPEM creates an *x509.CertPool from PEM-encoded root/CA certificates.
func LoadCertPoolPEM(data []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("pades: no valid PEM certificates found for trust pool")
	}
	return pool, nil
}
