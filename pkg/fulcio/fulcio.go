package fulcio

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/klipitkas/opensig/internal/netutil"
	"github.com/klipitkas/opensig/pkg/pades"
)

const DefaultFulcioURL = "https://fulcio.sigstore.dev"

// RequestOptions configures requesting a short-lived X.509 signing certificate from Sigstore Fulcio v2.
type RequestOptions struct {
	FulcioURL  string       // default https://fulcio.sigstore.dev
	OIDCToken  string       // OIDC identity JWT (e.g. GitHub Actions, Google, Microsoft)
	HTTPClient *http.Client // optional (default netutil.SharedSafeClient)
}

// KeylessOptions configures end-to-end keyless PAdES PDF signing via Sigstore Fulcio.
type KeylessOptions struct {
	FulcioURL   string
	OIDCToken   string
	Level       pades.Level // default LevelT if TSA is provided, else LevelB
	TSA         *pades.TSAConfig
	Reason      string
	Location    string
	Visible     *pades.VisibleOptions
	HTTPClient  *http.Client
}

type signingCertRequest struct {
	Credentials      credentials      `json:"credentials"`
	PublicKeyRequest publicKeyRequest `json:"publicKeyRequest"`
}

type credentials struct {
	OIDCIdentityToken string `json:"oidcIdentityToken"`
}

type publicKeyRequest struct {
	PublicKey         publicKey `json:"publicKey"`
	ProofOfPossession string    `json:"proofOfPossession"`
}

type publicKey struct {
	Algorithm string `json:"algorithm"`
	Content   string `json:"content"`
}

type signingCertResponse struct {
	SignedCertificateEmbeddedSct *certChainWrapper `json:"signedCertificateEmbeddedSct,omitempty"`
	SignedCertificateDetachedSct *certChainWrapper `json:"signedCertificateDetachedSct,omitempty"`
}

type certChainWrapper struct {
	Chain struct {
		Certificates []string `json:"certificates"`
	} `json:"chain"`
}

// RequestCertificate generates an ephemeral ECDSA P-256 keypair in memory, signs the
// OIDC identity proof-of-possession challenge, and requests a short-lived X.509 signing
// certificate from Sigstore Fulcio v2.
func RequestCertificate(ctx context.Context, opts RequestOptions) (*pades.Credentials, error) {
	if strings.TrimSpace(opts.OIDCToken) == "" {
		return nil, errors.New("fulcio: OIDC identity token is required")
	}
	baseURL := strings.TrimRight(opts.FulcioURL, "/")
	if baseURL == "" {
		baseURL = DefaultFulcioURL
	}
	if err := netutil.ValidateURLScheme(baseURL); err != nil {
		return nil, fmt.Errorf("fulcio: %w", err)
	}

	challenge, err := extractChallengeFromJWT(opts.OIDCToken)
	if err != nil {
		return nil, fmt.Errorf("fulcio: extract OIDC subject: %w", err)
	}

	// Generate ephemeral ECDSA P-256 keypair in memory (never persisted to disk)
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("fulcio: generate ephemeral key: %w", err)
	}

	// Proof of possession: ECDSA-SHA256 signature over challenge string
	h := sha256.Sum256([]byte(challenge))
	popSig, err := ecdsa.SignASN1(rand.Reader, privKey, h[:])
	if err != nil {
		return nil, fmt.Errorf("fulcio: sign proof-of-possession: %w", err)
	}

	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("fulcio: marshal public key: %w", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	payload := signingCertRequest{
		Credentials: credentials{OIDCIdentityToken: opts.OIDCToken},
		PublicKeyRequest: publicKeyRequest{
			PublicKey: publicKey{
				Algorithm: "ECDSA",
				Content:   pubPEM,
			},
			ProofOfPossession: base64.StdEncoding.EncodeToString(popSig),
		},
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	client := opts.HTTPClient
	if client == nil {
		client = netutil.SharedSafeClient
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v2/signingCert", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fulcio: request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, fmt.Errorf("fulcio: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("fulcio: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var parsed signingCertResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, fmt.Errorf("fulcio: decode response: %w", err)
	}

	var pemCerts []string
	if parsed.SignedCertificateEmbeddedSct != nil {
		pemCerts = parsed.SignedCertificateEmbeddedSct.Chain.Certificates
	} else if parsed.SignedCertificateDetachedSct != nil {
		pemCerts = parsed.SignedCertificateDetachedSct.Chain.Certificates
	}
	if len(pemCerts) == 0 {
		return nil, errors.New("fulcio: empty certificate chain in response")
	}

	var certs []*x509.Certificate
	for _, p := range pemCerts {
		c, err := pades.ParseCertsPEM([]byte(p))
		if err != nil {
			return nil, fmt.Errorf("fulcio: parse returned cert: %w", err)
		}
		certs = append(certs, c...)
	}
	if len(certs) == 0 {
		return nil, errors.New("fulcio: no valid X.509 certificates parsed")
	}

	return &pades.Credentials{
		Signer:      privKey,
		Certificate: certs[0],
		Chain:       certs[1:],
	}, nil
}

// SignKeyless mints an ephemeral Sigstore Fulcio certificate for the OIDC identity
// and signs pdfBytes with PAdES (defaulting to PAdES-B-T when a TSA is configured so
// the signature remains valid after the short-lived Fulcio certificate expires).
func SignKeyless(ctx context.Context, pdfBytes []byte, opts KeylessOptions) ([]byte, error) {
	creds, err := RequestCertificate(ctx, RequestOptions{
		FulcioURL:  opts.FulcioURL,
		OIDCToken:  opts.OIDCToken,
		HTTPClient: opts.HTTPClient,
	})
	if err != nil {
		return nil, err
	}

	level := opts.Level
	if level == "" {
		if opts.TSA != nil && opts.TSA.URL != "" {
			level = pades.LevelT
		} else {
			level = pades.LevelB
		}
	}

	return pades.Sign(ctx, pdfBytes, pades.SignOptions{
		Level:         level,
		Signer:        creds.Signer,
		Certificate:   creds.Certificate,
		Chain:         creds.Chain,
		HashAlgorithm: crypto.SHA256,
		Reason:        opts.Reason,
		Location:      opts.Location,
		Visible:       opts.Visible,
		TSA:           opts.TSA,
		HTTPClient:    opts.HTTPClient,
	})
}

func extractChallengeFromJWT(jwt string) (string, error) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return "", errors.New("malformed JWT (expected 3 dot-separated segments)")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("decode JWT payload: %w", err)
	}
	var claims struct {
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return "", fmt.Errorf("parse JWT claims: %w", err)
	}
	if claims.Email != "" && claims.EmailVerified {
		return claims.Email, nil
	}
	if claims.Sub != "" {
		return claims.Sub, nil
	}
	return "", errors.New("JWT missing both verified email and sub claims")
}
