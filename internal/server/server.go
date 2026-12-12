package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klipitkas/opensig/internal/netutil"
	"github.com/klipitkas/opensig/pkg/pades"
)

//go:embed openapi.yaml
var openAPISpec []byte

//go:embed ui.html
var uiHTML []byte

const (
	defaultMaxUploadBytes = 50 << 20 // 50 MiB
	defaultSessionTTL     = 5 * time.Minute
	defaultMaxSessions    = 256
)

// Config configures the HTTP API server.
type Config struct {
	DefaultTSAURL        string
	DefaultTrustRoots    *x509.CertPool
	AllowLiveRevocation  bool
	AllowCustomTSAURL    bool // Allow callers to specify custom tsa_url (default false in prod for SSRF safety)
	AllowPrivateOutbound bool // Allow outbound TSA/OCSP/CRL to private/loopback IPs (default false in prod)
	EnableUI             bool // Mount the interactive web UI at GET /
	EnableDemo           bool // Mount /v1/demo/* endpoints (requires -tags demo at build time)
	HTTPClient           *http.Client
	SessionTTL           time.Duration
	MaxSessions          int
	MaxUploadBytes       int64
}

type preparedSession struct {
	prep      *pades.PreparedSignature
	expiresAt time.Time
}

const numSessionShards = 64

type sessionShard struct {
	mu       sync.Mutex
	sessions map[string]preparedSession
}

// Server implements the concurrency-safe HTTP REST API for PAdES operations.
type Server struct {
	cfg                Config
	mux                *http.ServeMux
	shards             [numSessionShards]sessionShard
	sessionCount       atomic.Int64
	demo               demoKit
	demoTSALabel       string
	demoTimestampRoots func(*http.Request, []byte, *x509.CertPool) *x509.CertPool
}

func (s *Server) shardFor(sessionID string) *sessionShard {
	var h byte
	for i := 0; i < len(sessionID) && i < 4; i++ {
		h ^= sessionID[i]
	}
	return &s.shards[h&(numSessionShards-1)]
}

// New constructs a new Server.
func New(cfg Config) *Server {
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = defaultSessionTTL
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = defaultMaxSessions
	}
	if cfg.MaxUploadBytes <= 0 {
		cfg.MaxUploadBytes = defaultMaxUploadBytes
	}
	if cfg.HTTPClient == nil {
		if cfg.AllowPrivateOutbound || cfg.EnableDemo {
			cfg.HTTPClient = netutil.SharedPermissiveClient
		} else {
			cfg.HTTPClient = netutil.SharedSafeClient
		}
	}
	s := &Server{
		cfg: cfg,
		mux: http.NewServeMux(),
	}
	for i := range s.shards {
		s.shards[i].sessions = make(map[string]preparedSession)
	}
	if cfg.EnableUI || cfg.EnableDemo {
		s.registerStudio()
	}
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /openapi.yaml", s.handleOpenAPI)
	s.mux.HandleFunc("GET /v1/config", s.handleConfig)
	s.mux.HandleFunc("POST /v1/sign", s.handleSign)
	s.mux.HandleFunc("POST /v1/prepare", s.handlePrepare)
	s.mux.HandleFunc("POST /v1/complete", s.handleComplete)
	s.mux.HandleFunc("POST /v1/extend", s.handleExtend)
	s.mux.HandleFunc("POST /v1/validate", s.handleValidate)
	s.registerDemoRoutes()
	return s
}

// StartReaper runs a background goroutine that periodically evicts expired
// 2-step signing sessions until ctx is cancelled.
func (s *Server) StartReaper(ctx context.Context) {
	interval := s.cfg.SessionTTL / 2
	if interval < time.Second {
		interval = time.Second
	}
	if interval > time.Minute {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				for i := range s.shards {
					sh := &s.shards[i]
					sh.mu.Lock()
					for k, v := range sh.sessions {
						if now.After(v.expiresAt) {
							delete(sh.sessions, k)
							s.sessionCount.Add(-1)
						}
					}
					sh.mu.Unlock()
				}
			}
		}
	}()
}

// Handler returns the http.Handler for the server.
func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"demo_tsa_label":       s.demoTSALabel,
		"demo_enabled":         s.demoEnabled(),
		"allow_custom_tsa_url": s.cfg.AllowCustomTSAURL || s.demoEnabled(),
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(openAPISpec)
}

func (s *Server) handleSign(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxUploadBytes)
	if err := r.ParseMultipartForm(s.cfg.MaxUploadBytes); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid multipart form: %v", err))
		return
	}

	pdfBytes, err := readFormFile(r, "file")
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("missing 'file': %v", err))
		return
	}

	creds, err := extractCredentials(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	level := pades.LevelB
	if lvlStr := strings.TrimSpace(r.FormValue("level")); lvlStr != "" {
		parsed, ok := pades.ParseLevel(lvlStr)
		if !ok {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid level %q (use b, t, or lt)", lvlStr))
			return
		}
		level = parsed
	}

	tsaURL, err := s.resolveTSAURL(r.FormValue("tsa_url"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var tsaCfg *pades.TSAConfig
	if tsaURL != "" {
		tsaCfg = &pades.TSAConfig{URL: tsaURL, HTTPClient: s.cfg.HTTPClient}
	}

	vis, err := parseVisibleOptions(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	signOpts := pades.SignOptions{
		Level:         level,
		Signer:        creds.Signer,
		Certificate:   creds.Certificate,
		Chain:         creds.Chain,
		HashAlgorithm: crypto.SHA256,
		Name:          r.FormValue("name"),
		Reason:        r.FormValue("reason"),
		Location:      r.FormValue("location"),
		Visible:       vis,
		TSA:           tsaCfg,
		HTTPClient:    s.cfg.HTTPClient,
	}

	// For PAdES-B-B and B-T, stream directly to ResponseWriter (O(1) RAM regardless of PDF size)
	if level == pades.LevelB || level == pades.LevelT {
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `attachment; filename="signed.pdf"`)
		if err := pades.SignToWriter(r.Context(), pdfBytes, w, signOpts); err != nil {
			// If headers weren't flushed yet, return structured error
			writeError(w, http.StatusUnprocessableEntity, err.Error())
		}
		return
	}

	signed, err := pades.Sign(r.Context(), pdfBytes, signOpts)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="signed.pdf"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(signed)
}

func (s *Server) handlePrepare(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxUploadBytes)
	if err := r.ParseMultipartForm(s.cfg.MaxUploadBytes); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid multipart form: %v", err))
		return
	}

	pdfBytes, err := readFormFile(r, "file")
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("missing 'file': %v", err))
		return
	}
	certPEM, err := readFormFile(r, "cert")
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("missing 'cert': %v", err))
		return
	}
	certs, err := pades.ParseCertsPEM(certPEM)
	if err != nil || len(certs) == 0 {
		writeError(w, http.StatusBadRequest, "invalid PEM certificate")
		return
	}
	var chain []*x509.Certificate
	if len(certs) > 1 {
		chain = certs[1:]
	}

	vis, err := parseVisibleOptions(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	prep, err := pades.PrepareSign(pdfBytes, pades.PrepareOptions{
		Certificate:   certs[0],
		Chain:         chain,
		HashAlgorithm: crypto.SHA256,
		Name:          r.FormValue("name"),
		Reason:        r.FormValue("reason"),
		Location:      r.FormValue("location"),
		Visible:       vis,
	})
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate session id")
		return
	}
	sessionID := hex.EncodeToString(idBytes)
	now := time.Now().UTC()
	expiresAt := now.Add(s.cfg.SessionTTL)

	sh := s.shardFor(sessionID)
	sh.mu.Lock()
	for k, v := range sh.sessions {
		if now.After(v.expiresAt) {
			delete(sh.sessions, k)
			s.sessionCount.Add(-1)
		}
	}
	if s.sessionCount.Load() >= int64(s.cfg.MaxSessions) {
		sh.mu.Unlock()
		writeError(w, http.StatusTooManyRequests, "too many active prepare sessions; retry shortly")
		return
	}
	sh.sessions[sessionID] = preparedSession{
		prep:      prep,
		expiresAt: expiresAt,
	}
	s.sessionCount.Add(1)
	sh.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"session_id":     sessionID,
		"digest_base64":  base64.StdEncoding.EncodeToString(prep.DigestToSign),
		"hash_algorithm": "SHA-256",
		"expires_at":     expiresAt,
	})
}

type completeRequest struct {
	SessionID       string `json:"session_id"`
	SignatureBase64 string `json:"signature_base64"`
	Level           string `json:"level"`
	TSAURL          string `json:"tsa_url"`
}

func (s *Server) handleComplete(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	var req completeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid JSON: %v", err))
		return
	}
	if req.SessionID == "" || req.SignatureBase64 == "" {
		writeError(w, http.StatusBadRequest, "session_id and signature_base64 are required")
		return
	}
	sigBytes, err := base64.StdEncoding.DecodeString(req.SignatureBase64)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid signature_base64: %v", err))
		return
	}

	level := pades.LevelB
	if req.Level != "" {
		parsed, ok := pades.ParseLevel(req.Level)
		if !ok {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid level %q", req.Level))
			return
		}
		level = parsed
	}

	// Atomically claim and remove session on its shard (single-use guarantee, zero cross-shard lock contention)
	now := time.Now().UTC()
	sh := s.shardFor(req.SessionID)
	sh.mu.Lock()
	sess, ok := sh.sessions[req.SessionID]
	if ok {
		delete(sh.sessions, req.SessionID)
		s.sessionCount.Add(-1)
	}
	sh.mu.Unlock()

	if !ok {
		writeError(w, http.StatusNotFound, "session not found or already completed")
		return
	}
	if now.After(sess.expiresAt) {
		writeError(w, http.StatusGone, "session expired")
		return
	}

	tsaURL, err := s.resolveTSAURL(req.TSAURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var tsaCfg *pades.TSAConfig
	if tsaURL != "" {
		tsaCfg = &pades.TSAConfig{URL: tsaURL, HTTPClient: s.cfg.HTTPClient}
	}

	signed, err := pades.CompleteSign(r.Context(), sess.prep, sigBytes, pades.CompleteOptions{
		Level:      level,
		TSA:        tsaCfg,
		HTTPClient: s.cfg.HTTPClient,
	})
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="signed.pdf"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(signed)
}

func (s *Server) handleExtend(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxUploadBytes)
	if err := r.ParseMultipartForm(s.cfg.MaxUploadBytes); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid multipart form: %v", err))
		return
	}
	pdfBytes, err := readFormFile(r, "file")
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("missing 'file': %v", err))
		return
	}
	var extraCerts []*x509.Certificate
	if extraPEM, err := readFormFile(r, "extra_certs"); err == nil && len(extraPEM) > 0 {
		extraCerts, err = pades.ParseCertsPEM(extraPEM)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid extra_certs: %v", err))
			return
		}
	}

	extended, err := pades.Extend(r.Context(), pdfBytes, pades.ExtendOptions{
		Level:      pades.LevelLT,
		ExtraCerts: extraCerts,
		HTTPClient: s.cfg.HTTPClient,
	})
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="extended.pdf"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(extended)
}

func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxUploadBytes)
	if err := r.ParseMultipartForm(s.cfg.MaxUploadBytes); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid multipart form: %v", err))
		return
	}
	pdfBytes, err := readFormFile(r, "file")
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("missing 'file': %v", err))
		return
	}

	var timestampRoots *x509.CertPool
	roots := s.cfg.DefaultTrustRoots
	if caPEM, err := readFormFile(r, "ca"); err == nil && len(caPEM) > 0 {
		roots, err = pades.LoadCertPoolPEM(caPEM)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid 'ca': %v", err))
			return
		}
		if s.demoTimestampRoots != nil {
			timestampRoots = s.demoTimestampRoots(r, caPEM, roots)
		}
	}

	checkRev := true
	if v := r.FormValue("check_revocation"); v != "" {
		checkRev = v == "true" || v == "1"
	}
	allowLive := s.cfg.AllowLiveRevocation
	if v := r.FormValue("allow_live_revocation"); v != "" {
		allowLive = v == "true" || v == "1"
	}

	report, err := pades.Validate(r.Context(), pdfBytes, pades.ValidateOptions{
		TrustRoots:          roots,
		TimestampRoots:      timestampRoots,
		CheckRevocation:     checkRev,
		AllowLiveRevocation: allowLive,
		HTTPClient:          s.cfg.HTTPClient,
	})
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, report)
}

func (s *Server) resolveTSAURL(requested string) (string, error) {
	req := strings.TrimSpace(requested)
	if req == "" {
		return s.cfg.DefaultTSAURL, nil
	}
	if req == s.cfg.DefaultTSAURL {
		return req, nil
	}
	if !s.cfg.AllowCustomTSAURL && !s.demoEnabled() {
		return "", errors.New("custom tsa_url is disabled on this server")
	}
	if err := netutil.ValidateURLScheme(req); err != nil {
		return "", fmt.Errorf("invalid tsa_url: %w", err)
	}
	return req, nil
}

func extractCredentials(r *http.Request) (*pades.Credentials, error) {
	if p12Data, err := readFormFile(r, "p12"); err == nil && len(p12Data) > 0 {
		return pades.LoadPKCS12(p12Data, r.FormValue("password"))
	}
	certPEM, err1 := readFormFile(r, "cert")
	keyPEM, err2 := readFormFile(r, "key")
	if err1 == nil && err2 == nil && len(certPEM) > 0 && len(keyPEM) > 0 {
		return pades.LoadPEM(certPEM, keyPEM)
	}
	return nil, errors.New("provide either 'p12' (+ 'password') or both 'cert' and 'key'")
}

func parseVisibleOptions(r *http.Request) (*pades.VisibleOptions, error) {
	visStr := strings.ToLower(strings.TrimSpace(r.FormValue("visible")))
	if visStr != "true" && visStr != "1" && visStr != "yes" {
		return nil, nil
	}
	vis := &pades.VisibleOptions{
		Page:       1,
		X:          36,
		Y:          36,
		Width:      200,
		Height:     70,
		CustomText: r.FormValue("custom_text"),
	}
	if v := r.FormValue("page"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 {
			return nil, fmt.Errorf("invalid page %q", v)
		}
		vis.Page = p
	}
	if v := r.FormValue("x"); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid x %q", v)
		}
		vis.X = f
	}
	if v := r.FormValue("y"); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid y %q", v)
		}
		vis.Y = f
	}
	if v := r.FormValue("width"); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f <= 0 {
			return nil, fmt.Errorf("invalid width %q", v)
		}
		vis.Width = f
	}
	if v := r.FormValue("height"); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f <= 0 {
			return nil, fmt.Errorf("invalid height %q", v)
		}
		vis.Height = f
	}
	if imgBytes, err := readFormFile(r, "image"); err == nil && len(imgBytes) > 0 {
		vis.ImageBytes = imgBytes
	}
	return vis, nil
}

func readFormFile(r *http.Request, name string) ([]byte, error) {
	f, _, err := r.FormFile(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
