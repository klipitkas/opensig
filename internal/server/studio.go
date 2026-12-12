package server

import (
	"bytes"
	"html"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/klipitkas/opensig/assets"
)

func (s *Server) registerStudio() {
	s.mux.HandleFunc("GET /{$}", s.handleUI)
	for name, contentType := range map[string]string{
		"icon.svg":             "image/svg+xml",
		"favicon.ico":          "image/x-icon",
		"apple-touch-icon.png": "image/png",
		"studio-card.png":      "image/png",
	} {
		data, err := assets.Studio.ReadFile(name)
		if err != nil {
			panic(err)
		}
		s.mux.HandleFunc("GET /"+name, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", contentType)
			w.Header().Set("Cache-Control", "public, max-age=86400")
			w.Write(data)
		})
	}
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	// Prefer the public origin behind a reverse proxy, including TLS termination.
	base := strings.TrimRight(os.Getenv("OPENSIG_PUBLIC_URL"), "/")
	if base == "" {
		u := url.URL{Scheme: "http", Host: r.Host}
		if r.TLS != nil {
			u.Scheme = "https"
		}
		base = u.String()
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(bytes.ReplaceAll(uiHTML, []byte("__PUBLIC_ORIGIN__"), []byte(html.EscapeString(base))))
}
