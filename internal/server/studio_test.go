package server_test

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/klipitkas/opensig/internal/server"
)

func TestStudioMetadata(t *testing.T) {
	t.Setenv("OPENSIG_PUBLIC_URL", "https://studio.example/")
	ui := server.New(server.Config{EnableUI: true}).Handler()
	api := server.New(server.Config{}).Handler()
	for path, mime := range map[string]string{"/": "text/html", "/icon.svg": "image/svg+xml", "/favicon.ico": "image/x-icon", "/apple-touch-icon.png": "image/png", "/studio-card.png": "image/png"} {
		r := httptest.NewRequest("GET", "http://localhost"+path, nil)
		w := httptest.NewRecorder()
		ui.ServeHTTP(w, r)
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), mime) || w.Body.Len() == 0 {
			t.Errorf("bad studio response for %s", path)
		}
		if path == "/" {
			for _, want := range []string{`rel="canonical" href="https://studio.example/"`, `property="og:image" content="https://studio.example/studio-card.png"`, `name="description"`} {
				if !strings.Contains(w.Body.String(), want) {
					t.Errorf("missing %s", want)
				}
			}
		}
		w = httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != 404 {
			t.Errorf("API-only server exposed %s", path)
		}
	}
}
