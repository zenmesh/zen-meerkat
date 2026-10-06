package qualify

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/kube-zen/zen-meerkat/internal/api"
	"github.com/kube-zen/zen-meerkat/internal/logging"
)

// FuzzSearchTerm fuzzes the search boundary the injection battery pinned:
// arbitrary terms (the registry's declared q semantic) must keep the
// surface in the honest classes — 200 envelope, never a 5xx on the
// fixture store, never a panic. The seed corpus carries the injection
// battery's payloads (the fuzz generalizes what the battery enumerates).
func FuzzSearchTerm(f *testing.F) {
	for _, p := range InjectionPayloads() {
		f.Add(p.Content)
	}
	f.Add("")
	f.Add("cve-2024-12345")
	f.Add("%20%00--")
	f.Add(strings.Repeat("a", 300))
	h := api.NewHandler(logging.NewLogger("fuzz"), FixtureStore{})
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/threat-events/search", h.SearchThreatEvents)
	ts := muxTransport{h: mux}
	f.Fuzz(func(t *testing.T, term string) {
		code, _ := ts.Do("GET", "/api/v1/threat-events/search?q="+url.QueryEscape(term))
		if code >= 500 {
			t.Fatalf("search boundary 5xx'd on term %q (status %d)", term, code)
		}
		_ = httptest.NewRecorder
	})
}
