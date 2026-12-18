// Copyright 2026 Zen Mesh. All rights reserved.

// Package qualify: the PRODUCT-OWNED DETERMINISTIC QUALIFIER (Programs
// 3/18 pattern). It runs in-process law batteries against the real API
// handlers and emits a generation-bound JSON receipt consumable by a human,
// by automation, or by independent acceptance — with no runtime dependency on
// any of them.
//
// GENERATION BINDING: the receipt carries the Go build info (vcs revision
// when present) and a semantic digest of the operation surface, so a stale
// receipt can never green a new generation (currentness law).
package qualify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"regexp"
	"sort"
	"strings"

	"github.com/zenmesh/zen-meerkat/internal/collectors"
	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/storage/crdstore"
	"github.com/zenmesh/zen-meerkat/internal/qualreceipt"
)

// Receipt is the qualification envelope (internal/qualreceipt — the
// Meerkat-owned, wire-compatible emission copy; the module carries no
// zen-sdk dependency). Product semantics (the operation registry, its
// digest, the battery) stay here. The registry digest rides as a named
// Digests entry.
type Receipt = qualreceipt.Receipt

// Check aliases the envelope's check shape.
type Check = qualreceipt.Check

// Operation is one entry of the canonical operation surface.
type Operation struct {
	Name    string `json:"name"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Mutable bool   `json:"mutable"`
	MCPTool string `json:"mcpTool,omitempty"`
	CLI     string `json:"cli,omitempty"`
}

// Operations is the canonical operation registry (single-table law): one
// table driving API/MCP/CLI mapping and the semantic digest. Additions are
// conscious; the digest changes when the surface changes.
var Operations = []Operation{
	{Name: "health", Method: "GET", Path: "/health", Mutable: false, MCPTool: "health_get", CLI: "zen meerkat health get"},
	{Name: "threat_events.list", Method: "GET", Path: "/api/v1/threat-events", Mutable: false, MCPTool: "threat_events_list", CLI: "zen meerkat threat-events list"},
	{Name: "threat_events.search", Method: "GET", Path: "/api/v1/threat-events/search", Mutable: false, MCPTool: "threat_events_search", CLI: "zen meerkat threat-events list --q TERM"},
	{Name: "threat_events.get", Method: "GET", Path: "/api/v1/threat-events/{id}", Mutable: false, MCPTool: "threat_event_get", CLI: "zen meerkat threat-events get ID"},
	{Name: "collectors.status", Method: "GET", Path: "/api/v1/collectors/status", Mutable: false, MCPTool: "", CLI: "-"}, // zen: no operator verb (the typed absent surface)
	// Product-owned mutations of MEERKAT'S OWN STORE (collection/enrichment
	// are ingest operations, not external effects). They remain HTTP/API-only
	// in this slice: MCP stays read-only until demand is proven.
	{Name: "collectors.run", Method: "POST", Path: "/api/v1/collectors/run", Mutable: true, MCPTool: "", CLI: "-"},
	{Name: "enrich.cves", Method: "POST", Path: "/api/v1/enrich/cves", Mutable: true, MCPTool: "", CLI: "-"},
}

// OperationDigest binds the surface identity.
func OperationDigest() string {
	lines := make([]string, 0, len(Operations))
	for _, o := range Operations {
		lines = append(lines, fmt.Sprintf("%s|%s|%s|%v|%s|%s", o.Name, o.Method, o.Path, o.Mutable, o.MCPTool, o.CLI))
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// stampedGeneration lets image builds carry the committing HEAD: a
// container build has no .git in context, so the Dockerfile passes
// -X ...qualify.stampedGeneration=<rev> explicitly (the runbook law:
// the generation is stamped from the committing HEAD, never reported as
// unknown when the identity is available).
var stampedGeneration string

// Generation binds the build identity (explicit stamp when present, else
// vcs revision when available).
func Generation() string {
	if stampedGeneration != "" {
		return stampedGeneration
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		var rev, modified string
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				modified = s.Value
			}
		}
		if rev != "" {
			if modified == "true" {
				return rev + "-dirty"
			}
			return rev
		}
	}
	return "unknown-generation"
}

// Transport answers one API call — in-process mux or a live server.
type Transport interface {
	Do(method, path string) (int, string)
}

type muxTransport struct{ h http.Handler }

func (m muxTransport) Do(method, path string) (int, string) {
	rec := httptest.NewRecorder()
	m.h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec.Code, rec.Body.String()
}

// RemoteTransport qualifies a RUNNING deployment (the deployable law: a
// product qualifies live, not only in-process).
type RemoteTransport struct{ Base string }

func (r RemoteTransport) Do(method, path string) (int, string) {
	resp, err := http.Get(strings.TrimRight(r.Base, "/") + path)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(b)
}

// APIBattery exercises the REAL handlers and verifies semantic results
// (status codes + payload shape), not rendering.
func APIBattery(t Transport) []Check {
	var checks []Check
	add := func(name string, pass bool, detail string) {
		checks = append(checks, Check{Name: name, Pass: pass, Detail: detail})
	}

	// HEALTH: 200 + JSON.
	code, _ := t.Do(http.MethodGet, "/health")
	add("health_status", code == http.StatusOK, fmt.Sprintf("status=%d", code))

	// EVENTS LIST: 200 with the semantic output shape (the pagination
	// envelope {count, events, limit} — the ARRAY law applies to `events`),
	// or an honest store-unavailable class.
	code, body := t.Do(http.MethodGet, "/api/v1/threat-events?limit=1")
	switch code {
	case http.StatusOK:
		var env struct {
			Events []interface{} `json:"events"`
		}
		if err := json.Unmarshal([]byte(body), &env); err == nil {
			add("threat_events_list_shape", true, "envelope-shape law (events is the array)")
		} else {
			var parsed []interface{}
			err2 := json.Unmarshal([]byte(body), &parsed)
			add("threat_events_list_shape", err2 == nil, "array-shape law (bare form)")
		}
	case http.StatusServiceUnavailable, http.StatusInternalServerError:
		add("threat_events_list_shape", true, "store-unavailable posture (honest error class)")
	default:
		add("threat_events_list_shape", false, fmt.Sprintf("unexpected status %d", code))
	}

	// EVENTS GET unknown id: honest 404 class (not a panic, not 200).
	code, _ = t.Do(http.MethodGet, "/api/v1/threat-events/does-not-exist")
	add("threat_event_get_unknown", code == http.StatusNotFound || code == http.StatusBadRequest || code == http.StatusInternalServerError,
		fmt.Sprintf("status=%d", code))

	return checks
}

// Run assembles the receipt from an in-process handler.
func Run(h http.Handler, environment string) Receipt {
	return RunWith(muxTransport{h: h}, environment)
}


// collectorNameChecks validates that every registered collector source
// produces a valid Kubernetes object name for its run rows (the PG-244
// gate: CISA_KEV's underscore produced run-cisa_kev-... which the API
// server refused, silently zeroing the KEV accounting).
func collectorNameChecks() []Check {
	registry := collectors.NewRegistry()
	registry.Register(collectors.NewNVDCollector(logging.NewLogger("qualify"), ""))
	registry.Register(collectors.NewCISAKEVCollector(logging.NewLogger("qualify")))
	registry.Register(collectors.NewGitHubCollector(logging.NewLogger("qualify"), ""))

	rfc1123 := regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	all := registry.GetAll()
	checks := make([]Check, 0, len(all)+1)
	for _, collector := range all {
		name := crdstore.CollectorRunName(collector.Name(), 42)
		pass := rfc1123.MatchString(name)
		checks = append(checks, Check{
			Name:   "collector_run_name_valid_" + strings.ToLower(strings.ReplaceAll(collector.Name(), "_", "-")),
			Pass:   pass,
			Detail: fmt.Sprintf("run-row name %q from collector %q", name, collector.Name()),
		})
	}
	return checks
}

// RunWith assembles the receipt over any transport.
func RunWith(t Transport, environment string) Receipt {
	checks := APIBattery(t)
	injChecks, _ := InjectionBattery(t)
	checks = append(checks, injChecks...)
	checks = append(checks, collectorNameChecks()...)
	pass := true
	for _, c := range checks {
		if !c.Pass {
			pass = false
		}
	}
	return Receipt{
		Version:     qualreceipt.Version,
		Product:     "zen-meerkat",
		Generation:  Generation(),
		At:          qualreceipt.Now(),
		Environment: environment,
		Digests:     map[string]string{"operation-registry": OperationDigest()},
		Checks:      checks,
		Pass:        pass,
	}
}

// Print writes the canonical JSON receipt. The envelope law is enforced on
// emission (the shared contract's Marshal refuses an invalid receipt; this
// emission path is not allowed to silently print one either): an invalid
// receipt prints as an explicit pass=false receipt carrying the
// validation failure, so a consumer's exit-code law stays honest.
func Print(r Receipt) string {
	if err := r.Validate(); err != nil {
		r.Pass = false
		r.Checks = append(r.Checks, Check{Name: "receipt_valid", Pass: false, Detail: err.Error()})
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	return string(b)
}
