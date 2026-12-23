// Copyright 2026 Zen Mesh. All rights reserved.

// MCP BATTERY: protocol laws + read-only tool registry + argument boundary
// law + transport parity, exercised against the REAL api.Handler via the
// same synthetic-request path production uses.
package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zenmesh/zen-meerkat/internal/api"
	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/storage/memory"
)

func mcpSetup(t *testing.T) http.Handler {
	t.Helper()
	logger := logging.NewLogger("meerkat-test")
	// The battery exercises the REAL degraded mode: the in-memory store
	// (the same shape the server runs when the CRD store is unavailable)
	// with zero collected events — the honest-absence path, not a nil
	// fiction.
	store := memory.New()
	h := api.NewHandler(logger, store)
	mux := http.NewServeMux()
	mux.HandleFunc("/health", h.Health)
	mux.HandleFunc("/api/v1/collectors/status", h.GetCollectorStatus)
	mux.HandleFunc("/api/v1/threat-events/search", h.SearchThreatEvents)
	mux.HandleFunc("/api/v1/threat-events/", h.GetThreatEvent)
	mux.HandleFunc("/api/v1/threat-events", h.GetThreatEvents)
	return New(mux)
}

func rpc(t *testing.T, h http.Handler, body string) map[string]interface{} {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/mcp", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var m map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatalf("non-JSON: %v", err)
	}
	return m
}

func TestMCPProtocolLaws(t *testing.T) {
	h := mcpSetup(t)
	m := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if m["error"] != nil {
		t.Fatalf("initialize: %v", m["error"])
	}
	m = rpc(t, h, `{"jsonrpc":"1.0","id":2,"method":"x"}`)
	if m["error"].(map[string]interface{})["code"].(float64) != rpcInvalidRequest {
		t.Fatal("invalid request code")
	}
	m = rpc(t, h, `{bad`)
	if m["error"].(map[string]interface{})["code"].(float64) != rpcParseError {
		t.Fatal("parse error code")
	}
	m = rpc(t, h, `{"jsonrpc":"2.0","id":3,"method":"resources/list"}`)
	if m["error"].(map[string]interface{})["code"].(float64) != rpcMethodNotFound {
		t.Fatal("unknown method code")
	}
}

func TestMCPToolsReadOnlyAndComplete(t *testing.T) {
	h := mcpSetup(t)
	m := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	res := m["result"].(map[string]interface{})
	tools := res["tools"].([]interface{})
	names := map[string]bool{}
	for _, tl := range tools {
		n := tl.(map[string]interface{})["name"].(string)
		names[n] = true
		for _, banned := range []string{"delete", "create", "run", "trigger", "exec", "shell", "fetch", "sql", "enrich"} {
			if strings.Contains(strings.ToLower(n), banned) {
				t.Fatalf("mutating/generic-shaped tool %q in a read-only surface", n)
			}
		}
	}
	for _, want := range []string{"health_get", "threat_events_list", "threat_events_search", "threat_event_get", "kev_events_ranked", "collectors_status"} {
		if !names[want] {
			t.Fatalf("tool %q missing", want)
		}
	}
	// the description quality law: an agent chooses tools by description
	// quality — every catalog entry must say more than a stub.
	for _, tl := range tools {
		d := tl.(map[string]interface{})["description"].(string)
		if len(d) < 80 {
			t.Fatalf("tool description under-sells (%d chars): %.60s", len(d), d)
		}
	}
}

// kev_events_ranked: the store's KEV slice, ranked by the composite risk
// score, honest about absence. collectors_status: the freshness receipts.
// Both are read-only projections of the same mux the HTTP API serves.
func TestMCPKevRankedAndCollectorsStatus(t *testing.T) {
	h := mcpSetup(t)
	m := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kev_events_ranked","arguments":{}}}`)
	res, ok := m["result"].(map[string]interface{})
	if !ok {
		t.Fatalf("kev_events_ranked: no result: %v", m["error"])
	}
	if _, ok := res["events"]; !ok {
		t.Fatal("kev_events_ranked: no events field")
	}
	if _, ok := res["note"]; !ok {
		t.Fatal("kev_events_ranked: the honest-absence note must always ride the answer")
	}
	m = rpc(t, h, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"collectors_status","arguments":{}}}`)
	res, ok = m["result"].(map[string]interface{})
	if !ok {
		t.Fatalf("collectors_status: no result: %v", m["error"])
	}
	if _, ok := res["collectors"]; !ok {
		t.Fatal("collectors_status: no collectors field")
	}
}

func TestMCPBoundaryLaw(t *testing.T) {
	h := mcpSetup(t)
	for _, evil := range []string{"x; rm -rf /", "x`id`", "x' OR 1=1", "http://evil/x", "a b"} {
		m := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"threat_event_get","arguments":{"id":`+quote(evil)+`}}}`)
		e, ok := m["error"].(map[string]interface{})
		if !ok || e["code"].(float64) != rpcInvalidParams {
			t.Fatalf("boundary must refuse %q, got %v", evil, m)
		}
	}
}

func TestMCPUnknownToolIsMethodNotFound(t *testing.T) {
	h := mcpSetup(t)
	m := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"collectors_run"}}`)
	if m["error"].(map[string]interface{})["code"].(float64) != rpcMethodNotFound {
		t.Fatal("mutating-shaped tool name must be absent, hence method-not-found")
	}
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
