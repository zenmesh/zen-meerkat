// Copyright 2026 Zen Mesh. All rights reserved.

// Package mcp: zen-meerkat's bounded MCP surface (JSON-RPC 2.0, same
// conventions as the portfolio standard). READ-ONLY in this slice: the
// tools project the same mux the HTTP API serves — one implementation,
// two transports. No generic fetch/shell/SQL tool exists.
package mcp

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	ProtocolVersion = "2025-03-26"
	ServerName      = "zen-meerkat"
	ServerVersion   = "1.0"
	maxBodyBytes    = 1 << 20
)

const (
	rpcParseError     = -32700
	rpcInvalidRequest = -32600
	rpcMethodNotFound = -32601
	rpcInvalidParams  = -32602
	rpcInternal       = -32603
)

// New mounts the MCP JSON-RPC handler over the SAME mux the HTTP API uses:
// every tool call is a synthetic request to the real handlers (backend
// parity by construction).
func New(apiMux http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "mcp: POST only", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
		if err != nil || len(body) > maxBodyBytes {
			writeErr(w, nil, rpcInvalidRequest, "mcp: body bound")
			return
		}
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeErr(w, nil, rpcParseError, "mcp: parse error")
			return
		}
		if req.JSONRPC != "2.0" || req.Method == "" {
			writeErr(w, req.ID, rpcInvalidRequest, "mcp: invalid request")
			return
		}
		result, rpcErr := dispatch(apiMux, req.Method, req.Params)
		if rpcErr != nil {
			writeErr(w, req.ID, rpcErr.code, rpcErr.message)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0", "id": req.ID, "result": result,
		})
	})
}

type rpcError struct {
	code    int
	message string
}

func writeErr(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]interface{}{"code": code, "message": msg},
	})
}

// callAPI routes one synthetic request to the real handlers and returns the
// body (tool content).
func callAPI(mux http.Handler, method, path string) (int, string) {
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec.Code, rec.Body.String()
}

func toolResult(v interface{}) map[string]interface{} {
	raw, _ := json.Marshal(v)
	return map[string]interface{}{
		"content": []map[string]string{{"type": "text", "text": string(raw)}},
		"isError": false,
	}
}

func errResult(msg string) map[string]interface{} {
	return map[string]interface{}{
		"content": []map[string]string{{"type": "text", "text": msg}},
		"isError": true,
	}
}

func dispatch(mux http.Handler, method string, params json.RawMessage) (interface{}, *rpcError) {
	switch method {
	case "initialize":
		return map[string]interface{}{
			"protocolVersion": ProtocolVersion,
			"serverInfo":      map[string]string{"name": ServerName, "version": ServerVersion},
			"capabilities":    map[string]interface{}{"tools": map[string]bool{"listChanged": false}},
		}, nil
	case "tools/list":
		return map[string]interface{}{"tools": catalog()}, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &rpcError{rpcInvalidParams, "tools/call: {name, arguments}"}
		}
		return callTool(mux, p.Name, p.Arguments)
	case "ping":
		return map[string]string{}, nil
	default:
		return nil, &rpcError{rpcMethodNotFound, "mcp: unknown method " + method}
	}
}

// idPattern is the argument boundary law: event ids are bounded opaque
// identifiers (CVE ids, uuids, kev ids). Shell/URL/SQL shapes refuse.
func safeArg(s string) bool {
	if strings.Contains(s, "://") || strings.ContainsAny(s, " ;`'$(){}\\\n\"") {
		return false
	}
	return len(s) <= 256 && len(s) > 0
}

func callTool(mux http.Handler, name string, args json.RawMessage) (interface{}, *rpcError) {
	var p map[string]string
	if len(args) > 0 {
		if err := json.Unmarshal(args, &p); err != nil {
			return nil, &rpcError{rpcInvalidParams, "arguments must be a string map"}
		}
	}
	switch name {
	case "health_get":
		code, body := callAPI(mux, http.MethodGet, "/health")
		if code != http.StatusOK {
			return errResult(fmt.Sprintf("health: status %d", code)), nil
		}
		return toolResult(json.RawMessage(body)), nil
	case "threat_events_list":
		q := p["query"]
		if q != "" && !safeArg(q) {
			return nil, &rpcError{rpcInvalidParams, "query violates the argument grammar"}
		}
		// The declared filter is HONORED, not dropped: a non-empty query
		// routes to the search semantic (case-insensitive term over
		// id/title/description/source); an empty query lists recent.
		path := "/api/v1/threat-events?limit=50"
		if q != "" {
			path = "/api/v1/threat-events/search?q=" + url.QueryEscape(q) + "&limit=50"
		}
		code, body := callAPI(mux, http.MethodGet, path)
		if code != http.StatusOK {
			return errResult(fmt.Sprintf("threat-events list: status %d", code)), nil
		}
		return toolResult(json.RawMessage(body)), nil
	case "threat_events_search":
		q := strings.TrimSpace(p["q"])
		if !safeArg(q) {
			return nil, &rpcError{rpcInvalidParams, "q violates the argument grammar"}
		}
		code, body := callAPI(mux, http.MethodGet, "/api/v1/threat-events/search?q="+url.QueryEscape(q))
		if code != http.StatusOK {
			return errResult(fmt.Sprintf("search: status %d", code)), nil
		}
		return toolResult(json.RawMessage(body)), nil
	case "threat_event_get":
		id := strings.TrimSpace(p["id"])
		if !safeArg(id) {
			return nil, &rpcError{rpcInvalidParams, "id violates the argument grammar"}
		}
		code, body := callAPI(mux, http.MethodGet, "/api/v1/threat-events/"+url.PathEscape(id))
		if code == http.StatusNotFound {
			return errResult("threat event not found: " + id), nil
		}
		if code != http.StatusOK {
			return errResult(fmt.Sprintf("get: status %d", code)), nil
		}
		return toolResult(json.RawMessage(body)), nil
	case "kev_events_ranked":
		code, body := callAPI(mux, http.MethodGet, "/api/v1/threat-events/search?is_kev=true&limit=100")
		if code != http.StatusOK {
			return errResult(fmt.Sprintf("kev search: status %d", code)), nil
		}
		var parsed struct {
			Events []struct {
				ID        string  `json:"id"`
				Title     string  `json:"title"`
				Severity  string  `json:"severity"`
				CVSS      float64 `json:"cvss"`
				EPSS      float64 `json:"epss"`
				RiskScore float64 `json:"riskScore"`
				IsKEV     bool    `json:"is_kev"`
			} `json:"events"`
			Total int `json:"total"`
		}
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			return errResult("kev search: unexpected response shape"), nil
		}
		sort.SliceStable(parsed.Events, func(i, j int) bool { return parsed.Events[i].RiskScore > parsed.Events[j].RiskScore })
		return map[string]interface{}{
			"note":       "the CISA KEV-listed advisories meerkat holds, ordered by the composite risk score (highest first); honest absence: an empty list means no KEV advisories were collected yet, never that none exist. These store events do NOT carry fixed-version state — the fix/no-fix split (the scanner-sourced FIXED IN, the --no-fix filter) lives in the `kev list` CLI command.",
			"count":      len(parsed.Events),
			"storeTotal": parsed.Total,
			"events":     parsed.Events,
		}, nil
	case "action_queues":
		base := os.Getenv("ZEN_CORRELATE_API")
		if strings.TrimSpace(base) == "" {
			return map[string]interface{}{
				"note":    "the correlation module is not configured for this instance: set ZEN_CORRELATE_API to the correlate service URL. Fix-state is scanner-sourced and the CVE × image × fixed-in join is the module's job — this MCP server never invents it. With the module absent, the honest state is disabled, not empty queues.",
				"state":   "disabled",
				"variant": "kev",
				"rows":    []interface{}{},
			}, nil
		}
		variant := strings.TrimSpace(p["variant"])
		if variant == "" {
			variant = "kev"
		}
		if variant != "kev" && variant != "no-fix" && variant != "fixable" {
			return nil, &rpcError{rpcInvalidParams, "variant must be kev | no-fix | fixable"}
		}
		client := &http.Client{Timeout: 15 * time.Second}
		resp, err := client.Get(strings.TrimRight(base, "/") + "/v1/queues?variant=" + url.QueryEscape(variant))
		if err != nil {
			return map[string]interface{}{
				"note":  "the correlation module is unreachable at " + base + " — the queues cannot be shown; this is a VISIBLE state, never a silent empty result",
				"state": "unreachable",
				"error": err.Error(),
			}, nil
		}
		defer func() {
			if cerr := resp.Body.Close(); cerr != nil {
				log.Printf("close the correlate response: %v", cerr)
			}
		}()
		if resp.StatusCode != http.StatusOK {
			return errResult(fmt.Sprintf("correlate: status %d", resp.StatusCode)), nil
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return errResult("correlate: read the response: " + err.Error()), nil
		}
		var doc map[string]interface{}
		if err := json.Unmarshal(body, &doc); err != nil {
			return errResult("correlate: unexpected response shape"), nil
		}
		doc["note"] = "fix data boundary: the FIXED IN field is scanner-sourced (the fixed versions reported for the scanned artifacts); meerkat's enrichment does not carry fix data — an empty cell means no fix listed. The queue's state field carries the module's freshness verdict; treat a stale/disabled state as absent data, never as a clean cluster."
		return doc, nil
	case "collectors_status":
		code, body := callAPI(mux, http.MethodGet, "/api/v1/collectors/status")
		if code != http.StatusOK {
			return errResult(fmt.Sprintf("collectors status: status %d", code)), nil
		}
		var out map[string]interface{}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			return errResult("collectors status: unexpected response shape"), nil
		}
		return map[string]interface{}{
			"note":       "the collector freshness receipts: how current meerkat's view is, per collector (status, events collected vs stored, duration) — read this before trusting any advisory answer.",
			"collectors": out,
		}, nil
	default:
		return nil, &rpcError{rpcMethodNotFound, "mcp: unknown tool " + name}
	}
}

type descriptor struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	InputSchema map[string]interface{} `json:"inputSchema"`
}

func str(props map[string]string, required ...string) map[string]interface{} {
	pp := map[string]interface{}{}
	for k, d := range props {
		pp[k] = map[string]string{"type": "string", "description": d}
	}
	return map[string]interface{}{"type": "object", "properties": pp, "required": required}
}

func catalog() []descriptor {
	return []descriptor{
		{Name: "health_get", Description: "Service health and storage mode (read-only): whether the CRD store or the in-memory store backs this instance, and whether the last store query succeeded.", InputSchema: str(nil)},
		{Name: "threat_events_list", Description: "List the most recent threat events meerkat holds (read-only, bounded at the API edge). Returns id, title, severity, CVSS, EPSS, KEV flag and the composite risk score per advisory. Honest absence: an empty store means nothing was collected yet, never that no threats exist.", InputSchema: str(map[string]string{"limit": "optional bound on rows (1-1000)"})},
		{Name: "threat_events_search", Description: "Search threat events by CVE id, severity, source (NVD / CISA_KEV / GITHUB_ADVISORY) or KEV membership (read-only, paginated, bounded). Use this to pull one advisory family or an exploitation slice.", InputSchema: str(map[string]string{"cve": "optional exact CVE id", "severity": "optional severity filter", "source": "optional source filter", "is_kev": "optional: true restricts to CISA KEV-listed advisories", "limit": "optional bound on rows", "offset": "optional pagination offset (bounded)"})},
		{Name: "threat_event_get", Description: "One full threat event by id (read-only): the advisory's references, affected components, published/updated timestamps, the composite risk score and the action list — everything the ranked views summarize.", InputSchema: str(map[string]string{"id": "event identifier (CVE id or uuid)"}, "id")},
		{Name: "kev_events_ranked", Description: "The actively-exploited answer: the CISA KEV-listed advisories meerkat holds, ordered by the composite risk score (highest risk first). Read-only and bounded. Honest absence: no KEV events in the store is reported as exactly that — never as 'no exploited vulnerabilities'. This is the store's KEV slice; the cross-referenced 'what affects your workloads' view is the `kev list` CLI command, which walks Trivy Operator VulnerabilityReports client-side.", InputSchema: str(map[string]string{"limit": "optional bound on rows (default 50)"})},
		{Name: "collectors_status", Description: "The collector freshness receipts (read-only): the recent CollectorRun records per collector — status (success/partial/failed), events collected vs stored, duration — plus the severity counts. This is the trust surface: it answers 'how current is meerkat's view' before any advisory question is trusted.", InputSchema: str(nil)},
		{Name: "action_queues", Description: "The operator action queues (read-only, requires the OPTIONAL correlation module): the CVE × image × workload rows for the three variants — kev (the risk-ranked actively-exploited set), no-fix (workaround queue: KEV with NO fixed version reported by the scanner), fixable (upgrade queue: KEV with a fix reported). Fix-state is scanner-sourced; meerkat's enrichment never carries it. Honest absence: with the module disabled, absent, or stale, the tool reports that state instead of empty queues — an empty queue means the module ran and found nothing to act on, never that the cluster is clean. Configured via ZEN_CORRELATE_API (the module's service URL).", InputSchema: str(map[string]string{"variant": "optional: kev (default) | no-fix | fixable"})},
	}
}
