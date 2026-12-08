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
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
)

const (
	ProtocolVersion = "2024-11-05"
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
		{Name: "health_get", Description: "Service health (read-only).", InputSchema: str(nil)},
		{Name: "threat_events_list", Description: "List recent threat events (read-only, bounded).", InputSchema: str(map[string]string{"query": "optional bounded filter"})},
		{Name: "threat_events_search", Description: "Search threat events by term (read-only).", InputSchema: str(map[string]string{"q": "search term"}, "q")},
		{Name: "threat_event_get", Description: "One threat event by id (read-only).", InputSchema: str(map[string]string{"id": "event identifier"}, "id")},
	}
}
