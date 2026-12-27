// Copyright 2026 Zen Mesh
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package correlate

import (
	"encoding/json"
	"net/http"
)

// maxAPIRows bounds the API payload: typical queues are small (a few
// entries); a queue larger than this is truncated WITH the explicit
// truncation note — the dashboard displays both.
const maxAPIRows = 200

// Server exposes the module's read-only API:
//
//	GET /v1/queues?variant=kev|no-fix|fixable   the row-level queue
//	GET /v1/receipt                             the last recompute receipt
//	GET /v1/state                               the module state (honesty)
//	GET /metrics                                the bounded metrics
type Server struct {
	engine *Engine
	mux    *http.ServeMux
}

// NewServer builds the API server over the engine.
func NewServer(e *Engine) *Server {
	s := &Server{engine: e, mux: http.NewServeMux()}
	s.mux.HandleFunc("/v1/queues", s.queues)
	s.mux.HandleFunc("/v1/receipt", s.receipt)
	s.mux.HandleFunc("/v1/state", s.state)
	s.mux.Handle("/metrics", MetricsHandler())
	return s
}

// corsHeaders adds the read-only CORS policy to every response. Only GET
// is allowed — the module has no write paths to expose. The dashboard's
// browser-side table panels fetch the API directly; the read-only data
// carries no credentials, so an open policy on read-only GETs is the
// designed surface.
func corsHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		corsHeaders(w)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	corsHeaders(w)
	s.mux.ServeHTTP(w, r)
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) queues(w http.ResponseWriter, r *http.Request) {
	variant := r.URL.Query().Get("variant")
	if variant == "" {
		variant = "kev"
	}
	if variant != "kev" && variant != "no-fix" && variant != "fixable" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "variant must be kev | no-fix | fixable"})
		return
	}
	queues, receipt, state, detail := s.engine.Snapshot()
	q, ok := queues[variant]
	if !ok {
		// the honest non-ready state: the module names what is missing
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"variant": variant,
			"rows":    []QueueRow{},
			"state":   state,
			"detail":  detail,
			"notes": []string{
				"fix data boundary: the FIXED IN field is scanner-sourced (the fixed versions reported for the scanned artifacts); meerkat's enrichment does not carry fix data — an empty cell means no fix listed",
				"scope note: a CVE missing here can mean an undetected package (a runtime unpacked from a tarball, a scanner that did not run) — never that none exist",
			},
		})
		_ = receipt
		return
	}
	truncated := len(q.Rows) > maxAPIRows
	if truncated {
		q.Rows = q.Rows[:maxAPIRows]
	}
	q.Truncated = truncated
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"variant":       q.Variant,
		"rows":          q.Rows,
		"truncated":     q.Truncated,
		"truncated_at":  maxAPIRows,
		"recomputed_at": q.RecomputedAt,
		"state":         state,
		"detail":        detail,
		"receipt":       receipt,
		"notes": []string{
			"fix data boundary: the FIXED IN field is scanner-sourced (the fixed versions reported for the scanned artifacts); meerkat's enrichment does not carry fix data — an empty cell means no fix listed",
			"scope note: a CVE missing here can mean an undetected package (a runtime unpacked from a tarball, a scanner that did not run) — never that none exist",
		},
	})
}

func (s *Server) receipt(w http.ResponseWriter, _ *http.Request) {
	_, receipt, state, detail := s.engine.Snapshot()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"receipt": receipt,
		"state":   state,
		"detail":  detail,
	})
}

func (s *Server) state(w http.ResponseWriter, _ *http.Request) {
	_, _, state, detail := s.engine.Snapshot()
	stale, lastAt := s.engine.StaleSince()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"state":               state,
		"detail":              detail,
		"stale":               stale,
		"last_recompute":      lastAt,
		"adapter_api_version": AdapterAPIVersion,
	})
}
