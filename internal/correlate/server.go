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
	"time"
)

// maxAPIRows bounds the API payload: typical queues are small (a few
// entries); a queue larger than this is truncated WITH the explicit
// truncation note — the dashboard displays both.
const maxAPIRows = 200

// APIVersion is the version of the canonical queue schema these
// responses speak. It is stamped on every response; a consumer that
// does not recognize the version it receives refuses visibly instead of
// parsing blind. The scanner adapters carry their own contract version
// (AdapterAPIVersion) — this one is the queue/API contract, the layer
// every consumer reads regardless of which scanner feeds the queues.
//
// v1: the shape below (scanner-agnostic by design — the fields describe
// a finding joined against the threat store, never a specific scanner's
// vocabulary; the scanner that produced the rows is named in the
// `scanner` field, a piece of data, not a query dimension).
const APIVersion = "v1"

// apiNotes are the boundary notes carried on every queues response: the
// fix-state provenance and the detection scope. They are part of the
// contract — consumers surface them, never paraphrase them away.
func apiNotes() []string {
	return []string{
		"fix data boundary: the FIXED IN field is scanner-sourced (the fixed versions reported for the scanned artifacts); meerkat's enrichment does not carry fix data — an empty cell means no fix listed",
		"scope note: a CVE missing here can mean an undetected package (a runtime unpacked from a tarball, a scanner that did not run) — never that none exist",
	}
}

// queuesResponse is the canonical GET /v1/queues body. One struct is the
// contract: the server marshals it, the conformance golden is written
// from it, and every consumer decodes it — there is no second shape.
// Optional fields (truncation, receipt) are omitted, never zero-faked.
type queuesResponse struct {
	SchemaVersion string     `json:"schema_version"`
	Scanner       string     `json:"scanner"`
	Variant       string     `json:"variant"`
	Rows          []QueueRow `json:"rows"`
	Truncated     bool       `json:"truncated,omitempty"`
	TruncatedAt   int        `json:"truncated_at,omitempty"`
	RecomputedAt  *time.Time `json:"recomputed_at,omitempty"`
	State         State      `json:"state"`
	Detail        string     `json:"detail"`
	Receipt       *Receipt   `json:"receipt,omitempty"`
	Notes         []string   `json:"notes"`
}

// stateResponse is the canonical GET /v1/state body.
type stateResponse struct {
	SchemaVersion string    `json:"schema_version"`
	Scanner       string    `json:"scanner"`
	State         State     `json:"state"`
	Detail        string    `json:"detail"`
	Stale         bool      `json:"stale"`
	LastRecompute time.Time `json:"last_recompute"`
	AdapterAPIVer string    `json:"adapter_api_version"`
}

// receiptResponse is the canonical GET /v1/receipt body.
type receiptResponse struct {
	SchemaVersion string  `json:"schema_version"`
	Scanner       string  `json:"scanner"`
	Receipt       Receipt `json:"receipt"`
	State         State   `json:"state"`
	Detail        string  `json:"detail"`
}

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
	resp := queuesResponse{
		SchemaVersion: APIVersion,
		Scanner:       s.engine.ScannerName(),
		Variant:       variant,
		Rows:          []QueueRow{},
		State:         state,
		Detail:        detail,
		Notes:         apiNotes(),
	}
	q, ok := queues[variant]
	if !ok {
		// the honest non-ready state: the module names what is missing
		writeJSON(w, http.StatusOK, resp)
		return
	}
	truncated := len(q.Rows) > maxAPIRows
	rows := q.Rows
	if truncated {
		rows = q.Rows[:maxAPIRows]
	}
	at := q.RecomputedAt
	resp.Rows = rows
	resp.Truncated = truncated
	resp.TruncatedAt = maxAPIRows
	resp.RecomputedAt = &at
	resp.Receipt = &receipt
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) receipt(w http.ResponseWriter, _ *http.Request) {
	r, state, detail := s.engine.SnapshotReceipt()
	writeJSON(w, http.StatusOK, receiptResponse{
		SchemaVersion: APIVersion,
		Scanner:       s.engine.ScannerName(),
		Receipt:       r,
		State:         state,
		Detail:        detail,
	})
}

func (s *Server) state(w http.ResponseWriter, _ *http.Request) {
	_, _, state, detail := s.engine.Snapshot()
	stale, lastAt := s.engine.StaleSince()
	writeJSON(w, http.StatusOK, stateResponse{
		SchemaVersion: APIVersion,
		Scanner:       s.engine.ScannerName(),
		State:         state,
		Detail:        detail,
		Stale:         stale,
		LastRecompute: lastAt,
		AdapterAPIVer: AdapterAPIVersion,
	})
}
