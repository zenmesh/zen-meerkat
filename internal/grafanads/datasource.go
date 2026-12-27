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

// Package grafanads is the Grafana backend datasource for the zen-meerkat
// action queues. It speaks ONE contract: the correlate module's canonical
// queue schema (the versioned /v1 API). It knows nothing about Trivy,
// Grype, or Kubescape — the scanner that produced the rows is named in
// the response's `scanner` field and displayed as data, never queried as
// a dimension. A new scanner support means a new adapter on the module
// side; this datasource does not change.
package grafanads

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	"github.com/grafana/grafana-plugin-sdk-go/backend/instancemgmt"
	"github.com/grafana/grafana-plugin-sdk-go/data"
)

// SupportedSchemaVersion is the canonical queue schema version this
// datasource understands. The API stamps schema_version on every
// response; anything else — including absence — refuses VISIBLY (the
// honesty law): an unrecognizable shape can render a queue that does not
// exist, which is worse than an error.
const SupportedSchemaVersion = "v1"

// requestTimeout bounds every call to the module API. A hung module is
// a named error, not a stuck panel.
const requestTimeout = 10 * time.Second

// Variant is the bounded queue selector. Enumerated — there is no
// free-form URL or path input anywhere in this datasource (the same
// bounded surface the MCP tools keep).
type Variant string

const (
	VariantKEV     Variant = "kev"
	VariantNoFix   Variant = "no-fix"
	VariantFixable Variant = "fixable"
)

// Valid reports whether v is one of the three queues.
func (v Variant) Valid() bool {
	return v == VariantKEV || v == VariantNoFix || v == VariantFixable
}

// Query is the plugin's query model. Every field is an enumerated
// selector; the editors expose no free-form input.
type Query struct {
	Variant  Variant `json:"variant"`
	Severity string  `json:"severity,omitempty"` // any | critical | high | medium | low | unknown
	EPSS     string  `json:"epss,omitempty"`     // any | 0.1 | 0.25 | 0.5 | 0.75 (EPSS >= threshold)
}

// severityFilterValues are the enumerated severity selectors.
var severityFilterValues = []string{"any", "critical", "high", "medium", "low", "unknown"}

// epssFilterValues are the enumerated EPSS thresholds (any = unfiltered;
// otherwise "EPSS >= value"). Buckets, not a free-form number: the query
// surface stays bounded.
var epssFilterValues = []string{"any", "0.1", "0.25", "0.5", "0.75"}

// queuesResponse mirrors the module's canonical /v1/queues body — the
// exact shape the API contract golden pins
// (internal/correlate/testdata/canonical-queue-schema-v1.json).
type queuesResponse struct {
	SchemaVersion string     `json:"schema_version"`
	Scanner       string     `json:"scanner"`
	Variant       string     `json:"variant"`
	Rows          []QueueRow `json:"rows"`
	Truncated     bool       `json:"truncated,omitempty"`
	TruncatedAt   int        `json:"truncated_at,omitempty"`
	RecomputedAt  *time.Time `json:"recomputed_at,omitempty"`
	State         string     `json:"state"`
	Detail        string     `json:"detail"`
	Receipt       *receipt   `json:"receipt,omitempty"`
	Notes         []string   `json:"notes"`
}

// QueueRow is one canonical row: a finding joined against the threat
// store. Field vocabulary is scanner-agnostic — `scanner` names who
// produced it.
type QueueRow struct {
	CVE       string   `json:"cve"`
	Image     string   `json:"image"`
	Workload  string   `json:"workload"`
	Namespace string   `json:"namespace"`
	Severity  string   `json:"severity,omitempty"`
	CVSS      float64  `json:"cvss"`
	EPSS      *float64 `json:"epss,omitempty"`
	RiskScore float64  `json:"risk_score"`
	IsKEV     bool     `json:"is_kev"`
	KEVSince  string   `json:"kev_since,omitempty"`
	FixedIn   []string `json:"fixed_in,omitempty"`
}

// receipt is the recompute receipt carried on queues responses — the
// counts-vs-tables honesty layer: the table's rows must reconcile with
// the recompute's queue size, and a disagreement is NAMED, never smoothed.
type receipt struct {
	RecomputedAt time.Time      `json:"recomputed_at"`
	InputsHash   string         `json:"inputs_hash"`
	ReportCount  int            `json:"report_count"`
	QueueSizes   map[string]int `json:"queue_sizes"`
}

// stateResponse mirrors the canonical /v1/state body.
type stateResponse struct {
	SchemaVersion string    `json:"schema_version"`
	Scanner       string    `json:"scanner"`
	State         string    `json:"state"`
	Detail        string    `json:"detail"`
	Stale         bool      `json:"stale"`
	LastRecompute time.Time `json:"last_recompute"`
	AdapterAPIVer string    `json:"adapter_api_version"`
}

// Datasource is one configured instance: the module API's base URL and
// the optional bearer credential. The credential lives in the Grafana
// datasource's secure JSON store (encrypted at rest) — it is never
// materialized in dashboard JSON, panel queries, or exported models.
type Datasource struct {
	client *http.Client
	base   string
	bearer string
}

// NewDatasource builds the instance Grafana hands queries to.
func NewDatasource(_ context.Context, settings backend.DataSourceInstanceSettings) (instancemgmt.Instance, error) {
	opts, err := settings.HTTPClientOptions(context.Background())
	if err != nil {
		return nil, fmt.Errorf("http client options: %w", err)
	}
	// a bounded request timeout: a hung module is a named error, not a
	// stuck panel
	timeouts := httpclient.DefaultTimeoutOptions
	timeouts.Timeout = requestTimeout
	opts.Timeouts = &timeouts
	client, err := httpclient.New(opts)
	if err != nil {
		return nil, fmt.Errorf("http client: %w", err)
	}
	return &Datasource{
		client: client,
		base:   strings.TrimSuffix(settings.URL, "/"),
		// the optional bearer credential rides Grafana's encrypted secure
		// JSON store — it reaches the Authorization header and nowhere
		// else (never dashboard JSON, never the query model)
		bearer: settings.DecryptedSecureJSONData["bearerToken"],
	}, nil
}

// Dispose releases the instance (the SDK calls it on config change).
func (d *Datasource) Dispose() {}

// QueryData answers one or more panel queries. Each query is one
// variant (+ optional bounded filters) → one table frame.
func (d *Datasource) QueryData(ctx context.Context, req *backend.QueryDataRequest) (*backend.QueryDataResponse, error) {
	resp := backend.NewQueryDataResponse()
	for _, q := range req.Queries {
		resp.Responses[q.RefID] = d.query(ctx, q)
	}
	return resp, nil
}

func (d *Datasource) query(ctx context.Context, q backend.DataQuery) backend.DataResponse {
	var model Query
	if err := json.Unmarshal(q.JSON, &model); err != nil {
		return errResponse(backend.ErrorSourcePlugin, "the query model is not valid JSON for this datasource: %v", err)
	}
	if !model.Variant.Valid() {
		return errResponse(backend.ErrorSourcePlugin,
			"variant %q is not one of kev | no-fix | fixable — this datasource takes enumerated selectors only", string(model.Variant))
	}
	if !severityFilterValid(model.Severity) {
		return errResponse(backend.ErrorSourcePlugin,
			"severity filter %q is not one of %s", model.Severity, strings.Join(severityFilterValues, " | "))
	}
	if !epssFilterValid(model.EPSS) {
		return errResponse(backend.ErrorSourcePlugin,
			"EPSS filter %q is not one of %s", model.EPSS, strings.Join(epssFilterValues, " | "))
	}

	body, err := d.get(ctx, "/v1/queues?variant="+url.QueryEscape(string(model.Variant)))
	if err != nil {
		return errResponse(backend.ErrorSourceDownstream, "the correlate module is unreachable: %v", err)
	}
	var api queuesResponse
	if err := json.Unmarshal(body, &api); err != nil {
		return errResponse(backend.ErrorSourcePlugin, "the correlate module's response does not parse: %v", err)
	}
	if api.SchemaVersion != SupportedSchemaVersion {
		return errResponse(backend.ErrorSourcePlugin,
			"the module speaks queue schema %q; this datasource supports %q — upgrade the side that is older (the schema is versioned so this fails visibly instead of rendering a wrong queue)",
			api.SchemaVersion, SupportedSchemaVersion)
	}

	rows, filters := applyFilters(api.Rows, model)

	frame := rowsFrame(rows)
	frame.Name = frameName(api, model, rows, filters)
	frame.Meta = honestyMeta(api, model, rows, filters)

	return backend.DataResponse{
		Frames: data.Frames{frame},
		Status: backend.StatusOK,
	}
}

// CheckHealth is Grafana's datasource health check. It calls /v1/state
// and answers honestly: the module being reachable but not ready is OK
// WITH THE STATE NAMED — only unreachability, unparseable responses, or
// a schema mismatch are errors. "Empty" and "broken" never share a
// rendering.
func (d *Datasource) CheckHealth(ctx context.Context, _ *backend.CheckHealthRequest) (*backend.CheckHealthResult, error) {
	body, err := d.get(ctx, "/v1/state")
	if err != nil {
		return &backend.CheckHealthResult{
			Status:  backend.HealthStatusError,
			Message: fmt.Sprintf("the correlate module is unreachable: %v", err),
		}, nil
	}
	var st stateResponse
	if err := json.Unmarshal(body, &st); err != nil {
		return &backend.CheckHealthResult{
			Status:  backend.HealthStatusError,
			Message: fmt.Sprintf("the correlate module's /v1/state does not parse: %v", err),
		}, nil
	}
	if st.SchemaVersion != SupportedSchemaVersion {
		return &backend.CheckHealthResult{
			Status:  backend.HealthStatusError,
			Message: fmt.Sprintf("queue schema mismatch: the module speaks %q, this datasource supports %q — upgrade the older side", st.SchemaVersion, SupportedSchemaVersion),
		}, nil
	}
	if st.State == "ready" {
		return &backend.CheckHealthResult{
			Status:  backend.HealthStatusOk,
			Message: fmt.Sprintf("ready (scanner: %s)", st.Scanner),
		}, nil
	}
	// not-ready module states are the module's honesty, not a datasource
	// fault: healthy check, named state
	return &backend.CheckHealthResult{
		Status:  backend.HealthStatusOk,
		Message: fmt.Sprintf("module state: %s — %s", st.State, st.Detail),
	}, nil
}

// get performs the bounded GET against the module API (read-only, one
// path per call, no user-controlled path components beyond the escaped
// variant).
func (d *Datasource) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.base+path, nil)
	if err != nil {
		return nil, err
	}
	if d.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+d.bearer)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s answered %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body[:min(len(body), 200)])))
	}
	return body, nil
}

// applyFilters applies the bounded severity/EPSS selectors. The EPSS
// filter keeps the absence law: a row with no EPSS observation is
// excluded by a threshold — absence is not zero.
func applyFilters(rows []QueueRow, q Query) ([]QueueRow, map[string]string) {
	filters := map[string]string{"severity": q.Severity, "epss": q.EPSS}
	if (q.Severity == "" || q.Severity == "any") && (q.EPSS == "" || q.EPSS == "any") {
		return rows, filters
	}
	var epssMin float64
	if q.EPSS != "" && q.EPSS != "any" {
		epssMin, _ = strconv.ParseFloat(q.EPSS, 64)
	}
	out := make([]QueueRow, 0, len(rows))
	for _, r := range rows {
		if q.Severity != "" && q.Severity != "any" {
			sev := strings.ToLower(r.Severity)
			if q.Severity == "unknown" {
				if sev != "" && sev != "unknown" {
					continue
				}
			} else if sev != q.Severity {
				continue
			}
		}
		if epssMin > 0 {
			if r.EPSS == nil || *r.EPSS < epssMin {
				continue
			}
		}
		out = append(out, r)
	}
	return out, filters
}

// honestyMeta is the honesty layer riding the frame metadata: state,
// detail, scanner identity, the boundary notes, and the counts-vs-tables
// finding — a panel that says 16 and a table that says 12 is a finding,
// not a cosmetic difference.
func honestyMeta(api queuesResponse, q Query, rows []QueueRow, filters map[string]string) *data.FrameMeta {
	return &data.FrameMeta{
		PreferredVisualization: data.VisTypeTable,
		Custom: map[string]interface{}{
			"state":          api.State,
			"detail":         api.Detail,
			"scanner":        api.Scanner,
			"schema_version": api.SchemaVersion,
			"recomputed_at":  api.RecomputedAt,
			"truncated":      api.Truncated,
			"truncated_at":   api.TruncatedAt,
			"notes":          api.Notes,
			"filters":        filters,
			"expected_count": expectedCount(api, string(q.Variant)),
			"count_mismatch": countMismatch(api, string(q.Variant), rows, filters),
		},
	}
}

// rowsFrame builds the table frame from canonical rows. Column order is
// operator-first: what it is, where it runs, how bad, what to do.
func rowsFrame(rows []QueueRow) *data.Frame {
	fixedIn := make([]string, len(rows))
	epss := make([]*float64, len(rows))
	for i, r := range rows {
		fixedIn[i] = strings.Join(r.FixedIn, ", ")
		epss[i] = r.EPSS
	}
	frame := data.NewFrame("rows",
		data.NewField("cve", nil, cveColumn(rows)),
		data.NewField("image", nil, imageColumn(rows)),
		data.NewField("workload", nil, workloadColumn(rows)),
		data.NewField("namespace", nil, namespaceColumn(rows)),
		data.NewField("severity", nil, severityColumn(rows)),
		data.NewField("cvss", nil, cvssColumn(rows)),
		data.NewField("epss", nil, epss),
		data.NewField("risk_score", nil, riskColumn(rows)),
		data.NewField("kev", nil, kevColumn(rows)),
		data.NewField("kev_since", nil, kevSinceColumn(rows)),
		data.NewField("fixed_in", nil, fixedIn),
	)
	return frame
}

// frameName carries the honest verdict in the one string every panel
// shows: variant, module state, and — when they apply — the truncation,
// the active filters, and the counts-vs-tables finding.
func frameName(api queuesResponse, q Query, rows []QueueRow, filters map[string]string) string {
	name := fmt.Sprintf("%s queue — state: %s", q.Variant, api.State)
	if api.Truncated {
		name += fmt.Sprintf(" — truncated at %d rows", api.TruncatedAt)
	}
	if filters["severity"] != "" && filters["severity"] != "any" || filters["epss"] != "" && filters["epss"] != "any" {
		name += fmt.Sprintf(" — filtered: severity=%s, epss≥%s", filters["severity"], filters["epss"])
	}
	if m := countMismatch(api, string(q.Variant), rows, filters); m != "" {
		name += " — " + m
	}
	return name
}

// expectedCount is the recompute's queue size for the variant (the
// count the dashboard's stat shows).
func expectedCount(api queuesResponse, variant string) interface{} {
	if api.Receipt == nil {
		return nil
	}
	if api.Receipt.QueueSizes == nil {
		return nil
	}
	return api.Receipt.QueueSizes[variant]
}

// countMismatch names the counts-vs-tables disagreement as a finding.
// Truncation and active filters legitimately explain row-count
// differences; anything else — a table smaller than the recompute
// counted — is surfaced, never smoothed over.
func countMismatch(api queuesResponse, variant string, rows []QueueRow, filters map[string]string) string {
	if api.Receipt == nil || api.Receipt.QueueSizes == nil {
		return ""
	}
	expected, ok := api.Receipt.QueueSizes[variant]
	if !ok || expected == len(rows) {
		return ""
	}
	if api.Truncated {
		return ""
	}
	if filters["severity"] != "" && filters["severity"] != "any" || filters["epss"] != "" && filters["epss"] != "any" {
		return ""
	}
	return fmt.Sprintf("⚠ counts disagree: table shows %d rows, the last recompute counted %d — investigate before trusting either", len(rows), expected)
}

// errResponse formats a typed failure for the panel.
func errResponse(src backend.ErrorSource, format string, args ...interface{}) backend.DataResponse {
	return backend.ErrDataResponseWithSource(backend.StatusInternal, src, fmt.Sprintf(format, args...))
}

func severityFilterValid(v string) bool {
	return v == "" || contains(severityFilterValues, v)
}

func epssFilterValid(v string) bool {
	return v == "" || contains(epssFilterValues, v)
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func cveColumn(rows []QueueRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.CVE
	}
	return out
}

func imageColumn(rows []QueueRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.Image
	}
	return out
}

func workloadColumn(rows []QueueRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.Workload
	}
	return out
}

func namespaceColumn(rows []QueueRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.Namespace
	}
	return out
}

func severityColumn(rows []QueueRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.Severity
	}
	return out
}

func cvssColumn(rows []QueueRow) []float64 {
	out := make([]float64, len(rows))
	for i, r := range rows {
		out[i] = r.CVSS
	}
	return out
}

func riskColumn(rows []QueueRow) []float64 {
	out := make([]float64, len(rows))
	for i, r := range rows {
		out[i] = r.RiskScore
	}
	return out
}

func kevColumn(rows []QueueRow) []bool {
	out := make([]bool, len(rows))
	for i, r := range rows {
		out[i] = r.IsKEV
	}
	return out
}

func kevSinceColumn(rows []QueueRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.KEVSince
	}
	return out
}
