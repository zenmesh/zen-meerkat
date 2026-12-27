/*
Copyright 2026 Zen Mesh

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package grafanads

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"

	"github.com/zenmesh/zen-meerkat/internal/cli"
	"github.com/zenmesh/zen-meerkat/internal/correlate"
)

// THE DIFFERENTIAL LAW for the datasource (the owner's acceptance):
// plugin table rows equal CLI partitions for the same cluster state.
// The chain: the shared fixture → the trivy adapter → the module's
// buildQueues (already differential-tested against cli.MergeObservations
// in internal/correlate) → the canonical API JSON → THIS datasource's
// decoder + frame builder → the frame rows must match the CLI's
// partition per variant. The CLI remains the oracle; the datasource is
// one more consumer of the same truth.
func TestDatasourceRowsMatchCLIPartition(t *testing.T) {
	half := 0.5
	fixtures := correlate.DifferentialFixtures()

	// the CLI path (the oracle)
	cliFindings := cli.ExtractObservations(fixtures)
	cliEnrich := map[string]cli.Enrichment{
		"CVE-2026-0001": {IsKEV: true, RiskScore: 92, EPSS: &half},
		"CVE-2026-0002": {IsKEV: true, RiskScore: 70},
	}
	cliKev := cli.MergeObservations(cliFindings, cliEnrich, false, 0, 0, false, false)
	cliNoFix := cli.MergeObservations(cliFindings, cliEnrich, false, 0, 0, true, false)
	cliFixable := cli.MergeObservations(cliFindings, cliEnrich, false, 0, 0, false, true)

	// the module path → the canonical API JSON (the bytes the server writes)
	var obs []correlate.Observation
	for i := range fixtures {
		rows, err := correlate.TrivyAdapter{}.ParseReport(&fixtures[i])
		if err != nil {
			t.Fatalf("the adapter failed on fixture %d: %v", i, err)
		}
		obs = append(obs, rows...)
	}
	modEnrich := map[string]correlate.KevEnrichment{
		"CVE-2026-0001": {IsKEV: true, RiskScore: 92, EPSS: &half},
		"CVE-2026-0002": {IsKEV: true, RiskScore: 70},
	}
	modQueues := correlate.BuildQueuesForTests(obs, modEnrich)

	for _, tc := range []struct {
		variant Variant
		want    map[string]bool
	}{
		{VariantKEV, cveSetFromFindings(cliKev)},
		{VariantNoFix, cveSetFromFindings(cliNoFix)},
		{VariantFixable, cveSetFromFindings(cliFixable)},
	} {
		body := correlate.MarshalQueuesResponseForTests(t, modQueues, string(tc.variant))
		rows, api := decodeRows(t, body)
		if api.SchemaVersion != SupportedSchemaVersion {
			t.Fatalf("the API JSON did not stamp schema_version %q", SupportedSchemaVersion)
		}
		got := map[string]bool{}
		for _, r := range rows {
			got[r.CVE] = true
		}
		if len(got) != len(tc.want) {
			t.Fatalf("%s: the CLI produced %d rows, the datasource decoded %d — the differential drifted",
				tc.variant, len(tc.want), len(got))
		}
		for cve := range tc.want {
			if !got[cve] {
				t.Errorf("%s: the CLI has %s but the datasource's frame does not", tc.variant, cve)
			}
		}
		if len(rows) == 0 {
			t.Fatalf("%s: the fixture stopped exercising the datasource rows", tc.variant)
		}
	}
}

// THE CONFORMANCE MIRROR (the scanner-agnostic law): the datasource
// consumes the canonical schema golden — the exact artifact the
// correlate module pins — and its decode must survive it byte-honestly:
// rows in order, the scanner named, the boundary notes carried.
func TestDatasourceConsumesCanonicalGolden(t *testing.T) {
	golden := filepath.Join("..", "correlate", "testdata", "canonical-queue-schema-v1.json")
	body, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("the contract golden is missing: %v — the consumer and the producer must share the artifact", err)
	}

	rows, api := decodeRows(t, body)

	if api.SchemaVersion != SupportedSchemaVersion {
		t.Errorf("golden schema_version %q != supported %q", api.SchemaVersion, SupportedSchemaVersion)
	}
	if api.Scanner == "" {
		t.Errorf("the golden names no scanner — scanner identity is data the datasource displays")
	}
	if len(api.Notes) < 2 {
		t.Errorf("the boundary notes did not survive the decode")
	}
	if len(rows) != 2 {
		t.Fatalf("the golden's kev queue carries 2 rows; the datasource decoded %d", len(rows))
	}
	if rows[0].CVE != "CVE-2026-0001" || rows[1].CVE != "CVE-2026-0002" {
		t.Errorf("row order drifted: %v", rows)
	}
	if rows[0].EPSS == nil || *rows[0].EPSS != 0.5 {
		t.Errorf("the nullable EPSS did not survive: %+v", rows[0].EPSS)
	}
	if rows[1].EPSS != nil {
		t.Errorf("a row with no EPSS observation decoded as present (absence is not zero): %+v", rows[1].EPSS)
	}
	if len(rows[0].FixedIn) != 1 || rows[0].FixedIn[0] != "1.25.4" {
		t.Errorf("fixed_in did not survive: %+v", rows[0].FixedIn)
	}

	// the frame carries the honesty layer in its metadata
	frame := rowsFrame(rows)
	q := Query{Variant: VariantKEV}
	frame.Meta = honestyMeta(api, q, rows, map[string]string{"severity": "any", "epss": "any"})
	custom := frame.Meta.Custom.(map[string]interface{})
	if custom["scanner"] != "trivy" {
		t.Errorf("the frame metadata lost the scanner identity: %v", custom["scanner"])
	}
	if custom["state"] != "ready" {
		t.Errorf("the frame metadata lost the module state: %v", custom["state"])
	}
}

func TestSchemaMismatchFailsVisibly(t *testing.T) {
	// a module speaking an unknown schema version must refuse with a
	// visible error — an unrecognizable shape can render a queue that
	// does not exist, which is worse than an error
	srv := moduleServer(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v1/queues") {
			t.Fatalf("the datasource requested %s — it speaks the /v1 API only", r.URL.Path)
		}
		body := `{"schema_version":"v2","scanner":"trivy","variant":"kev","rows":[],"state":"ready","detail":"","notes":[]}`
		_, _ = w.Write([]byte(body))
	})
	d := testDatasource(t, srv.URL)

	resp := d.query(context.Background(), queryModel(t, string(VariantKEV)))
	if resp.Error == nil {
		t.Fatal("schema v2 rendered without error — the versioned contract failed closed")
	}
	if !strings.Contains(resp.Error.Error(), `schema "v2"`) {
		t.Errorf("the error does not name the mismatch: %v", resp.Error)
	}
}

func TestMissingSchemaStampFailsVisibly(t *testing.T) {
	srv := moduleServer(t, func(w http.ResponseWriter, _ *http.Request) {
		// an OLD module (pre-schema-version) — absence is a mismatch
		_, _ = w.Write([]byte(`{"variant":"kev","rows":[],"state":"ready","detail":"","notes":[]}`))
	})
	d := testDatasource(t, srv.URL)

	resp := d.query(context.Background(), queryModel(t, string(VariantKEV)))
	if resp.Error == nil {
		t.Fatal("a response with no schema stamp rendered without error — absence must refuse visibly")
	}
}

func TestVariantAndFiltersAreBounded(t *testing.T) {
	for _, tc := range []struct {
		variant, severity, epss string
		wantErr                 bool
	}{
		{"kev", "", "", false},
		{"no-fix", "critical", "0.25", false},
		{"fixable", "unknown", "any", false},
		{"", "", "", true},
		{"all", "", "", true},
		{"../../etc/passwd", "", "", true},
		{"kev", "severity>=high", "", true},
		{"kev", "", "epss:0.5", true},
	} {
		q := Query{Variant: Variant(tc.variant), Severity: tc.severity, EPSS: tc.epss}
		err := validateQuery(q)
		if tc.wantErr && err == nil {
			t.Errorf("variant=%q severity=%q epss=%q passed — the query surface must stay enumerated", tc.variant, tc.severity, tc.epss)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("variant=%q severity=%q epss=%q refused: %v", tc.variant, tc.severity, tc.epss, err)
		}
	}
}

func TestFiltersRespectAbsenceLaw(t *testing.T) {
	// EPSS absence is not zero: a threshold filter excludes the row with
	// no observation — a nil EPSS must never satisfy "EPSS >= 0.1"
	high, zero := 0.9, 0.0
	rows := []QueueRow{
		{CVE: "CVE-HIGH", EPSS: &high},
		{CVE: "CVE-ZERO", EPSS: &zero},
		{CVE: "CVE-ABSENT", EPSS: nil},
	}

	got, filters := applyFilters(rows, Query{Variant: VariantKEV, Severity: "any", EPSS: "0.1"})
	if len(got) != 1 || got[0].CVE != "CVE-HIGH" {
		t.Errorf("the EPSS threshold kept %v — absence is not zero, only an observed EPSS >= the threshold passes", cves(got))
	}
	if filters["epss"] != "0.1" {
		t.Errorf("the active filter is not recorded: %v", filters)
	}

	// severity=unknown keeps rows whose severity is empty or literally unknown
	unknownRows := []QueueRow{
		{CVE: "CVE-NO-SEV", Severity: ""},
		{CVE: "CVE-UNKNOWN", Severity: "UNKNOWN"},
		{CVE: "CVE-LOW", Severity: "LOW"},
	}
	got, _ = applyFilters(unknownRows, Query{Variant: VariantKEV, Severity: "unknown"})
	if len(got) != 2 || got[0].CVE != "CVE-NO-SEV" || got[1].CVE != "CVE-UNKNOWN" {
		t.Errorf("severity=unknown kept %v — want the unnamed and the literal unknown", cves(got))
	}
}

func TestHonestStatesDistinguishEmptyFromBroken(t *testing.T) {
	// empty queue renders EMPTY (no error): the module said ready, the
	// queue is genuinely empty
	emptyBody := `{"schema_version":"v1","scanner":"trivy","variant":"no-fix","rows":[],"state":"ready","detail":"","receipt":{"recomputed_at":"2026-12-27T12:00:00Z","inputs_hash":"fnv64:0123456789abcdef","report_count":3,"queue_sizes":{"kev":2,"no-fix":0,"fixable":1}},"notes":[]}`
	srv := moduleServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(emptyBody))
	})
	d := testDatasource(t, srv.URL)
	resp := d.query(context.Background(), queryModel(t, string(VariantNoFix)))
	if resp.Error != nil {
		t.Fatalf("an empty ready queue must render empty, not error: %v", resp.Error)
	}
	frame := resp.Frames[0]
	if frame.Rows() != 0 {
		t.Errorf("expected an empty table, got %d rows", frame.Rows())
	}
	if frame.Name != "no-fix queue — state: ready" {
		t.Errorf("the frame name lost the honest state: %q", frame.Name)
	}

	// module unreachable → a visible downstream error, never an empty table
	bad := testDatasource(t, "http://127.0.0.1:1") // nothing listens here
	resp = bad.query(context.Background(), queryModel(t, string(VariantKEV)))
	if resp.Error == nil {
		t.Fatal("an unreachable module rendered without error")
	}
	if resp.Status != backend.StatusInternal {
		t.Errorf("unreachable module answered status %d", resp.Status)
	}

	// module not ready (stale) → empty WITH the state named in the frame
	staleBody := `{"schema_version":"v1","scanner":"trivy","variant":"kev","rows":[],"state":"stale","detail":"the enrichment query failed: context deadline exceeded","notes":[]}`
	srv2 := moduleServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(staleBody))
	})
	d2 := testDatasource(t, srv2.URL)
	resp = d2.query(context.Background(), queryModel(t, string(VariantKEV)))
	if resp.Error != nil {
		t.Fatalf("a stale module is the module's honesty, not a datasource error: %v", resp.Error)
	}
	if resp.Frames[0].Name != "kev queue — state: stale" {
		t.Errorf("the stale state is not visible in the frame name: %q", resp.Frames[0].Name)
	}
}

func TestCountMismatchIsNamedAsAFinding(t *testing.T) {
	// the recompute counted 2 rows; the API table carries 1 — the
	// disagreement is surfaced in the frame name, never smoothed
	body := `{"schema_version":"v1","scanner":"trivy","variant":"kev","rows":[{"cve":"CVE-2026-0001","image":"nginx:1.25","workload":"/","namespace":"web","cvss":7.2,"risk_score":92,"is_kev":true}],"state":"ready","detail":"","receipt":{"recomputed_at":"2026-12-27T12:00:00Z","inputs_hash":"fnv64:0123456789abcdef","report_count":3,"queue_sizes":{"kev":2,"no-fix":1,"fixable":1}},"notes":[]}`
	srv := moduleServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	d := testDatasource(t, srv.URL)
	resp := d.query(context.Background(), queryModel(t, string(VariantKEV)))
	if resp.Error != nil {
		t.Fatalf("unexpected error: %v", resp.Error)
	}
	if !strings.Contains(resp.Frames[0].Name, "⚠ counts disagree") {
		t.Errorf("the counts-vs-tables disagreement is not named: %q", resp.Frames[0].Name)
	}

	// with a filter active the difference is explained — no finding
	resp = d.query(context.Background(), queryModelFiltered(t, string(VariantKEV), "critical", "any"))
	if strings.Contains(resp.Frames[0].Name, "⚠ counts disagree") {
		t.Errorf("an explained difference (active filter) is not a finding: %q", resp.Frames[0].Name)
	}
}

func TestHealthMapsStatesHonestly(t *testing.T) {
	// unreachable → error
	bad := testDatasource(t, "http://127.0.0.1:1")
	res, err := bad.CheckHealth(context.Background(), &backend.CheckHealthRequest{})
	if err != nil {
		t.Fatalf("CheckHealth returns the result, not a Go error: %v", err)
	}
	if res.Status != backend.HealthStatusError {
		t.Errorf("unreachable module health = %v", res.Status)
	}

	// ready → OK, scanner named
	readyBody := `{"schema_version":"v1","scanner":"trivy","state":"ready","detail":"","stale":false,"last_recompute":"2026-12-27T12:00:00Z","adapter_api_version":"v1"}`
	srv := moduleServer(t, canned(t, readyBody))
	d := testDatasource(t, srv.URL)
	res, _ = d.CheckHealth(context.Background(), &backend.CheckHealthRequest{})
	if res.Status != backend.HealthStatusOk || !strings.Contains(res.Message, "trivy") {
		t.Errorf("ready health = %v %q", res.Status, res.Message)
	}

	// stale → OK with the state NAMED (the module's honesty, not a datasource fault)
	staleBody := `{"schema_version":"v1","scanner":"trivy","state":"stale","detail":"the enrichment query failed: boom","stale":true,"last_recompute":"2026-12-27T12:00:00Z","adapter_api_version":"v1"}`
	srv2 := moduleServer(t, canned(t, staleBody))
	d2 := testDatasource(t, srv2.URL)
	res, _ = d2.CheckHealth(context.Background(), &backend.CheckHealthRequest{})
	if res.Status != backend.HealthStatusOk || !strings.Contains(res.Message, "stale") || !strings.Contains(res.Message, "boom") {
		t.Errorf("stale health = %v %q — the state and detail must be named", res.Status, res.Message)
	}

	// schema mismatch → error
	srv3 := moduleServer(t, canned(t, `{"schema_version":"v2","scanner":"trivy","state":"ready","detail":""}`))
	d3 := testDatasource(t, srv3.URL)
	res, _ = d3.CheckHealth(context.Background(), &backend.CheckHealthRequest{})
	if res.Status != backend.HealthStatusError {
		t.Errorf("schema-mismatch health = %v — the versioned contract fails closed", res.Status)
	}
}

func TestBearerTokenIsHeaderOnly(t *testing.T) {
	var gotAuth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{"schema_version":"v1","scanner":"trivy","variant":"kev","rows":[],"state":"ready","detail":"","notes":[]}`))
	}))
	defer srv.Close()
	d := &Datasource{
		client: srv.Client(),
		base:   srv.URL,
		bearer: "secret-token",
	}
	resp := d.query(context.Background(), queryModel(t, string(VariantKEV)))
	if resp.Error != nil {
		t.Fatalf("unexpected error: %v", resp.Error)
	}
	if len(gotAuth) != 1 || gotAuth[0] != "Bearer secret-token" {
		t.Errorf("the bearer token did not ride the Authorization header: %v", gotAuth)
	}
	// the token is structurally incapable of landing in the query model:
	// the Query type has no credential field — asserted by compilation
	// of the marshalled model below
	model, _ := json.Marshal(Query{Variant: VariantKEV})
	if strings.Contains(string(model), "token") {
		t.Errorf("the query model grew a credential field: %s", model)
	}
}

func TestQueryPathIsBound(t *testing.T) {
	// the datasource's outbound path list is fixed: /v1/queues, /v1/state.
	// Nothing else is ever constructed from user input (the variant is
	// enumerated and escaped before it reaches a URL).
	saw := map[string]bool{}
	srv := moduleServer(t, func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if r.URL.RawQuery != "" {
			p += "?" + r.URL.RawQuery
		}
		saw[p] = true
		_, _ = w.Write([]byte(`{"schema_version":"v1","scanner":"trivy","variant":"kev","rows":[],"state":"ready","detail":"","notes":[]}`))
	})
	d := testDatasource(t, srv.URL)
	_ = d.query(context.Background(), queryModel(t, string(VariantKEV)))
	res, _ := d.CheckHealth(context.Background(), &backend.CheckHealthRequest{})
	_ = res
	for path := range saw {
		if path != "/v1/queues?variant=kev" && path != "/v1/state" {
			t.Errorf("an unexpected outbound path was constructed: %s", path)
		}
	}
	if len(saw) != 2 {
		t.Errorf("expected exactly the two bounded endpoints, saw %v", saw)
	}
}

// ---- helpers ----------------------------------------------------------------

func testDatasource(t *testing.T, base string) *Datasource {
	t.Helper()
	return &Datasource{client: http.DefaultClient, base: strings.TrimSuffix(base, "/")}
}

// moduleServer serves one canned handler for every request.
func moduleServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func canned(t *testing.T, body string) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}
}

func queryModel(t *testing.T, variant string) backend.DataQuery {
	t.Helper()
	return queryModelFiltered(t, variant, "any", "any")
}

func queryModelFiltered(t *testing.T, variant, severity, epss string) backend.DataQuery {
	t.Helper()
	b, err := json.Marshal(Query{Variant: Variant(variant), Severity: severity, EPSS: epss})
	if err != nil {
		t.Fatalf("marshal the query model: %v", err)
	}
	return backend.DataQuery{RefID: "A", JSON: b}
}

func validateQuery(q Query) error {
	if !q.Variant.Valid() {
		return fmt.Errorf("variant %q is not one of kev | no-fix | fixable", q.Variant)
	}
	if !severityFilterValid(q.Severity) {
		return fmt.Errorf("severity filter %q is not bounded", q.Severity)
	}
	if !epssFilterValid(q.EPSS) {
		return fmt.Errorf("EPSS filter %q is not bounded", q.EPSS)
	}
	return nil
}

// decodeRows runs the datasource's own decode path (the same unmarshal
// the live plugin performs) over API JSON bytes.
func decodeRows(t *testing.T, body []byte) ([]QueueRow, queuesResponse) {
	t.Helper()
	var api queuesResponse
	if err := json.Unmarshal(body, &api); err != nil {
		t.Fatalf("decode the canonical JSON: %v", err)
	}
	return api.Rows, api
}

func cves(rows []QueueRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.CVE
	}
	return out
}

func cveSetFromFindings(rows []cli.KevFinding) map[string]bool {
	out := map[string]bool{}
	for _, r := range rows {
		out[r.CVE] = true
	}
	return out
}
