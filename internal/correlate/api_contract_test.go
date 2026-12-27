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

package correlate

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// regen rewrites the contract golden (go test ./internal/correlate -regen).
var regen = flag.Bool("regen", false, "regenerate the canonical queue schema golden from the current response shape")

// THE API CONTRACT GOLDEN (the scanner-agnostic law): the canonical
// queue schema is an artifact, not a convention. This test builds the
// shared differential fixture through the adapter + buildQueues (the
// same path the CLI oracle differential test uses), wraps it in the
// exact struct the server marshals, and pins the bytes to
// testdata/canonical-queue-schema-v1.json. Consumers (the Grafana
// datasource plugin, the dashboard) validate against THIS file — a
// schema change that fails to regenerate the golden byte-for-byte is a
// version bump, never a silent drift.
func TestCanonicalQueueSchemaGolden(t *testing.T) {
	golden := filepath.Join("testdata", "canonical-queue-schema-v1.json")

	resp := contractFixture(t)

	got, err := json.MarshalIndent(resp, "", "  ")
	if err != nil {
		t.Fatalf("marshal the contract response: %v", err)
	}
	got = append(got, '\n')

	if *regen {
		if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
		t.Logf("golden regenerated (%d bytes) — commit it and re-run without -regen", len(got))
		return
	}

	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden: %v — run `go test ./internal/correlate -regen` and commit the artifact", err)
	}
	if string(got) != string(want) {
		t.Fatalf(`the queues response drifted from the canonical schema golden:
--- want (testdata/canonical-queue-schema-v1.json)
%s
--- got
%s
A breaking change to this shape is an APIVersion bump with a new golden — never a silent rewrite.`, want, got)
	}

	// the contract invariants the byte comparison alone does not prove
	if resp.SchemaVersion != APIVersion {
		t.Errorf("golden stamped schema_version %q != APIVersion %q", resp.SchemaVersion, APIVersion)
	}
	if resp.Scanner == "" {
		t.Errorf("the golden must name the scanner that produced the rows (scanner identity is data, not a query dimension)")
	}
	if len(resp.Notes) < 2 {
		t.Errorf("the boundary notes are part of the contract — the golden carries them")
	}
	if resp.Receipt == nil || len(resp.Receipt.QueueSizes) != 3 {
		t.Errorf("the golden carries the recompute receipt with all three queue sizes (the counts-vs-tables honesty layer)")
	}
}

// contractFixture builds the golden's response through the same path the
// live server takes: the adapter parses the shared fixture, buildQueues
// partitions it, the response struct (the one server.go marshals) wraps
// it. Times are fixed so the golden is byte-stable.
func contractFixture(t *testing.T) queuesResponse {
	t.Helper()

	var obs []Observation
	for i := range differentialFixtures() {
		rows, err := TrivyAdapter{}.ParseReport(&differentialFixtures()[i])
		if err != nil {
			t.Fatalf("the adapter failed on fixture %d: %v", i, err)
		}
		obs = append(obs, rows...)
	}
	half := 0.5
	enrich := map[string]KevEnrichment{
		"CVE-2026-0001": {IsKEV: true, RiskScore: 92, EPSS: &half},
		"CVE-2026-0002": {IsKEV: true, RiskScore: 70},
	}
	queues := buildQueues(obs, enrich, Freshness{Status: "fresh"})

	q := queues["kev"]
	recomputed := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	q.RecomputedAt = recomputed
	receipt := Receipt{
		RecomputedAt: recomputed,
		InputsHash:   "fnv64:0123456789abcdef",
		ReportCount:  3,
		QueueSizes: map[string]int{
			"kev":     len(queues["kev"].Rows),
			"no-fix":  len(queues["no-fix"].Rows),
			"fixable": len(queues["fixable"].Rows),
		},
	}
	return queuesResponse{
		SchemaVersion: APIVersion,
		Scanner:       TrivyAdapter{}.ScannerName(),
		Variant:       "kev",
		Rows:          q.Rows,
		RecomputedAt:  &recomputed,
		State:         StateReady,
		Receipt:       &receipt,
		Notes:         apiNotes(),
	}
}
