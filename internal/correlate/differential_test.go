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
	"testing"

	"github.com/zenmesh/zen-meerkat/internal/cli"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// THE DIFFERENTIAL LAW (the design acceptance): with the same inputs, the
// module's queues match the CLI output. The CLI's `kev list -o json` (the
// default = KEV-listed only), `--no-fix`, and `--fixable` partition the
// enriched findings exactly as the module's buildQueues does — this test
// feeds IDENTICAL observations + enrichment to BOTH implementations and
// asserts the CVE sets are equal per variant. The CLI's MergeObservations
// is the oracle (the operator-facing behavior); the module must never
// drift from it.
func TestQueuesMatchCLIPartition(t *testing.T) {
	half := 0.5
	// the shared fixture: three findings, one not-KEV, one KEV-with-fix,
	// one KEV-without-fix — the three-way partition the CLI draws
	fixtures := []unstructured.Unstructured{
		{Object: map[string]interface{}{
			"metadata": map[string]interface{}{"name": "rep-nginx", "namespace": "web"},
			"report": map[string]interface{}{
				"artifact": map[string]interface{}{"repository": "nginx", "tag": "1.25"},
				"vulnerabilities": []interface{}{
					map[string]interface{}{"vulnerabilityID": "CVE-2026-0001", "fixedVersion": "1.25.4", "severity": "HIGH", "cvss": map[string]interface{}{"nvd": map[string]interface{}{"v3Score": 7.2}}},
				},
			},
		}},
		{Object: map[string]interface{}{
			"metadata": map[string]interface{}{"name": "rep-apache", "namespace": "web"},
			"report": map[string]interface{}{
				"artifact": map[string]interface{}{"repository": "apache", "tag": "2.4"},
				"vulnerabilities": []interface{}{
					map[string]interface{}{"vulnerabilityID": "CVE-2026-0002", "severity": "CRITICAL"},
				},
			},
		}},
		{Object: map[string]interface{}{
			"metadata": map[string]interface{}{"name": "rep-busybox", "namespace": "tools"},
			"report": map[string]interface{}{
				"artifact": map[string]interface{}{"repository": "busybox", "tag": "1.36"},
				"vulnerabilities": []interface{}{
					map[string]interface{}{"vulnerabilityID": "CVE-2026-0003", "fixedVersion": "1.37", "severity": "LOW"},
				},
			},
		}},
	}

	// the CLI path: ExtractObservations (the walk output) → the enrichment →
	// MergeObservations (the variant filters)
	cliFindings := cli.ExtractObservations(fixtures)
	cliEnrich := map[string]cli.Enrichment{
		"CVE-2026-0001": {IsKEV: true, RiskScore: 92, EPSS: &half},
		"CVE-2026-0002": {IsKEV: true, RiskScore: 70},
		// CVE-2026-0003: NOT KEV
	}
	cliKev := cli.MergeObservations(cliFindings, cliEnrich, false, 0, 0, false, false)
	cliNoFix := cli.MergeObservations(cliFindings, cliEnrich, false, 0, 0, true, false)
	cliFixable := cli.MergeObservations(cliFindings, cliEnrich, false, 0, 0, false, true)

	// the module path: the SAME reports through the trivy adapter's parse
	// shape → buildQueues (the same enrichment)
	var modObs []Observation
	for i := range fixtures {
		rows, err := TrivyAdapter{}.ParseReport(&fixtures[i])
		if err != nil {
			t.Fatalf("the adapter failed on fixture %d: %v", i, err)
		}
		modObs = append(modObs, rows...)
	}
	modEnrich := map[string]KevEnrichment{
		"CVE-2026-0001": {IsKEV: true, RiskScore: 92, EPSS: &half},
		"CVE-2026-0002": {IsKEV: true, RiskScore: 70},
	}
	modQueues := buildQueues(modObs, modEnrich, Freshness{Status: "fresh"})

	// the CVE-set equality per variant (the images/workloads ride along by
	// construction — the partition itself is the differential)
	assertCVESets(t, "kev", cveSetCLI(cliKev), cveSetModule(modQueues["kev"].Rows))
	assertCVESets(t, "no-fix", cveSetCLI(cliNoFix), cveSetModule(modQueues["no-fix"].Rows))
	assertCVESets(t, "fixable", cveSetCLI(cliFixable), cveSetModule(modQueues["fixable"].Rows))

	if len(cliKev) == 0 || len(cliNoFix) == 0 || len(cliFixable) == 0 {
		t.Fatalf("the fixture stopped exercising all three variants: kev=%d nofix=%d fixable=%d", len(cliKev), len(cliNoFix), len(cliFixable))
	}
}

func assertCVESets(t *testing.T, variant string, got, want map[string]bool) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: the CLI produced %d rows, the module %d — the differential drifted", variant, len(got), len(want))
		return
	}
	for cve := range got {
		if !want[cve] {
			t.Errorf("%s: the CLI has %s but the module does not", variant, cve)
		}
	}
}

func cveSetCLI(rows []cli.KevFinding) map[string]bool {
	out := map[string]bool{}
	for _, r := range rows {
		out[r.CVE] = true
	}
	return out
}

func cveSetModule(rows []QueueRow) map[string]bool {
	out := map[string]bool{}
	for _, r := range rows {
		out[r.CVE] = true
	}
	return out
}
