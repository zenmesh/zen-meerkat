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
)

// The queue partition: only KEV-enriched findings enter the queues, and
// the --no-fix / --fixable split follows the SCANNER-sourced fix data
// (the boundary stated on every surface).
func TestBuildQueuesPartition(t *testing.T) {
	half := 0.5
	obs := []Observation{
		{CVE: "CVE-2026-0001", Image: "nginx", Workload: "Deployment/nginx", Namespace: "web", FixedIn: []string{"1.25.4"}, CVSS: 9.8},
		{CVE: "CVE-2026-0002", Image: "apache", Workload: "Deployment/apache", Namespace: "web", CVSS: 7.5},
		{CVE: "CVE-2026-0003", Image: "busybox", Workload: "Pod/busybox", Namespace: "tools", CVSS: 5.0},
	}
	enrich := map[string]KevEnrichment{
		"CVE-2026-0001": {IsKEV: true, RiskScore: 92, EPSS: &half},
		"CVE-2026-0002": {IsKEV: true, RiskScore: 70},
		// CVE-2026-0003 is NOT KEV: it must not appear in ANY queue
	}
	q := buildQueues(obs, enrich, Freshness{Status: "fresh"})
	if len(q["kev"].Rows) != 2 {
		t.Fatalf("the kev queue holds %d rows, want 2 (only KEV-enriched findings)", len(q["kev"].Rows))
	}
	if len(q["fixable"].Rows) != 1 || q["fixable"].Rows[0].CVE != "CVE-2026-0001" {
		t.Fatalf("the fixable queue holds the scanner-reported-fix finding: %+v", q["fixable"].Rows)
	}
	if len(q["no-fix"].Rows) != 1 || q["no-fix"].Rows[0].CVE != "CVE-2026-0002" {
		t.Fatalf("the no-fix queue holds the no-fix finding: %+v", q["no-fix"].Rows)
	}
	// the enrichment absence law rides through: EPSS nil = no observation
	if q["no-fix"].Rows[0].EPSS != nil {
		t.Errorf("EPSS without an observation must stay nil (absence is not zero)")
	}
	// the ranking: the higher risk first
	if q["kev"].Rows[0].RiskScore < q["kev"].Rows[1].RiskScore {
		t.Errorf("the kev queue is not risk-ranked: %+v", q["kev"].Rows)
	}
}
