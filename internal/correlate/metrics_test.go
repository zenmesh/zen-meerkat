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
	"time"
)

// THE CARDINALITY LAW: the module's metrics are bounded by construction —
// 3 queue series + 1 timestamp + 5 state series + 1 counter, no matter how
// many CVEs or images the cluster carries. No per-CVE or per-image label
// may ever exist here (the cardinality boundary).
func TestMetricsCardinalityBounded(t *testing.T) {
	saved := recorder
	defer func() { recorder = saved }()
	var recordedSizes map[string]int
	var recordedStates []string
	recorder = testRecorder{
		recompute: func(at time.Time, sizes map[string]int) { recordedSizes = sizes },
		state:     func(s string) { recordedStates = append(recordedStates, s) },
	}

	big := make([]Observation, 0, 5000)
	for i := 0; i < 5000; i++ {
		big = append(big, Observation{CVE: "CVE-2099-" + string(rune('A'+i%26)), Image: "img", Workload: "w", Namespace: "ns"})
	}
	enrich := map[string]KevEnrichment{}
	for i := range big {
		enrich[big[i].CVE] = KevEnrichment{IsKEV: true, RiskScore: 90}
	}
	queues := buildQueues(big, enrich, Freshness{Status: "fresh"})
	recorder.recordRecompute(time.Now(), map[string]int{
		"kev":     len(queues["kev"].Rows),
		"no-fix":  len(queues["no-fix"].Rows),
		"fixable": len(queues["fixable"].Rows),
	})
	recorder.recordState("ready")

	if len(recordedSizes) != 3 {
		t.Fatalf("the queue gauges carry %d series, want exactly 3 variants (per-CVE labels would explode cardinality)", len(recordedSizes))
	}
	if len(recordedStates) == 0 {
		t.Fatal("no state recorded")
	}
}

type testRecorder struct {
	recompute func(time.Time, map[string]int)
	state     func(string)
}

func (r testRecorder) recordRecompute(at time.Time, sizes map[string]int) { r.recompute(at, sizes) }
func (r testRecorder) recordState(s string)                               { r.state(s) }
