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
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// This file carries the module's exported test contract: the helpers
// other packages in this module (the Grafana datasource's differential
// tests) use to run THEIR truth chain against the same fixtures and the
// same canonical response bytes. They are wrappers over the exact paths
// the server takes — never a parallel implementation.

// DifferentialFixtures exposes the shared three-finding fixture set (the
// CLI differential and the API golden scan the same reports).
func DifferentialFixtures() []unstructured.Unstructured { return differentialFixtures() }

// differentialFixtures is the shared three-finding fixture — one place
// so the CLI differential, the API contract golden, and the datasource
// differential scan the same reports. One not-KEV, one KEV-with-fix,
// one KEV-without-fix: the three-way partition the CLI draws, all three
// variants populated.
func differentialFixtures() []unstructured.Unstructured {
	return []unstructured.Unstructured{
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
}

// BuildQueuesForTests runs the partition over observations + enrichment
// exactly as the engine's recompute does (the module-side truth).
func BuildQueuesForTests(obs []Observation, enrich map[string]KevEnrichment) map[string]Queue {
	return buildQueues(obs, enrich, Freshness{Status: "fresh"})
}

// MarshalQueuesResponseForTests marshals one variant's queue through the
// SAME struct and the same field wiring the live server writes — the
// canonical API bytes for the in-module differential tests. The receipt
// carries the real queue sizes (the counts-vs-tables honesty layer).
func MarshalQueuesResponseForTests(t *testing.T, queues map[string]Queue, variant string) []byte {
	t.Helper()
	q, ok := queues[variant]
	if !ok {
		t.Fatalf("variant %q has no queue in the fixture", variant)
	}
	at := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	sizes := map[string]int{}
	for k, queue := range queues {
		sizes[k] = len(queue.Rows)
	}
	receipt := Receipt{RecomputedAt: at, InputsHash: "fnv64:fixture", ReportCount: len(queues), QueueSizes: sizes}
	resp := queuesResponse{
		SchemaVersion: APIVersion,
		Scanner:       TrivyAdapter{}.ScannerName(),
		Variant:       variant,
		Rows:          q.Rows,
		RecomputedAt:  &at,
		State:         StateReady,
		Receipt:       &receipt,
		Notes:         apiNotes(),
	}
	b, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal the canonical response: %v", err)
	}
	return b
}
