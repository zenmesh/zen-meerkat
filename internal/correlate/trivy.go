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
	"fmt"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// TrivyAdapter is the Trivy VulnerabilityReport adapter. The parse logic
// lives HERE (not in the plugin) so one implementation serves the plugin
// build, the differential tests, and any in-process use — the plugin is a
// thin delivery wrapper over this type.
//
// Fix-state boundary: FixedIn comes from Trivy's report — scanner-sourced
// by definition; meerkat's enrichment never carries fix data.
type TrivyAdapter struct{}

// Compile-time: the adapter satisfies the contract.
var _ ScannerAdapter = TrivyAdapter{}

func (TrivyAdapter) APIVersion() string { return AdapterAPIVersion }

func (TrivyAdapter) ScannerName() string { return "trivy" }

func (TrivyAdapter) ReportGVR() GVR {
	return GVR{Group: "aquasecurity.github.io", Version: "v1alpha1", Resource: "vulnerabilityreports"}
}

// ParseReport walks the Trivy VulnerabilityReport shape:
//
//	report:
//	  artifact: { repository, tag }
//	  results:
//	    - vulnerabilities:
//	        - vulnerabilityID, fixedVersion, severity, cvss.{nvd,...}.v3Score
//
// Parse errors are typed (a report shape the adapter cannot read is
// reported, never silently dropped). The workload attribution rides the
// trivy-operator's labels (kind/name/container).
func (TrivyAdapter) ParseReport(report *unstructured.Unstructured) ([]Observation, error) {
	image, _, _ := unstructured.NestedString(report.Object, "report", "artifact", "repository")
	tag, _, _ := unstructured.NestedString(report.Object, "report", "artifact", "tag")
	if tag != "" {
		image = image + ":" + tag
	}
	if image == "" {
		return nil, fmt.Errorf("the report carries no report.artifact.repository — not a VulnerabilityReport shape this adapter reads")
	}

	// the operator's CRD carries the FLATTENED list (report.vulnerabilities —
	// trivy-operator aggregates trivy's raw results[] per report); the raw
	// scan output shape (report.results[].vulnerabilities) never reaches the
	// CR. Reading the CRD shape matches the CLI's extractor (the
	// differential law) and the real stored objects.
	vulns, found, err := unstructured.NestedSlice(report.Object, "report", "vulnerabilities")
	if err != nil {
		return nil, fmt.Errorf("read report.vulnerabilities: %w", err)
	}
	if !found {
		return nil, nil // a clean scan with no vulnerabilities is not an error
	}

	labels := report.GetLabels()
	workload := labels["trivy-operator.workload.kind"] + "/" + labels["trivy-operator.workload.name"]
	if container := labels["trivy-operator.container.name"]; container != "" {
		workload = workload + "/" + container
	}

	out := make([]Observation, 0, 16)
	{
		for _, vi := range vulns {
			v, ok := vi.(map[string]interface{})
			if !ok {
				continue
			}
			cve, _, _ := unstructured.NestedString(v, "vulnerabilityID")
			if cve == "" {
				continue
			}
			fixedIn := []string{}
			if f := trivyStr(v, "fixedVersion"); f != "" {
				// the CRD's fixedVersion is a single string field (the CLI's
				// extractor reads it the same way); the queue rows carry the
				// list form
				fixedIn = append(fixedIn, f)
			}
			out = append(out, Observation{
				CVE:       cve,
				Image:     image,
				Namespace: report.GetNamespace(),
				Workload:  workload,
				FixedIn:   fixedIn,
				Severity:  trivyStr(v, "severity"),
				CVSS:      trivyCVSS(v),
			})
		}
	}
	return out, nil
}

func trivyStr(m map[string]interface{}, key string) string {
	s, _, _ := unstructured.NestedString(m, key)
	return s
}

// trivyCVSS prefers nvd.v3Score, then any vendor's v3Score, then v2Score.
func trivyCVSS(v map[string]interface{}) float64 {
	cvss, found, _ := unstructured.NestedMap(v, "cvss")
	if !found {
		return 0
	}
	for _, path := range [][2]string{{"nvd", "v3Score"}, {"redhat", "v3Score"}, {"ghsa", "v3Score"}, {"nvd", "v2Score"}} {
		if score, ok, _ := unstructured.NestedFloat64(cvss, path[0], path[1]); ok && score > 0 {
			return score
		}
	}
	for _, vendor := range cvss {
		vm, ok := vendor.(map[string]interface{})
		if !ok {
			continue
		}
		if score, ok, _ := unstructured.NestedFloat64(vm, "v3Score"); ok && score > 0 {
			return score
		}
	}
	return 0
}
