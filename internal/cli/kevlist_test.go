// Copyright 2026 Zen Mesh. All rights reserved.

package cli

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func vulnReport(namespace, name, kind, workload, container string, vulns map[string]float64) unstructured.Unstructured {
	list := []interface{}{}
	for id, score := range vulns {
		list = append(list, map[string]interface{}{
			"vulnerabilityID": id,
			"severity":        "CRITICAL",
			"score":           score,
			"fixedVersion":    "1.1",
		})
		// the dynamic client decodes integral JSON numbers as int64 — the
		// same CVE with an integral score must extract identically
		list = append(list, map[string]interface{}{
			"vulnerabilityID": id + "-INTEGRAL",
			"severity":        "CRITICAL",
			"score":           int64(score * 10),
			"fixedVersion":    "1.2",
		})
	}
	rep := unstructured.Unstructured{}
	rep.SetAPIVersion("aquasecurity.github.io/v1alpha1")
	rep.SetKind("VulnerabilityReport")
	rep.SetNamespace(namespace)
	rep.SetName(name)
	rep.SetLabels(map[string]string{
		"trivy-operator.resource.kind": kind,
		"trivy-operator.resource.name": workload,
		"trivy-operator.container":     container,
	})
	rep.Object["report"] = map[string]interface{}{
		"artifact":        map[string]interface{}{"digest": "sha256:abc"},
		"vulnerabilities": list,
	}
	return rep
}

// The extraction deduplicates one CVE found in multiple workloads and
// namespaces into ONE row carrying every workload and namespace.
func TestExtractObservationsDeduplicatesAcrossWorkloads(t *testing.T) {
	reports := []unstructured.Unstructured{
		vulnReport("team-a", "pod-app-1-app", "Pod", "app-1", "app",
			map[string]float64{"CVE-KEV-1": 9.8, "CVE-LOW-1": 3.1}),
		vulnReport("team-a", "pod-app-2-app", "Pod", "app-2", "app",
			map[string]float64{"CVE-KEV-1": 9.8}),
		vulnReport("team-b", "pod-b-1-app", "Pod", "b-1", "app",
			map[string]float64{"CVE-KEV-1": 9.8, "CVE-KEV-2": 7.4}),
	}
	got := ExtractObservations(reports)
	if len(got) != 6 {
		t.Fatalf("observations = %d rows, want 6 distinct CVEs (each also carries the integral-score variant)", len(got))
	}
	if byIDCheck(got, "CVE-KEV-1-INTEGRAL").CVSS != 98.0 {
		t.Errorf("the integral-score variant CVSS = %v, want 98.0 (int64 extraction)", byIDCheck(got, "CVE-KEV-1-INTEGRAL").CVSS)
	}
	byID := map[string]KevFinding{}
	for _, f := range got {
		byID[f.CVE] = f
	}
	_ = byID
	kev1 := byID["CVE-KEV-1"]
	if len(kev1.Workloads) != 3 {
		t.Errorf("CVE-KEV-1 workloads = %d, want 3 (deduplicated across pods)", len(kev1.Workloads))
	}
	if len(kev1.Namespaces) != 2 {
		t.Errorf("CVE-KEV-1 namespaces = %d, want 2 (team-a, team-b)", len(kev1.Namespaces))
	}
	if kev1.CVSS != 9.8 {
		t.Errorf("CVE-KEV-1 cvss = %v, want 9.8 (the highest reported)", kev1.CVSS)
	}
	low := byID["CVE-LOW-1"]
	if len(low.Workloads) != 1 {
		t.Errorf("CVE-LOW-1 workloads = %d, want 1", len(low.Workloads))
	}
	if len(low.FixedIn) != 1 || low.FixedIn[0] != "1.1" {
		t.Errorf("CVE-LOW-1 fixedIn = %v, want [1.1]", low.FixedIn)
	}
}

// The highest reported score wins (the worst-case reading across the
// per-source CVSS maps when the flat score is absent).
func TestNestedScoreFallsBackToV3(t *testing.T) {
	vm := map[string]interface{}{
		"cvss": map[string]interface{}{
			"nvd":    map[string]interface{}{"V3Score": 7.2},
			"redhat": map[string]interface{}{"V3Score": 9.1},
		},
	}
	got, ok := nestedScore(vm)
	if !ok || got != 9.1 {
		t.Fatalf("nestedScore = %v,%v, want 9.1 (the highest V3Score across sources — deterministic worst-case)", got, ok)
	}
}

// The merge joins observations with the enrichment and applies the KEV
// default filter; EPSS absence (nil) never fails the min-EPSS filter.
func TestMergeObservationsFiltersAndRanks(t *testing.T) {
	epssHigh := 0.97
	observations := []KevFinding{
		{CVE: "CVE-KEV", CVSS: 9.8, IsKEV: true},
		{CVE: "CVE-CRIT-NONKEV", CVSS: 9.1},
		{CVE: "CVE-LOW", CVSS: 3.0},
	}
	enrich := map[string]Enrichment{
		"CVE-KEV":         {IsKEV: true, KEVSince: "2022-02-15", EPSS: &epssHigh, RiskScore: 100},
		"CVE-CRIT-NONKEV": {IsKEV: false, RiskScore: 91},
		"CVE-LOW":         {IsKEV: false, RiskScore: 30},
	}
	got := MergeObservations(observations, enrich, false, 0, 0, false, false)
	if len(got) != 1 || got[0].CVE != "CVE-KEV" {
		t.Fatalf("KEV-only merge = %v, want [CVE-KEV]", got)
	}
	if got[0].EPSS == nil || *got[0].EPSS != epssHigh {
		t.Errorf("EPSS = %v, want the enriched %v", got[0].EPSS, epssHigh)
	}
	if got[0].KEVSince != "2022-02-15" {
		t.Errorf("KEVSince = %q, want the KEV record date", got[0].KEVSince)
	}
	// --all keeps everything, ranked composite desc then CVE asc
	all := MergeObservations(observations, enrich, true, 0, 0, false, false)
	if len(all) != 3 {
		t.Fatalf("--all rows = %d, want 3", len(all))
	}
	if all[0].RiskScore != 100 || all[2].RiskScore != 30 {
		t.Errorf("rank broken: %v", all)
	}
	// min-EPSS: the nil-EPSS row (no observation) must survive a zero
	// threshold but is filtered by a positive one
	strict := MergeObservations(observations, enrich, true, 0.5, 0, false, false)
	if len(strict) != 1 || strict[0].CVE != "CVE-KEV" {
		t.Errorf("min-epss rows = %v, want only the EPSS-observed KEV", strict)
	}
}

// The rendering carries the footer and the honest no-reports message.
func TestRenderTable(t *testing.T) {
	rep := KevReport{Schema: kevSchemaID, Source: "meerkat-api",
		Freshness: Freshness{Status: "fresh"},
		Summary:   KevSummary{ReportsFound: 0}}
	out := RenderTable(rep, false)
	if !contains(out, "no VulnerabilityReports found — is Trivy Operator installed?") {
		t.Error("the honest absence message is missing")
	}
	rep2 := KevReport{Summary: KevSummary{CVEsScanned: 3, KEVCount: 1,
		NamespacesScanned: 2, ReportsFound: 4},
		Source: "meerkat-api", Freshness: Freshness{Status: "fresh"}}
	out2 := RenderTable(rep2, false)
	if !contains(out2, "3 CVEs scanned") || !contains(out2, "meerkat data: fresh") {
		t.Error("the footer is missing totals or freshness")
	}
}

// The --no-fix filter: the "in KEV, no fixed version reported" operational
// set — a different job (vendor workaround + revisit date) from the
// upgrade-ticket rows. An empty FixedIn is a scanner-sourced fact.
func TestMergeObservationsNoFixFilter(t *testing.T) {
	observations := []KevFinding{
		{CVE: "CVE-KEV-NOFIX", CVSS: 9.8, IsKEV: true},
		{CVE: "CVE-KEV-FIXED", CVSS: 9.5, FixedIn: []string{"1.2.3"}},
		{CVE: "CVE-NONKEV-NOFIX", CVSS: 5.0},
	}
	enrich := map[string]Enrichment{
		"CVE-KEV-NOFIX":    {IsKEV: true, KEVSince: "2026-01-01", RiskScore: 100},
		"CVE-KEV-FIXED":    {IsKEV: true, KEVSince: "2026-01-02", RiskScore: 90},
		"CVE-NONKEV-NOFIX": {IsKEV: false, RiskScore: 40},
	}
	// the KEV-only view (the default): --no-fix keeps only the unfixable one
	got := MergeObservations(observations, enrich, false, 0, 0, true, false)
	if len(got) != 1 || got[0].CVE != "CVE-KEV-NOFIX" {
		t.Fatalf("--no-fix KEV rows = %v, want [CVE-KEV-NOFIX]", got)
	}
	// --all + --no-fix: every unfixable row regardless of KEV membership
	all := MergeObservations(observations, enrich, true, 0, 0, true, false)
	if len(all) != 2 || all[0].CVE != "CVE-KEV-NOFIX" || all[1].CVE != "CVE-NONKEV-NOFIX" {
		t.Fatalf("--all --no-fix rows = %v, want the two unfixable rows", all)
	}
	// without the flag the fixed row survives
	plain := MergeObservations(observations, enrich, false, 0, 0, false, false)
	if len(plain) != 2 {
		t.Fatalf("plain KEV rows = %d, want 2 (the fixed row survives without --no-fix)", len(plain))
	}
}

// The FIXED IN cell states the absence ("no fix listed") instead of a
// blank that reads as not-applicable; the footer carries the honest-scope
// notes (the undetected-package boundary + the fix-data boundary).
func TestRenderTableNoFixAndNotes(t *testing.T) {
	rep := KevReport{Schema: kevSchemaID, Source: "meerkat-api",
		Freshness: Freshness{Status: "fresh"},
		Summary:   KevSummary{CVEsScanned: 1, KEVCount: 1, NamespacesScanned: 1, ReportsFound: 2},
		CVEs:      []KevFinding{{CVE: "CVE-2026-9999", CVSS: 9.8, IsKEV: true, RiskScore: 100}},
		Notes: []string{
			"scope: this report shows what Trivy Operator reported",
			"fix data boundary: the FIXED IN column is scanner-sourced",
		}}
	out := RenderTable(rep, false)
	if !contains(out, "no fix listed") {
		t.Error("the empty FIXED IN cell must state the absence, not render blank")
	}
	if !contains(out, "note: scope: this report shows what Trivy Operator reported") {
		t.Error("the undetected-package note is missing from the footer")
	}
	if !contains(out, "note: fix data boundary: the FIXED IN column is scanner-sourced") {
		t.Error("the fix-data boundary note is missing from the footer")
	}
}

// The --fixable complement: the actionable urgent set (a fix exists —
// the upgrade ticket goes out now), the partition of the KEV view.
func TestMergeObservationsFixableFilter(t *testing.T) {
	observations := []KevFinding{
		{CVE: "CVE-KEV-NOFIX", CVSS: 9.8, IsKEV: true},
		{CVE: "CVE-KEV-FIXED", CVSS: 9.5, FixedIn: []string{"1.2.3"}},
	}
	enrich := map[string]Enrichment{
		"CVE-KEV-NOFIX": {IsKEV: true, KEVSince: "2026-01-01", RiskScore: 100},
		"CVE-KEV-FIXED": {IsKEV: true, KEVSince: "2026-01-02", RiskScore: 90},
	}
	got := MergeObservations(observations, enrich, false, 0, 0, false, true)
	if len(got) != 1 || got[0].CVE != "CVE-KEV-FIXED" {
		t.Fatalf("--fixable rows = %v, want [CVE-KEV-FIXED]", got)
	}
	// the partition: --no-fix and --fixable never overlap
	nf := MergeObservations(observations, enrich, false, 0, 0, true, false)
	if len(nf) != 1 || nf[0].CVE != "CVE-KEV-NOFIX" {
		t.Fatalf("--no-fix rows = %v", nf)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

func byIDCheck(got []KevFinding, cve string) KevFinding {
	for _, f := range got {
		if f.CVE == cve {
			return f
		}
	}
	return KevFinding{}
}
