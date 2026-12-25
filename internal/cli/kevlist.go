// Copyright 2026 Zen Mesh. All rights reserved.

// Package cli carries the read-only client commands that read the CLUSTER
// (not a running meerkat deployment): the kev report walks Trivy Operator
// VulnerabilityReports, enriches them with zen-meerkat observations, and
// prints the actively-exploited subset. Read-only by law: nothing is
// written to the cluster or to meerkat.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	kubernetesscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/yaml"
)

// Exit codes (the zen grammar exit-code law).
const (
	ExitOK        = 0
	ExitFailure   = 1
	ExitUsage     = 2
	ExitRemoteBad = 3
)

const (
	kevSchemaID       = "zen-meerkat.kev/v1"
	defaultMeerkatSrv = "http://zen-meerkat-zen-meerkat.zen-meerkat.svc.cluster.local:8080"
	enrichBatchLimit  = 1000 // the server's own batch bound
	defaultFresh      = 30 * time.Minute
)

// WorkloadRef identifies one affected workload (from the Trivy Operator
// report labels — never inferred from the report name).
type WorkloadRef struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Container string `json:"container,omitempty"`
	// Namespace is rendered in the verbose expansion and the JSON form
	Namespace string `json:"namespace,omitempty"`
}

// KevFinding is one deduplicated CVE row.
type KevFinding struct {
	CVE        string        `json:"cve"`
	CVSS       float64       `json:"cvss"`
	EPSS       *float64      `json:"epss,omitempty"` // nil = no observation (the meerkat absence law)
	RiskScore  float64       `json:"risk_score"`
	IsKEV      bool          `json:"is_kev"`
	KEVSince   string        `json:"kev_since,omitempty"` // the KEV date_added; empty = not KEV
	FixedIn    []string      `json:"fixed_in,omitempty"`  // deduplicated fixed versions
	Workloads  []WorkloadRef `json:"workloads"`           // deduplicated affected workloads
	Namespaces []string      `json:"namespaces"`          // deduplicated namespaces
}

// Freshness is the meerkat data freshness verdict (always present).
type Freshness struct {
	Status    string `json:"status"` // fresh | stale | unknown
	LatestRun string `json:"latest_run,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// KevSummary is the footer block (the shareable artifact).
type KevSummary struct {
	CVEsScanned       int `json:"cves_scanned"`
	KEVCount          int `json:"kev_count"`
	NamespacesScanned int `json:"namespaces_scanned"`
	NamespacesSkipped int `json:"namespaces_skipped"`
	ReportsFound      int `json:"reports_found"`
}

// SkippedNS is a namespace the scan could not read.
type SkippedNS struct {
	Namespace string `json:"namespace"`
	Reason    string `json:"reason"`
}

// KevReport is the versioned JSON document (zen-meerkat.kev/v1).
type KevReport struct {
	Schema    string       `json:"schema"`
	Source    string       `json:"source"` // meerkat-api | threatevent-crs
	Freshness Freshness    `json:"freshness"`
	Summary   KevSummary   `json:"summary"`
	Skipped   []SkippedNS  `json:"skipped"`
	CVEs      []KevFinding `json:"cves"`
	Notes     []string     `json:"notes,omitempty"` // the honest-scope notes (the undetected-package boundary, the fix-data boundary)
}

// Enrichment is what zen-meerkat knows about one CVE. EPSS is a pointer:
// nil = no observation (absence is not zero — the meerkat absence law).
type Enrichment struct {
	IsKEV     bool
	KEVSince  string
	EPSS      *float64
	CVSS      float64
	RiskScore float64
}

// kevOpts carries the parsed flags.
type kevOpts struct {
	allNamespaces bool
	namespace     string
	showAll       bool
	minEPSS       float64
	minScore      float64
	noFix         bool
	fixable       bool
	output        string
	failOnKEV     bool
	server        string
	kubeconfig    string
	context       string
	verbose       bool
}

// KEVCmd is the `kev list` entry: the one-command cluster KEV report.
// Exit 0 ok · 1 failure · 2 usage · 3 meerkat/remote non-2xx (the zen
// grammar exit-code law).
func KEVCmd(args []string) int {
	if len(args) == 0 || args[0] != "list" {
		fmt.Fprintln(os.Stderr, "usage: meerkat kev list [-A] [-n NS] [--all] [--min-epss F] [--min-score F] [--no-fix|--fixable] [-o json|yaml|table] [--fail-on-kev] [--server URL] [--kubeconfig F] [--context N]")
		return ExitUsage
	}
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	allNS := fs.Bool("all-namespaces", false, "scan all namespaces (the default when no -n is given)")
	shortA := fs.Bool("A", false, "shorthand for --all-namespaces")
	ns := fs.String("n", "", "single namespace")
	showAll := fs.Bool("all", false, "show all enriched CVEs, not only KEV-listed ones")
	minEPSS := fs.Float64("min-epss", 0, "filter by EPSS probability threshold")
	minScore := fs.Float64("min-score", 0, "filter by composite risk-score threshold")
	noFix := fs.Bool("no-fix", false, "keep only findings with NO fixed version reported for the scanned artifacts (a different operational job: vendor workaround + revisit date, not an upgrade ticket)")
	fixable := fs.Bool("fixable", false, "keep only findings WITH a fixed version reported — the actionable urgent set (the complement of --no-fix); composable with --fail-on-kev for the page-only-when-actionable gate")
	output := fs.String("o", "table", "output format: json|yaml|table")
	failOnKEV := fs.Bool("fail-on-kev", false, "exit 1 if any KEV CVE is present (a CI gate); findings alone are exit 0")
	server := fs.String("server", "", "zen-meerkat API endpoint; default: discover the in-cluster meerkat Service, else read ThreatEvent CRs")
	kubeconfig := fs.String("kubeconfig", "", "path to the kubeconfig file")
	kubeContext := fs.String("context", "", "kubeconfig context")
	verbose := fs.Bool("verbose", false, "expand affected workload names")
	if err := fs.Parse(args[1:]); err != nil {
		return ExitUsage
	}
	// --no-fix and --fixable are complements: together they always yield an
	// empty set, so the combination is a usage error, not a silent zero.
	if *noFix && *fixable {
		fmt.Fprintln(os.Stderr, "usage error: --no-fix and --fixable are complements — combining them always yields an empty set")
		return ExitUsage
	}
	if fs.NArg() > 0 {
		return ExitUsage
	}
	opts := kevOpts{
		allNamespaces: *allNS || *shortA,
		namespace:     *ns,
		showAll:       *showAll,
		minEPSS:       *minEPSS,
		minScore:      *minScore,
		noFix:         *noFix,
		fixable:       *fixable,
		output:        *output,
		failOnKEV:     *failOnKEV,
		server:        *server,
		kubeconfig:    *kubeconfig,
		context:       *kubeContext,
		verbose:       *verbose,
	}
	return runKevList(os.Stdout, os.Stderr, opts)
}

// kevClient bundles the dynamic client with the resolved kube context.
type kevClient struct {
	dyn dynamic.Interface
	cfg *rest.Config
}

func newKevClient(kubeconfig, context string) (*kevClient, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	overrides := &clientcmd.ConfigOverrides{}
	if context != "" {
		overrides.CurrentContext = context
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		rules, overrides).ClientConfig()
	if err != nil {
		return nil, err
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &kevClient{dyn: dyn, cfg: cfg}, nil
}

var vulnerabilityReportsGVR = schema.GroupVersionResource{
	Group:    "aquasecurity.github.io",
	Version:  "v1alpha1",
	Resource: "vulnerabilityreports",
}

func runKevList(stdout, stderr io.Writer, o kevOpts) int {
	client, err := newKevClient(o.kubeconfig, o.context)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "KUBECONFIG_ERROR: %v\n", err)
		return ExitFailure
	}

	// 1. collect the scan reports per namespace (per-namespace lists keep
	// RBAC-denied namespaces explicit instead of failing the whole scan).
	namespaces, skipped := listNamespaces(client, o)
	var reports []unstructured.Unstructured
	for _, ns := range namespaces {
		list, listErr := client.dyn.Resource(vulnerabilityReportsGVR).Namespace(ns).List(
			stdContext(), metav1.ListOptions{})
		if listErr != nil {
			skipped = append(skipped, SkippedNS{Namespace: ns, Reason: listErr.Error()})
			continue
		}
		reports = append(reports, list.Items...)
	}

	// 2. extract and deduplicate the CVE observations.
	observations := ExtractObservations(reports)

	// 3. enrich: the meerkat API when reachable, else the ThreatEvent CRs —
	//    the footer names the source either way (never a silent fallback).
	var source string
	var enrich map[string]Enrichment
	var freshness Freshness
	if api, apiErr := buildMeerkatAPI(o.server, client); apiErr == nil {
		var callErr error
		enrich, freshness, callErr = enrichViaAPI(api, observations)
		if callErr == nil {
			source = "meerkat-api"
		} else {
			var crErr error
			enrich, freshness, crErr = enrichViaCRs(client, observations)
			if crErr != nil || len(enrich) == 0 {
				_, _ = fmt.Fprintf(stderr, "MEERKAT_UNREACHABLE: the zen-meerkat API failed (%v) and the ThreatEvent CR fallback has nothing (%v) — install zen-meerkat or pass --server\n", callErr, crErr)
				return ExitRemoteBad
			}
			source = "threatevent-crs (meerkat API failed: " + callErr.Error() + ")"
		}
	} else {
		// discovery (or the explicit endpoint) failed: say exactly what was
		// searched and why, and fall back to the CRs in-band — but ONLY if
		// the CRs actually hold data (zero CRs = no enrichment source at
		// all = the honest exit-3, not a normal-looking empty report)
		var crErr error
		enrich, freshness, crErr = enrichViaCRs(client, observations)
		if crErr != nil || len(enrich) == 0 {
			_, _ = fmt.Fprintf(stderr, "MEERKAT_UNREACHABLE: %v\n", apiErr)
			_, _ = fmt.Fprintf(stderr, "MEERKAT_UNREACHABLE: and the ThreatEvent CR fallback has nothing (%v) — install zen-meerkat: helm install zen-meerkat oci://ghcr.io/zenmesh/charts/zen-meerkat, or pass --server; the CR fallback needs read on threatevents\n", crErr)
			return ExitRemoteBad
		}
		source = "threatevent-crs (" + apiErr.Error() + ")"
	}
	if len(observations) > 0 && len(enrich) == 0 && source == "" {
		_, _ = fmt.Fprintf(stderr, "MEERKAT_UNREACHABLE: no meerkat API and no ThreatEvent CRs readable — install zen-meerkat (the helm chart) or pass --server\n")
		return ExitRemoteBad
	}

	// 4. merge, filter, rank.
	findings := MergeObservations(observations, enrich, o.showAll, o.minEPSS, o.minScore, o.noFix, o.fixable)

	rep := KevReport{
		Schema:    kevSchemaID,
		Source:    source,
		Freshness: freshness,
		Summary: KevSummary{
			CVEsScanned:       len(observations),
			KEVCount:          countKEV(findings),
			NamespacesScanned: len(namespaces),
			NamespacesSkipped: len(skipped),
			ReportsFound:      len(reports),
		},
		Skipped: skipped,
		CVEs:    findings,
		Notes: []string{
			"scope: this report shows what Trivy Operator reported — a CVE missing from the list can also mean an undetected package (e.g. a runtime unpacked from a tarball), never that none exist",
			"fix data boundary: the FIXED IN column is scanner-sourced (the fixed versions reported for the scanned artifacts); meerkat's enrichment does not carry fix data — an empty cell means no fix listed for the scanned artifacts",
		},
	}

	// 5. print.
	switch strings.ToLower(o.output) {
	case "json":
		out, marshalErr := json.MarshalIndent(rep, "", "  ")
		if marshalErr != nil {
			_, _ = fmt.Fprintf(stderr, "RENDER_ERROR: %v\n", marshalErr)
			return ExitFailure
		}
		_, _ = fmt.Fprintln(stdout, string(out))
	case "yaml":
		out, marshalErr := yaml.Marshal(rep)
		if marshalErr != nil {
			_, _ = fmt.Fprintf(stderr, "RENDER_ERROR: %v\n", marshalErr)
			return ExitFailure
		}
		_, _ = fmt.Fprint(stdout, string(out))
	default:
		_, _ = fmt.Fprint(stdout, RenderTable(rep, o.verbose))
	}

	// 6. the user's CI gate: findings are exit 0 unless --fail-on-kev.
	if o.failOnKEV && rep.Summary.KEVCount > 0 {
		return ExitFailure
	}
	return ExitOK
}

// --- collection -------------------------------------------------------

// Observation is one raw (CVE, artifact) pair extracted from a report,
// before deduplication.
type Observation struct {
	CVE       string
	Score     float64
	FixedIn   string
	Workload  WorkloadRef
	Namespace string
}

// ExtractObservations pulls the (CVE, workload, namespace) observations
// out of Trivy VulnerabilityReport objects and deduplicates them into
// KevFindings (one row per CVE ID across workloads). The CVSS carried is
// the HIGHEST reported score across artifacts (the worst-case reading).
func ExtractObservations(reports []unstructured.Unstructured) []KevFinding {
	type agg struct {
		cvss  float64
		fixed map[string]bool
		wl    map[WorkloadRef]bool
		ns    map[string]bool
	}
	byCVE := map[string]*agg{}
	var order []string
	for _, rep := range reports {
		ns := rep.GetNamespace()
		wl := workloadFromLabels(rep, ns)
		vulns, found, err := unstructured.NestedSlice(rep.Object, "report", "vulnerabilities")
		if err != nil || !found {
			continue // a report with no vulnerabilities contributes nothing — absence is absence
		}
		for _, v := range vulns {
			vm, ok := v.(map[string]interface{})
			if !ok {
				continue
			}
			id, _ := vm["vulnerabilityID"].(string)
			if id == "" {
				continue
			}
			score := 0.0
			// the dynamic client decodes integral JSON numbers as int64 —
			// accept both (score: 10 vs score: 9.8)
			switch f := vm["score"].(type) {
			case float64:
				score = f
			case int64:
				score = float64(f)
			default:
				if f, ok := nestedScore(vm); ok {
					score = f
				}
			}
			fixed, _ := vm["fixedVersion"].(string)
			a, exists := byCVE[id]
			if !exists {
				a = &agg{
					fixed: map[string]bool{},
					wl:    map[WorkloadRef]bool{},
					ns:    map[string]bool{},
				}
				byCVE[id] = a
				order = append(order, id)
			}
			if score > a.cvss {
				a.cvss = score // the highest reported score across artifacts
			}
			if fixed != "" {
				a.fixed[fixed] = true
			}
			a.wl[wl] = true
			a.ns[ns] = true
		}
	}
	out := make([]KevFinding, 0, len(order))
	for _, id := range order {
		a := byCVE[id]
		out = append(out, KevFinding{
			CVE:        id,
			CVSS:       a.cvss,
			FixedIn:    sortedKeys(a.fixed),
			Workloads:  sortedWorkloads(a.wl),
			Namespaces: sortedKeys(a.ns),
		})
	}
	return out
}

// nestedScore falls back to cvss.<source>.V3Score when the flat score is
// absent (the real CRD carries per-source maps with capitalized keys).
func nestedScore(vm map[string]interface{}) (float64, bool) {
	cvss, ok := vm["cvss"].(map[string]interface{})
	if !ok {
		return 0, false
	}
	best := 0.0
	found := false
	for _, src := range cvss { // the HIGHEST V3Score across sources: deterministic worst-case
		srcMap, ok := src.(map[string]interface{})
		if !ok {
			continue
		}
		if f, ok := srcMap["V3Score"].(float64); ok && f > best {
			best = f
			found = true
		}
	}
	return best, found
}

// workloadFromLabels reads the workload identity from the Trivy Operator
// report labels — never inferred from the report name.
func workloadFromLabels(rep unstructured.Unstructured, namespace string) WorkloadRef {
	labels := rep.GetLabels()
	return WorkloadRef{
		Kind:      labels["trivy-operator.resource.kind"],
		Name:      labels["trivy-operator.resource.name"],
		Container: labels["trivy-operator.container"],
		Namespace: namespace,
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedWorkloads(m map[WorkloadRef]bool) []WorkloadRef {
	out := make([]WorkloadRef, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Container < out[j].Container
	})
	return out
}

// --- namespaces -------------------------------------------------------

// listNamespaces returns the readable namespaces (the whole list when
// scanning all namespaces, the single target otherwise).
func listNamespaces(client *kevClient, o kevOpts) ([]string, []SkippedNS) {
	if o.namespace != "" {
		return []string{o.namespace}, nil
	}
	nsGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "namespaces"}
	list, err := client.dyn.Resource(nsGVR).List(stdContext(), metav1.ListOptions{})
	if err != nil {
		// namespace enumeration itself denied: fall back to the default
		// namespace rather than pretending the whole cluster was scanned
		return []string{"default"}, []SkippedNS{{
			Namespace: "*",
			Reason:    "namespace list denied (" + err.Error() + ") — scanned default only",
		}}
	}
	out := make([]string, 0, len(list.Items))
	for _, ns := range list.Items {
		out = append(out, ns.GetName())
	}
	sort.Strings(out)
	return out, nil
}

// --- enrichment -------------------------------------------------------

// enrichViaAPI batches the CVE IDs to the zen-meerkat enrich endpoint
// (≤1000 per call — the server's own batch bound) and reads the collector
// freshness from the same service.
func enrichViaAPI(api meerkatAPI, findings []KevFinding) (map[string]Enrichment, Freshness, error) {
	enrich := map[string]Enrichment{}
	for start := 0; start < len(findings); start += enrichBatchLimit {
		end := start + enrichBatchLimit
		if end > len(findings) {
			end = len(findings)
		}
		batch := make([]string, 0, end-start)
		for _, f := range findings[start:end] {
			batch = append(batch, f.CVE)
		}
		body, _ := json.Marshal(map[string][]string{"cves": batch})
		code, out, err := api.post("/api/v1/enrich/cves", body)
		if err != nil {
			return nil, Freshness{}, err
		}
		parsed := struct {
			Enriched []enrichResponseEntry `json:"enriched"`
		}{}
		derr := json.Unmarshal(out, &parsed)
		if code != http.StatusOK {
			return nil, Freshness{}, fmt.Errorf("meerkat returned %d", code)
		}
		if derr != nil {
			return nil, Freshness{}, derr
		}
		for _, e := range parsed.Enriched {
			enrich[e.CVE] = Enrichment{
				IsKEV:     e.IsKEV,
				KEVSince:  kevDate(e.KEVRecord),
				EPSS:      e.EPSS, // nil = unobserved (null on the wire)
				CVSS:      e.CVSS,
				RiskScore: e.RiskScore,
			}
		}
	}
	freshness, ferr := fetchFreshness(api)
	if ferr != nil {
		// the enrichment data still stands; the freshness degrades to unknown
		freshness = Freshness{Status: "unknown", Detail: ferr.Error()}
	}
	return enrich, freshness, nil
}

type enrichResponseEntry struct {
	CVE       string   `json:"cve"`
	EPSS      *float64 `json:"epss"` // null on the wire = no observation
	IsKEV     bool     `json:"is_kev"`
	KEVRecord *struct {
		DateAdded string `json:"date_added"`
	} `json:"kev_record,omitempty"`
	CVSS      float64 `json:"cvss"`
	RiskScore float64 `json:"risk_score"`
}

func kevDate(record *struct {
	DateAdded string `json:"date_added"`
}) string {
	if record != nil {
		return record.DateAdded
	}
	return ""
}

// fetchFreshness reads the collector run history and reduces it to a
// freshness verdict: fresh = at least one successful run inside the
// window; stale = runs exist but none recent+successful.
func fetchFreshness(api meerkatAPI) (Freshness, error) {
	_, out, err := api.get("/api/v1/collectors/status")
	if err != nil {
		return Freshness{Status: "unknown", Detail: err.Error()}, err
	}
	parsed := struct {
		Runs []struct {
			CollectorName string `json:"collector_name"`
			Status        string `json:"status"`
			CompletedAt   string `json:"completed_at"`
		} `json:"runs"`
	}{}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return Freshness{Status: "unknown", Detail: err.Error()}, err
	}
	cutoff := time.Now().Add(-defaultFresh)
	fresh := false
	latest := ""
	for _, r := range parsed.Runs {
		if ts, perr := time.Parse(time.RFC3339, r.CompletedAt); perr == nil {
			if latest == "" || ts.Format(time.RFC3339) > latest {
				latest = ts.Format(time.RFC3339)
			}
			if ts.After(cutoff) && r.Status == "success" {
				fresh = true
			}
		}
	}
	status := "stale"
	if fresh {
		status = "fresh"
	}
	return Freshness{Status: status, LatestRun: latest,
		Detail: fmt.Sprintf("%d collector runs in the 24h window", len(parsed.Runs))}, nil
}

// enrichViaCRs reads the CISA_KEV-classified ThreatEvent CRs directly —
// the no-API fallback. KEV status comes from the CRs; EPSS has no CR
// source (honest absence: the field stays nil and the footer names the
// source).
func enrichViaCRs(client *kevClient, findings []KevFinding) (map[string]Enrichment, Freshness, error) {
	enrich := map[string]Enrichment{}
	meerkatGVR := schema.GroupVersionResource{
		Group: "meerkat.zen-mesh.io", Version: "v1alpha1", Resource: "threatevents",
	}
	list, err := client.dyn.Resource(meerkatGVR).
		List(stdContext(), metav1.ListOptions{
			// the KEV-classified events regardless of the storing collector:
			// the dedup keeps them under the scanning collector's identity
			LabelSelector: "meerkat.zen-mesh.io/kev=true",
		})
	if err != nil {
		return nil, Freshness{}, err
	}
	latest := ""
	for _, ev := range list.Items {
		id, _, _ := unstructured.NestedString(ev.Object, "spec", "id")
		if id == "" {
			continue
		}
		cvss, _, _ := unstructured.NestedFloat64(ev.Object, "spec", "cvss")
		risk, _, _ := unstructured.NestedFloat64(ev.Object, "spec", "riskScore")
		pub, _, _ := unstructured.NestedString(ev.Object, "spec", "published")
		isKEV, _, _ := unstructured.NestedBool(ev.Object, "spec", "isKev")
		enrich[id] = Enrichment{
			IsKEV:     isKEV,
			KEVSince:  pub,
			CVSS:      cvss,
			RiskScore: risk,
		}
		if pub > latest {
			latest = pub
		}
	}
	if len(enrich) == 0 {
		// ZERO readable CISA_KEV CRs = the CR fallback has nothing to
		// offer. Presenting that as a normal (unenriched) report is the
		// absence-as-normal class: the caller turns it into the honest
		// MEERKAT_UNREACHABLE + exit 3. (The distinction matters: CRs
		// readable-but-empty happens when zen-meerkat is not installed —
		// exactly the case the one-command acceptance demands exit 3.)
		return nil, Freshness{Status: "unknown",
			Detail: "no CISA_KEV ThreatEvent CRs found"}, fmt.Errorf("no CISA_KEV ThreatEvent CRs found (readable, count 0) — without zen-meerkat's API there is no enrichment source at all")
	}
	return enrich, Freshness{Status: "fresh", LatestRun: latest,
		Detail: fmt.Sprintf("%d CISA_KEV-classified ThreatEvent CRs", len(enrich))}, nil
}

// --- merge, filter, rank ----------------------------------------------

// MergeObservations joins the deduplicated scan observations with the
// enrichment, applies the filters, and ranks (composite desc, CVE asc).
func MergeObservations(observations []KevFinding, enrich map[string]Enrichment,
	showAll bool, minEPSS, minScore float64, noFix, fixable bool) []KevFinding {
	out := make([]KevFinding, 0, len(observations))
	for _, f := range observations {
		if e, ok := enrich[f.CVE]; ok {
			f.IsKEV = e.IsKEV
			f.KEVSince = e.KEVSince
			f.EPSS = e.EPSS
			f.RiskScore = e.RiskScore
			// the CVSS column stays the scanner's score (the artifact's own
			// severity); meerkat's composite is the SCORE column
		}
		if !showAll && !f.IsKEV {
			continue
		}
		// a positive min-EPSS threshold excludes CVEs with no EPSS
		// observation (absence is not zero — but it also cannot prove
		// the threshold, so the filter drops them honestly)
		if minEPSS > 0 && (f.EPSS == nil || *f.EPSS < minEPSS) {
			continue
		}
		if minScore > 0 && f.RiskScore < minScore {
			continue
		}
		// --no-fix: the "in KEV, no fixed version reported" operational set —
		// these need a vendor workaround and a revisit date, not an upgrade
		// ticket. An empty FixedIn means the scanned artifacts' versions have
		// no fix reported; it is a scanner-sourced fact, never feed data.
		if noFix && len(f.FixedIn) > 0 {
			continue
		}
		// --fixable: the complement — the actionable urgent set (a fix exists,
		// the upgrade ticket goes out now). Together with --fail-on-kev this
		// gates on the fixable rows only: page when there is something
		// actionable, stay silent on the unfixable workload-noise.
		if fixable && len(f.FixedIn) == 0 {
			continue
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].CVE < out[j].CVE
	})
	return out
}

func countKEV(findings []KevFinding) int {
	n := 0
	for _, f := range findings {
		if f.IsKEV {
			n++
		}
	}
	return n
}

// --- rendering --------------------------------------------------------

// RenderTable renders the human table + the footer (the shareable
// artifact: totals, source, freshness).
func RenderTable(rep KevReport, verbose bool) string {
	var b strings.Builder
	b.WriteString("CVE                CVSS   EPSS    SCORE  KEV SINCE              FIXED IN           WORKLOADS  NAMESPACES\n")
	b.WriteString(strings.Repeat("-", 118) + "\n")
	for _, f := range rep.CVEs {
		epss := "-"
		if f.EPSS != nil {
			epss = fmt.Sprintf("%.3f", *f.EPSS)
		}
		kevSince := "-"
		if len(f.KEVSince) >= 10 {
			kevSince = f.KEVSince[:10]
		}
		fixed := strings.Join(f.FixedIn, ", ")
		if fixed == "" {
			// the honest absence: the scanner saw the CVE but no fixed
			// version was reported for the scanned artifacts — stated, not
			// blank (a blank cell reads as "not applicable")
			fixed = "no fix listed"
		}
		fmt.Fprintf(&b, "%-18s %-6.1f %-7s %-6.1f %-22s %-18s %-10d %d\n",
			f.CVE, f.CVSS, epss, f.RiskScore, kevSince, fixed, len(f.Workloads), len(f.Namespaces))
		if verbose {
			for _, w := range f.Workloads {
				fmt.Fprintf(&b, "    ↳ %s/%s %s\n", w.Namespace, w.Name, w.Container)
			}
		}
	}
	if len(rep.CVEs) == 0 && rep.Summary.ReportsFound == 0 {
		b.WriteString("no VulnerabilityReports found — is Trivy Operator installed?\n")
	} else if len(rep.CVEs) == 0 {
		b.WriteString("no matching CVEs in the found reports\n")
	}
	fresh := rep.Freshness.Status
	if rep.Freshness.Detail != "" {
		fresh += " (" + rep.Freshness.Detail + ")"
	}
	fmt.Fprintf(&b, "\n%d CVEs scanned · %d KEV-listed · %d namespaces scanned · %d skipped · %d Trivy reports · enrichment source: %s · meerkat data: %s\n",
		rep.Summary.CVEsScanned, rep.Summary.KEVCount, rep.Summary.NamespacesScanned,
		rep.Summary.NamespacesSkipped, rep.Summary.ReportsFound, rep.Source, fresh)
	for _, note := range rep.Notes {
		fmt.Fprintf(&b, "note: %s\n", note)
	}
	return b.String()
}

// --- helpers ----------------------------------------------------------

func stdContext() context.Context { return context.Background() }

// meerkatAPI is how the report client talks to a zen-meerkat API: direct
// HTTP (--server, or the in-cluster ClusterIP case) or through the
// Kubernetes API server's service-proxy subresource (the kubeconfig
// identity authenticates to the API server; the API server forwards to
// the Service — reachable from anywhere a kubeconfig reaches, no local
// port-forward).
type meerkatAPI interface {
	post(path string, body []byte) (int, []byte, error)
	get(path string) (int, []byte, error)
}

// directAPI talks straight to a zen-meerkat endpoint (--server).
type directAPI struct {
	base   string
	client *http.Client
}

func (d directAPI) post(path string, body []byte) (int, []byte, error) {
	resp, err := d.client.Post(strings.TrimRight(d.base, "/")+path, "application/json", bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return resp.StatusCode, out, err
}

func (d directAPI) get(path string) (int, []byte, error) {
	resp, err := d.client.Get(strings.TrimRight(d.base, "/") + path)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, out, err
}

// proxyAPI talks to zen-meerkat through the API server's service-proxy
// subresource. The kubeconfig identity needs, on the Service's
// namespace: get/list Services and create on services/proxy.
type proxyAPI struct {
	restClient rest.Interface
	ns, svc    string
	port       int
}

func (p proxyAPI) prefix() string {
	return fmt.Sprintf("/api/v1/namespaces/%s/services/http:%s:%d/proxy", p.ns, p.svc, p.port)
}

func (p proxyAPI) post(path string, body []byte) (int, []byte, error) {
	res := p.restClient.Post().AbsPath(p.prefix() + path).Body(body).Do(stdContext())
	out, err := res.Raw()
	code := 0
	res.StatusCode(&code)
	if err != nil {
		return code, out, err
	}
	return code, out, nil
}

func (p proxyAPI) get(path string) (int, []byte, error) {
	res := p.restClient.Get().AbsPath(p.prefix() + path).Do(stdContext())
	out, err := res.Raw()
	code := 0
	res.StatusCode(&code)
	if err != nil {
		return code, out, err
	}
	return code, out, nil
}

// meerkatServiceNames is what discovery searches for, in order: the
// chart's standard label first (helm charts set
// app.kubernetes.io/name), then any Service whose name mentions
// zen-meerkat.
var meerkatServiceLabel = "app.kubernetes.io/name=zen-meerkat"

// discoverMeerkatService finds the zen-meerkat Service in the namespaces
// the kubeconfig identity can read, and returns where the service-proxy
// subresource should point. The error names exactly what was searched —
// absence is a report, not a shrug.
func discoverMeerkatService(client *kevClient) (ns, svc string, port int, err error) {
	svcGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "services"}

	// pass 1: the chart label, cluster-wide (cheap and exact where the
	// identity may list Services across namespaces)
	list, lerr := client.dyn.Resource(svcGVR).List(stdContext(), metav1.ListOptions{LabelSelector: meerkatServiceLabel})
	if lerr == nil {
		for i := range list.Items {
			s := &list.Items[i]
			if p, ok := serviceHTTPPort(s); ok {
				return s.GetNamespace(), s.GetName(), p, nil
			}
		}
	}

	// pass 2: any Service whose name mentions zen-meerkat
	list, err = client.dyn.Resource(svcGVR).List(stdContext(), metav1.ListOptions{})
	if err != nil {
		if apierrors.IsForbidden(err) {
			return "", "", 0, fmt.Errorf("forbidden listing Services (the identity needs services list cluster-wide, or services get/list in zen-meerkat's namespace) — %w", err)
		}
		return "", "", 0, err
	}
	for i := range list.Items {
		s := &list.Items[i]
		name := s.GetName()
		if !strings.Contains(name, "meerkat") && !strings.Contains(s.GetNamespace(), "meerkat") {
			continue
		}
		if p, ok := serviceHTTPPort(s); ok {
			return s.GetNamespace(), name, p, nil
		}
	}

	if lerr != nil {
		return "", "", 0, fmt.Errorf("no zen-meerkat Service found (the label search %q was forbidden; the name search across readable namespaces found nothing containing 'meerkat') — install zen-meerkat: helm install zen-meerkat oci://ghcr.io/zenmesh/charts/zen-meerkat", meerkatServiceLabel)
	}
	return "", "", 0, fmt.Errorf("no zen-meerkat Service found (searched every readable namespace for the label %q and for names containing 'meerkat') — install zen-meerkat: helm install zen-meerkat oci://ghcr.io/zenmesh/charts/zen-meerkat", meerkatServiceLabel)
}

// serviceHTTPPort reads the Service's HTTP port (the first numeric port;
// zen-meerkat's API port is 8080 by chart default).
func serviceHTTPPort(svc *unstructured.Unstructured) (int, bool) {
	ports, ok, _ := unstructured.NestedSlice(svc.Object, "spec", "ports")
	if !ok {
		return 0, false
	}
	for _, p := range ports {
		pm, _ := p.(map[string]interface{})
		if pm == nil {
			continue
		}
		if target, ok := pm["port"].(int64); ok && target > 0 {
			return int(target), true
		}
	}
	return 0, false
}

// buildMeerkatAPI resolves how the report client reaches zen-meerkat: the
// explicit --server wins; otherwise the Service is discovered and reached
// through the API server's proxy subresource with the kubeconfig
// identity.
func buildMeerkatAPI(server string, client *kevClient) (meerkatAPI, error) {
	if server != "" {
		return directAPI{base: server, client: &http.Client{Timeout: 60 * time.Second}}, nil
	}
	ns, svc, port, err := discoverMeerkatService(client)
	if err != nil {
		return nil, err
	}
	// the proxy round-trips are AbsPath-only: the REST client needs the
	// defaults a typed clientset normally provides
	cfg := rest.CopyConfig(client.cfg)
	cfg.GroupVersion = &schema.GroupVersion{}
	cfg.NegotiatedSerializer = kubernetesscheme.Codecs.WithoutConversion()
	rc, rerr := rest.RESTClientFor(cfg)
	if rerr != nil {
		return nil, rerr
	}
	return proxyAPI{restClient: rc, ns: ns, svc: svc, port: port}, nil
}
