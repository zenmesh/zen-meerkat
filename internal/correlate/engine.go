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
	"context"
	"fmt"
	"hash/fnv"
	"sort"
	"sync"
	"time"

	"k8s.io/client-go/dynamic"

	"github.com/zenmesh/zen-meerkat/internal/k8s/dynamicinformer"
)

// State is the module's visible health. Every non-ready state must be
// VISIBLE (the metrics + the /v1/state endpoint) — the queues are never
// silently empty.
type State string

const (
	StateLoading     State = "loading"      // the informers are still syncing
	StateReady       State = "ready"        // the reports exist and the queues are current
	StateNoScanner   State = "no_scanner"   // the scanner reports are absent (trivy disabled, nothing scanned)
	StateStale       State = "stale"        // the reports exist but the recompute is older than the bound
	StateAdapterDown State = "adapter_down" // the adapter refused to load (fail closed)
)

// Engine recomputes the three action queues from the watched scanner
// reports and the meerkat enrichment. Recompute is event-driven (any
// report change) and bounded (one walk per trigger batch, debounced).
type Engine struct {
	adapter  ScannerAdapter
	reports  *dynamicinformer.Watcher
	runs     *dynamicinformer.Watcher
	enrich   Enricher
	interval time.Duration // the staleness bound

	mu      sync.Mutex
	queues  map[string]Queue
	receipt Receipt
	state   State
	detail  string
	pending chan struct{}
}

// Enricher supplies the meerkat threat-store enrichment (is_kev, epss,
// risk score, kev_since) for the scanned CVEs — the same interface the
// CLI's enrichment path satisfies, so the CLI and the module compute
// identically from the same store.
type Enricher interface {
	Enrich(ctx context.Context, cves []string) (map[string]KevEnrichment, Freshness, error)
}

// KevEnrichment is what the threat store knows about one CVE. EPSS is a
// pointer: nil = no observation (absence is not zero — the meerkat
// absence law).
type KevEnrichment struct {
	IsKEV     bool
	KEVSince  string
	EPSS      *float64
	RiskScore float64
}

// Freshness is the meerkat data freshness verdict (always present).
type Freshness struct {
	Status    string `json:"status"`
	LatestRun string `json:"latest_run,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// QueueRow is one action-queue row: the joined truth.
type QueueRow struct {
	CVE       string   `json:"cve"`
	Image     string   `json:"image"`
	Workload  string   `json:"workload"`
	Namespace string   `json:"namespace"`
	Severity  string   `json:"severity,omitempty"`
	CVSS      float64  `json:"cvss"`
	EPSS      *float64 `json:"epss,omitempty"` // nil = no observation
	RiskScore float64  `json:"risk_score"`
	IsKEV     bool     `json:"is_kev"`
	KEVSince  string   `json:"kev_since,omitempty"`
	FixedIn   []string `json:"fixed_in,omitempty"` // scanner-sourced; empty = no fix listed for the scanned artifacts
}

// Queue is one variant's rows plus its own freshness stamp.
type Queue struct {
	Variant      string     `json:"variant"`
	Rows         []QueueRow `json:"rows"`
	Truncated    bool       `json:"truncated,omitempty"` // set when rows exceed the API bound
	RecomputedAt time.Time  `json:"recomputed_at"`
}

// Receipt is the recompute receipt: the same inputs always produce the
// same queues (the determinism proof lives in the differential test).
type Receipt struct {
	RecomputedAt time.Time      `json:"recomputed_at"`
	InputsHash   string         `json:"inputs_hash"` // fnv over the sorted report identities
	ReportCount  int            `json:"report_count"`
	QueueSizes   map[string]int `json:"queue_sizes"`
}

// NewEngine wires the informers and starts the watch loop. recomputeDebounce
// batches bursts (a scan wave) into one walk.
func NewEngine(dyn dynamic.Interface, adapter ScannerAdapter, enrich Enricher, staleness time.Duration) (*Engine, error) {
	e := &Engine{
		adapter:  adapter,
		enrich:   enrich,
		interval: staleness,
		queues:   map[string]Queue{},
		state:    StateLoading,
		pending:  make(chan struct{}, 1),
	}
	gvr := adapter.ReportGVR()
	reports, err := dynamicinformer.NewWatcher(dyn, dynamicinformer.GVR(gvr), "", 10*time.Minute, dynamicinformer.Handlers{
		OnAdd:    func(dynamicinformer.Object) { e.trigger() },
		OnUpdate: func(dynamicinformer.Object) { e.trigger() },
		OnDelete: func(dynamicinformer.Object) { e.trigger() },
	})
	if err != nil {
		return nil, err
	}
	e.reports = reports
	// the new collector data also triggers a recompute (fresh enrichment
	// changes the scores and the KEV set)
	runs, err := dynamicinformer.NewWatcher(dyn, dynamicinformer.GVR{Group: "meerkat.zen-mesh.io", Version: "v1alpha1", Resource: "collectorruns"}, "", 10*time.Minute, dynamicinformer.Handlers{
		OnAdd:    func(dynamicinformer.Object) { e.trigger() },
		OnUpdate: func(dynamicinformer.Object) { e.trigger() },
	})
	if err != nil {
		return nil, err
	}
	e.runs = runs
	go e.loop()
	return e, nil
}

// trigger marks a recompute pending; the loop debounces the bursts.
func (e *Engine) trigger() {
	select {
	case e.pending <- struct{}{}:
	default: // one pending marker is enough
	}
}

func (e *Engine) loop() {
	for range e.pending {
		// debounce: a scan wave lands as many events
		debounce := time.After(2 * time.Second)
		<-debounce
		for {
			select {
			case <-e.pending:
				continue
			default:
			}
			break
		}
		e.recompute()
	}
}

func (e *Engine) recompute() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	objs := e.reports.List()
	sort.Slice(objs, func(i, j int) bool { return objs[i].Name() < objs[j].Name() })

	if len(objs) == 0 {
		e.setState(StateNoScanner, "no scanner reports exist — the scanner adapter's GVR is empty (scanner disabled, nothing scanned, or the scanner is not the enabled one)")
		return
	}

	// the adapter parses each report; parse failures are counted, typed,
	// and carried on the state — never silently dropped
	var obs []Observation
	parseErrors := 0
	hash := fnv.New64a()
	for _, o := range objs {
		hash.Write([]byte(o.Namespace() + "/" + o.Name() + "|"))
		rows, err := e.adapter.ParseReport(o.Unstructured)
		if err != nil {
			parseErrors++
			continue
		}
		obs = append(obs, rows...)
	}
	if parseErrors > 0 && len(obs) == 0 {
		e.setState(StateAdapterDown, fmt.Sprintf("the adapter failed to parse every report (%d parse errors) — adapter/report version mismatch", parseErrors))
		return
	}

	// the enrichment: one query per recompute (bounded), from the same
	// store the CLI reads
	cveSet := map[string]bool{}
	for _, o := range obs {
		cveSet[o.CVE] = true
	}
	cves := make([]string, 0, len(cveSet))
	for c := range cveSet {
		cves = append(cves, c)
	}
	sort.Strings(cves)
	enrich, freshness, err := e.enrich.Enrich(ctx, cves)
	if err != nil {
		// the enrichment failure is VISIBLE, not silently empty
		e.setState(StateStale, "the enrichment query failed: "+err.Error())
		return
	}

	queues := buildQueues(obs, enrich, freshness)
	now := time.Now().UTC()
	sizes := map[string]int{}
	for k, q := range queues {
		sizes[k] = len(q.Rows)
		q.RecomputedAt = now
		queues[k] = q
	}

	e.mu.Lock()
	e.queues = queues
	e.receipt = Receipt{
		RecomputedAt: now,
		InputsHash:   fmt.Sprintf("fnv64:%016x", hash.Sum64()),
		ReportCount:  len(objs),
		QueueSizes:   sizes,
	}
	st := StateReady
	detail := fmt.Sprintf("%d reports parsed (%d parse errors), %d cves enriched (freshness %s)", len(objs), parseErrors, len(cves), freshness.Status)
	if parseErrors > 0 {
		detail += " — the parse errors are reported, not dropped"
	}
	e.state = st
	e.detail = detail
	e.mu.Unlock()
	recorder.recordRecompute(now, sizes)
}

func (e *Engine) setState(st State, detail string) {
	e.mu.Lock()
	e.state = st
	e.detail = detail
	e.mu.Unlock()
	recorder.recordState(string(st))
}

// SetDetail records the adapter-mode note on the engine's visible detail
// (the builtin fallback's refusal stays surfaced, never swallowed).
func (e *Engine) SetDetail(detail string) {
	e.mu.Lock()
	e.detail = detail
	e.mu.Unlock()
}

// Snapshot is the engine's current view (the API reads this).
func (e *Engine) Snapshot() (map[string]Queue, Receipt, State, string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	q := make(map[string]Queue, len(e.queues))
	for k, v := range e.queues {
		q[k] = v
	}
	return q, e.receipt, e.state, e.detail
}

// SnapshotReceipt is the recompute receipt with the module state — the
// /v1/receipt endpoint's view.
func (e *Engine) SnapshotReceipt() (Receipt, State, string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.receipt, e.state, e.detail
}

// ScannerName names the scanner feeding the queues ("trivy", "grype",
// ...). It is stamped on every API response: the scanner identity is a
// piece of data the consumer displays, never a query dimension.
func (e *Engine) ScannerName() string {
	return e.adapter.ScannerName()
}

// StaleSince reports whether the last recompute is older than the bound.
func (e *Engine) StaleSince() (bool, time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.receipt.RecomputedAt.IsZero() {
		return true, time.Time{}
	}
	return time.Since(e.receipt.RecomputedAt) > e.interval, e.receipt.RecomputedAt
}

func buildQueues(obs []Observation, enrich map[string]KevEnrichment, _ Freshness) map[string]Queue {
	// the join: the same shape the CLI produces — each finding = one
	// (cve, image, workload) tuple enriched from the threat store
	rows := make([]QueueRow, 0, len(obs))
	for _, o := range obs {
		row := QueueRow{
			CVE:       o.CVE,
			Image:     o.Image,
			Workload:  o.Workload,
			Namespace: o.Namespace,
			Severity:  o.Severity,
			CVSS:      o.CVSS,
			FixedIn:   o.FixedIn,
		}
		if en, ok := enrich[o.CVE]; ok {
			row.IsKEV = en.IsKEV
			row.KEVSince = en.KEVSince
			row.EPSS = en.EPSS
			row.RiskScore = en.RiskScore
		}
		rows = append(rows, row)
	}
	kev := make([]QueueRow, 0, len(rows))
	nofix := make([]QueueRow, 0, len(rows))
	fixable := make([]QueueRow, 0, len(rows))
	for _, r := range rows {
		if !r.IsKEV {
			continue // the action queues act on actively-exploited findings
		}
		kev = append(kev, r)
		if len(r.FixedIn) == 0 {
			nofix = append(nofix, r)
		} else {
			fixable = append(fixable, r)
		}
	}
	sortQueueRows(kev)
	sortQueueRows(nofix)
	sortQueueRows(fixable)
	return map[string]Queue{
		"kev":     {Variant: "kev", Rows: kev},
		"no-fix":  {Variant: "no-fix", Rows: nofix},
		"fixable": {Variant: "fixable", Rows: fixable},
	}
}

func sortQueueRows(rows []QueueRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].RiskScore != rows[j].RiskScore {
			return rows[i].RiskScore > rows[j].RiskScore
		}
		return rows[i].CVE < rows[j].CVE
	})
}
