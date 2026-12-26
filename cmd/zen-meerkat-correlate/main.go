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

// zen-meerkat-correlate is the OPTIONAL correlation module binary: it
// loads the digest-pinned scanner adapter library, watches scanner report
// CRDs through the informer cache, recomputes the three action queues on
// every relevant change, and serves the rows over the read-only API the
// dashboard's Infinity datasource reads.
//
// The module is off by default: the core chart deploys it only when
// correlate.enabled=true, with the least-privilege read RBAC scoped to the
// enabled scanner's report CRDs. Core installs gain nothing from this
// binary's existence.
//
// Every non-ready state (adapter_down, no_scanner, stale) is visible on
// /v1/state and in the metrics — the queues are never silently empty.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/zenmesh/zen-meerkat/internal/correlate"
)

func main() {
	pluginPath := flag.String("adapter", "/opt/adapters/trivy-adapter.so", "the scanner adapter library path")
	digest := flag.String("adapter-digest", "", "the adapter library's pinned SHA-256 hex digest (refuses to load without it)")
	apiServer := flag.String("meerkat-api", "", "the meerkat API base URL (the enrichment source; in-cluster: http://meerkat-zen-meerkat.meerkat.svc:8080)")
	listen := flag.String("listen", ":8090", "the API listen address")
	kubeconfig := flag.String("kubeconfig", "", "the kubeconfig path (default: in-cluster)")
	staleness := flag.Duration("staleness", 26*time.Hour, "the recompute staleness bound (the visible stale state)")
	flag.Parse()

	if *digest == "" {
		log.Printf("ADAPTER REFUSED: no adapter digest provided — unpinned loads are refused (fail closed); the module stays in adapter_down state")
		os.Exit(2)
	}
	loader := correlate.Loader{Digests: map[string]string{*pluginPath: strings.ToLower(*digest)}}
	var adapter correlate.ScannerAdapter
	adapterMode := "library"
	adapterNote := ""
	loaded, err := loader.Load(*pluginPath)
	if err != nil {
		// THE GO PLUGIN LAW: a package compiled into a plugin does not
		// unify with the binary's static compilation of the same source,
		// so a FIRST-PARTY adapter sharing internal types cannot type-
		// assert across dlopen. The loader stays fail-closed (the refusal
		// is logged and surfaced); the module then serves with the BUILT-IN
		// trivy adapter — the queues are not degraded, and the state
		// endpoint names the mode honestly. Third-party adapters (grype,
		// kubescape) against the published adapter API do not duplicate
		// internal packages and load through the same loader.
		adapterNote = "the adapter library refused (" + err.Error() + ") — the built-in trivy adapter serves; the library path needs a build whose shared packages unify with this binary"
		log.Printf("ADAPTER REFUSED: %v — falling back to the built-in trivy adapter (mode=builtin); the refusal stays visible on /v1/state", err)
		adapter = correlate.TrivyAdapter{}
		adapterMode = "builtin"
	} else {
		adapter = loaded
		log.Printf("adapter loaded: %s (api %s, gvr %s.%s.%s)", adapter.ScannerName(), adapter.APIVersion(),
			adapter.ReportGVR().Group, adapter.ReportGVR().Version, adapter.ReportGVR().Resource)
	}

	if *apiServer == "" {
		log.Fatal("the meerkat API base URL is required (-meerkat-api)")
	}

	dyn, err := newDynamicClient(*kubeconfig)
	if err != nil {
		log.Fatalf("build the k8s client: %v", err)
	}

	engine, err := correlate.NewEngine(dyn, adapter, newAPIEnricher(*apiServer), *staleness)
	if err != nil {
		log.Fatalf("start the engine: %v", err)
	}
	if adapterNote != "" {
		engine.SetDetail(adapterNote)
	}
	log.Printf("adapter mode: %s", adapterMode)

	srv := &http.Server{Addr: *listen, Handler: correlate.NewServer(engine), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("correlate API listening on %s", *listen)
	log.Fatal(srv.ListenAndServe())
}

// apiEnricher is the meerkat API enrichment client — the same endpoint the
// CLI's kev list uses (/api/v1/enrich/cves), so the module and the CLI
// enrich identically from the same store (the differential-test basis).
type apiEnricher struct {
	base string
	hc   *http.Client
}

func newAPIEnricher(base string) *apiEnricher {
	return &apiEnricher{base: strings.TrimRight(base, "/"), hc: &http.Client{Timeout: 30 * time.Second}}
}

func (a *apiEnricher) Enrich(ctx context.Context, cves []string) (map[string]correlate.KevEnrichment, correlate.Freshness, error) {
	out := make(map[string]correlate.KevEnrichment, len(cves))
	const batch = 200
	for start := 0; start < len(cves); start += batch {
		end := start + batch
		if end > len(cves) {
			end = len(cves)
		}
		body, _ := json.Marshal(map[string][]string{"cves": cves[start:end]})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+"/api/v1/enrich/cves", bytes.NewReader(body))
		if err != nil {
			return nil, correlate.Freshness{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := a.hc.Do(req)
		if err != nil {
			return nil, correlate.Freshness{}, err
		}
		parsed := struct {
			Enriched []struct {
				CVE       string   `json:"cve"`
				EPSS      *float64 `json:"epss"` // null on the wire = no observation
				IsKEV     bool     `json:"is_kev"`
				KEVRecord *struct {
					DateAdded string `json:"date_added"`
				} `json:"kev_record,omitempty"`
				RiskScore float64 `json:"risk_score"`
			} `json:"enriched"`
		}{}
		derr := json.NewDecoder(resp.Body).Decode(&parsed)
		if cerr := resp.Body.Close(); cerr != nil {
			log.Printf("close the enrich response: %v", cerr)
		}
		if derr != nil {
			return nil, correlate.Freshness{}, derr
		}
		if resp.StatusCode != http.StatusOK {
			return nil, correlate.Freshness{}, fmt.Errorf("meerkat returned %d", resp.StatusCode)
		}
		for _, e := range parsed.Enriched {
			since := ""
			if e.KEVRecord != nil {
				since = e.KEVRecord.DateAdded
			}
			out[e.CVE] = correlate.KevEnrichment{IsKEV: e.IsKEV, KEVSince: since, EPSS: e.EPSS, RiskScore: e.RiskScore}
		}
	}
	// the freshness: the same endpoint the CLI reads; a failure degrades to
	// unknown, never blocks the enrichment
	freshness := correlate.Freshness{Status: "unknown"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+"/api/v1/collectors", nil)
	if err == nil {
		if resp, err := a.hc.Do(req); err == nil {
			defer func() {
				if cerr := resp.Body.Close(); cerr != nil {
					log.Printf("close the freshness response: %v", cerr)
				}
			}()
			parsed := struct {
				Collectors []struct {
					Name       string `json:"name"`
					LastRun    string `json:"last_run"`
					RawLastRun int64  `json:"last_run_timestamp"`
				} `json:"collectors"`
			}{}
			if json.NewDecoder(resp.Body).Decode(&parsed) == nil {
				for _, c := range parsed.Collectors {
					if c.Name == "CISA_KEV" && c.LastRun != "" {
						freshness = correlate.Freshness{Status: "fresh", LatestRun: c.LastRun}
					}
				}
			}
		}
	}
	return out, freshness, nil
}

// newDynamicClient builds the dynamic client (in-cluster by default, or
// from the kubeconfig path — the same loading rules the CLI uses).
func newDynamicClient(kubeconfig string) (dynamic.Interface, error) {
	if kubeconfig == "" {
		cfg, err := rest.InClusterConfig()
		if err != nil {
			return nil, err
		}
		return dynamic.NewForConfig(cfg)
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = kubeconfig
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil {
		return nil, err
	}
	return dynamic.NewForConfig(cfg)
}
