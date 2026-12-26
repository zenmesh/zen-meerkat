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
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// The module's metrics are BOUNDED BY CONSTRUCTION: the only label is the
// queue variant (3 values) and the state (a fixed set). No per-CVE or
// per-image label exists anywhere in this package — the cardinality test
// asserts the total series count so a future edit cannot silently explode
// it (the cardinality boundary: aggregate metrics yes, per-CVE labels no).

var (
	queueSize = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: "zen_meerkat_correlate",
			Name:      "queue_size",
			Help:      "The action-queue row count by variant (kev / no-fix / fixable). Bounded: one series per variant, never per CVE.",
		},
		[]string{"variant"},
	)
	lastRecompute = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: "zen_meerkat_correlate",
			Name:      "last_recompute_timestamp_seconds",
			Help:      "The last queue recompute time (unix seconds). The dashboard's staleness check reads this.",
		},
	)
	moduleState = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: "zen_meerkat_correlate",
			Name:      "module_state",
			Help:      "1 for the CURRENT state, 0 otherwise. The states: loading, ready, no_scanner, stale, adapter_down — every non-ready state is visible, never silently empty queues.",
		},
		[]string{"state"},
	)
	parseErrors = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: "zen_meerkat_correlate",
			Name:      "report_parse_errors_total",
			Help:      "The reports the adapter failed to parse. Reported, never dropped.",
		},
	)
)

func init() {
	prometheus.MustRegister(queueSize, lastRecompute, moduleState, parseErrors)
}

// recorder is the metrics sink the engine calls (a package-level var keeps
// the engine testable: tests swap it with a no-op).
var recorder metricsSink = metricsRecorder{}

type metricsSink interface {
	recordRecompute(at time.Time, sizes map[string]int)
	recordState(state string)
}

type metricsRecorder struct{}

func (metricsRecorder) recordRecompute(at time.Time, sizes map[string]int) {
	lastRecompute.Set(float64(at.Unix()))
	for _, variant := range []string{"kev", "no-fix", "fixable"} {
		queueSize.WithLabelValues(variant).Set(float64(sizes[variant]))
	}
}

func (metricsRecorder) recordState(state string) {
	for _, s := range []string{"loading", "ready", "no_scanner", "stale", "adapter_down"} {
		if s == state {
			moduleState.WithLabelValues(s).Set(1)
		} else {
			moduleState.WithLabelValues(s).Set(0)
		}
	}
}

// MetricsHandler serves the module's /metrics.
func MetricsHandler() http.Handler { return promhttp.Handler() }
