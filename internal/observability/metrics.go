package observability

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// EnrichmentMetrics tracks CVE enrichment operations
	EnrichmentRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "meerkat_enrichment_requests_total",
			Help: "Total number of CVE enrichment requests",
		},
		[]string{"status"}, // success, error
	)

	EnrichmentDurationSeconds = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "meerkat_enrichment_duration_seconds",
			Help:    "Duration of CVE enrichment operations",
			Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0},
		},
		[]string{"operation"}, // enrich_batch, enrich_single
	)

	EnrichmentCacheHitsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "meerkat_enrichment_cache_hits_total",
			Help: "Total number of enrichment cache hits",
		},
		[]string{"cache_type"}, // epss, kev, metadata
	)

	EnrichmentErrorsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "meerkat_enrichment_errors_total",
			Help: "Total number of enrichment errors",
		},
		[]string{"error_type"}, // epss_fetch, kev_lookup, metadata_query, api_error
	)

	EnrichmentCVEsEnriched = promauto.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "meerkat_enrichment_cves_enriched",
			Help:    "Number of CVEs enriched per request",
			Buckets: []float64{1, 5, 10, 25, 50, 100, 250, 500, 1000},
		},
	)
)

var (
	// Collector metrics
	CollectorRunsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "meerkat_collector_runs_total",
			Help: "Total number of collector runs",
		},
		[]string{"collector", "status"},
	)

	CollectorDurationSeconds = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "meerkat_collector_duration_seconds",
			Help:    "Collector execution duration in seconds",
			Buckets: []float64{0.1, 0.5, 1, 5, 10, 30, 60, 120},
		},
		[]string{"collector"},
	)

	CollectorEventsCollected = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "meerkat_collector_events_collected_total",
			Help: "Total number of events collected by collector",
		},
		[]string{"collector"},
	)

	CollectorErrorsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "meerkat_collector_errors_total",
			Help: "Total number of collector errors",
		},
		[]string{"collector", "error_type"},
	)

	// Threat events metrics
	ThreatEventsStoredTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "meerkat_threat_events_stored_total",
			Help: "Total number of threat events stored",
		},
		[]string{"source", "severity"},
	)

	ThreatEventsBySeverity = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "meerkat_threat_events_by_severity",
			Help: "Current count of threat events by severity",
		},
		[]string{"severity"},
	)

	ThreatEventsKEVTotal = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "meerkat_threat_events_kev_total",
			Help: "Current count of Known Exploited Vulnerabilities",
		},
	)

	// THE AGGREGATE DISTRIBUTIONS (the design conversation's ask: improve
	// the aggregate metrics — EPSS and score buckets over the KEV events;
	// NO per-CVE labels — the cardinality boundary holds)
	KEVEventsEPSS = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "meerkat_kev_events_epss",
			Help:    "The EPSS distribution over the KEV-listed advisories collected this cycle (the aggregate buckets; no per-CVE labels)",
			Buckets: []float64{0.05, 0.1, 0.25, 0.5, 0.75, 0.9, 1.0},
		},
	)
	KEVEventsRiskScore = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "meerkat_kev_events_risk_score",
			Help:    "The composite risk-score distribution over the KEV-listed advisories collected this cycle (the aggregate buckets; no per-CVE labels)",
			Buckets: []float64{10, 25, 50, 75, 90, 99, 100},
		},
	)

	// EPSS metrics
	EPSSEnrichedTotal = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "meerkat_epss_enriched_total",
			Help: "Total number of CVEs enriched with EPSS scores",
		},
	)

	EPSSCacheSize = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "meerkat_epss_cache_size",
			Help: "Number of EPSS scores in cache",
		},
	)

	EPSSFetchDurationSeconds = promauto.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "meerkat_epss_fetch_duration_seconds",
			Help:    "EPSS data fetch duration in seconds",
			Buckets: []float64{1, 5, 10, 30, 60, 120},
		},
	)

	// Cache invalidation metrics
	CacheInvalidationsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "meerkat_cache_invalidations_total",
			Help: "Total number of cache invalidations triggered",
		},
		[]string{"mode", "reason"},
	)

	CacheKeysInvalidatedTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "meerkat_cache_keys_invalidated_total",
			Help: "Total number of cache keys invalidated",
		},
		[]string{"namespace"},
	)

	// API metrics
	APIRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "meerkat_api_requests_total",
			Help: "Total number of API requests",
		},
		[]string{"method", "endpoint", "status"},
	)

	APIRequestDurationSeconds = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "meerkat_api_request_duration_seconds",
			Help:    "API request duration in seconds",
			Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5},
		},
		[]string{"method", "endpoint"},
	)

	// Database metrics
	DatabaseQueriesTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "meerkat_database_queries_total",
			Help: "Total number of database queries",
		},
		[]string{"operation", "status"},
	)

	DatabaseQueryDurationSeconds = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "meerkat_database_query_duration_seconds",
			Help:    "Database query duration in seconds",
			Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5},
		},
		[]string{"operation"},
	)

	// Health check metrics
	HealthCheckStatus = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "meerkat_health_check_status",
			Help: "Health check status (1=healthy, 0=unhealthy)",
		},
		[]string{"component"},
	)

	// Collector freshness: the Unix timestamp of each collector's last
	// completed run. Prometheus/Grafana freshness alerts compare
	// time() - this value against the feed cadence — the alert that tells
	// you the KEV/EPSS/NVD feeds have gone quiet BEFORE the data goes stale.
	CollectorLastRunTimestampSeconds = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "meerkat_collector_last_run_timestamp_seconds",
			Help: "Unix timestamp of the collector's last completed run",
		},
		[]string{"collector"},
	)
)
