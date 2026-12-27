package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/zenmesh/zen-meerkat/internal/api"
	"github.com/zenmesh/zen-meerkat/internal/cache"
	"github.com/zenmesh/zen-meerkat/internal/cli"
	"github.com/zenmesh/zen-meerkat/internal/collectors"
	"github.com/zenmesh/zen-meerkat/internal/enrichers"
	"github.com/zenmesh/zen-meerkat/internal/enrichment"
	"github.com/zenmesh/zen-meerkat/internal/kev"
	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/mcp"
	"github.com/zenmesh/zen-meerkat/internal/models"
	"github.com/zenmesh/zen-meerkat/internal/normalizer"
	"github.com/zenmesh/zen-meerkat/internal/observability"
	"github.com/zenmesh/zen-meerkat/internal/policy"
	"github.com/zenmesh/zen-meerkat/internal/qualify"
	"github.com/zenmesh/zen-meerkat/internal/storage"
	"github.com/zenmesh/zen-meerkat/internal/storage/crdstore"
	"github.com/zenmesh/zen-meerkat/internal/storage/memory"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "serve":
			runServer()
		case "qualify":
			os.Exit(qualifyCmd(os.Args[2:]))
		case "events", "event":
			// the legacy aliases (compat: pre-zen-grammar binaries/scripts)
			os.Exit(eventsCmd(os.Args[1:]))
		case "threat-events":
			// THE ZEN GRAMMAR (the 12-15 unified CLI): zen meerkat threat-events list|get
			os.Exit(eventsCmdZen(os.Args[2:]))
		case "kev":
			// THE CLUSTER KEV REPORT (read-only client): Trivy scan reports
			// in, zen-meerkat enrichment in, the actively-exploited subset
			// out. Same binary on all three surfaces (standalone, the zen
			// grammar, the kubectl plugin) — argv[0]-agnostic.
			os.Exit(cli.KEVCmd(os.Args[2:]))
		case "version":
			fmt.Println("zen-meerkat", qualify.Generation())
			os.Exit(0)
		case "__complete":
			// THE COMPLETION DELEGATION ENTRY: zen (the dispatcher) proxies
			// here for the deeper positions (the kubectl plugin pattern).
			fmt.Print(completeZen(os.Args[2:]))
			os.Exit(0)
		default:
			fmt.Fprintf(os.Stderr, "unknown command %q\nusage: meerkat [serve] | qualify [--api URL | --in-process] | threat-events list|get | events|event (legacy) | version\n", os.Args[1])
			os.Exit(2)
		}
	}
	runServer()
}

// eventsCmd is the registry's read-only CLI surface (threat_events.list,
// threat_events.search, threat_events.get): a typed remote read against a
// RUNNING deployment — the same deployable law as qualify. Exit 0 on a 200,
// 1 on a transport error, 2 on usage, 3 on a non-200 response.
func eventsCmd(args []string) int {
	sub := args[0]
	fs := flag.NewFlagSet(sub, flag.ContinueOnError)
	base := fs.String("api", "http://127.0.0.1:8080", "base URL of the running meerkat API")
	q := fs.String("q", "", "search term (events --q TERM)")
	limit := fs.Int("limit", 20, "bounded result limit")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	var path string
	switch sub {
	case "events":
		if *q != "" {
			path = fmt.Sprintf("/api/v1/threat-events/search?q=%s", url.QueryEscape(*q))
		} else {
			path = fmt.Sprintf("/api/v1/threat-events?limit=%d", *limit)
		}
	case "event":
		if fs.NArg() < 1 {
			fmt.Fprintln(os.Stderr, "usage: zen meerkat threat-events get ID [--api URL]")
			return 2
		}
		path = "/api/v1/threat-events/" + url.PathEscape(fs.Arg(0))
	}
	resp, err := http.Get(strings.TrimRight(*base, "/") + path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "DEPENDENCY_UNAVAILABLE:", err)
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	fmt.Println(string(body))
	if resp.StatusCode != http.StatusOK {
		return 3
	}
	return 0
}

// qualifyCmd qualifies a RUNNING deployment over HTTP and prints the
// generation-bound receipt. Exit 0 only on pass.
func qualifyCmd(args []string) int {
	fs := flag.NewFlagSet("qualify", flag.ContinueOnError)
	base := fs.String("api", "http://127.0.0.1:8080", "base URL of the running meerkat API")
	inProcess := fs.Bool("in-process", false, "qualify the REAL handlers in-process over the qualification fixture store (zero dependencies; the battery accepts empty-store semantics by law)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var rec qualify.Receipt
	if *inProcess {
		logger := logging.NewLogger("zen-meerkat")
		apiHandler := api.NewHandler(logger, qualify.FixtureStore{})
		rec = qualify.Run(apiMux(logger, apiHandler), "in-process")
	} else {
		rec = qualify.RunWith(qualify.RemoteTransport{Base: *base}, *base)
	}
	fmt.Println(qualify.Print(rec))
	if !rec.Pass {
		return 1
	}
	return 0
}

func runServer() {
	// Initialize logger
	logger := logging.NewLogger("zen-meerkat")
	ctx := context.Background()

	logger.Info(ctx, "Starting zen-meerkat service", logging.Op("startup"))

	// Get configuration from environment. Listen addresses default to all
	// interfaces (the in-cluster service posture); standalone/local
	// deployments should set 127.0.0.1 addresses — see README security.
	listenAddr := getEnv("LISTEN_ADDR", ":8080")
	metricsAddr := getEnv("METRICS_LISTEN_ADDR", ":9090")
	// Redis is OPTIONAL by design: an empty REDIS_URL runs the service
	// with in-process caches only — no Redis is contacted.
	redisURL := getEnv("REDIS_URL", "")
	redisPassword := getEnv("REDIS_PASSWORD", "")
	// STORAGE MODE (STORAGE LAW): inside Kubernetes the durable store is
	// the meerkat.zen-mesh.io CRD store; outside (local demo) an honest
	// in-process store is used — events are lost on restart, logged loudly.
	nvdAPIKey := getEnv("NVD_API_KEY", "")
	githubToken := getEnv("GITHUB_TOKEN", "")
	pollInterval := getEnvInt("POLL_INTERVAL_HOURS", 1)
	if pollInterval < 1 {
		// time.NewTicker panics on a non-positive interval — refuse the
		// misconfiguration honestly instead of crashing at startup.
		logger.Warn(ctx, "POLL_INTERVAL_HOURS < 1, using 1", logging.Op("startup"), logging.Int("requested", pollInterval))
		pollInterval = 1
	}

	// Initialize Redis client ONLY when configured. The code paths that
	// touch Redis (KEV secondary cache, the opt-in invalidation grant) all
	// treat a nil client as disabled — an unconfigured Redis is never
	// contacted and never blocks startup.
	var redisClient *redis.Client
	if redisURL != "" {
		redisOpts := &redis.Options{
			Addr: redisURL,
		}
		if redisPassword != "" {
			redisOpts.Password = redisPassword
		}
		redisClient = redis.NewClient(redisOpts)
		defer func() { _ = redisClient.Close() }()
		if err := redisClient.Ping(ctx).Err(); err != nil {
			logger.Fatal(ctx, "Failed to connect to Redis", err, logging.Op("startup"), logging.String("url", redisURL))
		}
		logger.Info(ctx, "Connected to Redis", logging.Op("startup"), logging.String("url", redisURL))
	}

	// STORAGE LAW: durable state = CRDs (in Kubernetes); outside k8s, an
	// honest in-process store (events lost on restart — logged loudly).
	var (
		eventStore storage.ThreatEventStore
		storeMode  string
	)
	if inCluster, inClusterErr := crdstore.InClusterReady(); inCluster && inClusterErr == nil {
		ttlSeconds := getEnvInt("MEERKAT_EVENT_TTL_SECONDS", 0)
		crds, err := crdstore.New(getEnv("MEERKAT_NAMESPACE", "default"), ttlSeconds, logger)
		if err != nil {
			logger.Fatal(ctx, "CRD store unavailable in-cluster", err, logging.Op("startup"))
		}
		eventStore = crds
		storeMode = "crd"
	} else {
		eventStore = memory.New()
		storeMode = "memory"
		logger.Warn(ctx, "No in-cluster identity: durable CRD storage unavailable — running with the IN-MEMORY store (events are lost on restart). Deploy inside Kubernetes for the CRD store.",
			logging.Op("startup"), logging.String("reason", fmt.Sprintf("%v", inClusterErr)))
	}
	logger.Info(ctx, "Storage mode", logging.Op("startup"), logging.String("mode", storeMode))

	// Initialize components
	collectorRegistry := collectors.NewRegistry()

	// Register collectors
	nvdCollector := collectors.NewNVDCollector(logger, nvdAPIKey)
	kevCollector := collectors.NewCISAKEVCollector(logger)
	githubCollector := collectors.NewGitHubCollector(logger, githubToken)

	collectorRegistry.Register(nvdCollector)
	collectorRegistry.Register(kevCollector)
	collectorRegistry.Register(githubCollector)

	logger.Info(ctx, "Registered collectors", logging.Op("startup"), logging.Int("count", len(collectorRegistry.GetAll())))

	// Initialize processing pipeline
	norm := normalizer.NewNormalizer(logger)
	policyEngine := policy.NewEngine(logger)

	// Cache invalidation is OPT-IN (least privilege): the default deletes
	// nothing on the configured Redis. Enabling requires an explicit
	// pattern allowlist — see README "Cache invalidation". The Zen-internal
	// ai:* purge profile is one documented configuration, never a default.
	cacheConfig := cache.Config{
		Enabled: getEnv("CACHE_INVALIDATION_ENABLED", "false") == "true",
	}
	if cacheConfig.Enabled {
		for _, p := range strings.Split(getEnv("CACHE_INVALIDATION_PATTERNS", ""), ",") {
			if p = strings.TrimSpace(p); p != "" {
				cacheConfig.Patterns = append(cacheConfig.Patterns, p)
			}
		}
	}
	cacheController, err := cache.NewController(logger, redisClient, cacheConfig)
	if err != nil {
		logger.Fatal(ctx, "Invalid cache invalidation configuration", err, logging.Op("startup"))
	}
	logCacheGrant := "disabled (no deletes)"
	if cacheConfig.Enabled {
		logCacheGrant = fmt.Sprintf("%d pattern(s)", len(cacheConfig.Patterns))
	}
	logger.Info(ctx, "Cache invalidation grant", logging.Op("startup"), logging.String("state", logCacheGrant))

	// Initialize enrichment components
	epssEnricher := enrichers.NewEPSSEnricher(logger)
	kevStore := kev.NewStore(logger, eventStore, redisClient)
	enrichmentService := enrichment.NewService(logger, epssEnricher, kevStore, eventStore, policyEngine)

	// Initialize API handler
	apiHandler := api.NewHandler(logger, eventStore)
	apiHandler.SetEnrichmentService(enrichmentService)

	// Wire the documented collectors.run surface to the REAL loop: the
	// handler deposits a token, the collection loop consumes it. Buffered
	// size 1 = at most one pending run (a burst of triggers collapses into
	// the next iteration — never a pile-up). The handler is wired ONLY
	// when the loop will actually run: a trigger into a dead channel would
	// be a fake "triggered" — the disabled profile answers 409 instead.
	collectorsEnabled := getEnv("COLLECTORS_ENABLED", "true") != "false"
	var collectionTrigger chan struct{}
	if collectorsEnabled {
		collectionTrigger = make(chan struct{}, 1)
		apiHandler.SetCollectionTrigger(collectionTrigger)
	}

	// Start API server with trace propagation middleware
	// The route table lives in ONE place: apiMux (shared with the in-process qualifier).
	mux := apiMux(logger, apiHandler)

	// MCP surface (bounded, read-only tools) over the SAME mux — one
	// implementation, two transports.
	root := http.NewServeMux()
	root.Handle("/mcp", mcp.New(mux))
	root.Handle("/", mux)

	srv := &http.Server{
		Addr:         listenAddr,
		Handler:      root,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	go func() {
		logger.Info(ctx, "API server starting", logging.Op("startup"), logging.String("addr", listenAddr))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Fatal(ctx, "API server failed", err, logging.Op("startup"))
		}
	}()

	// Start metrics server
	go func() {
		metricsMux := http.NewServeMux()
		metricsMux.Handle("/metrics", promhttp.Handler())

		metricsSrv := &http.Server{
			Addr:         metricsAddr,
			Handler:      metricsMux,
			ReadTimeout:  10 * time.Second,
			WriteTimeout: 30 * time.Second,
			IdleTimeout:  120 * time.Second,
		}

		logger.Info(ctx, "Metrics server starting", logging.Op("startup"), logging.String("addr", metricsAddr))

		if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error(ctx, "Metrics server failed", err, logging.Op("startup"))
		}
	}()

	// Start collection loop (skipped entirely when disabled — the offline
	// demo/profile serves the API over the store with zero outbound calls).
	if !collectorsEnabled {
		logger.Info(ctx, "Collectors disabled (COLLECTORS_ENABLED=false)", logging.Op("startup"))
	} else {
		go runCollectionLoop(ctx, logger, collectorRegistry, norm, policyEngine, cacheController, eventStore, kevStore, collectionTrigger, pollInterval)
	}

	// Wait for shutdown signal
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	logger.Info(ctx, "Shutdown signal received, stopping...", logging.Op("shutdown"))

	// Graceful shutdown
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error(shutdownCtx, "Server shutdown failed", err, logging.Op("shutdown"))
	}

	logger.Info(shutdownCtx, "Shutdown complete", logging.Op("shutdown"))
}

// runCollectionLoop runs the collection loop: immediately on startup, then
// on the poll ticker, plus whenever a collectors.run trigger token arrives.
func runCollectionLoop(ctx context.Context, logger *logging.Logger,
	registry *collectors.Registry, norm *normalizer.Normalizer,
	engine *policy.Engine, cacheCtrl *cache.Controller,
	store storage.ThreatEventStore, kevStore *kev.Store,
	trigger <-chan struct{}, intervalHours int) {

	ticker := time.NewTicker(time.Duration(intervalHours) * time.Hour)
	defer ticker.Stop()

	// Run immediately on startup
	runCollection(ctx, logger, registry, norm, engine, cacheCtrl, store, kevStore)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runCollection(ctx, logger, registry, norm, engine, cacheCtrl, store, kevStore)
		case <-trigger:
			logger.Info(ctx, "Collection triggered via API", logging.Op("collection"))
			runCollection(ctx, logger, registry, norm, engine, cacheCtrl, store, kevStore)
		}
	}
}

// runCollection executes one collection cycle with status tracking.
// FEED VISIBILITY LAW: every collector records its OWN run row (the
// collector_runs table + /api/v1/collectors/status already carry
// per-collector rows), so a failing feed is visible per-feed through the
// existing API contract — not only as an aggregate. Stored counts are
// recorded on the aggregate row (normalization happens after collection);
// per-collector rows honestly record COLLECTED counts.
func runCollection(ctx context.Context, logger *logging.Logger,
	registry *collectors.Registry, norm *normalizer.Normalizer,
	engine *policy.Engine, cacheCtrl *cache.Controller,
	store storage.ThreatEventStore, kevStore *kev.Store) {

	logger.Info(ctx, "Starting collection cycle...", logging.Op("collection"))
	start := time.Now()

	// Collect from each source, recording each feed's own run row.
	var allEvents []*models.ThreatEvent
	failedCollectors := make([]string, 0)
	for _, collector := range registry.GetAll() {
		collectorName := collector.Name()
		cStart := time.Now()
		events, err := collector.Collect(ctx)
		durationMs := int(time.Since(cStart).Milliseconds())
		durationSec := time.Since(cStart).Seconds()
		if err != nil {
			logger.Error(ctx, "Collector failed", err, logging.Op("collection"),
				logging.String("collector", collector.Name()))
			failedCollectors = append(failedCollectors, collector.Name())
			observability.CollectorRunsTotal.WithLabelValues(collectorName, "failed").Inc()
			observability.CollectorErrorsTotal.WithLabelValues(collectorName, "collector_error").Inc()
			observability.CollectorLastRunTimestampSeconds.WithLabelValues(collectorName).SetToCurrentTime()
			if rErr := store.RecordCollectorRun(ctx, collector.Name(), "failed", 0, 0, durationMs, err.Error()); rErr != nil {
				logger.Warn(ctx, "Failed to record collector run", logging.Op("collection"), logging.String("collector", collector.Name()), logging.String("error", rErr.Error()))
			}
			continue
		}
		allEvents = append(allEvents, events...)
		observability.CollectorRunsTotal.WithLabelValues(collectorName, "success").Inc()
		observability.CollectorEventsCollected.WithLabelValues(collectorName).Add(float64(len(events)))
		observability.CollectorDurationSeconds.WithLabelValues(collectorName).Observe(durationSec)
		observability.CollectorLastRunTimestampSeconds.WithLabelValues(collectorName).SetToCurrentTime()
		// THE PG-244 WIRING: a collector that fetches a FULL enrichment
		// catalog (the CISA_KEV feed: all entries, before the event-surface
		// recent-additions filter) hands it to the KEV store — the enrich
		// catalog must see every KEV, not only the last 7 days of additions.
		if provider, ok := collector.(collectors.CatalogProvider); ok {
			if records := provider.FullCatalog(); len(records) > 0 {
				kevStore.ReplaceCatalog(records)
				observability.ThreatEventsKEVTotal.Set(float64(len(records)))
			}
		}
		if rErr := store.RecordCollectorRun(ctx, collector.Name(), "success", len(events), 0, durationMs, ""); rErr != nil {
			logger.Warn(ctx, "Failed to record collector run", logging.Op("collection"), logging.String("collector", collector.Name()), logging.String("error", rErr.Error()))
		}
	}
	events := allEvents

	if len(failedCollectors) == len(registry.GetAll()) && len(registry.GetAll()) > 0 {
		err := fmt.Errorf("all collectors failed: %s", strings.Join(failedCollectors, ", "))
		logger.Error(ctx, "Collection failed", err, logging.Op("collection"))
		duration := time.Since(start)
		_ = store.RecordCollectorRun(ctx, "all", "failed", 0, 0, int(duration.Milliseconds()), err.Error())
		observability.CollectorRunsTotal.WithLabelValues("all", "failed").Inc()
		return
	}

	if len(events) == 0 {
		logger.Info(ctx, "No new events collected", logging.Op("collection"))
		duration := time.Since(start)
		_ = store.RecordCollectorRun(ctx, "all", "success", 0, 0, int(duration.Milliseconds()), "")
		observability.CollectorRunsTotal.WithLabelValues("all", "success").Inc()
		return
	}

	logger.Info(ctx, "Collected events", logging.Op("collection"), logging.Int("count", len(events)))

	// Normalize and deduplicate (with EPSS enrichment)
	normalized, err := norm.Normalize(ctx, events)
	if err != nil {
		logger.Error(ctx, "Normalization failed", err, logging.Op("collection"))
		duration := time.Since(start)
		observability.CollectorRunsTotal.WithLabelValues("all", "partial").Inc()
		_ = store.RecordCollectorRun(ctx, "all", "partial", len(events), 0, int(duration.Milliseconds()), err.Error())
		return
	}

	// Apply policy rules
	engine.ProcessBatch(normalized)

	// Store in database
	if err := store.Store(ctx, normalized); err != nil {
		logger.Error(ctx, "Storage failed", err, logging.Op("collection"))
		duration := time.Since(start)
		observability.CollectorRunsTotal.WithLabelValues("all", "partial").Inc()
		_ = store.RecordCollectorRun(ctx, "all", "partial", len(events), len(normalized), int(duration.Milliseconds()), err.Error())
		return
	}

	// THE STORED/SEVERITY GAUGES: per-cycle stored counts by source and
	// severity — the Prometheus surface of what just landed in the store.
	for _, event := range normalized {
		observability.ThreatEventsStoredTotal.WithLabelValues(event.Source, event.Severity).Inc()
	}
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		count := 0
		for _, event := range normalized {
			if event.Severity == sev {
				count++
			}
		}
		observability.ThreatEventsBySeverity.WithLabelValues(sev).Set(float64(count))
	}

	// THE EPSS/SCORE DISTRIBUTIONS: the aggregate buckets over the cycle's
	// KEV-listed advisories (the design conversation's metrics improvement;
	// no per-CVE labels — the cardinality boundary). The event model's EPSS
	// is a value (0 = no observation — the absence law: unobserved events
	// do not enter the EPSS histogram).
	for _, event := range normalized {
		if event.IsKEV {
			if event.EPSS > 0 {
				observability.KEVEventsEPSS.Observe(event.EPSS)
			}
			if event.RiskScore > 0 {
				observability.KEVEventsRiskScore.Observe(event.RiskScore)
			}
		}
	}

	// Trigger cache invalidations
	cacheErrors := 0
	for _, event := range normalized {
		if err := cacheCtrl.Invalidate(ctx, event); err != nil {
			logger.Error(ctx, "Cache invalidation failed", err, logging.Op("collection"), logging.String("event", event.ID))
			cacheErrors++
		}
	}

	duration := time.Since(start)
	status := "success"
	aggregateDetail := ""
	if len(failedCollectors) > 0 {
		// Graceful degradation is honest: a cycle with any failed feed is
		// "partial" and names the feeds (visible on the status endpoint).
		status = "partial"
		aggregateDetail = "failed feeds: " + strings.Join(failedCollectors, ", ")
	}
	if cacheErrors > 0 {
		status = "partial"
		if aggregateDetail != "" {
			aggregateDetail += "; "
		}
		aggregateDetail += fmt.Sprintf("%d cache invalidation error(s)", cacheErrors)
	}

	observability.CollectorRunsTotal.WithLabelValues("all", status).Inc()
	_ = store.RecordCollectorRun(ctx, "all", status, len(events), len(normalized), int(duration.Milliseconds()), aggregateDetail)

	logger.Info(ctx, "Collection cycle complete",
		logging.Op("collection"),
		logging.Int("events_collected", len(events)),
		logging.Int("events_stored", len(normalized)),
		logging.Duration("duration", duration),
		logging.Int("cache_errors", cacheErrors))
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvInt(key string, defaultValue int) int {
	if value := os.Getenv(key); value != "" {
		var i int
		if _, err := fmt.Sscanf(value, "%d", &i); err == nil {
			return i
		}
	}
	return defaultValue
}

// apiMux builds THE route table (one mux law shared by `serve` and the
// in-process qualifier — the surfaces can never drift).
func apiMux(logger *logging.Logger, apiHandler *api.Handler) *http.ServeMux {
	mux := http.NewServeMux()

	// Wrap handlers with trace propagation middleware
	traceMiddleware := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			// Extract trace context from headers (W3C TraceContext or custom)
			ctx := r.Context()

			// Try W3C TraceContext first
			traceparent := r.Header.Get("Traceparent")
			if traceparent != "" && len(traceparent) > 36 {
				traceID := traceparent[3:35] // Extract trace ID (32 hex chars)
				ctx = logging.WithTraceID(ctx, traceID)
			}

			// Fallback to X-Trace-ID
			if logging.GetTraceID(ctx) == "" {
				traceID := r.Header.Get("X-Trace-ID")
				if traceID != "" {
					ctx = logging.WithTraceID(ctx, traceID)
				}
			}

			// Fallback to X-Request-ID
			if logging.GetTraceID(ctx) == "" {
				requestID := r.Header.Get("X-Request-ID")
				if requestID != "" {
					ctx = logging.WithTraceID(ctx, requestID)
					ctx = logging.WithRequestID(ctx, requestID)
				}
			}

			// Set trace headers in response
			if traceID := logging.GetTraceID(ctx); traceID != "" {
				w.Header().Set("X-Trace-ID", traceID)
				w.Header().Set("Traceparent", "00-"+traceID+"-0000000000000000-01")
			}

			next(w, r.WithContext(ctx))
		}
	}

	mux.HandleFunc("/health", traceMiddleware(apiHandler.Health))
	mux.HandleFunc("/api/v1/threat-events", traceMiddleware(apiHandler.GetThreatEvents))
	mux.HandleFunc("/api/v1/threat-events/search", traceMiddleware(apiHandler.SearchThreatEvents))
	mux.HandleFunc("/api/v1/threat-events/", traceMiddleware(apiHandler.GetThreatEvent))
	mux.HandleFunc("/api/v1/collectors/status", traceMiddleware(apiHandler.GetCollectorStatus))
	mux.HandleFunc("/api/v1/collectors/run", traceMiddleware(apiHandler.TriggerCollection))
	mux.HandleFunc("/api/v1/enrich/cves", traceMiddleware(apiHandler.EnrichCVEs))
	return mux
}

// eventsCmdZen is THE ZEN GRAMMAR read surface (the 12-15 unified CLI):
// zen meerkat threat-events list [--q TERM] [--limit N] [--api URL]
// zen meerkat threat-events get ID [--api URL]
// The same typed remote read as eventsCmd (the shared implementation
// below translates to the legacy paths); the verbs are the kubectl-
// aligned vocabulary and the exit codes are the fleet law (0/1/2/3).
func eventsCmdZen(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: zen meerkat threat-events list|get [flags]")
		return 2
	}
	switch verb := args[0]; verb {
	case "list":
		return eventsCmd(append([]string{"events"}, args[1:]...))
	case "get":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: zen meerkat threat-events get ID [--api URL]")
			return 2
		}
		return eventsCmd(append([]string{"event"}, args[1:]...))
	default:
		fmt.Fprintf(os.Stderr, "unknown verb %q (list | get)\n", verb)
		return 2
	}
}

// completeZen returns the completions for the zen grammar positions (the
// resources, then the verbs, then the flags — position-derived, bounded).
func completeZen(args []string) string {
	toComplete := ""
	if len(args) > 0 {
		toComplete = args[len(args)-1]
	}
	resources := []string{"threat-events", "collectors", "health", "kev"}
	verbs := []string{"list", "get"}
	flags := []string{"--api", "--q", "--limit"}
	var out []string
	switch {
	case len(args) == 0 || !containsPrefix(resources, toComplete) && len(args) == 1:
		out = resources
	case len(args) == 2:
		out = verbs
	default:
		out = flags
	}
	lines := make([]string, 0, len(out))
	for _, c := range out {
		if strings.HasPrefix(c, toComplete) {
			lines = append(lines, c)
		}
	}
	return strings.Join(lines, "\n")
}

func containsPrefix(set []string, v string) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}
