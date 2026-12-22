// Copyright 2026 Zen Mesh. All rights reserved.

// Package crdstore: the CRD-backed ThreatEventStore (STORAGE LAW):
// durable state lives as Kubernetes custom resources
// (meerkat.zen-mesh.io/v1alpha1 ThreatEvent / CollectorRun) — not as rows
// in an external database.
//
// Deduplication is an idempotent upsert by resource name (the DNS-safe
// slug of the event ID). Queries ride label selectors (severity, source,
// kev) with in-memory ordering for published-date sorting; the store is
// namespaced and least-privilege (RBAC in the chart).
package crdstore

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/models"
	"github.com/zenmesh/zen-meerkat/internal/observability"
	"github.com/zenmesh/zen-meerkat/internal/storage"
	v1alpha1 "github.com/zenmesh/zen-meerkat/internal/storage/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// maxRawDataBytes bounds the stored feed payload (bounded ingest: a
// hostile or oversized feed payload cannot balloon a stored resource).
const maxRawDataBytes = 32 << 10

// slug converts an event ID into a DNS-safe Kubernetes object name,
// deterministically and 1:1 for the ID shapes the collectors emit
// (CVE-…, GHSA-…).
func slug(eventID string) string {
	s := strings.ToLower(eventID)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-")
	if name == "" {
		name = "unknown"
	}
	return name
}

func labelsFor(ev *models.ThreatEvent, ttlSeconds int) map[string]string {
	l := map[string]string{
		v1alpha1.LabelSeverity: strings.ToLower(ev.Severity),
		v1alpha1.LabelSource:   strings.ToLower(ev.Source),
		v1alpha1.LabelType:     strings.ToLower(ev.Type),
		v1alpha1.LabelKEV:      "false",
	}
	if ev.IsKEV {
		l[v1alpha1.LabelKEV] = "true"
	}
	if ttlSeconds > 0 {
		l[v1alpha1.LabelTTL] = fmt.Sprintf("%d", ttlSeconds)
	}
	return l
}

func toCR(ev *models.ThreatEvent, namespace string, ttlSeconds int) *v1alpha1.ThreatEvent {
	published, updated := "", ""
	if !ev.Published.IsZero() {
		published = ev.Published.UTC().Format(time.RFC3339)
	}
	if !ev.Updated.IsZero() {
		updated = ev.Updated.UTC().Format(time.RFC3339)
	}
	raw := ev.RawData
	if len(raw) > maxRawDataBytes {
		raw = raw[:maxRawDataBytes]
	}
	components := ev.Components
	if components == nil {
		components = []string{}
	}
	references := ev.References
	if references == nil {
		references = []string{}
	}
	actions := ev.Actions
	if actions == nil {
		actions = []string{}
	}
	return &v1alpha1.ThreatEvent{
		ObjectMeta: metav1.ObjectMeta{
			Name:      slug(ev.ID),
			Namespace: namespace,
			Labels:    labelsFor(ev, ttlSeconds),
		},
		Spec: v1alpha1.ThreatEventSpec{
			ID:          ev.ID,
			Source:      ev.Source,
			Type:        ev.Type,
			Severity:    ev.Severity,
			CVSS:        ev.CVSS,
			EPSS:        ev.EPSS,
			IsKEV:       ev.IsKEV,
			Title:       ev.Title,
			Description: ev.Description,
			References:  references,
			Published:   published,
			Updated:     updated,
			Components:  components,
			Actions:     actions,
			RiskScore:   ev.RiskScore,
			RawData:     raw,
			Checksum:    ev.Checksum,
		},
	}
}

func toModel(cr v1alpha1.ThreatEvent) *models.ThreatEvent {
	spec := cr.Spec
	pub, _ := time.Parse(time.RFC3339, spec.Published)
	upd, _ := time.Parse(time.RFC3339, spec.Updated)
	refs := spec.References
	if refs == nil {
		refs = []string{}
	}
	components := spec.Components
	if components == nil {
		components = []string{}
	}
	actions := spec.Actions
	if actions == nil {
		actions = []string{}
	}
	return &models.ThreatEvent{
		ID:          spec.ID,
		Source:      spec.Source,
		Type:        spec.Type,
		Severity:    spec.Severity,
		CVSS:        spec.CVSS,
		EPSS:        spec.EPSS,
		IsKEV:       spec.IsKEV,
		Title:       spec.Title,
		Description: spec.Description,
		References:  refs,
		Published:   pub,
		Updated:     upd,
		IngestedAt:  cr.CreationTimestamp.Time,
		Components:  components,
		Actions:     actions,
		RiskScore:   spec.RiskScore,
		RawData:     spec.RawData,
		Checksum:    spec.Checksum,
	}
}

// Store is the CRD-backed ThreatEventStore.
type Store struct {
	client     client.Client
	namespace  string
	ttlSeconds int
	logger     *logging.Logger
	now        func() time.Time
}

// Scheme returns the runtime scheme with the storage types registered.
func Scheme() *runtime.Scheme {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = v1alpha1.AddToScheme(scheme)
	return scheme
}

// InClusterReady reports whether an in-cluster service identity is
// available (the CRD store requires it).
func InClusterReady() (bool, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return false, err
	}
	return cfg != nil, nil
}

// New builds the store from the in-cluster service identity.
func New(namespace string, ttlSeconds int, logger *logging.Logger) (*Store, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("crdstore: in-cluster identity required (the CRD store runs inside Kubernetes): %w", err)
	}
	c, err := client.New(cfg, client.Options{Scheme: Scheme()})
	if err != nil {
		return nil, fmt.Errorf("crdstore: client: %w", err)
	}
	return &Store{client: c, namespace: namespace, ttlSeconds: ttlSeconds, logger: logger, now: time.Now}, nil
}

// NewWithClient is the test seam (controller-runtime fake client).
func NewWithClient(c client.Client, namespace string, ttlSeconds int, logger *logging.Logger) *Store {
	return &Store{client: c, namespace: namespace, ttlSeconds: ttlSeconds, logger: logger, now: time.Now}
}

// upsert creates the resource or updates it in place (idempotent by name).
// Every write stamps the last-seen annotation: ThreatEvents are keyed by
// advisory ID, so metadata.creationTimestamp is first-seen — retention
// that must let still-fed advisories live keys off the annotation, which
// this refreshes on every collection cycle (both the create and the
// update path).
func (s *Store) upsert(ctx context.Context, cr client.Object) error {
	ann := cr.GetAnnotations()
	if ann == nil {
		ann = map[string]string{}
	}
	ann[v1alpha1.AnnotationLastSeenAt] = s.now().UTC().Format(time.RFC3339)
	cr.SetAnnotations(ann)
	err := s.client.Create(ctx, cr)
	if err == nil {
		return nil
	}
	if !apierrors.IsAlreadyExists(err) {
		return err
	}
	existing := &v1alpha1.ThreatEvent{}
	key := client.ObjectKeyFromObject(cr)
	if err := s.client.Get(ctx, key, existing); err != nil {
		return err
	}
	cr.(*v1alpha1.ThreatEvent).SetResourceVersion(existing.GetResourceVersion())
	return s.client.Update(ctx, cr.(*v1alpha1.ThreatEvent))
}

// listEvents lists threat events, optionally narrowed by a label selector.
func (s *Store) listEvents(ctx context.Context, selector map[string]string) ([]v1alpha1.ThreatEvent, error) {
	start := time.Now()
	events, err := s.listEventsDo(ctx, selector)
	status := "ok"
	if err != nil {
		status = "error"
	}
	observability.DatabaseQueriesTotal.WithLabelValues("list_events", status).Inc()
	observability.DatabaseQueryDurationSeconds.WithLabelValues("list_events").Observe(time.Since(start).Seconds())
	return events, err
}

func (s *Store) listEventsDo(ctx context.Context, selector map[string]string) ([]v1alpha1.ThreatEvent, error) {
	list := &v1alpha1.ThreatEventList{}
	opts := []client.ListOption{client.InNamespace(s.namespace)}
	if len(selector) > 0 {
		opts = append(opts, client.MatchingLabels(selector))
	}
	if err := s.client.List(ctx, list, opts...); err != nil {
		return nil, err
	}
	return list.Items, nil
}

func sortEventsDesc(events []v1alpha1.ThreatEvent) {
	sort.Slice(events, func(i, j int) bool {
		return events[i].Spec.Published > events[j].Spec.Published
	})
}

// Store saves threat events (idempotent upsert by name). Errors on
// individual events are logged and continue — one poisoned event never
// blocks the rest of the batch (graceful degradation law).
func (s *Store) Store(ctx context.Context, events []*models.ThreatEvent) error {
	if len(events) == 0 {
		return nil
	}
	s.logger.Info(ctx, "Storing threat events as CRs", logging.Op("store"), logging.Int("count", len(events)))
	stored := 0
	for _, ev := range events {
		if ev == nil || strings.TrimSpace(ev.ID) == "" {
			continue
		}
		if err := s.upsert(ctx, toCR(ev, s.namespace, s.ttlSeconds)); err != nil {
			s.logger.Error(ctx, "Failed to store event", err, logging.Op("store"), logging.String("id", ev.ID))
			continue
		}
		stored++
	}
	s.logger.Info(ctx, "Events stored", logging.Op("store"), logging.Int("total", len(events)), logging.Int("stored", stored))
	return nil
}

// GetRecent returns the most recent events (published desc).
func (s *Store) GetRecent(ctx context.Context, limit int) ([]*models.ThreatEvent, error) {
	items, err := s.listEvents(ctx, nil)
	if err != nil {
		return nil, err
	}
	sortEventsDesc(items)
	out := make([]*models.ThreatEvent, 0, limit)
	for i, cr := range items {
		if i >= limit {
			break
		}
		out = append(out, toModel(cr))
	}
	return out, nil
}

// GetByID returns one event by its original identifier; a missing event
// is an honest (nil, nil).
func (s *Store) GetByID(ctx context.Context, id string) (*models.ThreatEvent, error) {
	cr := &v1alpha1.ThreatEvent{}
	err := s.client.Get(ctx, k8stypes.NamespacedName{Namespace: s.namespace, Name: slug(id)}, cr)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return toModel(*cr), nil
}

// GetByIDs resolves a batch of ids in ONE namespace-scoped list (the
// interface law: never a per-id N+1 — that turned a 782-CVE enrich into
// 782 sequential CRD GETs). Absent ids are honestly missing from the map.
func (s *Store) GetByIDs(ctx context.Context, ids []string) (map[string]*models.ThreatEvent, error) {
	if len(ids) == 0 {
		return map[string]*models.ThreatEvent{}, nil
	}
	wanted := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		wanted[slug(id)] = struct{}{}
	}
	items, err := s.listEvents(ctx, nil)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*models.ThreatEvent, len(ids))
	for _, cr := range items {
		if _, ok := wanted[cr.Name]; ok {
			m := toModel(cr)
			out[m.ID] = m
		}
	}
	return out, nil
}

// GetBySeverity returns events with the given severity (label query).
func (s *Store) GetBySeverity(ctx context.Context, severity string, limit int) ([]*models.ThreatEvent, error) {
	items, err := s.listEvents(ctx, map[string]string{v1alpha1.LabelSeverity: strings.ToLower(severity)})
	if err != nil {
		return nil, err
	}
	sortEventsDesc(items)
	out := make([]*models.ThreatEvent, 0, limit)
	for i, cr := range items {
		if i >= limit {
			break
		}
		out = append(out, toModel(cr))
	}
	return out, nil
}

// Search applies filters as label selectors (severity, source, kev) with
// the free-text term filtered in memory; `total` is the honest global
// match count.
func (s *Store) Search(ctx context.Context, f storage.SearchFilter) ([]*models.ThreatEvent, int, error) {
	selector := map[string]string{}
	if f.Severity != "" {
		selector[v1alpha1.LabelSeverity] = strings.ToLower(f.Severity)
	}
	if f.Source != "" {
		selector[v1alpha1.LabelSource] = strings.ToLower(f.Source)
	}
	if f.IsKEV {
		selector[v1alpha1.LabelKEV] = "true"
	}
	items, err := s.listEvents(ctx, selector)
	if err != nil {
		return nil, 0, err
	}
	term := strings.ToLower(f.Term)
	var events []*models.ThreatEvent
	for _, cr := range items {
		m := toModel(cr)
		if term != "" {
			hay := strings.ToLower(m.ID + "\x00" + m.Title + "\x00" + m.Description + "\x00" + m.Source)
			if !strings.Contains(hay, term) {
				continue
			}
		}
		events = append(events, m)
	}
	sort.Slice(events, func(i, j int) bool {
		return events[i].Published.After(events[j].Published)
	})
	total := len(events)
	if f.Offset >= len(events) {
		return []*models.ThreatEvent{}, total, nil
	}
	events = events[f.Offset:]
	if len(events) > f.Limit {
		events = events[:f.Limit]
	}
	return events, total, nil
}

// RecordCollectorRun appends a collection-cycle receipt as a CollectorRun
// resource (append-only history; the name carries the monotonic clock).
// collectorRunName maps a collector's name to a valid Kubernetes object
// name: lower-cased, underscores and any other illegal character mapped to
// '-' (RFC 1123 subdomain). THE canonical mapping — every collector run
// row goes through it (PG-244: CISA_KEV produced run-cisa_kev-... which
// the API server refused, so the KEV collector's run accounting never
// recorded).
// CollectorRunName is the exported canonical mapping (the qualifier and
// the drift tests consume the same function the mint site uses).
func CollectorRunName(collectorName string, nano int64) string {
	return collectorRunName(collectorName, nano)
}

func collectorRunName(collectorName string, nano int64) string {
	safe := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		default:
			return '-' // underscores, dots, and everything else: one dash
		}
	}, strings.ToLower(collectorName))
	// collapse the separator runs and trim the edges: no consecutive dashes,
	// no leading/trailing dashes (the RFC 1123 name-shape invariants)
	for strings.Contains(safe, "--") {
		safe = strings.ReplaceAll(safe, "--", "-")
	}
	safe = strings.Trim(safe, "-")
	if safe == "" {
		safe = "unknown"
	}
	return fmt.Sprintf("run-%s-%d", safe, nano)
}

func (s *Store) RecordCollectorRun(ctx context.Context, collectorName string, status string, eventsCollected, eventsStored int, durationMs int, errorMsg string) error {
	cr := &v1alpha1.CollectorRun{
		ObjectMeta: metav1.ObjectMeta{
			Name:      collectorRunName(collectorName, time.Now().UnixNano()),
			Namespace: s.namespace,
			Labels: map[string]string{
				v1alpha1.LabelSource: strings.ToLower(collectorName),
			},
		},
		Spec: v1alpha1.CollectorRunSpec{
			CollectorName:   collectorName,
			Status:          status,
			EventsCollected: eventsCollected,
			EventsStored:    eventsStored,
			DurationMs:      durationMs,
			ErrorMessage:    errorMsg,
		},
	}
	return s.client.Create(ctx, cr)
}

// GetCollectorStatus returns recent run receipts and severity counts.
func (s *Store) GetCollectorStatus(ctx context.Context) (map[string]interface{}, error) {
	runs := &v1alpha1.CollectorRunList{}
	if err := s.client.List(ctx, runs, client.InNamespace(s.namespace)); err != nil {
		return nil, err
	}
	sort.Slice(runs.Items, func(i, j int) bool {
		a, b := runs.Items[i].CreationTimestamp.Time, runs.Items[j].CreationTimestamp.Time
		return a.After(b)
	})
	cutoff := metav1.NewTime(time.Now().Add(-24 * time.Hour))
	_ = cutoff
	runRows := make([]map[string]interface{}, 0, len(runs.Items))
	for _, r := range runs.Items {
		if r.CreationTimestamp.Before(&cutoff) {
			continue
		}
		runRows = append(runRows, map[string]interface{}{
			"collector_name":   r.Spec.CollectorName,
			"status":           r.Spec.Status,
			"events_collected": r.Spec.EventsCollected,
			"events_stored":    r.Spec.EventsStored,
			"duration_ms":      r.Spec.DurationMs,
			"error_message":    r.Spec.ErrorMessage,
			"started_at":       r.CreationTimestamp.Time,
			"completed_at":     r.CreationTimestamp.Time,
		})
	}
	events, err := s.listEvents(ctx, nil)
	if err != nil {
		return nil, err
	}
	cutoff = metav1.NewTime(time.Now().Add(-24 * time.Hour))
	severityCounts := make(map[string]int64)
	for _, cr := range events {
		if cr.CreationTimestamp.Before(&cutoff) {
			continue
		}
		severityCounts[cr.Spec.Severity]++
	}
	return map[string]interface{}{
		"runs":            runRows,
		"severity_counts": severityCounts,
		"total_runs":      len(runRows),
	}, nil
}

// HealthStatus answers /health with a real store query: a successful
// listing proves connectivity (a store that cannot answer must degrade,
// never claim healthy with a hardcoded count). EventCount is the
// 24h-ingested window — the same semantic the in-process store reports.
func (s *Store) HealthStatus(ctx context.Context) (*storage.HealthSnapshot, error) {
	items, err := s.listEvents(ctx, nil)
	if err != nil {
		return nil, err
	}
	cutoff := metav1.NewTime(time.Now().Add(-24 * time.Hour))
	count := int64(0)
	var lastPoll time.Time
	for i := range items {
		created := items[i].CreationTimestamp
		if !created.Before(&cutoff) {
			count++
		}
		if created.After(lastPoll) {
			lastPoll = created.Time
		}
	}
	return &storage.HealthSnapshot{
		Status:     "healthy",
		LastPoll:   lastPoll,
		EventCount: count,
	}, nil
}

// compile-time interface checks: the CRD store answers /health questions.
var _ storage.ThreatEventStore = (*Store)(nil)
var _ storage.HealthReporter = (*Store)(nil)
