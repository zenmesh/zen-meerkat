// Copyright 2026 Zen Mesh. All rights reserved.

package crdstore

import (
	"context"
	"testing"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/models"
	v1alpha1 "github.com/zenmesh/zen-meerkat/internal/storage/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func healthTestStore(t *testing.T, objs ...runtime.Object) *Store {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatalf("scheme: %v", err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("scheme: %v", err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(objs...).Build()
	return NewWithClient(c, "test", 0, logging.NewLogger("test"))
}

func healthEvent(name string, created metav1.Time) *v1alpha1.ThreatEvent {
	return &v1alpha1.ThreatEvent{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         "test",
			CreationTimestamp: created,
		},
		Spec: v1alpha1.ThreatEventSpec{ID: name},
	}
}

// The health answer must be a real store query: the event count is the
// 24h-ingested window (the memory store's semantic), not a hardcoded zero,
// and a connected store reports healthy only because the query succeeded.
func TestHealthStatusCounts24hWindow(t *testing.T) {
	now := metav1.NewTime(time.Now())
	old := metav1.NewTime(time.Now().Add(-25 * time.Hour))
	s := healthTestStore(t,
		healthEvent("fresh-1", now),
		healthEvent("fresh-2", now),
		healthEvent("outside-window", old),
	)

	snap, err := s.HealthStatus(context.Background())
	if err != nil {
		t.Fatalf("HealthStatus: %v", err)
	}
	if snap.Status != "healthy" {
		t.Errorf("status = %q, want healthy", snap.Status)
	}
	if snap.EventCount != 2 {
		t.Errorf("EventCount = %d, want 2 (the 24h window; the 25h-old event is excluded)", snap.EventCount)
	}
	if snap.LastPoll.IsZero() {
		t.Errorf("LastPoll = zero, want the newest CreationTimestamp")
	}
}

// An empty store is healthy-with-zero, honestly: connectivity proven, no
// observation.
func TestHealthStatusEmptyStore(t *testing.T) {
	s := healthTestStore(t)

	snap, err := s.HealthStatus(context.Background())
	if err != nil {
		t.Fatalf("HealthStatus: %v", err)
	}
	if snap.Status != "healthy" || snap.EventCount != 0 {
		t.Errorf("got (%q, %d), want (healthy, 0)", snap.Status, snap.EventCount)
	}
}


// The last-seen annotation is the retention clock: ThreatEvents are
// idempotent upserts per advisory ID, so metadata.creationTimestamp is
// FIRST-SEEN, not last-seen. Every upsert must refresh the annotation —
// on both the create and the update path — so last-seen retention can let
// still-fed advisories live and age out only once the feed stops
// carrying them.
func TestUpsertRefreshesLastSeenAnnotation(t *testing.T) {
	s := healthTestStore(t)
	clock := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }

	ev := &models.ThreatEvent{ID: "CVE-2026-9999", Source: "NVD", Type: "CVE", Severity: "high", Title: "retention clock test"}
	if err := s.Store(context.Background(), []*models.ThreatEvent{ev}); err != nil {
		t.Fatalf("first Store: %v", err)
	}

	var first v1alpha1.ThreatEvent
	if err := s.client.Get(context.Background(), client.ObjectKey{Namespace: "test", Name: "cve-2026-9999"}, &first); err != nil {
		t.Fatalf("get after create: %v", err)
	}
	if got := first.Annotations[v1alpha1.AnnotationLastSeenAt]; got != clock.Format(time.RFC3339) {
		t.Fatalf("first stamp = %q, want %q", got, clock.Format(time.RFC3339))
	}

	clock = clock.Add(time.Hour)
	if err := s.Store(context.Background(), []*models.ThreatEvent{ev}); err != nil {
		t.Fatalf("second Store: %v", err)
	}

	var second v1alpha1.ThreatEvent
	if err := s.client.Get(context.Background(), client.ObjectKey{Namespace: "test", Name: "cve-2026-9999"}, &second); err != nil {
		t.Fatalf("get after upsert: %v", err)
	}
	if got := second.Annotations[v1alpha1.AnnotationLastSeenAt]; got != clock.Format(time.RFC3339) {
		t.Fatalf("second stamp = %q, want the refreshed %q (the upsert path must refresh last-seen)", got, clock.Format(time.RFC3339))
	}
}
