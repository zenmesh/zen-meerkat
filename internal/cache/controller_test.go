// Copyright 2026 Zen Mesh. All rights reserved.

// CACHE INVALIDATION LAW: disabled by default (Redis never touched);
// enabling requires an explicit, prefixed pattern grant; grants expand
// boundedly; the limiter is per-pattern and concurrency-safe.
package cache

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/models"
)

func disabledController(t *testing.T) *Controller {
	t.Helper()
	// Client points at an unreachable address: if the disabled path ever
	// touched Redis, this test would hang/fail loudly.
	c, err := NewController(logging.NewLogger("cache-test"),
		redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 200 * time.Millisecond}),
		Config{})
	if err != nil {
		t.Fatalf("zero-value config must be valid: %v", err)
	}
	return c
}

// The zero Config deletes nothing, ever — even for a cache_purge KEV
// event. This is the standalone-safety law.
func TestDisabledByDefaultNeverTouchesRedis(t *testing.T) {
	c := disabledController(t)
	event := &models.ThreatEvent{
		ID:         "CVE-2024-1234",
		IsKEV:      true,
		Severity:   "critical",
		Actions:    []string{"cache_purge", "brain_update"},
		Components: []string{"kubernetes"},
	}
	start := time.Now()
	if err := c.Invalidate(context.Background(), event); err != nil {
		t.Fatalf("disabled controller must be an honest no-op, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("disabled path must not wait on Redis (it must never be contacted)")
	}
}

func TestConfigValidateLaw(t *testing.T) {
	cases := []struct {
		name    string
		config  Config
		wantErr bool
	}{
		{"disabled empty is fine", Config{}, false},
		{"enabled without patterns refused", Config{Enabled: true}, true},
		{"bare wildcard refused", Config{Enabled: true, Patterns: []string{"*"}}, true},
		{"wildcard-only namespace refused", Config{Enabled: true, Patterns: []string{":*"}}, true},
		{"question-mark-only refused", Config{Enabled: true, Patterns: []string{"?"}}, true},
		{"literal prefix accepted", Config{Enabled: true, Patterns: []string{"myapp:cve:*"}}, false},
		{"component placeholder accepted", Config{Enabled: true, Patterns: []string{"myapp:cve:{component}:*"}}, false},
		{"one bad pattern fails the whole grant", Config{Enabled: true, Patterns: []string{"ok:*", "**"}}, true},
		// REVIEW REGRESSION (P2): the placeholder is name-like text — a
		// placeholder-INITIAL pattern has no literal prefix and would
		// expand to cross-application namespaces (nginx:*, redis:*).
		{"placeholder-initial refused", Config{Enabled: true, Patterns: []string{"{component}:*"}}, true},
		{"placeholder-plus-suffix refused", Config{Enabled: true, Patterns: []string{"{component}*"}}, true},
		{"placeholder-only refused", Config{Enabled: true, Patterns: []string{"{component}"}}, true},
		{"placeholder-after-literal-prefix accepted", Config{Enabled: true, Patterns: []string{"myapp:cve:{component}:*"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.config.Validate()
			if tc.wantErr && err == nil {
				t.Fatal("expected refusal, got acceptance")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected acceptance, got %v", err)
			}
		})
	}
	// Construction carries the same law (fail-closed at startup).
	if _, err := NewController(logging.NewLogger("t"), nil, Config{Enabled: true}); err == nil {
		t.Fatal("NewController must refuse enabled-without-patterns")
	}
	// REVIEW LAW (2026-12-09): a grant with NO Redis client is a
	// configuration contradiction — refused at construction.
	if _, err := NewController(logging.NewLogger("t"), nil,
		Config{Enabled: true, Patterns: []string{"ok:*"}}); err == nil {
		t.Fatal("NewController must refuse a grant with no configured Redis")
	}
}

func TestDetermineNamespacesBoundedAndSubstituted(t *testing.T) {
	// A non-nil client pointed at a closed port: grant-path tests here
	// exercise expansion/rate-limit logic that never contacts Redis.
	c, err := NewController(logging.NewLogger("cache-test"),
		redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 200 * time.Millisecond}), Config{
			Enabled:  true,
			Patterns: []string{"grant:cve:{component}:*", "grant:security:*"},
		})
	if err != nil {
		t.Fatal(err)
	}
	event := &models.ThreatEvent{Components: []string{"kubernetes", "docker"}}
	ns := c.determineNamespaces(event)
	want := []string{"grant:cve:kubernetes:*", "grant:cve:docker:*", "grant:security:*"}
	if len(ns) != len(want) {
		t.Fatalf("got %v want %v", ns, want)
	}
	for i := range want {
		if ns[i] != want[i] {
			t.Fatalf("got %v want %v", ns, want)
		}
	}

	// No components: placeholder patterns contribute nothing.
	ns = c.determineNamespaces(&models.ThreatEvent{})
	if len(ns) != 1 || ns[0] != "grant:security:*" {
		t.Fatalf("component-less event must expand only literal patterns, got %v", ns)
	}

	// Expansion bound: patterns×components beyond the cap are dropped.
	many := make([]string, 40)
	for i := range many {
		many[i] = string(rune('a' + i%26))
	}
	ns = c.determineNamespaces(&models.ThreatEvent{Components: many})
	if len(ns) > maxNamespacesPerCycle {
		t.Fatalf("expansion bound violated: %d", len(ns))
	}
}

func TestRateLimiterPerOperationAndConcurrent(t *testing.T) {
	rl := NewRateLimiter(3, 50*time.Millisecond)

	for i := 0; i < 3; i++ {
		if !rl.Allow("patternA") {
			t.Fatalf("request %d for patternA must be allowed", i+1)
		}
	}
	if rl.Allow("patternA") {
		t.Fatal("4th request must be denied")
	}
	// Per-operation budgets: patternB is untouched by patternA exhaustion.
	if !rl.Allow("patternB") {
		t.Fatal("patternB must have its own budget")
	}

	// Concurrency: total grants must never exceed max (race detector
	// covers the synchronization; this covers the accounting).
	rl2 := NewRateLimiter(10, time.Hour)
	var wg sync.WaitGroup
	granted := make(chan struct{}, 100)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rl2.Allow("shared") {
				granted <- struct{}{}
			}
		}()
	}
	wg.Wait()
	close(granted)
	if len(granted) > 10 {
		t.Fatalf("concurrent grants exceeded budget: %d", len(granted))
	}
}

// Rate limit refuses non-KEV purges after the per-pattern budget is spent
// (behavior preserved from the previous design, now per-pattern).
func TestRateLimitRefusesAfterBudget(t *testing.T) {
	cfg := Config{Enabled: true, Patterns: []string{"grant:cve:{component}:*"}}
	c, err := NewController(logging.NewLogger("cache-test"),
		redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 200 * time.Millisecond}), cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.limiter = NewRateLimiter(1, time.Hour)
	event := &models.ThreatEvent{
		ID:         "CVE-2024-1234",
		Actions:    []string{"cache_purge"},
		Components: []string{"kubernetes"},
	}
	// First: consumes the budget (then fails on Redis — unreachable — but
	// the error must NOT be the rate limit).
	_ = c.Invalidate(context.Background(), event)
	// Second within the window: rate-limited before any Redis contact.
	err = c.Invalidate(context.Background(), event)
	if err == nil || !strings.Contains(err.Error(), "rate limit") {
		t.Fatalf("second purge inside window must be rate-limited, got %v", err)
	}

	// KEV bypasses the limiter entirely.
	kev := event
	kev.IsKEV = true
	if err := c.Invalidate(context.Background(), kev); err != nil && strings.Contains(err.Error(), "rate limit") {
		t.Fatal("KEV must bypass the rate limit")
	}
}

// REVIEW REGRESSION (P3-6): a mid-list denial must not burn the budgets
// of patterns that were never purged (all-or-nothing acquisition).
func TestRateLimiterAllOrNothing(t *testing.T) {
	rl := NewRateLimiter(1, time.Hour)
	// Exhaust patternB first: the multi-pattern grant must then deny
	// WITHOUT consuming patternA's token.
	if !rl.Allow("patternB") {
		t.Fatal("setup: patternB must be exhaustible")
	}
	if rl.AllowAll([]string{"patternA", "patternB"}) {
		t.Fatal("denied grant must acquire nothing")
	}
	if !rl.Allow("patternA") {
		t.Fatal("patternA budget must be intact after a denied all-or-nothing grant")
	}
	if rl.Allow("patternB") {
		t.Fatal("patternB must still be exhausted")
	}
}
