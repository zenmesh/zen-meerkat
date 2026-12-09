// Copyright 2026 Zen Mesh. All rights reserved.

// Package cache: opt-in, least-privilege cache invalidation.
//
// LAW (security): deleting keys on a Redis this process does not own is a
// CROSS-APPLICATION hazard — a default-on purge of shared `ai:*`
// namespaces would delete another application's keys on any Redis that
// happens to contain matching keys. Therefore:
//   - invalidation is DISABLED by default (the zero Config deletes
//     nothing, ever);
//   - enabling requires an explicit pattern allowlist; each pattern must
//     carry a non-empty literal (non-wildcard) prefix — a bare "*"
//     grant is refused at construction, never at effect time;
//   - deletes are bounded per cycle (MaxDeletesPerRun);
//   - the limiter is per-pattern and synchronized (concurrent Invalidate
//     callers share one honest budget per pattern; KEV bypasses).
//
// The Zen-internal behavior (purging the internal consumer's `ai:*`
// namespaces) is
// reproducible ONLY through explicitly documented configuration — see
// README "Cache invalidation".
package cache

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/models"
	"github.com/zenmesh/zen-meerkat/internal/observability"
)

// DefaultMaxDeletesPerRun bounds the SCAN+DEL volume of one invalidation
// cycle (bounded resources: a pattern matching a huge keyspace cannot
// turn one collection cycle into an unbounded delete stream).
const DefaultMaxDeletesPerRun = 1000

// maxNamespacesPerCycle bounds pattern×component expansion per event.
const maxNamespacesPerCycle = 64

// componentPlaceholder is substituted with each of the event's components
// (which come from a fixed keyword list — bounded cardinality).
const componentPlaceholder = "{component}"

// Config controls cache invalidation. The zero value is disabled and safe.
type Config struct {
	// Enabled gates ALL deletes. Default: disabled.
	Enabled bool
	// Patterns are the ONLY glob patterns the controller may delete.
	// Required non-empty when Enabled. `{component}` is substituted with
	// the event's components. Each pattern must have a non-empty literal
	// prefix before its first wildcard.
	Patterns []string
	// MaxDeletesPerRun bounds deletes per invalidation cycle; 0 selects
	// DefaultMaxDeletesPerRun.
	MaxDeletesPerRun int
}

// Validate enforces the grant law (fail-closed at construction).
func (c Config) Validate() error {
	if !c.Enabled {
		return nil
	}
	if len(c.Patterns) == 0 {
		return fmt.Errorf("cache: invalidation enabled with no patterns — refusing to grant implicit delete access")
	}
	for _, p := range c.Patterns {
		prefix := p
		// The literal prefix ends at the first wildcard introducer OR the
		// placeholder brace: "{component}:*" must NOT pass (the placeholder
		// text is name-like but grants nothing literal — it would expand
		// to cross-application namespaces like "nginx:*", "redis:*").
		if i := strings.IndexAny(p, "*?[{"); i >= 0 {
			prefix = p[:i]
		}
		// A literal prefix must contain at least one name character —
		// bare separators (":", "-", "*") grant nothing meaningful.
		if !strings.ContainsFunc(prefix, func(r rune) bool {
			return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.'
		}) {
			return fmt.Errorf("cache: pattern %q has no literal prefix — a bare wildcard grant is refused", p)
		}
	}
	return nil
}

// Controller manages opt-in cache invalidation.
type Controller struct {
	logger      *logging.Logger
	redisClient *redis.Client
	config      Config

	limiter *RateLimiter // per-pattern budgets, synchronized
}

// NewController validates the config (fail-closed) and builds the
// controller. An error here is a startup error, not a runtime hazard.
// A grant (Enabled) requires an actual Redis client: an invalidation
// grant without a configured Redis is a configuration contradiction,
// refused at construction.
func NewController(logger *logging.Logger, redisClient *redis.Client, config Config) (*Controller, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if config.Enabled && redisClient == nil {
		return nil, fmt.Errorf("cache: invalidation grant requires a configured Redis (REDIS_URL) — refusing a grant with no store")
	}
	if config.MaxDeletesPerRun <= 0 {
		config.MaxDeletesPerRun = DefaultMaxDeletesPerRun
	}
	return &Controller{
		logger:      logger,
		redisClient: redisClient,
		config:      config,
		limiter:     NewRateLimiter(3, time.Hour), // 3 purges/hour per pattern
	}, nil
}

// Invalidate invalidates cache keys for a threat event under the
// configured grant. Disabled → honest no-op (Redis is never touched).
func (c *Controller) Invalidate(ctx context.Context, event *models.ThreatEvent) error {
	if !c.config.Enabled {
		c.logger.Debug(ctx, "Cache invalidation disabled (no grant configured)",
			logging.Op("cache_invalidate"),
			logging.String("event", event.ID))
		return nil
	}

	shouldInvalidate := false
	for _, action := range event.Actions {
		if action == "cache_purge" {
			shouldInvalidate = true
			break
		}
	}
	if !shouldInvalidate {
		return nil
	}

	namespaces := c.determineNamespaces(event)
	if len(namespaces) == 0 {
		return nil
	}

	// KEV events bypass rate limiting; everything else shares the honest
	// per-pattern budget — acquired atomically (all-or-nothing).
	if !event.IsKEV && !c.limiter.AllowAll(namespaces) {
		c.logger.Warn(ctx, "Rate limit exceeded for pattern, skipping invalidation",
			logging.Op("cache_invalidate"),
			logging.String("event", event.ID),
			logging.String("patterns", fmt.Sprintf("%v", namespaces)))
		return fmt.Errorf("rate limit exceeded")
	}

	c.logger.Info(ctx, "Invalidating cache under configured grant",
		logging.Op("cache_invalidate"),
		logging.String("event", event.ID),
		logging.String("severity", event.Severity),
		logging.Bool("kev", event.IsKEV),
		logging.Int("patterns", len(namespaces)))

	deleted := 0
	boundReached := false
	var firstErr error
	for _, namespace := range namespaces {
		if boundReached {
			break
		}
		n, err := c.invalidateNamespace(ctx, namespace, event, c.config.MaxDeletesPerRun-deleted)
		deleted += n
		if deleted >= c.config.MaxDeletesPerRun {
			boundReached = true
		}
		if err != nil {
			// Error PROPAGATION law: a failed namespace must reach the
			// caller — the collection loop counts these and marks the run
			// partial. Swallowing them here would record success against a
			// dead Redis (a false success class).
			c.logger.Error(ctx, "Failed to invalidate namespace", err,
				logging.Op("cache_invalidate"),
				logging.String("namespace", namespace))
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		observability.CacheKeysInvalidatedTotal.WithLabelValues(namespace).Inc()
	}

	// Cardinality law: labels carry bounded classes, never unbounded ids.
	observability.CacheInvalidationsTotal.WithLabelValues("configured_grant", event.Severity).Inc()

	if boundReached {
		c.logger.Warn(ctx, "Delete bound reached; remaining patterns skipped this cycle",
			logging.Op("cache_invalidate"),
			logging.Int("deleted", deleted),
			logging.Int("bound", c.config.MaxDeletesPerRun))
	}

	return firstErr
}

// determineNamespaces expands the configured pattern grant for one event.
// Event-derived values are limited to components from a fixed keyword
// list; expansion is bounded; duplicates are removed (bounded + honest).
func (c *Controller) determineNamespaces(event *models.ThreatEvent) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(c.config.Patterns))
	for _, pattern := range c.config.Patterns {
		if !strings.Contains(pattern, componentPlaceholder) {
			if !seen[pattern] {
				out = append(out, pattern)
				seen[pattern] = true
			}
			continue
		}
		for _, component := range event.Components {
			ns := strings.ReplaceAll(pattern, componentPlaceholder, component)
			if !seen[ns] {
				out = append(out, ns)
				seen[ns] = true
			}
			if len(out) >= maxNamespacesPerCycle {
				return out
			}
		}
	}
	return out
}

// invalidateNamespace SCANs and deletes matching keys under a remaining
// delete budget. Returns the number of keys deleted.
func (c *Controller) invalidateNamespace(ctx context.Context, pattern string, event *models.ThreatEvent, budget int) (int, error) {
	if budget <= 0 {
		return 0, nil
	}
	// SCAN, never KEYS (incremental, non-blocking).
	iter := c.redisClient.Scan(ctx, 0, pattern, 1000).Iterator()
	keysDeleted := 0
	var delErr error
	for iter.Next(ctx) {
		if keysDeleted >= budget {
			return keysDeleted, nil
		}
		key := iter.Val()
		if err := c.redisClient.Del(ctx, key).Err(); err != nil {
			// A failing DEL (READONLY replica, ACL without delete rights)
			// must NOT count as success — same false-success law as SCAN.
			c.logger.Error(ctx, "Failed to delete key", err,
				logging.Op("cache_invalidate_namespace"),
				logging.String("key", key))
			if delErr == nil {
				delErr = err
			}
			continue
		}
		keysDeleted++
	}
	if err := iter.Err(); err != nil {
		return keysDeleted, fmt.Errorf("scan error: %w", err)
	}
	if delErr != nil {
		return keysDeleted, fmt.Errorf("delete failures in namespace: %w", delErr)
	}

	c.logger.Info(ctx, "Namespace invalidated",
		logging.Op("cache_invalidate_namespace"),
		logging.String("pattern", pattern),
		logging.Int("keys_deleted", keysDeleted),
		logging.String("reason", event.ID))
	return keysDeleted, nil
}

// RateLimiter is a synchronized fixed-window limiter with per-operation
// budgets (concurrent Invalidate callers share one honest budget).
type RateLimiter struct {
	mu       sync.Mutex
	max      int
	window   time.Duration
	now      func() time.Time
	tokens   map[string]int
	refillAt map[string]time.Time
}

// NewRateLimiter creates a per-operation fixed-window limiter.
func NewRateLimiter(maxTokens int, window time.Duration) *RateLimiter {
	return &RateLimiter{
		max:      maxTokens,
		window:   window,
		now:      time.Now,
		tokens:   make(map[string]int),
		refillAt: make(map[string]time.Time),
	}
}

// Allow reports whether one unit of the named operation is permitted.
func (rl *RateLimiter) Allow(operation string) bool {
	return rl.AllowAll([]string{operation})
}

// AllowAll atomically acquires one token from EVERY named budget or
// none at all (a mid-list denial must not silently burn the budgets of
// patterns that were never purged).
func (rl *RateLimiter) AllowAll(operations []string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.now()
	for _, op := range operations {
		if refill, seen := rl.refillAt[op]; !seen || now.After(refill) {
			rl.tokens[op] = rl.max
			rl.refillAt[op] = now.Add(rl.window)
		}
		if rl.tokens[op] <= 0 {
			return false
		}
	}
	for _, op := range operations {
		rl.tokens[op]--
	}
	return true
}
