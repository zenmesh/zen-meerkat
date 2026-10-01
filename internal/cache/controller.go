package cache

import (
	"context"
	"fmt"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/kube-zen/zen-meerkat/internal/models"
	"github.com/kube-zen/zen-meerkat/internal/observability"
	"github.com/kube-zen/shared/logging"
)

// Controller manages cache invalidation operations
type Controller struct {
	logger      *logging.Logger
	redisClient *redis.Client
	rateLimiter *RateLimiter
}

// NewController creates a new cache controller
func NewController(logger *logging.Logger, redisClient *redis.Client) *Controller {
	return &Controller{
		logger:      logger,
		redisClient: redisClient,
		rateLimiter: NewRateLimiter(3, time.Hour), // Max 3 purges/hour/namespace
	}
}

// Invalidate invalidates cache based on threat event
func (c *Controller) Invalidate(ctx context.Context, event *models.ThreatEvent) error {
	// Check if we should invalidate cache
	shouldInvalidate := false
	for _, action := range event.Actions {
		if action == "cache_purge" {
			shouldInvalidate = true
			break
		}
	}
	
	if !shouldInvalidate {
		c.logger.Debug(ctx, "No cache invalidation needed",
			logging.Op("cache_invalidate"),
			logging.String("event", event.ID))
		return nil
	}
	
	// KEV events bypass rate limiter
	if !event.IsKEV {
		// Check rate limit
		if !c.rateLimiter.Allow("cache_purge") {
			c.logger.Warn(ctx, "Rate limit exceeded, skipping invalidation",
				logging.Op("cache_invalidate"),
				logging.String("event", event.ID))
			return fmt.Errorf("rate limit exceeded")
		}
	}
	
	c.logger.Info(ctx, "Invalidating cache",
		logging.Op("cache_invalidate"),
		logging.String("event", event.ID),
		logging.String("severity", event.Severity),
		logging.Bool("kev", event.IsKEV))
	
	// Determine namespaces to invalidate
	namespaces := c.determineNamespaces(event)
	
	// Invalidate each namespace
	for _, namespace := range namespaces {
		if err := c.invalidateNamespace(ctx, namespace, event); err != nil {
			c.logger.Error(ctx, "Failed to invalidate namespace", err,
				logging.Op("cache_invalidate"),
				logging.String("namespace", namespace))
			continue
		}
		
		observability.CacheKeysInvalidatedTotal.WithLabelValues(namespace).Inc()
	}
	
	observability.CacheInvalidationsTotal.WithLabelValues("hard_purge", event.ID).Inc()
	
	return nil
}

// determineNamespaces determines which cache namespaces to invalidate
func (c *Controller) determineNamespaces(event *models.ThreatEvent) []string {
	namespaces := []string{}
	
	// Always invalidate retrieval cache for affected components
	for _, component := range event.Components {
		namespaces = append(namespaces, fmt.Sprintf("ai:retrieval:cve:%s:*", component))
	}
	
	// For critical/KEV, invalidate broader caches
	if event.IsKEV || event.Severity == "critical" {
		namespaces = append(namespaces,
			"ai:retrieval:security:*",
			"ai:answers:remediation:*",
		)
	}
	
	// If no specific components, invalidate general security cache
	if len(event.Components) == 0 {
		namespaces = append(namespaces, "ai:retrieval:security:*")
	}
	
	return namespaces
}

// invalidateNamespace invalidates all keys matching a namespace pattern
func (c *Controller) invalidateNamespace(ctx context.Context, pattern string, event *models.ThreatEvent) error {
	// Use SCAN to find matching keys (safer than KEYS *)
	iter := c.redisClient.Scan(ctx, 0, pattern, 1000).Iterator()
	
	keysDeleted := 0
	for iter.Next(ctx) {
		key := iter.Val()
		
		// Delete the key
		if err := c.redisClient.Del(ctx, key).Err(); err != nil {
			c.logger.Error(ctx, "Failed to delete key", err,
				logging.Op("cache_invalidate_namespace"),
				logging.String("key", key))
			continue
		}
		
		keysDeleted++
	}
	
	if err := iter.Err(); err != nil {
		return fmt.Errorf("scan error: %w", err)
	}
	
	c.logger.Info(ctx, "Namespace invalidated",
		logging.Op("cache_invalidate_namespace"),
		logging.String("pattern", pattern),
		logging.Int("keys_deleted", keysDeleted),
		logging.String("reason", event.ID))
	
	return nil
}

// RateLimiter implements token bucket rate limiting
type RateLimiter struct {
	tokens    int
	maxTokens int
	refillAt  time.Time
	window    time.Duration
}

// NewRateLimiter creates a new rate limiter
func NewRateLimiter(maxTokens int, window time.Duration) *RateLimiter {
	return &RateLimiter{
		tokens:    maxTokens,
		maxTokens: maxTokens,
		refillAt:  time.Now().Add(window),
		window:    window,
	}
}

// Allow checks if an operation is allowed
func (rl *RateLimiter) Allow(operation string) bool {
	now := time.Now()
	
	// Refill tokens if window has passed
	if now.After(rl.refillAt) {
		rl.tokens = rl.maxTokens
		rl.refillAt = now.Add(rl.window)
	}
	
	// Check if we have tokens
	if rl.tokens > 0 {
		rl.tokens--
		return true
	}
	
	return false
}

