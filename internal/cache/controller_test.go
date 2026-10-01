package cache

import (
	"context"
	"testing"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/kube-zen/zen-meerkat/internal/logging"
	"github.com/kube-zen/zen-meerkat/internal/models"
)

func TestNewController(t *testing.T) {
	logger := logging.NewLogger("cache-test")
	redisClient := redis.NewClient(&redis.Options{
		Addr: "localhost:6379", // Won't connect in unit tests
	})

	controller := NewController(logger, redisClient)

	if controller == nil {
		t.Fatal("NewController returned nil")
	}

	if controller.logger == nil {
		t.Error("logger is nil")
	}

	if controller.redisClient == nil {
		t.Error("redisClient is nil")
	}

	if controller.rateLimiter == nil {
		t.Error("rateLimiter is nil")
	}
}

func TestController_Invalidate_NoAction(t *testing.T) {
	logger := logging.NewLogger("cache-test")
	redisClient := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
	controller := NewController(logger, redisClient)

	event := &models.ThreatEvent{
		ID:      "CVE-2024-1234",
		Actions: []string{"brain_update"}, // No cache_purge
	}

	ctx := context.Background()
	err := controller.Invalidate(ctx, event)

	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

func TestController_Invalidate_KEVBypassRateLimit(t *testing.T) {
	logger := logging.NewLogger("cache-test")
	redisClient := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
	controller := NewController(logger, redisClient)

	// Exhaust rate limiter
	for i := 0; i < 3; i++ {
		controller.rateLimiter.Allow("cache_purge")
	}

	// KEV event should bypass rate limit (won't fail due to rate limit)
	event := &models.ThreatEvent{
		ID:         "CVE-2024-1234",
		IsKEV:      true,
		Actions:    []string{"cache_purge"},
		Components: []string{"kubernetes"},
	}

	ctx := context.Background()
	// This will fail due to Redis connection, but not due to rate limit
	err := controller.Invalidate(ctx, event)

	// Should not be a rate limit error
	if err != nil && err.Error() == "rate limit exceeded" {
		t.Error("KEV should bypass rate limit")
	}
}

func TestController_Invalidate_RateLimitExceeded(t *testing.T) {
	logger := logging.NewLogger("cache-test")
	redisClient := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
	controller := NewController(logger, redisClient)

	// Exhaust rate limiter
	for i := 0; i < 3; i++ {
		controller.rateLimiter.Allow("cache_purge")
	}

	// Non-KEV event should be rate limited
	event := &models.ThreatEvent{
		ID:         "CVE-2024-1234",
		IsKEV:      false,
		Actions:    []string{"cache_purge"},
		Components: []string{"kubernetes"},
	}

	ctx := context.Background()
	err := controller.Invalidate(ctx, event)

	if err == nil {
		t.Error("expected rate limit error, got nil")
	}

	if err.Error() != "rate limit exceeded" {
		t.Errorf("expected rate limit error, got: %v", err)
	}
}

func TestController_DetermineNamespaces(t *testing.T) {
	logger := logging.NewLogger("cache-test")
	redisClient := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
	controller := NewController(logger, redisClient)

	testCases := []struct {
		event         *models.ThreatEvent
		expectedCount int
		name          string
	}{
		{
			event: &models.ThreatEvent{
				Components: []string{"kubernetes", "docker"},
			},
			expectedCount: 2, // One per component
			name:          "with components",
		},
		{
			event: &models.ThreatEvent{
				IsKEV:      true,
				Components: []string{"kubernetes"},
			},
			expectedCount: 3, // Component + 2 general caches
			name:          "KEV with components",
		},
		{
			event: &models.ThreatEvent{
				Severity:   "critical",
				Components: []string{"kubernetes"},
			},
			expectedCount: 3, // Component + 2 general caches
			name:          "critical with components",
		},
		{
			event: &models.ThreatEvent{
				Components: []string{},
			},
			expectedCount: 1, // General security cache
			name:          "no components",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			namespaces := controller.determineNamespaces(tc.event)

			if len(namespaces) != tc.expectedCount {
				t.Errorf("expected %d namespaces, got %d: %v", tc.expectedCount, len(namespaces), namespaces)
			}
		})
	}
}

func TestRateLimiter_Allow(t *testing.T) {
	limiter := NewRateLimiter(3, time.Hour)

	// Should allow first 3 requests
	for i := 0; i < 3; i++ {
		if !limiter.Allow("test") {
			t.Errorf("expected request %d to be allowed", i+1)
		}
	}

	// Should deny 4th request
	if limiter.Allow("test") {
		t.Error("expected 4th request to be denied")
	}
}

func TestRateLimiter_Refill(t *testing.T) {
	limiter := NewRateLimiter(2, 100*time.Millisecond)

	// Exhaust tokens
	limiter.Allow("test")
	limiter.Allow("test")

	if limiter.Allow("test") {
		t.Error("expected request to be denied after exhausting tokens")
	}

	// Wait for refill
	time.Sleep(150 * time.Millisecond)

	// Should allow again after refill
	if !limiter.Allow("test") {
		t.Error("expected request to be allowed after refill")
	}
}

func TestRateLimiter_DifferentOperations(t *testing.T) {
	limiter := NewRateLimiter(2, time.Hour)

	// Different operations should share the same bucket
	limiter.Allow("op1")
	limiter.Allow("op2")

	if limiter.Allow("op3") {
		t.Error("expected request to be denied after exhausting tokens")
	}
}
