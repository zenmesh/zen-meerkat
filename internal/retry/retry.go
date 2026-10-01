package retry

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/kube-zen/shared/logging"
)

// Config holds retry configuration
type Config struct {
	MaxAttempts int
	InitialDelay time.Duration
	MaxDelay     time.Duration
	Multiplier   float64
	Jitter       bool
}

// DefaultConfig returns a sensible default retry configuration
func DefaultConfig() Config {
	return Config{
		MaxAttempts:  3,
		InitialDelay: 1 * time.Second,
		MaxDelay:     30 * time.Second,
		Multiplier:   2.0,
		Jitter:       true,
	}
}

// Retry executes a function with exponential backoff retry logic
func Retry(ctx context.Context, logger *logging.Logger, config Config, fn func() error) error {
	var lastErr error
	
	for attempt := 0; attempt < config.MaxAttempts; attempt++ {
		if attempt > 0 {
			delay := calculateDelay(config, attempt)
			logger.Info(ctx, "Retrying operation",
				logging.Op("retry"),
				logging.Int("attempt", attempt+1),
				logging.Int("max_attempts", config.MaxAttempts),
				logging.Duration("delay", delay))
			
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}
		
		err := fn()
		if err == nil {
			if attempt > 0 {
				logger.Info(ctx, "Operation succeeded after retry",
					logging.Op("retry"),
					logging.Int("attempts", attempt+1))
			}
			return nil
		}
		
		lastErr = err
		logger.Error(ctx, "Operation failed",
			lastErr,
			logging.Op("retry"),
			logging.Int("attempt", attempt+1),
			logging.Int("max_attempts", config.MaxAttempts))
	}
	
	return fmt.Errorf("operation failed after %d attempts: %w", config.MaxAttempts, lastErr)
}

// calculateDelay calculates the delay for exponential backoff
func calculateDelay(config Config, attempt int) time.Duration {
	delay := float64(config.InitialDelay) * math.Pow(config.Multiplier, float64(attempt-1))
	
	if delay > float64(config.MaxDelay) {
		delay = float64(config.MaxDelay)
	}
	
	duration := time.Duration(delay)
	
	// Add jitter (±20%)
	if config.Jitter {
		jitter := time.Duration(float64(duration) * 0.2)
		duration = duration + time.Duration((float64(jitter) * (2.0 * (float64(time.Now().UnixNano()%100) / 100.0) - 1.0)))
	}
	
	return duration
}

// IsRetryableError checks if an error is retryable
func IsRetryableError(err error) bool {
	if err == nil {
		return false
	}
	
	// Network errors, timeouts, and 5xx errors are retryable
	errStr := err.Error()
	retryablePatterns := []string{
		"timeout",
		"connection refused",
		"connection reset",
		"no such host",
		"network is unreachable",
		"temporary failure",
		"503",
		"502",
		"500",
		"429", // Rate limit - retry with backoff
	}
	
	for _, pattern := range retryablePatterns {
		if contains(errStr, pattern) {
			return true
		}
	}
	
	return false
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 || 
		(len(s) > len(substr) && (s[:len(substr)] == substr || 
		s[len(s)-len(substr):] == substr || 
		containsSubstring(s, substr))))
}

func containsSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

