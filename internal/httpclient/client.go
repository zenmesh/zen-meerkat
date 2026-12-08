// Copyright 2026 Zen Mesh. All rights reserved.

// Package httpclient: Meerkat-owned hardened outbound HTTP client
// (internalized from the legacy shared module, D2 archive decoupling).
// Posture: bounded timeout, optional token-bucket rate limiting, sane TLS
// floor. The collector code owns its own rate/timeout policy via config.
package httpclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/time/rate"

	"github.com/zenmesh/zen-meerkat/internal/logging"
)

// HTTPClientConfig bounds outbound collector traffic.
type HTTPClientConfig struct {
	Timeout          time.Duration
	RateLimitEnabled bool
	RateLimitRPS     float64
	RateLimitBurst   int
	Logger           *logging.Logger
	TLSMinVersion    uint16 // 0 = TLS 1.2 floor (law)
	RetryConfig      RetryConfig
}

// RetryConfig bounds transient-failure retries (429 + 5xx + transport
// errors). MaxAttempts<=1 disables retry. BaseDelay doubles per attempt
// with a 10s cap; context cancellation always wins.
type RetryConfig struct {
	MaxAttempts int
	BaseDelay   time.Duration
}

// DefaultHTTPClientConfig returns the conservative collector posture.
func DefaultHTTPClientConfig() *HTTPClientConfig {
	return &HTTPClientConfig{
		Timeout:          30 * time.Second,
		RateLimitEnabled: false,
		RateLimitRPS:     1.0,
		RateLimitBurst:   5,
		TLSMinVersion:    tls.VersionTLS12,
	}
}

// HardenedHTTPClient is a bounded outbound client.
type HardenedHTTPClient struct {
	http        *http.Client
	limiter     *rate.Limiter
	logger      *logging.Logger
	retryConfig RetryConfig
}

// NewHardenedHTTPClient constructs the client from config.
func NewHardenedHTTPClient(config *HTTPClientConfig) *HardenedHTTPClient {
	if config == nil {
		config = DefaultHTTPClientConfig()
	}
	minTLS := config.TLSMinVersion
	if minTLS == 0 {
		minTLS = tls.VersionTLS12
	}
	var limiter *rate.Limiter
	if config.RateLimitEnabled && config.RateLimitRPS > 0 {
		burst := config.RateLimitBurst
		if burst <= 0 {
			burst = 1
		}
		limiter = rate.NewLimiter(rate.Limit(config.RateLimitRPS), burst)
	}
	return &HardenedHTTPClient{
		retryConfig: config.RetryConfig,
		http: &http.Client{
			Timeout: config.Timeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: minTLS},
				MaxIdleConns:    20,
				IdleConnTimeout: 90 * time.Second,
			},
		},
		limiter: limiter,
		logger:  config.Logger,
	}
}

// Do executes one bounded request (rate-limited and retried per config).
// Retry law: only 429/5xx and transport errors retry; the request body
// must be re-readable (GetBody set) or retries are skipped for safety.
func (c *HardenedHTTPClient) Do(req *http.Request) (*http.Response, error) {
	attempts := c.retryConfig.MaxAttempts
	if attempts < 1 {
		attempts = 1
	}
	if attempts == 1 {
		return c.doOnce(req)
	}
	if req.Body != nil && req.GetBody == nil {
		return c.doOnce(req) // body not replayable: single attempt
	}
	var lastErr error
	delay := c.retryConfig.BaseDelay
	if delay <= 0 {
		delay = 500 * time.Millisecond
	}
	for i := 0; i < attempts; i++ {
		if i > 0 {
			select {
			case <-time.After(delay):
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
			delay *= 2
			if delay > 10*time.Second {
				delay = 10 * time.Second
			}
			if req.Body != nil {
				b, err := req.GetBody()
				if err != nil {
					return nil, err
				}
				req.Body = b
			}
		}
		resp, err := c.doOnce(req)
		if err == nil && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			return resp, nil
		}
		if resp != nil {
			drain(resp)
			lastErr = fmt.Errorf("httpclient: status %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		if req.Context().Err() != nil {
			return nil, req.Context().Err()
		}
	}
	return nil, fmt.Errorf("httpclient: retries exhausted: %w", lastErr)
}

func drain(resp *http.Response) {
	if resp.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
	}
}

func (c *HardenedHTTPClient) doOnce(req *http.Request) (*http.Response, error) {
	if c.limiter != nil {
		if err := c.limiter.Wait(context.Background()); err != nil {
			return nil, fmt.Errorf("httpclient: rate limiter: %w", err)
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if c.logger != nil {
		c.logger.Debug(req.Context(), "outbound request",
			logging.Op("httpclient"),
			logging.String("host", req.URL.Host),
			logging.Int("status", resp.StatusCode))
	}
	return resp, nil
}
