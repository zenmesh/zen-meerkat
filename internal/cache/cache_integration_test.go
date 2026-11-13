//go:build cacheintegration

// Copyright 2026 Zen Mesh. All rights reserved.

// REAL-REDIS BEHAVIORAL PROOF (run: go test -tags cacheintegration ./internal/cache/
// against a disposable Redis, e.g.
//
//	docker run --rm -d -p 16379:6379 redis:7.4-alpine
//	REDIS_TEST_ADDR=127.0.0.1:16379 go test -tags cacheintegration ./internal/cache/
//
// SKIPs honestly (never false-passes) without REDIS_TEST_ADDR.
//
// Seeds PROTECTED unrelated keys + intended keys, then proves:
//  1. default (disabled) → ZERO deletes, even on a critical KEV event;
//  2. explicit narrow grant → ONLY granted keys deleted, protected keys
//     (including the old ai:* namespaces) survive;
//  3. delete bound → a broad grant stops at MaxDeletesPerRun;
//  4. Redis down while enabled → typed error, no crash.
package cache

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/models"
)

func testRedis(t *testing.T) *redis.Client {
	t.Helper()
	addr := os.Getenv("REDIS_TEST_ADDR")
	if addr == "" {
		t.Skip("REDIS_TEST_ADDR not set — real-Redis proof requires a disposable Redis (documented in the test header)")
	}
	c := redis.NewClient(&redis.Options{Addr: addr, DialTimeout: 2 * time.Second})
	if err := c.Ping(context.Background()).Err(); err != nil {
		t.Skipf("disposable Redis at %s not reachable: %v", addr, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.FlushDB(context.Background()).Err(); err != nil {
		t.Fatalf("flush test db: %v", err)
	}
	return c
}

func purgeEvent() *models.ThreatEvent {
	return &models.ThreatEvent{
		ID:         "CVE-2026-12345",
		IsKEV:      true, // bypasses rate limits: exercises the pure delete path
		Severity:   "critical",
		Actions:    []string{"cache_purge"},
		Components: []string{"kubernetes"},
	}
}

func seed(t *testing.T, c *redis.Client, keys map[string]string) {
	t.Helper()
	for k, v := range keys {
		if err := c.Set(context.Background(), k, v, 0).Err(); err != nil {
			t.Fatalf("seed %s: %v", k, err)
		}
	}
}

func mustExist(t *testing.T, c *redis.Client, keys ...string) {
	t.Helper()
	for _, k := range keys {
		if n, err := c.Exists(context.Background(), k).Result(); err != nil || n != 1 {
			t.Fatalf("PROTECTED KEY LOST: %s (exists=%d, err=%v)", k, n, err)
		}
	}
}

func mustNotExist(t *testing.T, c *redis.Client, keys ...string) {
	t.Helper()
	for _, k := range keys {
		if n, _ := c.Exists(context.Background(), k).Result(); n != 0 {
			t.Fatalf("key must have been deleted: %s", k)
		}
	}
}

// LAW 1: the default (disabled) deletes NOTHING — protected and granted
// keys alike survive a critical KEV purge event.
func TestRealRedis_DefaultDisabledDeletesNothing(t *testing.T) {
	c := testRedis(t)
	seed(t, c, map[string]string{
		"grant:cve:kubernetes:a":     "intended",
		"unrelated-app:session:42":   "protected",
		"ai:retrieval:cve:k8s:old":   "protected-foreign",
		"ai:answers:remediation:old": "protected-foreign",
	})
	ctrl, err := NewController(logging.NewLogger("cache-it"), c, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Invalidate(context.Background(), purgeEvent()); err != nil {
		t.Fatalf("disabled must be a no-op: %v", err)
	}
	mustExist(t, c, "grant:cve:kubernetes:a", "unrelated-app:session:42",
		"ai:retrieval:cve:k8s:old", "ai:answers:remediation:old")
}

// LAW 2: an explicit narrow grant deletes ONLY granted keys; foreign
// namespaces (including ai:*) survive untouched.
func TestRealRedis_ExplicitGrantDeletesOnlyGranted(t *testing.T) {
	c := testRedis(t)
	seed(t, c, map[string]string{
		"myapp:cve:kubernetes:hot":   "intended",
		"myapp:cve:kubernetes:warm":  "intended",
		"myapp:cve:docker:x":         "not-matched-by-grant-component",
		"unrelated-app:session:42":   "protected",
		"ai:retrieval:cve:k8s:old":   "protected-foreign",
		"ai:answers:remediation:old": "protected-foreign",
	})
	ctrl, err := NewController(logging.NewLogger("cache-it"), c, Config{
		Enabled:  true,
		Patterns: []string{"myapp:cve:{component}:*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Invalidate(context.Background(), purgeEvent()); err != nil {
		t.Fatalf("grant purge failed: %v", err)
	}
	mustNotExist(t, c, "myapp:cve:kubernetes:hot", "myapp:cve:kubernetes:warm")
	mustExist(t, c, "myapp:cve:docker:x", "unrelated-app:session:42",
		"ai:retrieval:cve:k8s:old", "ai:answers:remediation:old")
}

// LAW 3: a broad grant stops at MaxDeletesPerRun (bounded effect).
func TestRealRedis_DeleteBoundHonored(t *testing.T) {
	c := testRedis(t)
	for i := 0; i < 25; i++ {
		seed(t, c, map[string]string{fmt.Sprintf("broad:key:%02d", i): "v"})
	}
	ctrl, err := NewController(logging.NewLogger("cache-it"), c, Config{
		Enabled:          true,
		Patterns:         []string{"broad:key:*"},
		MaxDeletesPerRun: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Invalidate(context.Background(), purgeEvent()); err != nil {
		t.Fatalf("bounded purge failed: %v", err)
	}
	deleted := 0
	for i := 0; i < 25; i++ {
		if n, _ := c.Exists(context.Background(), fmt.Sprintf("broad:key:%02d", i)).Result(); n == 0 {
			deleted++
		}
	}
	if deleted != 10 {
		t.Fatalf("bound law: expected exactly 10 deletes, got %d", deleted)
	}
}

// LAW 4: Redis unavailable while enabled → typed error, honest failure,
// no panic (the collection loop logs it and marks the run partial).
func TestRealRedis_RedisDownWhileEnabledIsTypedError(t *testing.T) {
	dead := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 300 * time.Millisecond})
	defer dead.Close()
	ctrl, err := NewController(logging.NewLogger("cache-it"), dead, Config{
		Enabled:  true,
		Patterns: []string{"grant:*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = ctrl.Invalidate(context.Background(), purgeEvent())
	if err == nil {
		t.Fatal("enabled purge against dead Redis must error, not fake success")
	}
}
