// Copyright 2026 Zen Mesh. All rights reserved.

package currentness

import (
	"testing"
	"time"
)

var now = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

func TestEvaluateLaws(t *testing.T) {
	fresh := now.Add(-time.Hour)
	old := now.Add(-48 * time.Hour)

	cases := []struct {
		name string
		last *time.Time
		fail FailureClass
		want State
	}{
		{"fresh success is CURRENT", &fresh, FailNone, Current},
		{"old success is STALE", &old, FailNone, Stale},
		{"never refreshed is UNKNOWN", nil, FailNone, Unknown},
		{"auth failure is AUTH_BLOCKED", &fresh, FailAuth, AuthBlocked},
		{"rate limit is RATE_LIMITED", nil, FailRateLimit, RateLimited},
		{"network failure is UNAVAILABLE", &fresh, FailNetwork, Unavailable},
		{"malformed feed is UNAVAILABLE", nil, FailMalformed, Unavailable},
	}
	for _, tc := range cases {
		fs := Evaluate("nvd", tc.last, 24*time.Hour, now, tc.fail)
		if fs.State != tc.want {
			t.Fatalf("%s: got %s want %s", tc.name, fs.State, tc.want)
		}
	}
	fs := Evaluate("kev", &old, 24*time.Hour, now, FailNone)
	if fs.State == Current {
		t.Fatal("stale threat data must never present as current")
	}
}

// Failure always wins over fresh data: the last refresh is the operative
// fact (data shows its age; the state shows the source is down).
func TestFailureWinsOverFreshData(t *testing.T) {
	fresh := now.Add(-time.Minute)
	fs := Evaluate("ghsa", &fresh, 24*time.Hour, now, FailServer)
	if fs.State != Unavailable {
		t.Fatalf("failed refresh must be UNAVAILABLE, got %s", fs.State)
	}
	if fs.LastSuccess == nil {
		t.Fatal("last success must remain visible for honest aging")
	}
}
