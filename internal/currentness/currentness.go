// Copyright 2026 Zen Mesh. All rights reserved.

// Package currentness: the FEED CURRENTNESS LAW (H262 item 18). Threat
// intelligence is freshness-sensitive; every feed resolves to exactly one
// honest state and no surface may present stale data as current.
package currentness

import "time"

// State is the per-feed currentness vocabulary (closed).
type State string

const (
	Current     State = "CURRENT"
	Stale       State = "STALE"
	Unavailable State = "UNAVAILABLE"
	AuthBlocked State = "AUTH_BLOCKED"
	RateLimited State = "RATE_LIMITED"
	Unknown     State = "UNKNOWN"
)

// FailureClass maps collector errors to the honest feed state.
type FailureClass string

const (
	FailNone      FailureClass = ""
	FailAuth      FailureClass = "auth"
	FailRateLimit FailureClass = "rate_limit"
	FailNetwork   FailureClass = "network"
	FailServer    FailureClass = "server"
	FailMalformed FailureClass = "malformed"
)

// FeedState is the resolved currentness of one feed.
type FeedState struct {
	Feed        string        `json:"feed"`
	State       State         `json:"state"`
	LastSuccess *time.Time    `json:"lastSuccess,omitempty"`
	StaleAfter  time.Duration `json:"staleAfter"`
	Detail      string        `json:"detail,omitempty"`
}

// Evaluate resolves one feed's state from its last successful refresh, the
// configured staleness window, and the last failure class. LAW:
//   - a failure class ALWAYS resolves to its honest state;
//   - no failure + fresh success = CURRENT;
//   - no failure + success beyond the window = STALE;
//   - never refreshed = UNKNOWN.
func Evaluate(feed string, lastSuccess *time.Time, staleAfter time.Duration, now time.Time, failure FailureClass) FeedState {
	fs := FeedState{Feed: feed, LastSuccess: lastSuccess, StaleAfter: staleAfter}
	switch failure {
	case FailAuth:
		fs.State = AuthBlocked
		fs.Detail = "credentials rejected by source"
		return fs
	case FailRateLimit:
		fs.State = RateLimited
		fs.Detail = "source rate limit exhausted"
		return fs
	case FailNetwork, FailServer, FailMalformed:
		// The LAST REFRESH FAILED — that is the operative fact even if a
		// prior success was fresh (data is aging; the source is down now).
		fs.State = Unavailable
		fs.Detail = "last refresh failed: " + string(failure)
		return fs
	}
	if lastSuccess == nil {
		fs.State = Unknown
		fs.Detail = "never successfully refreshed"
		return fs
	}
	if now.Sub(*lastSuccess) > staleAfter {
		fs.State = Stale
		fs.Detail = "last success beyond the freshness window"
		return fs
	}
	fs.State = Current
	return fs
}
