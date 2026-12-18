// Copyright 2026 Zen Mesh. All rights reserved.

package collectors

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/storage/crdstore"
)

// THE PG-244 GATE: every registered collector source must produce a valid
// Kubernetes object name for its run rows. CISA_KEV carried an underscore —
// the CollectorRun CR was refused by the API server (RFC 1123), the run row
// never recorded, and the KEV events' accounting went silent. This test
// fails if a collector name (or any future one) is not legal after the
// canonical mapping.
func TestCollectorRunNamesAreRFC1123Valid(t *testing.T) {
	logger := logging.NewLogger("test")
	registry := NewRegistry()
	registry.Register(NewNVDCollector(logger, ""))
	registry.Register(NewCISAKEVCollector(logger))
	registry.Register(NewGitHubCollector(logger, ""))

	// the exact validation regex the k8s API server applies to metadata.name
	// (from the live rejection: "[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*")
	rfc1123 := regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)

	for _, collector := range registry.GetAll() {
		name := crdstore.CollectorRunName(collector.Name(), 1797551915256974293)
		if !rfc1123.MatchString(name) {
			t.Errorf("collector %q produces an INVALID run-row name %q — the API server will refuse it", collector.Name(), name)
		}
	}
}

// The canonical mapping itself: CISA_KEV (the underscore) maps to a legal
// name; the mapping is total (never empty, never starts/ends with '-').
func TestCollectorRunNameCanonicalMapping(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"CISA_KEV", "run-cisa-kev-1797551915256974293"},
		{"NVD", "run-nvd-1797551915256974293"},
		{"GITHUB", "run-github-1797551915256974293"},
	}
	for _, tc := range cases {
		got := crdstore.CollectorRunName(tc.in, 1797551915256974293)
		if got != tc.want {
			t.Errorf("CollectorRunName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// hostile inputs do not escape the mapping
	for _, hostile := range []string{"", "_", "-x-", "..", "UPPER_lower"} {
		got := crdstore.CollectorRunName(hostile, 42)
		if !rfcSubdomainLike(got) {
			t.Errorf("CollectorRunName(%q) = %q — not RFC 1123 safe", hostile, got)
		}
	}
}

func rfcSubdomainLike(s string) bool {
	if s == "" {
		return false
	}
	rfc := regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	return rfc.MatchString(s)
}

var _ = fmt.Sprintf // keep fmt imported when the assertions change shape
