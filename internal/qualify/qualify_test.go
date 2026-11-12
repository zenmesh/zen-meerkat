// Copyright 2026 Zen Mesh. All rights reserved.

// QUALIFIER LAWS: receipt is generation-bound; a failing battery fails the
// receipt; the operation digest changes when the surface changes.
package qualify

import (
	"net/http"
	"strings"
	"testing"
)

func TestReceiptBindsGenerationAndPass(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	// store-unavailable posture: honest 503 on list.
	mux.HandleFunc("/api/v1/threat-events", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	rec := Run(mux, "test")
	if rec.Product != "zen-meerkat" || rec.Generation == "" || rec.Digests["operation-registry"] == "" {
		t.Fatalf("receipt identity incomplete: %+v", rec)
	}
	// The shared envelope validates (version law) and its canonical digest
	// is computable.
	if err := rec.Validate(); err != nil {
		t.Fatalf("shared envelope validation: %v", err)
	}
	if _, err := rec.Digest(); err != nil {
		t.Fatalf("shared canonical digest: %v", err)
	}
	if strings.HasPrefix(rec.Generation, "unknown") {
		t.Log("generation unknown in test build (no vcs) — acceptable")
	}
	for _, c := range rec.Checks {
		if !c.Pass {
			t.Fatalf("check %s must pass: %s", c.Name, c.Detail)
		}
	}
	if !rec.Pass {
		t.Fatal("all-green battery must pass")
	}
}

// A lying health endpoint fails the receipt (semantic results, not shape).
func TestFailingBatteryFailsReceipt(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	rec := Run(mux, "test")
	if rec.Pass {
		t.Fatal("broken health must fail the receipt")
	}
}

// Surface changes must change the semantic digest.
func TestOperationDigestBindsSurface(t *testing.T) {
	d1 := OperationDigest()
	Operations = append(Operations, Operation{Name: "rogue.op", Method: "GET", Path: "/x"})
	d2 := OperationDigest()
	if d1 == d2 {
		t.Fatal("surface change must change the operation digest")
	}
}

// Print enforces the envelope law on emission: an invalid receipt is never
// silently printed as pass=true (the shared contract's Marshal refuses;
// the emission path must be equally honest).
func TestPrintRefusesInvalidReceipt(t *testing.T) {
	rec := Run(http.NewServeMux(), "test") // empty mux: failing battery
	rec.Version = "qualreceipt/v9"         // unknown wire version
	out := Print(rec)
	if !strings.Contains(out, `"pass": false`) {
		t.Fatal("invalid receipt must print pass=false")
	}
	if !strings.Contains(out, "receipt_valid") || !strings.Contains(out, "unknown wire version") {
		t.Fatalf("validation failure must ride the receipt: %s", out)
	}
}

// Generation stamp law: the explicit image-build stamp wins (container
// builds carry no .git — the Dockerfile passes the committing HEAD).
func TestGenerationStampLaw(t *testing.T) {
	old := stampedGeneration
	defer func() { stampedGeneration = old }()
	stampedGeneration = "feedface000d"
	if Generation() != "feedface000d" {
		t.Fatalf("explicit stamp must win, got %q", Generation())
	}
	stampedGeneration = ""
	if Generation() == "" {
		t.Fatal("generation must never be empty")
	}
}
