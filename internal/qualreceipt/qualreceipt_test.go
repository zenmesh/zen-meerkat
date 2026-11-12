// Copyright 2026 Zen Mesh. All rights reserved.

// ENVELOPE LAWS: wire-compat with the shared qualreceipt/v1 field set;
// unknown versions, duplicate checks and malformed digests are refused;
// the canonical digest is deterministic and timestamp-blind.
package qualreceipt

import (
	"encoding/json"
	"strings"
	"testing"
)

func validReceipt() Receipt {
	return Receipt{
		Version:    Version,
		Product:    "zen-meerkat",
		Generation: "abc123",
		At:         Now(),
		Checks:     []Check{{Name: "health", Pass: true}},
	}
}

// The JSON field set is the shared envelope's — wire compatibility is a
// tested law, not an assumption.
func TestWireCompatibleFieldSet(t *testing.T) {
	raw, err := json.Marshal(validReceipt())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := map[string]bool{
		"version": true, "product": true, "generation": true, "at": true,
		"checks": true, "pass": true,
	}
	for k := range want {
		if _, ok := got[k]; !ok {
			t.Fatalf("wire field %q missing from emitted JSON", k)
		}
	}
	for k := range got {
		if !want[k] && k != "environment" && k != "digests" && k != "evidence" {
			t.Fatalf("unexpected wire field %q (envelope drift)", k)
		}
	}
	if got["version"] == nil || string(got["version"]) != `"`+Version+`"` {
		t.Fatalf("wire version drifted: %s", got["version"])
	}
}

func TestValidateLaw(t *testing.T) {
	if err := validReceipt().Validate(); err != nil {
		t.Fatalf("valid receipt refused: %v", err)
	}

	r := validReceipt()
	r.Version = "qualreceipt/v2"
	if err := r.Validate(); err == nil || !strings.Contains(err.Error(), "unknown wire version") {
		t.Fatalf("unknown version must be refused, got: %v", err)
	}

	r = validReceipt()
	r.Checks = append(r.Checks, Check{Name: "health", Pass: true})
	if err := r.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate check") {
		t.Fatalf("duplicate check must be refused, got: %v", err)
	}

	r = validReceipt()
	r.Digests = map[string]string{"surface": "sha256:UPPER"}
	if err := r.Validate(); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("malformed digest must be refused, got: %v", err)
	}

	r = validReceipt()
	r.Checks = nil
	if err := r.Validate(); err == nil {
		t.Fatal("empty battery must be refused (a receipt proves something)")
	}
}

func TestDigestDeterministicAndTimestampBlind(t *testing.T) {
	r1 := validReceipt()
	r1.Digests = map[string]string{"operation-registry": "sha256:" + strings.Repeat("a", 64)}
	r1.At = "2026-01-01T00:00:00Z"
	d1, err := r1.Digest()
	if err != nil {
		t.Fatalf("digest: %v", err)
	}

	r2 := r1
	r2.At = "2027-12-31T23:59:59Z" // different timestamp, same facts
	d2, err := r2.Digest()
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	if d1 != d2 {
		t.Fatal("timestamps are non-binding: same facts must give the same digest")
	}

	r3 := r1
	r3.Checks[0].Pass = false // different outcome
	d3, _ := r3.Digest()
	if d3 == d1 {
		t.Fatal("outcome change must change the digest")
	}
}
