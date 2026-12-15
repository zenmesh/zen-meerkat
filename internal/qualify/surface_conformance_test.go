// Copyright 2026 Zen Mesh. All rights reserved.

package qualify

// THE SURFACE-REGISTRY CONFORMANCE (the 12-15 unification): zen-sdk
// pkg/surface is the CANONICAL schema + harness (a PRIVATE repository —
// this public product must not depend on it), so this file pins the
// cross-repo contract LOCALLY, the zen-cleaner precedent:
//
//   1. the operations law applied to OUR table (unique names, the API
//      wire fields consistent, mutability truthful);
//   2. THE DIGEST ALGORITHM (recursive sorted-keys canonical JSON, HTML
//      escaping disabled, sha256) asserted against the GOLDEN VECTOR both
//      sides pin — algorithm parity with the SDK proven, not assumed;
//   3. our own table maps into the unified envelope and digests
//      deterministically.
//
// surface-schema-v1.json is the pinned conformance document (provenance
// inside). When the SDK schema evolves, the fixture re-pins as a
// reviewable diff.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

// goldenVector is THE CROSS-REPO PIN (the same vector zen-sdk
// pkg/surface/surface_test.go and zen-cleaner's conformance fixture
// assert): the canonical form of the fixed registry below and its digest.
var goldenVector = struct {
	registry string
	digest   string
}{
	registry: `{"component":"vector","operations":[{"domain":"d","id":"v.a","kind":"READ"}],"schema":"zenmesh/surface-registry/v1"}`,
	digest:   "45da36605e5a5cb557a03470e89466d28cc30237f1f02ca701cb191d3c2baf75",
}

// canonicalJSON renders the canonical encoding per the pinned contract:
// every object's keys recursively sorted, HTML escaping disabled, compact
// separators, no trailing whitespace — deliberately independent of this
// repo's struct order.
func canonicalJSON(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var generic any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(generic); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// digest computes the pinned canonical digest of any envelope.
func digest(v any) (string, error) {
	b, err := canonicalJSON(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// TestGoldenVector_AlgorithmParity — the local canonical form reproduces
// the pinned bytes byte-exactly and the digest matches the vector the SDK
// and zen-cleaner assert. Three implementations, one digest.
func TestGoldenVector_AlgorithmParity(t *testing.T) {
	var envelope map[string]any
	if err := json.Unmarshal([]byte(goldenVector.registry), &envelope); err != nil {
		t.Fatal(err)
	}
	got, err := canonicalJSON(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != goldenVector.registry {
		t.Fatalf("canonical form drifted:\n got %s\nwant %s", got, goldenVector.registry)
	}
	d, err := digest(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if d != goldenVector.digest {
		t.Fatalf("digest drifted: %s != %s — a schema-version change is required, not a silent fix", d, goldenVector.digest)
	}
}

// TestOperations_Law — OUR table satisfies the unified operations law:
// unique names, API-bound operations carry method+path, mutability is
// truthful (a GET is never Mutable), and every MCP tool name is unique.
func TestOperations_Law(t *testing.T) {
	seenName := map[string]bool{}
	seenTool := map[string]bool{}
	for i, op := range Operations {
		if op.Name == "" {
			t.Fatalf("operation %d missing name", i)
		}
		if seenName[op.Name] {
			t.Fatalf("duplicate operation name %q", op.Name)
		}
		seenName[op.Name] = true
		if op.Method != "" && op.Path == "" {
			t.Fatalf("%s: method %q without a path", op.Name, op.Method)
		}
		if op.Path != "" && op.Method == "" {
			t.Fatalf("%s: path %q without a method", op.Name, op.Path)
		}
		if op.Method == "GET" && op.Mutable {
			t.Fatalf("%s: a GET must never be Mutable (the mutation-truth law)", op.Name)
		}
		if op.MCPTool != "" {
			if seenTool[op.MCPTool] {
				t.Fatalf("duplicate MCP tool %q", op.MCPTool)
			}
			seenTool[op.MCPTool] = true
		}
		if op.CLI != "" && op.CLI != "-" && op.Method == "" {
			t.Fatalf("%s: a CLI verb without an API wire binding (the table's single-source law)", op.Name)
		}
	}
}

// TestOperations_UnifiedEnvelopeDigestStable — the table maps into the
// unified envelope shape and digests deterministically (two runs, one
// digest), so the SoT projection can ingest it without a second registry.
func TestOperations_UnifiedEnvelopeDigestStable(t *testing.T) {
	envelope := func() map[string]any {
		ops := make([]map[string]any, 0, len(Operations))
		for _, op := range Operations {
			ops = append(ops, map[string]any{
				"id": op.Name, "method": op.Method, "path": op.Path,
				"mutable": op.Mutable, "mcp_tool": op.MCPTool, "cli": op.CLI,
			})
		}
		return map[string]any{
			"schema":     "zenmesh/surface-registry/v1",
			"component":  "zen-meerkat",
			"operations": ops,
		}
	}
	d1, err := digest(envelope())
	if err != nil {
		t.Fatal(err)
	}
	d2, err := digest(envelope())
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 {
		t.Fatalf("the envelope digest is unstable: %s vs %s", d1, d2)
	}
}
