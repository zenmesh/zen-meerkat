// Copyright 2026 Zen Mesh
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package correlate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"plugin"
)

// Loader loads scanner adapter libraries with the supply-chain guardrails:
// the expected SHA-256 digest is pinned per path (the deployment mounts the
// digest record beside the library), the file is hashed and compared before
// load, and the loaded adapter's API version must match exactly. Any
// mismatch refuses with a typed LoadError — the module then reports the
// degraded state visibly instead of running with an unverified adapter.
//
// The digest pin rides the deployment: the chart mounts the digest produced
// by the adapter release job (the same job cosign-signs the library and
// attaches the SBOM). The in-cluster path verifies the digest match; the
// signature/SBOM verification happens at the release boundary (cosign
// verify in the adapter release pipeline) — the loader keeps its hot path
// dependency-free.
type Loader struct {
	// Digests maps the adapter library path to the expected SHA-256 hex
	// digest. An adapter whose path has no pin refuses (no unpinned loads).
	Digests map[string]string
}

// Load verifies and loads one adapter library. Every refusal carries the
// path and the reason.
func (l *Loader) Load(path string) (ScannerAdapter, error) {
	expected, ok := l.Digests[path]
	if !ok || expected == "" {
		return nil, &LoadError{Path: path, Reason: "no digest pin recorded for this adapter path (unpinned loads are refused)"}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, &LoadError{Path: path, Reason: "read the adapter library", Wrapped: err}
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if got != expected {
		// a malformed pin must fail closed gracefully, not crash
		clip := func(s string) string {
			if len(s) > 16 {
				return s[:16] + "…"
			}
			return s
		}
		return nil, &LoadError{Path: path, Reason: fmt.Sprintf("digest mismatch: expected %s, got %s", clip(expected), clip(got))}
	}
	p, err := plugin.Open(path)
	if err != nil {
		return nil, &LoadError{Path: path, Reason: "open the plugin", Wrapped: err}
	}
	sym, err := p.Lookup("ScannerAdapter")
	if err != nil {
		return nil, &LoadError{Path: path, Reason: `the plugin exports no "ScannerAdapter" symbol`, Wrapped: err}
	}
	adapter, ok := sym.(ScannerAdapter)
	if !ok {
		return nil, &LoadError{Path: path, Reason: "the ScannerAdapter symbol does not implement correlate.ScannerAdapter"}
	}
	if adapter.APIVersion() != AdapterAPIVersion {
		return nil, &LoadError{Path: path, Reason: fmt.Sprintf("adapter API version %q != module API version %q — rebuild the adapter against this module", adapter.APIVersion(), AdapterAPIVersion)}
	}
	return adapter, nil
}
