/*
Copyright 2026 Zen Mesh

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package correlate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The loader refuses EVERY unpinned/mismatched path — a bad adapter never
// produces silently degraded queues (the fail-closed law).
func TestLoaderFailClosed(t *testing.T) {
	dir := t.TempDir()
	// a correctly-shaped pin against WRONG bytes (the mismatch case needs
	// an existing file; the read-error case needs a missing one)
	mismatch := filepath.Join(dir, "trivy.so")
	if err := os.WriteFile(mismatch, []byte("not the pinned bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	// the missing-file case carries a VALID pin so the read error (not the
	// pin refusal) is the thing under test
	absent := filepath.Join(dir, "absent.so")
	l := &Loader{Digests: map[string]string{mismatch: "deadbeef", absent: strings.Repeat("a", 64)}}

	cases := []struct {
		name    string
		path    string
		wantRef string
	}{
		{"unpinned path refused", filepath.Join(dir, "unknown.so"), "no digest pin"},
		{"digest mismatch refused", mismatch, "digest mismatch"},
		{"missing file refused", absent, "read the adapter library"},
	}
	for _, tc := range cases {
		_, err := l.Load(tc.path)
		if err == nil {
			t.Errorf("%s: the loader accepted an adapter it must refuse", tc.name)
			continue
		}
		var le *LoadError
		if !strings.Contains(err.Error(), tc.wantRef) {
			t.Errorf("%s: refusal %q does not carry %q", tc.name, err.Error(), tc.wantRef)
		}
		if le == nil {
			var ok bool
			le, ok = err.(*LoadError)
			if !ok {
				t.Errorf("%s: the refusal is not a typed LoadError", tc.name)
			}
		}
	}
}

// The digest verification is real: a correctly pinned existing file that
// does NOT match its pin refuses with the mismatch (the guardrails are
// not decorative).
func TestLoaderDigestVerificationIsReal(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "adapter.so")
	if err := os.WriteFile(f, []byte("actual library bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := &Loader{Digests: map[string]string{f: strings.Repeat("0", 64)}}
	_, err := l.Load(f)
	if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("a pinned-but-wrong file must refuse with the mismatch: %v", err)
	}
}
