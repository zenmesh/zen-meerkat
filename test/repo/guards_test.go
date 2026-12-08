// Copyright 2026 Zen Mesh. All rights reserved.

// REPOSITORY GUARDS (the standalone supply-chain law): the OSS build must
// resolve to PUBLIC dependencies only, with no workstation-absolute or
// private-module escape hatches — enforced on the module graph, the
// go.mod directives and the tree shape.
package repo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("expected to run from test/repo under the module root: %v", err)
	}
	return root
}

func goMod(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// LAW 1: the module path is the estate-canonical zenmesh path — no
// historical kube-zen or other legacy module identities.
func TestModulePathIsCanonical(t *testing.T) {
	s := goMod(t)
	if !strings.Contains(s, "module github.com/zenmesh/zen-meerkat") {
		t.Fatal("go.mod must declare module github.com/zenmesh/zen-meerkat")
	}
	if strings.Contains(s, "kube-zen") || strings.Contains(s, "kubezen") {
		t.Fatal("legacy kube-zen identity found in go.mod")
	}
}

// LAW 2: no replace directives. A replace was how a workstation-absolute
// private dependency smuggled itself into the build (the zen-sdk era);
// the standalone module must not carry any.
func TestNoReplaceDirectives(t *testing.T) {
	for _, line := range strings.Split(goMod(t), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "replace ") {
			t.Fatalf("replace directive forbidden: %s", strings.TrimSpace(line))
		}
	}
}

// LAW 3: no vendored dependency tree — the module resolves from the
// public proxy, not from a vendored copy.
func TestNoVendorDirectory(t *testing.T) {
	if _, err := os.Stat(filepath.Join(repoRoot(t), "vendor")); err == nil {
		t.Fatal("vendor/ directory forbidden: the standalone build resolves from the public proxy")
	}
}

// LAW 4: the tracked source tree carries no credential-shaped files
// (.env variants, private keys, netrc).
func TestNoCredentialShapedFiles(t *testing.T) {
	patterns := []string{".env", ".env.local", ".netrc", "id_rsa", "id_ed25519"}
	err := filepath.WalkDir(repoRoot(t), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		name := filepath.Base(path)
		for _, p := range patterns {
			if name == p {
				t.Errorf("credential-shaped file in tree: %s", path)
			}
		}
		if strings.HasSuffix(name, ".pem") || strings.HasSuffix(name, ".age") {
			t.Errorf("key-material suffix in tree: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// LAW 5: the workflow surface stays minimal and gate-bearing — CI must
// keep the qualifier battery and the container vulnerability scan, and
// release publishing must remain tag-gated.
func TestWorkflowSurfaceKeepsItsGates(t *testing.T) {
	ci, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	ciText := string(ci)
	for _, gate := range []string{"qualify --in-process", "trivy-action", "-race"} {
		if !strings.Contains(ciText, gate) {
			t.Errorf("ci.yml lost a required gate: %s", gate)
		}
	}
	// govulncheck lives in security.yml (with the builder-toolchain guard).
	sec, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "security.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, gate := range []string{"govulncheck", "BUILDER_IMAGE"} {
		if !strings.Contains(string(sec), gate) {
			t.Errorf("security.yml lost a required gate: %s", gate)
		}
	}
	rel, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	relText := string(rel)
	for _, law := range []string{"tags:", "cosign", "generation"} {
		if !strings.Contains(relText, law) {
			t.Errorf("release.yml lost a required law marker: %s", law)
		}
	}
}
