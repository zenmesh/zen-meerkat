// Copyright 2026 Zen Mesh. All rights reserved.

// Package qualreceipt: zen-meerkat's qualification receipt ENVELOPE
// (emission side). It implements the Zen Mesh qualreceipt/v1 SHARED
// CONTRACT — same JSON fields, same wire version string, same canonical
// UTC timestamp form, same canonical-digest domain — so receipts minted
// by this copy verify identically to receipts minted by any other
// implementation of the contract, before and after the decoupling.
// Meerkat owns this implementation outright — the module has no zen-sdk
// dependency (this repository is public while the SDK is private, so the
// zero-dependency boundary is preserved); the shared contract itself is
// NOT forked.
package qualreceipt

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Version is the wire version emitted by this product. Unknown versions
// are refused.
const Version = "qualreceipt/v1"

// digestDomain separates this digest from every other sha256 use. The
// string is a FIXED WIRE CONSTANT of the qualreceipt/v1 contract — its
// historical "zen-sdk" prefix is inherited naming from the shared
// envelope's contract definition, NOT a module reference. Changing it
// would silently change every digest for identical receipts (a contract
// change), so it stays byte-identical to the shared implementation.
const digestDomain = "zen-sdk/qualreceipt/v1"

// Bounds (a receipt is a bounded summary).
const (
	maxChecks    = 256
	maxDigests   = 32
	maxEvidence  = 32
	maxFieldLen  = 512
	maxDetailLen = 1024
)

// Typed validation errors (callers branch without parsing).
var (
	ErrUnknownVersion    = errors.New("qualreceipt: unknown wire version")
	ErrMissingProduct    = errors.New("qualreceipt: product required")
	ErrMissingGeneration = errors.New("qualreceipt: generation required")
	ErrBadTimestamp      = errors.New("qualreceipt: at must be RFC3339")
	ErrBounds            = errors.New("qualreceipt: bounds violated")
	ErrDuplicateCheck    = errors.New("qualreceipt: duplicate check identity")
	ErrBadDigest         = errors.New("qualreceipt: digest must be sha256:<64 lowercase hex>")
)

// Receipt is the qualification envelope: generation-bound, bounded by
// construction (the battery emits a fixed, small set of checks).
type Receipt struct {
	Version     string            `json:"version"`
	Product     string            `json:"product"`
	Generation  string            `json:"generation"`
	At          string            `json:"at"`
	Environment string            `json:"environment,omitempty"`
	Digests     map[string]string `json:"digests,omitempty"`
	Checks      []Check           `json:"checks"`
	Pass        bool              `json:"pass"`
	Evidence    map[string]string `json:"evidence,omitempty"`
}

// Check is one law-battery result.
type Check struct {
	Name   string `json:"name"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail,omitempty"`
}

// Now returns the canonical timestamp for new receipts (UTC RFC3339 —
// same form the shared envelope prescribes).
func Now() string { return time.Now().UTC().Format(time.RFC3339) }

// Validate enforces the envelope law.
func (r Receipt) Validate() error {
	if r.Version != Version {
		return fmt.Errorf("%w: got %q want %q", ErrUnknownVersion, r.Version, Version)
	}
	if strings.TrimSpace(r.Product) == "" || len(r.Product) > maxFieldLen {
		return ErrMissingProduct
	}
	if strings.TrimSpace(r.Generation) == "" || len(r.Generation) > maxFieldLen {
		return ErrMissingGeneration
	}
	if _, err := time.Parse(time.RFC3339, r.At); err != nil {
		return fmt.Errorf("%w: %v", ErrBadTimestamp, err)
	}
	if r.Environment != "" && len(r.Environment) > maxFieldLen {
		return fmt.Errorf("%w: environment", ErrBounds)
	}
	if len(r.Checks) == 0 || len(r.Checks) > maxChecks {
		return fmt.Errorf("%w: %d checks", ErrBounds, len(r.Checks))
	}
	seen := make(map[string]bool, len(r.Checks))
	for i, c := range r.Checks {
		if strings.TrimSpace(c.Name) == "" || len(c.Name) > maxFieldLen {
			return fmt.Errorf("%w: check %d name", ErrBounds, i)
		}
		if seen[c.Name] {
			return fmt.Errorf("%w: duplicate check %q", ErrDuplicateCheck, c.Name)
		}
		seen[c.Name] = true
		if len(c.Detail) > maxDetailLen {
			return fmt.Errorf("%w: check %q detail", ErrBounds, c.Name)
		}
	}
	if len(r.Digests) > maxDigests {
		return fmt.Errorf("%w: %d digests", ErrBounds, len(r.Digests))
	}
	for k, v := range r.Digests {
		if strings.TrimSpace(k) == "" || len(k) > maxFieldLen {
			return fmt.Errorf("%w: digest key %q", ErrBounds, k)
		}
		if !isSHA256Form(v) {
			return fmt.Errorf("%w: digest %q = %q", ErrBadDigest, k, v)
		}
	}
	if len(r.Evidence) > maxEvidence {
		return fmt.Errorf("%w: %d evidence refs", ErrBounds, len(r.Evidence))
	}
	for k, v := range r.Evidence {
		if strings.TrimSpace(k) == "" || len(k) > maxFieldLen || strings.TrimSpace(v) == "" || len(v) > maxFieldLen {
			return fmt.Errorf("%w: evidence %q", ErrBounds, k)
		}
	}
	return nil
}

// Digest is the domain-separated canonical identity: version, product,
// generation, environment, sorted digests/evidence, checks in order, pass.
// Timestamps are deliberately EXCLUDED (non-binding currentness metadata —
// two receipts of the same generation+outcome are the same fact).
func (r Receipt) Digest() (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(digestDomain)
	b.WriteString("\x00version\x00" + r.Version)
	b.WriteString("\x00product\x00" + r.Product)
	b.WriteString("\x00generation\x00" + r.Generation)
	b.WriteString("\x00environment\x00" + r.Environment)
	b.WriteString("\x00pass\x00")
	if r.Pass {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}
	for _, k := range sortedKeys(r.Digests) {
		b.WriteString("\x00digest:" + k + "\x00" + r.Digests[k])
	}
	for _, k := range sortedKeys(r.Evidence) {
		b.WriteString("\x00evidence:" + k + "\x00" + r.Evidence[k])
	}
	for _, c := range r.Checks {
		b.WriteString("\x00check\x00" + c.Name + "\x00")
		if c.Pass {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
		b.WriteString("\x00" + c.Detail)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func isSHA256Form(s string) bool {
	const p = "sha256:"
	if !strings.HasPrefix(s, p) || len(s) != len(p)+64 {
		return false
	}
	h := s[len(p):]
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}
