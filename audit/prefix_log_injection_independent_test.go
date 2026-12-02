// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"strings"
	"testing"
)

// TestIndependent_AuditPrefix_AcceptsControlCharacters shows that newFormatterConfig
// accepts a prefix containing newlines / control characters with no validation,
// and that the configured prefix is stored verbatim. Combined with
// entry_formatter.go prepending prefix bytes ahead of each JSON line, this enables
// audit log injection (CVE-2026-93333 / HCSEC-2026-57). This tree also lacks
// allow_audit_log_prefixing gating entirely.
func TestIndependent_AuditPrefix_AcceptsControlCharacters(t *testing.T) {
	malicious := "legit-prefix\n{\"type\":\"request\",\"fake\":true}\n"

	cfg, err := newFormatterConfig(&testHeaderFormatter{}, map[string]string{
		"format": "json",
		"prefix": malicious,
	})
	if err != nil {
		t.Fatalf("expected prefix with embedded newline to be accepted, got error: %v", err)
	}
	if cfg.prefix != malicious {
		t.Fatalf("prefix not stored verbatim: got %q", cfg.prefix)
	}
	if !strings.Contains(cfg.prefix, "\n") {
		t.Fatal("expected newline to survive into formatter config")
	}
}
