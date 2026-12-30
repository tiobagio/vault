// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package pki

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"
)

// TestIndependent_PKI_NotAfterBypassesRoleMaxTTL shows that pki/issue and
// pki/sign accept a request-supplied not_after that is not capped by the
// role max_ttl (or the mount max lease TTL). ttl is capped; not_after is not.
func TestIndependent_PKI_NotAfterBypassesRoleMaxTTL(t *testing.T) {
	b, s := CreateBackendWithStorage(t)

	_, err := CBWrite(b, s, "root/generate/internal", map[string]interface{}{
		"common_name": "myvault.com",
		"not_after":   "9999-12-31T23:59:59Z",
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = CBWrite(b, s, "roles/short", map[string]interface{}{
		"allowed_domains":    "example.com",
		"allow_bare_domains": true,
		"allow_subdomains":   true,
		"ttl":                "1h",
		"max_ttl":            "1h",
		"key_type":           "ec",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Control: ttl longer than max_ttl is capped to max_ttl on issue.
	resp, err := CBWrite(b, s, "issue/short", map[string]interface{}{
		"common_name": "example.com",
		"ttl":         "48h",
	})
	if err != nil {
		t.Fatalf("capped ttl issue failed: %v", err)
	}
	if resp == nil || resp.IsError() {
		t.Fatalf("capped ttl issue returned error: %#v", resp)
	}
	capped := parseIndependentCert(t, resp.Data["certificate"].(string))
	if capped.NotAfter.After(time.Now().Add(2 * time.Hour)) {
		t.Fatalf("ttl path was not capped by max_ttl: NotAfter=%s", capped.NotAfter)
	}

	farFuture := "2040-01-01T00:00:00Z"
	resp, err = CBWrite(b, s, "issue/short", map[string]interface{}{
		"common_name": "example.com",
		"not_after":   farFuture,
	})
	if err != nil {
		t.Fatalf("issue with not_after failed: %v", err)
	}
	if resp == nil || resp.IsError() {
		t.Fatalf("issue with not_after returned error: %#v", resp)
	}

	cert := parseIndependentCert(t, resp.Data["certificate"].(string))
	want, err := time.Parse(time.RFC3339, farFuture)
	if err != nil {
		t.Fatal(err)
	}
	if !cert.NotAfter.Equal(want) {
		t.Fatalf("issued NotAfter=%s, want %s (role max_ttl=1h was not enforced)", cert.NotAfter.UTC().Format(time.RFC3339), farFuture)
	}
	if cert.NotAfter.Before(time.Now().Add(24 * time.Hour)) {
		t.Fatalf("issued cert lifetime is not beyond max_ttl: NotAfter=%s", cert.NotAfter)
	}

	// Mount max lease TTL in TestSystemView is 48h; not_after still exceeds it.
	if !cert.NotAfter.After(time.Now().Add(b.System().MaxLeaseTTL() + time.Hour)) {
		t.Fatalf("issued NotAfter %s did not exceed mount MaxLeaseTTL %s", cert.NotAfter, b.System().MaxLeaseTTL())
	}
}

func parseIndependentCert(t *testing.T, pemCert string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(pemCert))
	if block == nil {
		t.Fatal("nil pem block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
