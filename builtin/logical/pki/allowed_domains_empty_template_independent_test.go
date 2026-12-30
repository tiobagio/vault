// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package pki

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/hashicorp/vault/builtin/logical/pki/issuing"
	"github.com/hashicorp/vault/sdk/logical"
	"golang.org/x/net/idna"
)

// TestIndependent_PKI_EmptyTemplatedDomainTrailingDot checks whether an
// identity-templated allowed_domains value that renders empty, combined with
// allow_subdomains, accepts a trailing-dot hostname outside the intended
// domain. Empty metadata map values are returned by identity templating
// without error (unlike empty string entity fields).
func TestIndependent_PKI_EmptyTemplatedDomainTrailingDot(t *testing.T) {
	sys := logical.TestSystemView()
	sys.EntityVal = &logical.Entity{
		ID:       "eid-empty-dns",
		Name:     "alice",
		Metadata: map[string]string{"dns": ""},
	}

	role := &issuing.RoleEntry{
		AllowedDomains:         []string{"{{identity.entity.metadata.dns}}"},
		AllowedDomainsTemplate: true,
		AllowBareDomains:       true,
		AllowSubdomains:        true,
		EnforceHostnames:       true,
	}
	entity := issuing.EntityInfo{EntityID: "eid-empty-dns", DisplayName: "alice"}

	converted, err := idna.New(idna.StrictDomainName(true), idna.VerifyDNSLength(true)).ToASCII("victim.com.")
	if err != nil {
		t.Fatalf("idna ToASCII(victim.com.): %v", err)
	}
	t.Logf("idna ToASCII(victim.com.) = %q", converted)

	badBare := issuing.ValidateNames(sys, role, entity, []string{"victim.com"})
	badDot := issuing.ValidateNames(sys, role, entity, []string{"victim.com."})
	badConverted := issuing.ValidateNames(sys, role, entity, []string{converted})
	t.Logf("ValidateNames victim.com -> %q", badBare)
	t.Logf("ValidateNames victim.com. -> %q", badDot)
	t.Logf("ValidateNames converted -> %q", badConverted)

	if badBare == "" {
		t.Fatal("unexpected: victim.com was allowed under empty templated domain")
	}

	// Full issue path: only a finding if a trailing-dot (or equivalent) name
	// is accepted and appears on a certificate a TLS client would honor.
	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	config.System = sys
	b := Backend(config)
	if err := b.Setup(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	b.pkiStorageVersion.Store(1)
	s := config.StorageView

	if _, err := CBWrite(b, s, "root/generate/internal", map[string]interface{}{
		"common_name": "myvault.com",
		"not_after":   "9999-12-31T23:59:59Z",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := CBWrite(b, s, "roles/templ", map[string]interface{}{
		"allowed_domains":          "{{identity.entity.metadata.dns}}",
		"allowed_domains_template": true,
		"allow_bare_domains":       true,
		"allow_subdomains":         true,
		"enforce_hostnames":        true,
		"key_type":                 "ec",
	}); err != nil {
		t.Fatal(err)
	}

	issue := func(cn string) (*logical.Response, error) {
		return b.HandleRequest(context.Background(), &logical.Request{
			Operation:  logical.UpdateOperation,
			Path:       "issue/templ",
			Storage:    s,
			MountPoint: "pki/",
			EntityID:   "eid-empty-dns",
			Data: map[string]interface{}{
				"common_name": cn,
			},
		})
	}

	resp, err := issue("victim.com")
	if err == nil && resp != nil && !resp.IsError() {
		t.Fatal("control failed: victim.com was issued under empty templated allowed_domains")
	}

	resp, err = issue("victim.com.")
	if err != nil {
		t.Logf("issue victim.com. error: %v", err)
		return
	}
	if resp == nil || resp.IsError() {
		t.Logf("issue victim.com. rejected: %#v", resp)
		return
	}
	cert := parseIndependentCert(t, resp.Data["certificate"].(string))
	t.Logf("ISSUED trailing-dot cert DNSNames=%v CN=%q", cert.DNSNames, cert.Subject.CommonName)
	if err := cert.VerifyHostname("victim.com"); err != nil {
		t.Logf("Go VerifyHostname(victim.com) against issued cert: %v", err)
	} else {
		t.Log("Go VerifyHostname(victim.com) succeeded against trailing-dot certificate")
	}
	if err := cert.VerifyHostname("victim.com."); err != nil {
		t.Logf("Go VerifyHostname(victim.com.) against issued cert: %v", err)
	} else {
		t.Log("Go VerifyHostname(victim.com.) succeeded against trailing-dot certificate")
	}

	// Serve the issued leaf and ask OpenSSL whether victim.com is accepted.
	keyPEM, _ := resp.Data["private_key"].(string)
	if keyPEM == "" {
		t.Fatal("issue response missing private_key")
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "leaf.pem")
	keyPath := filepath.Join(dir, "leaf.key")
	if err := os.WriteFile(certPath, []byte(resp.Data["certificate"].(string)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}

	tlsCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 1)
		_, _ = conn.Read(buf)
	}()

	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, []byte(resp.Data["issuing_ca"].(string)), 0o600); err != nil {
		t.Fatal(err)
	}

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	cmd := exec.Command("openssl", "s_client", "-connect", "127.0.0.1:"+port, "-servername", "victim.com", "-verify_hostname", "victim.com", "-CAfile", caPath, "-brief")
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	t.Logf("openssl s_client verify_hostname victim.com: err=%v out=%s", err, string(out))

	cmd = exec.Command("openssl", "verify", "-verify_hostname", "victim.com", "-CAfile", caPath, certPath)
	out, err = cmd.CombinedOutput()
	t.Logf("openssl verify -verify_hostname victim.com: err=%v out=%s", err, string(out))

	cmd = exec.Command("openssl", "verify", "-verify_hostname", "victim.com.", "-CAfile", caPath, certPath)
	out, err = cmd.CombinedOutput()
	t.Logf("openssl verify -verify_hostname victim.com.: err=%v out=%s", err, string(out))
}
