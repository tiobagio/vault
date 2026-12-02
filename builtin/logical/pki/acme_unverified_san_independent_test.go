// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package pki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net"
	"net/url"
	"testing"

	"github.com/hashicorp/vault/builtin/logical/pki/issuing"
)

// TestIndependent_ACME_ValidateCsrIgnoresEmailURIOtherSANs shows that
// validateCsrMatchesOrder / getIdentifiersFromCSR only reconcile DNS and IP
// identifiers — email, URI, and other SANs in the CSR are ignored (CVE-2026-105818).
func TestIndependent_ACME_ValidateCsrIgnoresEmailURIOtherSANs(t *testing.T) {
	uri, err := url.Parse("spiffe://evil.example/service")
	if err != nil {
		t.Fatal(err)
	}
	otherOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	otherVal, err := asn1.Marshal("admin@evil.example")
	if err != nil {
		t.Fatal(err)
	}

	csr := &x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: "ok.example"},
		DNSNames:       []string{"ok.example"},
		EmailAddresses: []string{"attacker@evil.example"},
		URIs:           []*url.URL{uri},
		IPAddresses:    []net.IP{},
		ExtraExtensions: []pkix.Extension{{
			Id:    otherOID,
			Value: otherVal,
		}},
	}

	dns, ips := getIdentifiersFromCSR(csr)
	if len(dns) != 1 || dns[0] != "ok.example" {
		t.Fatalf("expected only DNS ok.example, got %#v", dns)
	}
	if len(ips) != 0 {
		t.Fatalf("expected no IPs, got %#v", ips)
	}

	order := &acmeOrder{
		Identifiers: []*ACMEIdentifier{{
			Type:          ACMEDNSIdentifier,
			Value:         "ok.example",
			OriginalValue: "ok.example",
		}},
	}
	if err := validateCsrMatchesOrder(csr, order); err != nil {
		t.Fatalf("CSR with unverified email/URI/other SANs should still match DNS-only order: %v", err)
	}

	role := issuing.SignVerbatimRole()
	if !role.UseCSRSANs {
		t.Fatal("sign-verbatim role must UseCSRSANs")
	}
	if len(role.AllowedURISANs) != 1 || role.AllowedURISANs[0] != "*" {
		t.Fatalf("sign-verbatim should allow any URI SAN, got %#v", role.AllowedURISANs)
	}
	if len(role.AllowedOtherSANs) != 1 || role.AllowedOtherSANs[0] != "*" {
		t.Fatalf("sign-verbatim should allow any other SAN, got %#v", role.AllowedOtherSANs)
	}
}
