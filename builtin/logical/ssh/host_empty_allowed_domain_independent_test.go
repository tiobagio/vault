// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package ssh

import (
	"context"
	"testing"

	"github.com/hashicorp/vault/sdk/helper/strutil"
	"github.com/hashicorp/vault/sdk/logical"
)

// TestIndependent_SSH_HostEmptyAllowedDomainTrailingDot documents that host
// subdomain matching would treat an empty allowed domain as suffix ".", but
// calculateValidPrincipals runs RemoveDuplicates first, which drops empty
// comma elements. Trailing-dot principals are therefore rejected on sign.
func TestIndependent_SSH_HostEmptyAllowedDomainTrailingDot(t *testing.T) {
	role := &sshRole{AllowBareDomains: true, AllowSubdomains: true}
	validate := validateValidPrincipalForHosts(role)
	if !validate([]string{""}, "victim.com.") {
		t.Fatal("raw validator should match trailing-dot principal against empty allowed domain")
	}

	parsedComma := strutil.RemoveDuplicates(strutil.ParseStringSlice("example.com,", ","), false)
	if len(parsedComma) != 1 || parsedComma[0] != "example.com" {
		t.Fatalf("RemoveDuplicates should drop empty comma elements, got %#v", parsedComma)
	}
	if validate(parsedComma, "victim.com.") {
		t.Fatal("after RemoveDuplicates, trailing-dot principal should not match")
	}

	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	b, err := Factory(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	s := config.StorageView

	write := func(path string, data map[string]interface{}) *logical.Response {
		t.Helper()
		resp, err := b.HandleRequest(context.Background(), &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      path,
			Storage:   s,
			Data:      data,
		})
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return resp
	}

	if resp := write("config/ca", map[string]interface{}{
		"private_key": testCAPrivateKey,
		"public_key":  testCAPublicKey,
	}); resp != nil && resp.IsError() {
		t.Fatalf("config/ca: %v", resp.Error())
	}
	if resp := write("roles/hosts", map[string]interface{}{
		"key_type":                "ca",
		"allow_host_certificates": true,
		"allowed_domains":         "example.com,",
		"allow_bare_domains":      true,
		"allow_subdomains":        true,
	}); resp != nil && resp.IsError() {
		t.Fatalf("roles/hosts: %v", resp.Error())
	}

	resp := write("sign/hosts", map[string]interface{}{
		"public_key":       publicKey2,
		"cert_type":        "host",
		"valid_principals": "victim.com.",
	})
	if resp == nil || !resp.IsError() {
		t.Fatal("expected trailing-dot host principal to be rejected after empty allowed domains are dropped")
	}
}
