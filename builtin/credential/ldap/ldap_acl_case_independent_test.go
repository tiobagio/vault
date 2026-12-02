package ldap

import (
	"testing"

	"github.com/hashicorp/vault/helper/namespace"
	"github.com/hashicorp/vault/sdk/logical"
)

// TestIndependent_LDAP_UserWrite_CaseAlias documents CVE-2026-128100 /
// HCSEC-2026-58 for LDAP users: with default case_sensitive_names=false,
// writes lowercase the storage key while ACL evaluates the raw request path.
// A more-specific deny on auth/ldap/users/admin is therefore skipped for
// users/Admin, which still overwrites user/admin policies.
func TestIndependent_LDAP_UserWrite_CaseAlias(t *testing.T) {
	b, storage := createBackendWithStorage(t)

	resp, err := b.HandleRequest(namespace.RootContext(nil), &logical.Request{
		Path:      "config",
		Operation: logical.UpdateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"url":                  "ldap://127.0.0.1",
			"userdn":               "dc=example,dc=com",
			"binddn":               "cn=admin,dc=example,dc=com",
			"bindpass":             "pass",
			"case_sensitive_names": false,
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("config: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(namespace.RootContext(nil), &logical.Request{
		Path:      "users/admin",
		Operation: logical.UpdateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"policies": "default",
			"groups":   "",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("seed users/admin: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(namespace.RootContext(nil), &logical.Request{
		Path:      "users/Admin",
		Operation: logical.UpdateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"policies": "admin-policy",
			"groups":   "",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("case-variant write: err=%v resp=%v", err, resp)
	}

	got, err := storage.Get(namespace.RootContext(nil), "user/admin")
	if err != nil || got == nil {
		t.Fatalf("expected user/admin, err=%v entry=%v", err, got)
	}
	var user UserEntry
	if err := got.DecodeJSON(&user); err != nil {
		t.Fatal(err)
	}
	if len(user.Policies) != 1 || user.Policies[0] != "admin-policy" {
		t.Fatalf("policies=%v, want [admin-policy]", user.Policies)
	}
	if up, _ := storage.Get(namespace.RootContext(nil), "user/Admin"); up != nil {
		t.Fatal("unexpected separate user/Admin key")
	}
}

// TestIndependent_LDAP_GroupWrite_CaseAlias is the group-policy twin.
func TestIndependent_LDAP_GroupWrite_CaseAlias(t *testing.T) {
	b, storage := createBackendWithStorage(t)

	resp, err := b.HandleRequest(namespace.RootContext(nil), &logical.Request{
		Path:      "config",
		Operation: logical.UpdateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"url":                  "ldap://127.0.0.1",
			"userdn":               "dc=example,dc=com",
			"binddn":               "cn=admin,dc=example,dc=com",
			"bindpass":             "pass",
			"case_sensitive_names": false,
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("config: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(namespace.RootContext(nil), &logical.Request{
		Path:      "groups/admins",
		Operation: logical.UpdateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"policies": "default",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("seed groups/admins: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(namespace.RootContext(nil), &logical.Request{
		Path:      "groups/Admins",
		Operation: logical.UpdateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"policies": "admin-policy",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("case-variant group write: err=%v resp=%v", err, resp)
	}

	got, err := storage.Get(namespace.RootContext(nil), "group/admins")
	if err != nil || got == nil {
		t.Fatalf("expected group/admins, err=%v entry=%v", err, got)
	}
	var group GroupEntry
	if err := got.DecodeJSON(&group); err != nil {
		t.Fatal(err)
	}
	if len(group.Policies) != 1 || group.Policies[0] != "admin-policy" {
		t.Fatalf("policies=%v, want [admin-policy]", group.Policies)
	}
}
