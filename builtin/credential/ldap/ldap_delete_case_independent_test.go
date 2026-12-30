package ldap

import (
	"context"
	"testing"

	"github.com/hashicorp/vault/helper/namespace"
	"github.com/hashicorp/vault/sdk/logical"
)

// TestIndependent_LDAP_MixedCaseDeleteLeavesCanonicalMapping shows that with
// default case_sensitive_names=false, user/group writes lowercase the storage
// key while delete uses the raw path name. A mixed-case delete is a no-op, so
// login still resolves the canonical mapping.
func TestIndependent_LDAP_MixedCaseDeleteLeavesCanonicalMapping(t *testing.T) {
	b, storage := createBackendWithStorage(t)
	ctx := namespace.RootContext(nil)

	resp, err := b.HandleRequest(ctx, &logical.Request{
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

	resp, err = b.HandleRequest(ctx, &logical.Request{
		Path:      "users/jsmith",
		Operation: logical.UpdateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"policies": "admin-extra",
			"groups":   "",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("write user: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(ctx, &logical.Request{
		Path:      "groups/vault-admins",
		Operation: logical.UpdateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"policies": "admin-extra",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("write group: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(ctx, &logical.Request{
		Path:      "users/JSmith",
		Operation: logical.DeleteOperation,
		Storage:   storage,
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("mixed-case user delete: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(ctx, &logical.Request{
		Path:      "groups/Vault-Admins",
		Operation: logical.DeleteOperation,
		Storage:   storage,
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("mixed-case group delete: err=%v resp=%v", err, resp)
	}

	userRaw, err := storage.Get(context.Background(), "user/jsmith")
	if err != nil {
		t.Fatal(err)
	}
	if userRaw == nil {
		t.Fatal("expected user/jsmith to survive mixed-case delete users/JSmith")
	}
	groupRaw, err := storage.Get(context.Background(), "group/vault-admins")
	if err != nil {
		t.Fatal(err)
	}
	if groupRaw == nil {
		t.Fatal("expected group/vault-admins to survive mixed-case delete groups/Vault-Admins")
	}

	user, err := b.User(ctx, storage, "jsmith")
	if err != nil {
		t.Fatal(err)
	}
	if user == nil || len(user.Policies) == 0 || user.Policies[0] != "admin-extra" {
		t.Fatalf("login lookup should still find user mapping, got %#v", user)
	}
	group, err := b.Group(ctx, storage, "vault-admins")
	if err != nil {
		t.Fatal(err)
	}
	if group == nil || len(group.Policies) == 0 || group.Policies[0] != "admin-extra" {
		t.Fatalf("login lookup should still find group mapping, got %#v", group)
	}
}
