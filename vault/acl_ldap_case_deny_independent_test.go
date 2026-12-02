package vault

import (
	"testing"

	"github.com/hashicorp/vault/helper/namespace"
	"github.com/hashicorp/vault/sdk/logical"
)

// TestIndependent_ACL_LDAPUserPath_CaseBypass is the ACL half of
// CVE-2026-128100 / HCSEC-2026-58: deny on the canonical lowercase LDAP user
// path is skipped for a case variant while a broader allow still matches.
func TestIndependent_ACL_LDAPUserPath_CaseBypass(t *testing.T) {
	policy, err := ParseACLPolicy(namespace.RootNamespace, `
path "auth/ldap/users/+" {
  capabilities = ["create", "update", "read"]
}
path "auth/ldap/users/admin" {
  capabilities = ["deny"]
}
path "auth/ldap/groups/+" {
  capabilities = ["create", "update", "read"]
}
path "auth/ldap/groups/admins" {
  capabilities = ["deny"]
}
`)
	if err != nil {
		t.Fatalf("ParseACLPolicy: %v", err)
	}

	acl, err := NewACL(namespace.RootContext(nil), []*Policy{policy})
	if err != nil {
		t.Fatal(err)
	}
	ctx := namespace.RootContext(nil)

	denied := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "auth/ldap/users/admin",
	}, false)
	if denied.Allowed {
		t.Fatal("expected deny on canonical ldap user path")
	}

	bypassed := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "auth/ldap/users/Admin",
	}, false)
	if !bypassed.Allowed {
		t.Fatal("expected allow on case-variant ldap user path")
	}

	groupDenied := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "auth/ldap/groups/admins",
	}, false)
	if groupDenied.Allowed {
		t.Fatal("expected deny on canonical ldap group path")
	}

	groupBypass := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "auth/ldap/groups/Admins",
	}, false)
	if !groupBypass.Allowed {
		t.Fatal("expected allow on case-variant ldap group path")
	}
}
