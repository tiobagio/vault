package vault

import (
	"testing"

	"github.com/hashicorp/vault/helper/namespace"
	"github.com/hashicorp/vault/sdk/logical"
)

// TestIndependent_ACL_MountDisable_TrailingSlashDenyBypass documents
// CVE-2026-93335 / HCSEC-2026-56:
//
// Exact-path deny rules are matched against the request path as supplied, while
// sys unmount/disable handlers call sanitizePath() which forces a trailing
// slash. A DELETE against the alternate slash form therefore misses the exact
// deny, matches a broader allow (e.g. sys/mounts/+), and still disables the
// protected mount.
func TestIndependent_ACL_MountDisable_TrailingSlashDenyBypass(t *testing.T) {
	policy, err := ParseACLPolicy(namespace.RootNamespace, `
path "sys/mounts/+" {
  capabilities = ["delete", "read"]
}
path "sys/mounts/protected/" {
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
		Operation: logical.DeleteOperation,
		Path:      "sys/mounts/protected/",
	}, false)
	if denied.Allowed {
		t.Fatal("expected deny on canonical trailing-slash mount path")
	}

	bypassed := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.DeleteOperation,
		Path:      "sys/mounts/protected",
	}, false)
	if !bypassed.Allowed {
		t.Fatal("expected allow on no-slash mount path (ACL exact deny miss; backend sanitizePath still disables)")
	}

	// Confirm sanitizePath normalizes both forms to the same mount key.
	if got := sanitizePath("protected"); got != "protected/" {
		t.Fatalf("sanitizePath(protected)=%q, want protected/", got)
	}
	if got := sanitizePath("protected/"); got != "protected/" {
		t.Fatalf("sanitizePath(protected/)=%q, want protected/", got)
	}
}

// TestIndependent_ACL_AuthDisable_TrailingSlashDenyBypass is the auth-mount twin.
func TestIndependent_ACL_AuthDisable_TrailingSlashDenyBypass(t *testing.T) {
	policy, err := ParseACLPolicy(namespace.RootNamespace, `
path "sys/auth/+" {
  capabilities = ["delete", "sudo"]
}
path "sys/auth/approle/" {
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
		Operation: logical.DeleteOperation,
		Path:      "sys/auth/approle/",
	}, false)
	if denied.Allowed {
		t.Fatal("expected deny on sys/auth/approle/")
	}

	bypassed := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.DeleteOperation,
		Path:      "sys/auth/approle",
	}, false)
	if !bypassed.Allowed {
		t.Fatal("expected trailing-slash form bypass for sys/auth disable")
	}
}
