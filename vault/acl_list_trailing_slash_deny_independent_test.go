package vault

import (
	"testing"

	"github.com/hashicorp/vault/helper/namespace"
	"github.com/hashicorp/vault/sdk/logical"
)

// TestIndependent_ACL_ListTrailingSlash_SkipsMoreSpecificDeny documents
// CVE-2026-12624 / HCSEC-2026-26:
//
// For LIST with a trailing slash, AllowOperation first evaluates only the
// slash-stripped path against non-exact rules and returns immediately. A
// broader allow then wins while the more-specific prefix deny on
// "kv/private/*" (stored as prefix key "kv/private/") is never considered —
// so LIST kv/private/ enumerates names under a denied path.
func TestIndependent_ACL_ListTrailingSlash_SkipsMoreSpecificDeny(t *testing.T) {
	policy, err := ParseACLPolicy(namespace.RootNamespace, `
path "kv/+" {
  capabilities = ["list", "read"]
}
path "kv/private/*" {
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

	// Full path form would select the more-specific deny (prefix key kv/private/).
	if perms := acl.CheckAllowedFromNonExactPaths("kv/private/", false); perms == nil || perms.CapabilitiesBitmap&DenyCapabilityInt == 0 {
		t.Fatal("expected CheckAllowedFromNonExactPaths(kv/private/) to return deny")
	}

	// Trimmed form matches the broader segment-wildcard allow.
	if perms := acl.CheckAllowedFromNonExactPaths("kv/private", false); perms == nil || perms.CapabilitiesBitmap&DenyCapabilityInt != 0 {
		t.Fatal("expected CheckAllowedFromNonExactPaths(kv/private) to return allow from kv/+")
	}

	// HTTP LIST paths end with '/'; vulnerable AllowOperation uses only the
	// trimmed candidate and therefore grants LIST under the denied prefix.
	withSlash := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.ListOperation,
		Path:      "kv/private/",
	}, false)
	if !withSlash.Allowed {
		t.Fatal("expected LIST kv/private/ to be allowed via trimmed-path kv/+ match (CVE present)")
	}

	// Direct child reads remain denied (deny still works for non-LIST).
	readChild := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "kv/private/secret",
	}, false)
	if readChild.Allowed {
		t.Fatal("expected read of kv/private/secret to remain denied")
	}
}

// TestIndependent_ACL_ListTrailingSlash_PrefixDenyVsBroaderPrefixAllow covers
// the advisory shape: broad prefix allow + more-specific prefix deny.
func TestIndependent_ACL_ListTrailingSlash_PrefixDenyVsBroaderPrefixAllow(t *testing.T) {
	policy, err := ParseACLPolicy(namespace.RootNamespace, `
path "kv/*" {
  capabilities = ["list"]
}
path "kv/private/*" {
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

	if perms := acl.CheckAllowedFromNonExactPaths("kv/private/", false); perms == nil || perms.CapabilitiesBitmap&DenyCapabilityInt == 0 {
		t.Fatal("expected full-path prefix lookup to hit kv/private/ deny")
	}
	if perms := acl.CheckAllowedFromNonExactPaths("kv/private", false); perms == nil || perms.CapabilitiesBitmap&ListCapabilityInt == 0 {
		t.Fatal("expected trimmed-path prefix lookup to hit broader kv/ list allow")
	}

	bypassed := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.ListOperation,
		Path:      "kv/private/",
	}, false)
	if !bypassed.Allowed {
		t.Fatal("expected LIST kv/private/ trailing-slash bypass of kv/private/* deny")
	}
}
