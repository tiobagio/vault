package vault

import (
	"testing"

	"github.com/hashicorp/vault/helper/identity"
	"github.com/hashicorp/vault/helper/namespace"
	"github.com/hashicorp/vault/sdk/logical"
)

// End-to-end: templated ACL path with '/' in entity metadata grants access to
// an unintended multi-segment path (CVE-2026-5006 class).
func TestIndependent_TemplatedACL_SlashWidensPath(t *testing.T) {
	entity := &identity.Entity{
		ID:   "e-attacker",
		Name: "attacker",
		Metadata: map[string]string{
			"department": "admin/super-secret",
		},
	}

	policy, err := parseACLPolicyWithTemplating(
		namespace.RootNamespace,
		`
path "kv/data/{{identity.entity.metadata.department}}" {
  capabilities = ["read"]
}
`,
		true,
		entity,
		nil,
	)
	if err != nil {
		t.Fatalf("parseACLPolicyWithTemplating: %v", err)
	}
	if len(policy.Paths) != 1 {
		t.Fatalf("expected 1 path rule, got %d", len(policy.Paths))
	}
	if policy.Paths[0].Path != "kv/data/admin/super-secret" {
		t.Fatalf("rendered path = %q", policy.Paths[0].Path)
	}

	acl, err := NewACL(namespace.RootContext(nil), []*Policy{policy})
	if err != nil {
		t.Fatal(err)
	}
	ctx := namespace.RootContext(nil)

	allowed := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "kv/data/admin/super-secret",
	}, false)
	if !allowed.Allowed {
		t.Fatal("expected read allowed on slash-widened path")
	}

	// Sibling not matching the rendered path remains denied.
	sibling := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "kv/data/admin/other",
	}, false)
	if sibling.Allowed {
		t.Fatal("unexpected allow on non-matching sibling path")
	}
}
