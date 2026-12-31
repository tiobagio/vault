package vault

import (
	"testing"

	"github.com/hashicorp/vault/helper/identity"
	"github.com/hashicorp/vault/helper/namespace"
	"github.com/hashicorp/vault/sdk/logical"
)

func TestIndependent_TemplatedACL_StarWidensToPrefix(t *testing.T) {
	entity := &identity.Entity{
		ID:   "e-attacker",
		Name: "attacker",
		Metadata: map[string]string{
			"department": "*",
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
	if policy.Paths[0].Path != "kv/data/" {
		t.Fatalf("rendered prefix path = %q, want %q", policy.Paths[0].Path, "kv/data/")
	}
	if !policy.Paths[0].IsPrefix {
		t.Fatal("expected trailing * from identity value to become a prefix glob")
	}

	acl, err := NewACL(namespace.RootContext(nil), []*Policy{policy})
	if err != nil {
		t.Fatal(err)
	}
	ctx := namespace.RootContext(nil)

	victim := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "kv/data/admin/super-secret",
	}, false)
	if !victim.Allowed {
		t.Fatal("expected read allowed on glob-widened victim path")
	}
}

func TestIndependent_TemplatedACL_PlusWidensSegment(t *testing.T) {
	entity := &identity.Entity{
		ID:   "e-attacker",
		Name: "attacker",
		Metadata: map[string]string{
			"department": "+",
		},
	}

	policy, err := parseACLPolicyWithTemplating(
		namespace.RootNamespace,
		`
path "kv/data/{{identity.entity.metadata.department}}/secret" {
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
	if policy.Paths[0].Path != "kv/data/+/secret" {
		t.Fatalf("rendered path = %q", policy.Paths[0].Path)
	}
	if !policy.Paths[0].HasSegmentWildcards {
		t.Fatal("expected '+' identity value to become a segment wildcard")
	}

	acl, err := NewACL(namespace.RootContext(nil), []*Policy{policy})
	if err != nil {
		t.Fatal(err)
	}
	ctx := namespace.RootContext(nil)

	victim := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "kv/data/admin/secret",
	}, false)
	if !victim.Allowed {
		t.Fatal("expected read allowed on '+'-widened victim path")
	}

	other := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "kv/data/admin/other",
	}, false)
	if other.Allowed {
		t.Fatal("did not expect allow on non-matching suffix")
	}
}

func TestIndependent_TemplatedACL_MissingValueSkipsDeny(t *testing.T) {
	allow, err := ParseACLPolicy(namespace.RootNamespace, `
path "kv/data/*" {
  capabilities = ["read"]
}
`)
	if err != nil {
		t.Fatal(err)
	}

	denyTmpl := `
path "kv/data/{{identity.entity.metadata.department}}/admin" {
  capabilities = ["deny"]
}
`

	withDept := &identity.Entity{
		ID:   "e-user",
		Name: "user",
		Metadata: map[string]string{
			"department": "eng",
		},
	}
	denyPresent, err := parseACLPolicyWithTemplating(namespace.RootNamespace, denyTmpl, true, withDept, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(denyPresent.Paths) != 1 {
		t.Fatalf("expected deny rule to render, got %d paths", len(denyPresent.Paths))
	}

	aclDenied, err := NewACL(namespace.RootContext(nil), []*Policy{allow, denyPresent})
	if err != nil {
		t.Fatal(err)
	}
	ctx := namespace.RootContext(nil)
	denied := aclDenied.AllowOperation(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "kv/data/eng/admin",
	}, false)
	if denied.Allowed {
		t.Fatal("expected deny to block kv/data/eng/admin when department metadata is present")
	}

	missingDept := &identity.Entity{
		ID:       "e-attacker",
		Name:     "attacker",
		Metadata: map[string]string{},
	}
	denyMissing, err := parseACLPolicyWithTemplating(namespace.RootNamespace, denyTmpl, true, missingDept, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(denyMissing.Paths) != 0 {
		t.Fatalf("expected templated deny to be dropped when metadata is missing, got %d paths", len(denyMissing.Paths))
	}

	aclBypass, err := NewACL(namespace.RootContext(nil), []*Policy{allow, denyMissing})
	if err != nil {
		t.Fatal(err)
	}
	bypassed := aclBypass.AllowOperation(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "kv/data/eng/admin",
	}, false)
	if !bypassed.Allowed {
		t.Fatal("expected missing templated deny value to fail open against broader allow")
	}
}

func TestIndependent_TemplatedACL_AliasStarFromCertCN(t *testing.T) {
	entity := &identity.Entity{
		ID:   "e-attacker",
		Name: "entity_deadbeef",
		Aliases: []*identity.Alias{
			{
				MountAccessor: "auth_cert_123",
				Name:          "*",
			},
		},
	}

	policy, err := parseACLPolicyWithTemplating(
		namespace.RootNamespace,
		`
path "kv/data/home/{{identity.entity.aliases.auth_cert_123.name}}" {
  capabilities = ["read", "list"]
}
`,
		true,
		entity,
		nil,
	)
	if err != nil {
		t.Fatalf("parseACLPolicyWithTemplating: %v", err)
	}
	if !policy.Paths[0].IsPrefix || policy.Paths[0].Path != "kv/data/home/" {
		t.Fatalf("alias '*' rendered to path=%q prefix=%v", policy.Paths[0].Path, policy.Paths[0].IsPrefix)
	}

	acl, err := NewACL(namespace.RootContext(nil), []*Policy{policy})
	if err != nil {
		t.Fatal(err)
	}
	allowed := acl.AllowOperation(namespace.RootContext(nil), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "kv/data/home/victim",
	}, false)
	if !allowed.Allowed {
		t.Fatal("expected cert CN '*' alias to grant prefix read of other users' home paths")
	}
}
