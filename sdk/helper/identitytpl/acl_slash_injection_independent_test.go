package identitytpl

import (
	"strings"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

// Independent validation: ACL-mode identity templating inserts attacker-influenced
// values verbatim, including '/' which widens a single path segment into multiple.
func TestIndependent_ACLTemplating_AllowsSlashInIdentityValues(t *testing.T) {
	entity := &logical.Entity{
		ID:   "ent-attacker",
		Name: "attacker",
		Metadata: map[string]string{
			"department": "admin/super-secret",
		},
		Aliases: []*logical.Alias{
			{
				MountAccessor: "auth_cert_abc",
				Name:          "cn-with/slash",
			},
		},
	}

	_, out, err := PopulateString(PopulateStringInput{
		Mode:   ACLTemplating,
		String: `secret/data/{{identity.entity.metadata.department}}`,
		Entity: entity,
	})
	if err != nil {
		t.Fatalf("PopulateString: %v", err)
	}
	if out != "secret/data/admin/super-secret" {
		t.Fatalf("got %q, want multi-segment path", out)
	}
	if strings.Count(out, "/") < 3 {
		t.Fatalf("expected path widened beyond single segment, got %q", out)
	}

	_, aliasOut, err := PopulateString(PopulateStringInput{
		Mode:   ACLTemplating,
		String: `{{identity.entity.aliases.auth_cert_abc.name}}`,
		Entity: entity,
	})
	if err != nil {
		t.Fatalf("alias PopulateString: %v", err)
	}
	if aliasOut != "cn-with/slash" {
		t.Fatalf("alias name not passed through: %q", aliasOut)
	}

	// No deny-slash mitigation symbols in this package (presence check via compile).
	_ = aclTemplateHandler
}
