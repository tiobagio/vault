package vault

import (
	"encoding/json"
	"testing"

	"github.com/hashicorp/vault/sdk/helper/identitytpl"
	"github.com/hashicorp/vault/sdk/logical"
)

// Independent validation: JSON templating mode quotes entity fields but returns
// identity.groups.{ids,names}.* name/metadata verbatim (no jsonTemplateHandler),
// enabling OIDC claim injection when those documented selectors appear in templates.
func TestIndependent_JSONTemplating_GroupFieldsClaimInjection(t *testing.T) {
	groups := []*logical.Group{{
		ID:   "g1",
		Name: `evil","injected":true,"x":"`,
		Metadata: map[string]string{
			"role": `rce","admin":true,"y":"`,
		},
	}}
	entity := &logical.Entity{ID: "e1", Name: `safe","should_not":true,"z":"`}

	_, entityOut, err := identitytpl.PopulateString(identitytpl.PopulateStringInput{
		Mode:   identitytpl.JSONTemplating,
		String: `{"n":{{identity.entity.name}}}`,
		Entity: entity,
		Groups: groups,
	})
	if err != nil {
		t.Fatal(err)
	}
	var entityMap map[string]interface{}
	if err := json.Unmarshal([]byte(entityOut), &entityMap); err != nil {
		t.Fatalf("entity template should produce valid JSON: %v out=%s", err, entityOut)
	}
	if _, ok := entityMap["should_not"]; ok {
		t.Fatalf("entity name unexpectedly injected claim: %#v", entityMap)
	}

	_, groupOut, err := identitytpl.PopulateString(identitytpl.PopulateStringInput{
		Mode:   identitytpl.JSONTemplating,
		String: `{"g":"{{identity.groups.ids.g1.name}}"}`,
		Entity: entity,
		Groups: groups,
	})
	if err != nil {
		t.Fatal(err)
	}
	var groupMap map[string]interface{}
	if err := json.Unmarshal([]byte(groupOut), &groupMap); err != nil {
		t.Fatalf("group JSON parse: %v out=%s", err, groupOut)
	}
	if inj, ok := groupMap["injected"]; !ok || inj != true {
		t.Fatalf("expected injected claim from unquoted group name; out=%s parsed=%#v", groupOut, groupMap)
	}

	_, metaOut, err := identitytpl.PopulateString(identitytpl.PopulateStringInput{
		Mode:   identitytpl.JSONTemplating,
		String: `{"r":"{{identity.groups.ids.g1.metadata.role}}"}`,
		Entity: entity,
		Groups: groups,
	})
	if err != nil {
		t.Fatal(err)
	}
	var metaMap map[string]interface{}
	if err := json.Unmarshal([]byte(metaOut), &metaMap); err != nil {
		t.Fatalf("meta JSON parse: %v out=%s", err, metaOut)
	}
	if inj, ok := metaMap["admin"]; !ok || inj != true {
		t.Fatalf("expected injected claim from unquoted group metadata; out=%s parsed=%#v", metaOut, metaMap)
	}
}
