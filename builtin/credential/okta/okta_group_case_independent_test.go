package okta

import (
	"context"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

// TestIndependent_Okta_GroupCaseInsensitiveWrite shows Okta group updates via
// a differently-cased path name resolve to the same storage entry (Group uses
// EqualFold). Paired with ACL path case matching, this enables deny bypass.
func TestIndependent_Okta_GroupCaseInsensitiveWrite(t *testing.T) {
	b, s := getBackend(t)

	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Path:      "groups/vault-admins",
		Operation: logical.UpdateOperation,
		Storage:   s,
		Data: map[string]interface{}{
			"policies": []string{"default"},
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("seed group: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "groups/Vault-Admins",
		Operation: logical.UpdateOperation,
		Storage:   s,
		Data: map[string]interface{}{
			"policies": []string{"admin"},
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("case-variant update: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "groups/vault-admins",
		Operation: logical.ReadOperation,
		Storage:   s,
	})
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("read canonical: err=%v resp=%v", err, resp)
	}

	policies, ok := resp.Data["policies"].([]string)
	if !ok {
		t.Fatalf("unexpected policies type: %#v", resp.Data["policies"])
	}
	found := false
	for _, p := range policies {
		if p == "admin" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected admin policy after case-variant write, got %v", policies)
	}
}
