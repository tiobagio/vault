package approle

import (
	"context"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

// TestIndependent_AppRole_RoleNameCaseAlias documents that AppRole storage and
// RoleID/SecretID operations resolve role names case-insensitively. Combined
// with ACL path matching on the raw request casing (see vault package
// TestIndependent_ACL_AppRoleRolePath_CaseBypass), this yields an authorization
// bypass when operators protect a role with a more-specific deny rule.
func TestIndependent_AppRole_RoleNameCaseAlias(t *testing.T) {
	b, s := createBackendWithStorage(t)

	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Path:      "role/privileged",
		Operation: logical.CreateOperation,
		Storage:   s,
		Data: map[string]interface{}{
			"bind_secret_id": true,
			"token_policies": []string{"admin"},
			"token_ttl":      "1h",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("create role: err=%v resp=%v", err, resp)
	}

	// Canonical read
	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "role/privileged/role-id",
		Operation: logical.ReadOperation,
		Storage:   s,
	})
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("role-id (canonical): err=%v resp=%v", err, resp)
	}
	canonicalRoleID := resp.Data["role_id"].(string)

	// Case-variant path hits the same storage entry
	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "role/Privileged/role-id",
		Operation: logical.ReadOperation,
		Storage:   s,
	})
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("role-id (case variant): err=%v resp=%v", err, resp)
	}
	variantRoleID := resp.Data["role_id"].(string)
	if variantRoleID != canonicalRoleID {
		t.Fatalf("case-variant role-id %q != canonical %q", variantRoleID, canonicalRoleID)
	}

	// Issue SecretID via case-variant path
	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "role/PRIVILEGED/secret-id",
		Operation: logical.UpdateOperation,
		Storage:   s,
		Data:      map[string]interface{}{},
	})
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("secret-id (case variant): err=%v resp=%v", err, resp)
	}
	secretID, ok := resp.Data["secret_id"].(string)
	if !ok || secretID == "" {
		t.Fatalf("missing secret_id in response: %#v", resp.Data)
	}

	// Login with obtained credentials succeeds and carries role policies
	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "login",
		Operation: logical.UpdateOperation,
		Storage:   s,
		Data: map[string]interface{}{
			"role_id":   variantRoleID,
			"secret_id": secretID,
		},
	})
	if err != nil || resp == nil || resp.IsError() || resp.Auth == nil {
		t.Fatalf("login: err=%v resp=%v", err, resp)
	}
	found := false
	for _, p := range resp.Auth.Policies {
		if p == "admin" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected admin policy on login token, got %v", resp.Auth.Policies)
	}
}
