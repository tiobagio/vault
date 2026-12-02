package approle

import (
	"context"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

// TestIndependent_AppRole_CIDRRejectBurnsSecretIDUses documents that finite
// secret_id_num_uses is decremented/deleted before CIDR enforcement, so an
// outside-CIDR login attempt permanently invalidates a single-use secret ID.
func TestIndependent_AppRole_CIDRRejectBurnsSecretIDUses(t *testing.T) {
	b, s := createBackendWithStorage(t)

	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Path:      "role/testrole",
		Operation: logical.CreateOperation,
		Storage:   s,
		Data: map[string]interface{}{
			"bind_secret_id":        true,
			"secret_id_bound_cidrs": []string{"10.0.0.0/8"},
			"secret_id_num_uses":    1,
			"token_ttl":             "1h",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("create role: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "role/testrole/role-id",
		Operation: logical.ReadOperation,
		Storage:   s,
	})
	if err != nil || resp == nil {
		t.Fatalf("role-id: err=%v resp=%v", err, resp)
	}
	roleID := resp.Data["role_id"].(string)

	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "role/testrole/secret-id",
		Operation: logical.UpdateOperation,
		Storage:   s,
		Data: map[string]interface{}{
			"cidr_list": []string{"10.0.0.0/8"},
		},
	})
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("secret-id: err=%v resp=%v", err, resp)
	}
	secretID := resp.Data["secret_id"].(string)

	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "login",
		Operation: logical.UpdateOperation,
		Storage:   s,
		Data: map[string]interface{}{
			"role_id":   roleID,
			"secret_id": secretID,
		},
		Connection: &logical.Connection{RemoteAddr: "203.0.113.10"},
	})
	if err != nil && err != logical.ErrInvalidCredentials {
		t.Fatalf("unexpected err: %v", err)
	}
	if resp == nil || !resp.IsError() {
		t.Fatalf("expected CIDR denial, got: %#v err=%v", resp, err)
	}

	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "login",
		Operation: logical.UpdateOperation,
		Storage:   s,
		Data: map[string]interface{}{
			"role_id":   roleID,
			"secret_id": secretID,
		},
		Connection: &logical.Connection{RemoteAddr: "10.1.2.3"},
	})
	if err != logical.ErrInvalidCredentials && (resp == nil || !resp.IsError()) {
		if resp != nil && resp.Auth != nil {
			t.Fatalf("expected secret ID to be burned after outside-CIDR attempt; login succeeded")
		}
	}
	if err != logical.ErrInvalidCredentials && (resp == nil || resp.Data["error"] != "invalid role or secret ID") {
		t.Fatalf("expected burned secret ID, got err=%v resp=%#v", err, resp)
	}
}

// TestIndependent_AppRole_RoleCIDRRejectBurnsSecretIDUses covers role-level
// secret_id_bound_cidrs checked after use-count mutation.
func TestIndependent_AppRole_RoleCIDRRejectBurnsSecretIDUses(t *testing.T) {
	b, s := createBackendWithStorage(t)

	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Path:      "role/testrole",
		Operation: logical.CreateOperation,
		Storage:   s,
		Data: map[string]interface{}{
			"bind_secret_id":        true,
			"secret_id_bound_cidrs": []string{"10.0.0.0/8"},
			"secret_id_num_uses":    2,
			"token_ttl":             "1h",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("create role: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "role/testrole/role-id",
		Operation: logical.ReadOperation,
		Storage:   s,
	})
	roleID := resp.Data["role_id"].(string)

	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "role/testrole/secret-id",
		Operation: logical.UpdateOperation,
		Storage:   s,
	})
	secretID := resp.Data["secret_id"].(string)

	for i := 0; i < 2; i++ {
		_, _ = b.HandleRequest(context.Background(), &logical.Request{
			Path:      "login",
			Operation: logical.UpdateOperation,
			Storage:   s,
			Data: map[string]interface{}{
				"role_id":   roleID,
				"secret_id": secretID,
			},
			Connection: &logical.Connection{RemoteAddr: "203.0.113.10"},
		})
	}

	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "login",
		Operation: logical.UpdateOperation,
		Storage:   s,
		Data: map[string]interface{}{
			"role_id":   roleID,
			"secret_id": secretID,
		},
		Connection: &logical.Connection{RemoteAddr: "10.1.2.3"},
	})
	if err != logical.ErrInvalidCredentials && (resp == nil || resp.Data["error"] != "invalid role or secret ID") {
		if resp != nil && resp.Auth != nil {
			t.Fatalf("expected secret ID burned by outside-CIDR attempts")
		}
		t.Fatalf("expected burned secret ID, got err=%v resp=%#v", err, resp)
	}
}
