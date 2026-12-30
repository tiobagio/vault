package userpass

import (
	"context"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

// TestIndependent_Userpass_MixedCasePoliciesUpdateMissesLoginKey shows that
// users/<name> create/login lowercase the username, but users/<name>/policies
// writes the raw path case. A mixed-case policy restriction therefore lands on
// a shadow key that login never reads, so the previous broader policies remain.
func TestIndependent_Userpass_MixedCasePoliciesUpdateMissesLoginKey(t *testing.T) {
	storage := &logical.InmemStorage{}
	config := logical.TestBackendConfig()
	config.StorageView = storage
	config.System = &logical.StaticSystemView{
		DefaultLeaseTTLVal: testSysTTL,
		MaxLeaseTTLVal:     testSysMaxTTL,
	}

	b, err := Factory(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Path:      "users/alice",
		Operation: logical.CreateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"password":       "password",
			"token_policies": []string{"admin"},
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("create user: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "login/alice",
		Operation: logical.UpdateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"password": "password",
		},
	})
	if err != nil || resp == nil || resp.Auth == nil {
		t.Fatalf("initial login: err=%v resp=%v", err, resp)
	}
	if !containsPolicy(resp.Auth.Policies, "admin") {
		t.Fatalf("expected admin policy on initial login, got %v", resp.Auth.Policies)
	}

	// Operator restricts Alice using mixed-case path (common when copying a
	// display name). Lookup lowercases and finds the user, but setUser stores
	// the raw case.
	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "users/Alice/policies",
		Operation: logical.UpdateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"token_policies": []string{"readonly"},
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("mixed-case policies update: err=%v resp=%v", err, resp)
	}

	canonical, err := storage.Get(context.Background(), "user/alice")
	if err != nil {
		t.Fatal(err)
	}
	if canonical == nil {
		t.Fatal("expected canonical storage key user/alice")
	}
	shadow, err := storage.Get(context.Background(), "user/Alice")
	if err != nil {
		t.Fatal(err)
	}
	if shadow == nil {
		t.Fatal("expected shadow storage key user/Alice after mixed-case policies update")
	}

	var canonicalEntry, shadowEntry UserEntry
	if err := canonical.DecodeJSON(&canonicalEntry); err != nil {
		t.Fatal(err)
	}
	if err := shadow.DecodeJSON(&shadowEntry); err != nil {
		t.Fatal(err)
	}
	if !containsPolicy(canonicalEntry.TokenPolicies, "admin") {
		t.Fatalf("canonical key should still have admin, got %v", canonicalEntry.TokenPolicies)
	}
	if !containsPolicy(shadowEntry.TokenPolicies, "readonly") {
		t.Fatalf("shadow key should have readonly, got %v", shadowEntry.TokenPolicies)
	}

	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "login/alice",
		Operation: logical.UpdateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"password": "password",
		},
	})
	if err != nil || resp == nil || resp.Auth == nil {
		t.Fatalf("post-update login: err=%v resp=%v", err, resp)
	}
	if containsPolicy(resp.Auth.Policies, "readonly") {
		t.Fatalf("login unexpectedly applied shadow readonly policies: %v", resp.Auth.Policies)
	}
	if !containsPolicy(resp.Auth.Policies, "admin") {
		t.Fatalf("expected login to keep admin after mixed-case restriction, got %v", resp.Auth.Policies)
	}

	// Contrast: lowercase policies update hits the login key.
	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "users/alice/policies",
		Operation: logical.UpdateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"token_policies": []string{"readonly"},
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("lowercase policies update: err=%v resp=%v", err, resp)
	}
	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "login/Alice",
		Operation: logical.UpdateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"password": "password",
		},
	})
	if err != nil || resp == nil || resp.Auth == nil {
		t.Fatalf("login after lowercase restriction: err=%v resp=%v", err, resp)
	}
	if containsPolicy(resp.Auth.Policies, "admin") {
		t.Fatalf("expected admin removed after lowercase policies update, got %v", resp.Auth.Policies)
	}
	if !containsPolicy(resp.Auth.Policies, "readonly") {
		t.Fatalf("expected readonly after lowercase policies update, got %v", resp.Auth.Policies)
	}
}

func containsPolicy(policies []string, want string) bool {
	for _, p := range policies {
		if p == want {
			return true
		}
	}
	return false
}
