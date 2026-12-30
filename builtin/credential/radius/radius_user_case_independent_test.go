package radius

import (
	"context"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

// TestIndependent_Radius_MixedCaseUserMissesRestrictivePolicies shows that
// pathUserWrite stores the username with its original case while user()/login
// look up "user/"+strings.ToLower(username). A mixed-case corporate username
// entry is therefore invisible at login, so RadiusLogin falls through to
// unregistered_user_policies — escalating past an intended restrictive
// per-user policy mapping.
func TestIndependent_Radius_MixedCaseUserMissesRestrictivePolicies(t *testing.T) {
	storage := &logical.InmemStorage{}
	config := logical.TestBackendConfig()
	config.StorageView = storage

	b, err := Factory(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}

	// Restrictive per-user mapping written the way operators commonly type
	// directory usernames (preserved case).
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Path:      "users/JSmith",
		Operation: logical.UpdateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"policies": "readonly",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("create user: err=%v resp=%v", err, resp)
	}

	// Storage key preserves case (write path does not lowercase).
	raw, err := storage.Get(context.Background(), "user/JSmith")
	if err != nil {
		t.Fatal(err)
	}
	if raw == nil {
		t.Fatal("expected storage key user/JSmith after write")
	}
	if raw, _ := storage.Get(context.Background(), "user/jsmith"); raw != nil {
		t.Fatal("did not expect lowercased storage key user/jsmith after mixed-case write")
	}

	rb := b.(*backend)

	// Login / user() lowercases the lookup key → miss.
	got, err := rb.user(context.Background(), storage, "JSmith")
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("expected nil user lookup for JSmith due to case mismatch, got policies=%v", got.Policies)
	}

	// Contrast: lowercase write is reachable from any-case login username.
	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "users/alice",
		Operation: logical.UpdateOperation,
		Storage:   storage,
		Data: map[string]interface{}{
			"policies": "readonly",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("create alice: err=%v resp=%v", err, resp)
	}
	got, err = rb.user(context.Background(), storage, "Alice")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || len(got.Policies) != 1 || got.Policies[0] != "readonly" {
		t.Fatalf("expected lowercase-stored alice reachable as Alice, got %#v", got)
	}

	// Document the RadiusLogin policy selection: miss → unregistered policies.
	unregistered := []string{"app-access"}
	policies := unregistered
	user, err := rb.user(context.Background(), storage, "JSmith")
	if err != nil {
		t.Fatal(err)
	}
	if user != nil {
		policies = user.Policies
	}
	if len(policies) != 1 || policies[0] != "app-access" {
		t.Fatalf("expected unregistered policies after mixed-case miss, got %v", policies)
	}
}
