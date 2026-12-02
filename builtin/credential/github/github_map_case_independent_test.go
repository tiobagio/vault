package github

import (
	"context"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

// TestIndependent_GitHub_TeamMapCaseInsensitive shows GitHub PolicyMap
// (CaseSensitive=false) stores and resolves team keys lowercased, so a
// case-variant ACL path updates the same mapping used at login.
func TestIndependent_GitHub_TeamMapCaseInsensitive(t *testing.T) {
	b, s := createBackendWithStorage(t)

	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Path:      "map/teams/admins",
		Operation: logical.UpdateOperation,
		Storage:   s,
		Data: map[string]interface{}{
			"value": "default",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("seed map: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "map/teams/Admins",
		Operation: logical.UpdateOperation,
		Storage:   s,
		Data: map[string]interface{}{
			"value": "admin",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("case-variant map write: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Path:      "map/teams/admins",
		Operation: logical.ReadOperation,
		Storage:   s,
	})
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("read canonical: err=%v resp=%v", err, resp)
	}
	if got := resp.Data["value"]; got != "admin" {
		t.Fatalf("expected value=admin after case-variant write, got %#v", got)
	}
}
