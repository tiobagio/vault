// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package vault

import (
	"testing"

	"github.com/hashicorp/vault/helper/namespace"
	"github.com/hashicorp/vault/sdk/logical"
)

// TestIndependent_ACL_DeniedParameters_JSONArrayTypeBypass shows that
// denied_parameters string values are compared only to request values of type
// string (or DeepEqual). A JSON array policies value — the normal API form —
// does not match a denied string, so the deny is skipped while token create
// still accepts the slice and SanitizePolicies assigns the privileged policy.
func TestIndependent_ACL_DeniedParameters_JSONArrayTypeBypass(t *testing.T) {
	policy, err := ParseACLPolicy(namespace.RootNamespace, `
path "auth/token/create" {
  capabilities = ["update", "create"]
  denied_parameters = {
    policies = ["high-priv"]
  }
}
`)
	if err != nil {
		t.Fatalf("ParseACLPolicy: %v", err)
	}

	acl, err := NewACL(namespace.RootContext(nil), []*Policy{policy})
	if err != nil {
		t.Fatal(err)
	}
	ctx := namespace.RootContext(nil)

	blocked := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "auth/token/create",
		Data: map[string]interface{}{
			"policies": "high-priv",
		},
	}, false)
	if blocked.Allowed {
		t.Fatal("expected deny for string policies matching denied_parameters")
	}

	// JSON bodies decode arrays as []interface{}; this is the common API shape.
	bypassed := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "auth/token/create",
		Data: map[string]interface{}{
			"policies": []interface{}{"high-priv"},
		},
	}, false)
	if !bypassed.Allowed {
		t.Fatal("expected allow when denied policy is supplied as JSON array")
	}

	// []string form (e.g. after some client libs) also bypasses.
	bypassedSlice := acl.AllowOperation(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "auth/token/create",
		Data: map[string]interface{}{
			"policies": []string{"high-priv"},
		},
	}, false)
	if !bypassedSlice.Allowed {
		t.Fatal("expected allow when denied policy is supplied as []string")
	}
}
