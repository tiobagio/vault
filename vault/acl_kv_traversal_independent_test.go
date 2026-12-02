package vault

import (
	"path"
	"strings"
	"testing"

	"github.com/hashicorp/vault/helper/namespace"
	"github.com/hashicorp/vault/sdk/logical"
)

// Independent validation: ACL prefix/glob matching leaves "../" intact while
// path.Clean (as used by KVv2 encryptPath) resolves to a different key.
func TestIndependent_KVv2_ACL_DotDot_PrefixBypass(t *testing.T) {
	policy, err := ParseACLPolicy(namespace.RootNamespace, `
path "secret/metadata/team/public/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
`)
	if err != nil {
		t.Fatal(err)
	}
	acl, err := NewACL(namespace.RootContext(nil), []*Policy{policy})
	if err != nil {
		t.Fatal(err)
	}

	ctx := namespace.RootContext(nil)

	cases := []struct {
		name    string
		reqPath string
		want    bool
	}{
		{"inside_prefix", "secret/metadata/team/public/foo", true},
		{"dotdot_to_sibling", "secret/metadata/team/public/../private", true},
		{"dotdot_to_parent", "secret/metadata/team/public/../../top", true},
		{"direct_sibling_denied", "secret/metadata/team/private", false},
		{"direct_parent_denied", "secret/metadata/top", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := &logical.Request{
				Operation: logical.DeleteOperation,
				Path:      tc.reqPath,
			}
			res := acl.AllowOperation(ctx, req, false)
			if res.Allowed != tc.want {
				t.Fatalf("path %q allowed=%v want=%v", tc.reqPath, res.Allowed, tc.want)
			}
			if strings.Contains(tc.reqPath, "..") {
				rawKey := strings.TrimPrefix(tc.reqPath, "secret/metadata/")
				cleaned := path.Clean(rawKey)
				if cleaned == rawKey {
					t.Fatalf("expected path.Clean to change %q", rawKey)
				}
				t.Logf("ACL sees %q; encryptPath would use %q", rawKey, cleaned)
			}
		})
	}
}

func TestIndependent_StorageView_RejectsDotDot_ButCleanBypassesIntent(t *testing.T) {
	view := logical.NewStorageView(&logical.InmemStorage{}, "logical/uuid/")
	err := view.Put(namespace.RootContext(nil), &logical.StorageEntry{
		Key:   "team/public/../private",
		Value: []byte("x"),
	})
	if err != logical.ErrRelativePath {
		t.Fatalf("expected ErrRelativePath, got %v", err)
	}
	// Contrast: path.Clean then Put succeeds — same transformation encryptPath applies
	// before StorageView sees the key.
	cleaned := path.Clean("team/public/../private")
	if cleaned != "team/private" {
		t.Fatalf("unexpected clean: %q", cleaned)
	}
	if err := view.Put(namespace.RootContext(nil), &logical.StorageEntry{
		Key:   cleaned,
		Value: []byte("victim"),
	}); err != nil {
		t.Fatal(err)
	}
}
