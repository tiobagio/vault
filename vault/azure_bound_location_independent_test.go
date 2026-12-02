// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package vault

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestIndependent_AzureAuth_v018_MissingClaimVMBind validates that the Azure
// auth plugin version pinned by this module (expected v0.18.0) lacks
// verifyVM/verifyVMSS/verifyResourceGroup — CVE-2025-3879 / HCSEC-2025-07.
func TestIndependent_AzureAuth_v018_MissingClaimVMBind(t *testing.T) {
	modBytes, err := os.ReadFile(filepath.Join("..", "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	m := regexp.MustCompile(`github\.com/hashicorp/vault-plugin-auth-azure\s+(v[0-9.]+)`).FindSubmatch(modBytes)
	if m == nil {
		t.Fatal("vault-plugin-auth-azure not found in go.mod")
	}
	ver := string(m[1])
	if ver != "v0.18.0" {
		t.Fatalf("unexpected azure auth plugin version %s (test expects v0.18.0 lineage)", ver)
	}

	modCache := os.Getenv("GOMODCACHE")
	if modCache == "" {
		modCache = filepath.Join(os.Getenv("HOME"), "go", "pkg", "mod")
	}
	loginPath := filepath.Join(modCache, "github.com", "hashicorp", "vault-plugin-auth-azure@"+ver, "path_login.go")
	src, err := os.ReadFile(loginPath)
	if err != nil {
		t.Fatalf("read azure plugin (run go mod download): %v", err)
	}

	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, loginPath, src, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	found := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name == nil {
			return true
		}
		switch fn.Name.Name {
		case "verifyVM", "verifyVMSS", "verifyResourceGroup":
			found[fn.Name.Name] = true
		}
		return true
	})
	for _, name := range []string{"verifyVM", "verifyVMSS", "verifyResourceGroup"} {
		if found[name] {
			t.Fatalf("%s unexpectedly present in azure %s", name, ver)
		}
	}
	body := string(src)
	if strings.Contains(body, "xms_mirid") || strings.Contains(body, "xms_az_rid") {
		t.Fatalf("azure %s unexpectedly references xms_mirid/xms_az_rid claim binds", ver)
	}
	if !strings.Contains(body, "BoundLocations") {
		t.Fatal("expected BoundLocations check in verifyResource")
	}
}
