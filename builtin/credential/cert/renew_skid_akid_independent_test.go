// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package cert

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// TestIndependent_CertAuth_RenewUsesAndNotOr shows pathLoginRenew rejects only
// when BOTH subject_key_id and authority_key_id differ (&&). A same-CA cert
// sharing AKID alone therefore satisfies the renew binding.
func TestIndependent_CertAuth_RenewUsesAndNotOr(t *testing.T) {
	src, err := os.ReadFile("path_login.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "path_login.go", src, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	var renewFn *ast.FuncDecl
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if ok && fn.Name != nil && fn.Name.Name == "pathLoginRenew" {
			renewFn = fn
			return false
		}
		return true
	})
	if renewFn == nil {
		t.Fatal("pathLoginRenew not found")
	}

	foundAnd := false
	ast.Inspect(renewFn, func(n ast.Node) bool {
		bin, ok := n.(*ast.BinaryExpr)
		if !ok || bin.Op != token.LAND {
			return true
		}
		// Look for comparison involving subject_key_id / authority_key_id style
		s := exprString(bin)
		if strings.Contains(s, "subject_key_id") && strings.Contains(s, "authority_key_id") {
			foundAnd = true
		}
		return true
	})
	if !foundAnd {
		// Fallback: raw source gate used by renew
		body := string(src)
		needle := `req.Auth.InternalData["subject_key_id"] != skid && req.Auth.InternalData["authority_key_id"] != akid`
		if !strings.Contains(body, needle) {
			t.Fatalf("expected renew binding to use && between SKID and AKID inequality checks")
		}
	}

	// Document the boolean: (SKID mismatch AND AKID mismatch) → reject.
	// Shared AKID with different SKID → condition false → renew allowed.
	skidMatch, akidMatch := false, true
	reject := (!skidMatch) && (!akidMatch)
	if reject {
		t.Fatal("same-CA shared AKID should not reject under && binding")
	}
}

func exprString(e ast.Expr) string {
	var b strings.Builder
	ast.Inspect(e, func(n ast.Node) bool {
		switch t := n.(type) {
		case *ast.BasicLit:
			b.WriteString(t.Value)
		case *ast.Ident:
			b.WriteString(t.Name)
		}
		return true
	})
	return b.String()
}
