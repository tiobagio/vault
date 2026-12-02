package ssh

import (
	"reflect"
	"testing"

	"github.com/hashicorp/vault/sdk/helper/strutil"
)

// Independent validation: after identity templating, allowed_users is split on
// commas with no sanitization — a single templated value "alice,root" becomes
// two allowed principals.
func TestIndependent_AllowedUsersTemplate_CommaInjection(t *testing.T) {
	// Mirrors calculateValidPrincipals templating branch after renderPrincipal.
	rendered := "alice,root"
	allowedPrincipals := strutil.RemoveDuplicates(strutil.ParseStringSlice(rendered, ","), false)
	want := []string{"alice", "root"}
	if !reflect.DeepEqual(allowedPrincipals, want) {
		t.Fatalf("got %#v want %#v", allowedPrincipals, want)
	}

	// Attacker-requested principal "root" is then accepted because it is in the
	// expanded allowed list (same membership check as validatePrincipal path).
	found := false
	for _, p := range allowedPrincipals {
		if p == "root" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("injected principal root not present in allowed list")
	}
}
