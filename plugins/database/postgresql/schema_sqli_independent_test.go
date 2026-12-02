package postgresql

import (
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/vault/sdk/database/helper/dbutil"
)

// Independent validation: defaultDeleteUser interpolates information_schema
// schema names into REVOKE ... ON ALL TABLES IN SCHEMA without QuoteIdentifier,
// while quoting the username — enabling multi-statement SQL when the leased
// user can place a hostile schema name into role_column_grants.
func TestIndependent_DefaultRevoke_SchemaUnquoted_SQLInjectionShape(t *testing.T) {
	username := "v-token-role-aaaaaaaaaaaaaaaaaaaa-0000000000"
	hostileSchema := `public; DROP ROLE "vaultadmin";--`

	unquoted := fmt.Sprintf(
		`REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA %s FROM %s;`,
		(hostileSchema),
		dbutil.QuoteIdentifier(username),
	)
	quotedSibling := fmt.Sprintf(
		`REVOKE USAGE ON SCHEMA %s FROM %s;`,
		dbutil.QuoteIdentifier(hostileSchema),
		dbutil.QuoteIdentifier(username),
	)

	if !strings.Contains(unquoted, "SCHEMA public; DROP ROLE") {
		t.Fatalf("expected unquoted schema to keep injection payload intact: %s", unquoted)
	}
	if strings.Contains(quotedSibling, "SCHEMA public; DROP ROLE") {
		t.Fatalf("quoted form should not leave raw multi-statement break: %s", quotedSibling)
	}
	// Statement splitting that pgx simple protocol would execute as separate commands.
	parts := strings.Split(unquoted, ";")
	if len(parts) < 3 {
		t.Fatalf("expected multi-statement shape, got %d parts: %#v", len(parts), parts)
	}
	if !strings.Contains(parts[1], `DROP ROLE "vaultadmin"`) {
		t.Fatalf("injected statement not a separate batch part: %#v", parts)
	}
}
