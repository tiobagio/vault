# AppSec review — database / plugins / rabbitmq-consul-nomad

**Tree:** `/agent/repos/vault` (`main`)  
**Bar:** New medium+ with concrete E2E path; static analysis + driver protocol tracing.  
**Excluded (not rehashed):** ACME SSRF, raft join SSRF, KVv2 `../` ACL, AWS auth cache, audit-to-plugin RCE, identity ROOT, MFA/TOTP whitespace, SSH empty principals, raft bootstrap DoS, cert CN/renew, userpass/LDAP lockout case, username_as_alias MFA, userpass bcrypt timing, **DB static-role SQLi**.

---

## Validated finding

### 1. PostgreSQL default revoke: unquoted `schema` → SQL injection (High)

| Field | Value |
| --- | --- |
| **Title** | PostgreSQL database plugin default revocation interpolates `information_schema` schema names without quoting |
| **Severity** | **High** |
| **Attacker** | Authenticated client who can read `database/creds/<role>` for a Postgres role that uses **default** revocation (no `revocation_statements`) and whose creation statements give the dynamic user an **owned schema** (common `CREATE SCHEMA … AUTHORIZATION "{{name}}"` pattern) |
| **Controlled input** | Schema name via `ALTER SCHEMA … RENAME TO` (or `CREATE SCHEMA` when `CREATE` on the database is granted) |
| **Path** | `GET …/database/creds/<role>` → attacker renames/creates hostile schema + column grant → lease revoke / expiry → `defaultDeleteUser` |
| **Impact** | Arbitrary SQL as the Vault database connection user (often superuser / `CREATEROLE`) during revoke — e.g. `DROP ROLE`, `CREATE ROLE … SUPERUSER`, data access |
| **Primary location** | `plugins/database/postgresql/postgresql.go` |

#### Attack path

1. Operator configures a dynamic Postgres role **without** custom `revocation_statements`, with creation SQL that provisions a per-user schema, e.g. `CREATE SCHEMA "{{name}}" AUTHORIZATION "{{name}}";` (pattern also appears in tree tests).
2. Attacker reads `database/creds/<role>` and connects with the leased user.
3. Attacker renames their schema to a payload such as  
   `public; DROP ROLE "vaultadmin";--`  
   (or creates such a schema if they have `CREATE` on the database), creates a table, and `GRANT SELECT (col) … TO CURRENT_USER` so the schema appears in `information_schema.role_column_grants` for `grantee = <username>`.
4. On lease revoke/expiry, Vault calls `defaultDeleteUser`, which builds:

```445:448:plugins/database/postgresql/postgresql.go
		revocationStmts = append(revocationStmts, fmt.Sprintf(
			`REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA %s FROM %s;`,
			(schema),
			dbutil.QuoteIdentifier(username)))
```

   Note `(schema)` is **not** passed through `dbutil.QuoteIdentifier`, unlike the very next statement (lines 450–453) and unlike Redshift’s port of the same logic.
5. That string is executed via `dbtxn.ExecuteDBQueryDirect` → `db.ExecContext` with **no** arguments.
6. `jackc/pgx/v4` `Conn.exec`: when `len(arguments) == 0`, it uses the **simple protocol**, which runs **multi-statement** batches. The injected `;` therefore executes attacker SQL as the Vault DB user before the trailing comment hides the rest.

#### Evidence

- Bug (unquoted schema vs quoted username / later quoted schema):

```445:453:plugins/database/postgresql/postgresql.go
		revocationStmts = append(revocationStmts, fmt.Sprintf(
			`REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA %s FROM %s;`,
			(schema),
			dbutil.QuoteIdentifier(username)))

		revocationStmts = append(revocationStmts, fmt.Sprintf(
			`REVOKE USAGE ON SCHEMA %s FROM %s;`,
			dbutil.QuoteIdentifier(schema),
			dbutil.QuoteIdentifier(username)))
```

- Execution sink (no bound params → pgx simple protocol):

```36:39:sdk/helper/dbtxn/dbtxn.go
func ExecuteDBQueryDirect(ctx context.Context, db *sql.DB, params map[string]string, query string) error {
	parsedQuery := parseQuery(params, query)
	_, err := db.ExecContext(ctx, parsedQuery)
```

- pgx v4.18.3 (`conn.go`): `if len(arguments) == 0 { return c.execSimpleProtocol(...) }` and `execSimpleProtocol` loops `NextResult()` over the batch.
- Personal-schema pattern in-tree: `plugins/database/postgresql/postgresql_test.go` (`CREATE SCHEMA IF NOT EXISTS foo AUTHORIZATION "foo-role"`).

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Postgres database secrets engine; role with empty/default revocation statements | Yes |
| Creation SQL (or DB `CREATE`) yielding an attacker-owned schema | Yes |
| Attacker can read that role’s creds | Yes |
| Vault DB user powerful enough for payload impact | Typical (superuser / elevated) |

#### Notes

- This is **not** static-role username SQLi; the injected identifier comes from schema metadata the dynamic user can influence.
- Redshift’s equivalent revoke path quotes schema names; it does **not** share this bug (it has a separate `terminateloop('%s')` pattern that is mainly static-role / DisplayName-apostrophe sensitive — see near-misses).

---

## Scope checked — no additional validated medium+ E2E

### `builtin/logical/database` / plugins

| Area | Result |
| --- | --- |
| Static-role username + custom statements | Excluded (known) |
| Statement `{{name}}`/`{{password}}` templates | Admin-authored; `dbtxn` is raw replace by design |
| Connection URL / `disable_escaping` | Config/rotate-root privileged; default password charset is alnum+`-` only |
| HANA `fmt.Sprintf` default revoke | Unquoted username; dynamic path needs metacharacters in generated name + driver multi-statement — not shown as clean low-priv E2E beyond admin/static-role boundary |
| MSSQL `dropUserSQL` (`N'%s'`) | Apostrophe from LDAP/Okta DisplayName breaks revoke; weaponized multi-statement needs attacker-chosen auth username (IdP control / short mount) — not counted as clean medium+ here |
| Redshift `call terminateloop('%s')` | Same DisplayName/`'` issue; static-role path excluded |
| MySQL / Cassandra / Influx / Mongo | Template/`QueryHelper` sinks reviewed; default MySQL `multiStatements` off limits batch SQLi |

### Plugin catalog / runner / RPC

| Area | Result |
| --- | --- |
| `PluginCatalog.Set` `..` + `EvalSymlinks` jail | Blocks path escape for registered commands |
| `exec.Command(command, args...)` | No shell; Args not concatenated |
| `Env` / OCI image | Requires privileged `sys/plugins/catalog` write |
| gRPC `SystemView` | `LookupPlugin` / `NewPluginClient` denied from plugins |
| Audit → plugin dir RCE | Excluded (known CVE-2025-6000) |

### RabbitMQ / Consul / Nomad

| Area | Result |
| --- | --- |
| Connection `address` / `connection_uri` | Admin config only (SSRF would need config ACL) |
| RabbitMQ usernames | `url.PathEscape` in rabbit-hole client |
| Consul/Nomad token names | DisplayName only in token **name** field; no URL/SQL sink |
| Role policy/identity fields | Privileged role writers |

### `fmt.Sprintf` → SQL/LDAP/shell

| Area | Result |
| --- | --- |
| LDAP user filter | Username passed through `ldap.EscapeFilter` in `sdk/helper/ldaputil` |
| Okta MFA user filter | `%q`-formatted username |
| Shell `exec` in builtins | No attacker-controlled `Command` concatenation found in scope |

---

## Summary

| ID | Finding | Severity |
| --- | --- | --- |
| 1 | Postgres default revoke unquoted schema SQLi (dynamic user–controlled schema name) | **High** |
