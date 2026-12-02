# AppSec injection review — HashiCorp Vault

**Tree:** `/agent/repos/vault` (`main`)  
**Scope:** SQL injection (DB secrets engine / physical backends), command/shell injection, template injection, path traversal in file access, unsafe deserialization, plugin sandbox escape.  
**Bar:** Medium+ with concrete end-to-end attacker path. Admin-authored DB SQL templates alone are **not** findings unless a lower-privileged principal can inject, username/password concatenation breaks intended quoting for non-admin input, or default templates are exploitable via role/username input from non-admins.

**Independent tests exercised:**
- `go test ./plugins/database/postgresql/ -run TestIndependent_DefaultRevoke -count=1` → PASS
- `go test ./builtin/logical/ssh/ -run TestIndependent -count=1` → PASS
- `go test ./vault/plugincatalog/ -run TestIndependent -count=1` → PASS

---

## Validated findings

### 1. PostgreSQL default revoke: unquoted schema → SQL injection — **High**

| Field | Value |
| --- | --- |
| **Attacker / privileges** | Authenticated client with `read` on `database/creds/<role>` for a Postgres dynamic role that uses **default** revocation (empty `revocation_statements`) and whose creation SQL yields an attacker-owned schema (common `CREATE SCHEMA … AUTHORIZATION "{{name}}"` pattern; also present in tree tests) |
| **Controlled input** | Schema name via `ALTER SCHEMA … RENAME TO "<payload>"` (or `CREATE SCHEMA` when `CREATE` on the DB is granted), plus a column grant so the schema appears in `information_schema.role_column_grants` for the leased user |
| **Reachability** | `GET /v1/…/database/creds/<role>` → attacker prepares hostile schema → lease revoke/expiry → `DeleteUser` → `defaultDeleteUser` |
| **Impact** | Arbitrary SQL as the Vault database connection user (often `CREATEROLE` / elevated) — e.g. `DROP ROLE`, privilege escalation inside the target DB, data access |
| **Primary location** | `plugins/database/postgresql/postgresql.go` |

#### Attack path

1. Operator configures a Postgres connection and a dynamic role **without** custom `revocation_statements`, with creation statements that provision a personal schema (e.g. `CREATE SCHEMA "{{name}}" AUTHORIZATION "{{name}}";`).
2. Attacker reads credentials and connects as the leased role.
3. Attacker renames their schema to a multi-statement payload such as `public; DROP ROLE "vaultadmin";--`, creates a table, and ensures column privileges so `SELECT DISTINCT table_schema FROM information_schema.role_column_grants WHERE grantee=$1` returns that name.
4. On revoke, Vault builds and executes (via `dbtxn.ExecuteDBQueryDirect` → `db.ExecContext` with **no** bound args):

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

5. The first statement interpolates `schema` **raw**. The sibling `REVOKE USAGE` correctly uses `QuoteIdentifier(schema)` (and Redshift’s port quotes both). `jackc/pgx/v4` uses the **simple protocol** when `len(arguments)==0`, which executes multi-statement batches (`NextResult` loop in `execSimpleProtocol`).

#### Why this clears the admin-template bar

The injected identifier is **not** from admin-authored `creation_statements` / `revocation_statements`. It is DB catalog metadata the dynamic (lower-priv) user can influence after leasing credentials.

---

### 2. OIDC JSON identity templates: group name/metadata unescaped → claim injection — **Medium**

| Field | Value |
| --- | --- |
| **Attacker / privileges** | Principal who can set a group’s **name** or **metadata** (e.g. `identity/group` update, or influence an external group name) **and** mint an Identity OIDC token from a role/scope whose JSON template references that group field |
| **Controlled input** | Group name / metadata containing JSON metacharacters (e.g. `evil","admin":true,"x":"`) |
| **Reachability** | Update group → request OIDC token → `PopulateString(JSONTemplating)` → `generatePayload` / `mergeJSONTemplates` → signed ID token |
| **Impact** | Arbitrary non-reserved claims injected/overwritten in signed OIDC tokens (`admin`, `roles`, `email`, …) trusted by relying parties |
| **Primary location** | `sdk/helper/identitytpl/templating.go` (`performGroupsTemplating`) |

#### Attack path / evidence

Entity/alias fields go through `jsonTemplateHandler` (`strconv.Quote`). Group selectors return values **verbatim**:

```293:308:sdk/helper/identitytpl/templating.go
		case trimmed == "name":
			if found.Name == "" {
				return "", ErrTemplateValueNotFound
			}
			return found.Name, nil

		case strings.HasPrefix(trimmed, "metadata."):
			val, ok := found.Metadata[strings.TrimPrefix(trimmed, "metadata.")]
			if !ok {
				return "", ErrTemplateValueNotFound
			}
			return val, nil
```

`mergeJSONTemplates` copies all non-`reservedClaims` top-level keys into the signed payload (`vault/identity_store_oidc.go`). Reserved set does **not** include typical authz claims.

Independent shape test: `sdk/helper/identitytpl/json_group_injection_independent_test.go`.

---

### 3. SSH `allowed_users_template` comma injection → extra principals — **Medium**

| Field | Value |
| --- | --- |
| **Attacker / privileges** | Client with `ssh/sign/<role>` or `ssh/issue/<role>` where the role has `allowed_users_template=true` and the template references attacker-influenced identity data (entity/alias metadata or alias name) |
| **Controlled input** | Identity value containing `,` (e.g. alias/metadata `alice,root`) |
| **Reachability** | Sign/issue → `renderPrincipal` → `ParseStringSlice(rendered, ",")` → request `valid_principals=root` |
| **Impact** | SSH user certificate valid for unintended principals (e.g. `root`) on hosts trusting the Vault SSH CA |
| **Primary location** | `builtin/logical/ssh/path_issue_sign.go` |

#### Evidence

```182:187:builtin/logical/ssh/path_issue_sign.go
	if enableTemplating {
		rendered, err := b.renderPrincipal(principalsAllowedByRole, req)
		if err != nil {
			return nil, err
		}
		allowedPrincipals = strutil.RemoveDuplicates(strutil.ParseStringSlice(rendered, ","), false)
```

No sanitization of commas (or other list separators) in rendered identity values before the split. Distinct from CVE-2024-7594 (empty `ValidPrincipals`). Independent test: `TestIndependent_AllowedUsersTemplate_CommaInjection`.

---

## Discarded candidates (and why)

| Candidate | Why not a validated medium+ finding here |
| --- | --- |
| **DB admin `creation_statements` / `revocation_statements` / `{{name}}` templates** | Expected trust: writers of `database/roles/*` and `database/config/*` intentionally supply SQL. |
| **Static-role `username` → custom/default rotate SQL** | Setting `database/static-roles/*` `username` is DB-config privilege (admin-equivalent for this engine). |
| **HANA default revoke `fmt.Sprintf("ALTER USER %s …")` / MSSQL `dropUserSQL` `N'%s'` / Redshift `terminateloop('%s')`** | Real unsafe sinks exist, but weaponized payload in **dynamic** usernames requires IdP-controlled DisplayName (or privileged `username_template`). Creds-only Vault user cannot choose the SQL bytes under default templates. Near-miss / hardening debt only. |
| **MySQL / Cassandra / Mongo / Influx statement sinks** | Template substitution from admin statements; MySQL `multiStatements` off by default limits batch SQLi. |
| **Physical MySQL/MSSQL/Postgres/Cassandra table/schema name concatenation** | Operator config at process start, not Vault API attacker input. Storage keys for Get/Put/List use bound parameters. |
| **File physical backend path traversal** | `validatePath` rejects `..` (`sdk/physical/file/file.go`). |
| **Command / shell injection (`os/exec`, Agent exec, CLI SSH)** | `exec.Command` argv form (no shell) for plugins; Agent `exec` command comes from Agent config (host admin). No product API path where a low-priv client concatenates into a shell. |
| **`helper/osutil`** | Permission/ownership checks only; no command execution. |
| **Unsafe deserialization (`gob` / untrusted pickle-style)** | No attacker-facing `gob` decode of untrusted payloads identified in scope. Storage/JSON decode of Vault-owned structures is expected. |
| **Plugin catalog sandbox escape via `Set()`** | `..` rejected; `EvalSymlinks` jail keeps commands inside `plugin_directory`. |
| **Plugin catalog `Get()` reconstitutes `../` Command from raw storage** | Demonstrated (`TestIndependent_PluginCatalog_GetSkipsDirectoryJail`), but planting the entry requires storage write outside `Set` (`sys/raw` / hostile snapshot) — already root-equivalent / host-compromise class, not a lower-priv Vault API escape. |
| **Audit file → plugin dir RCE** | Known Critical class requiring `sys/audit` write + catalog (out of this injection pass’s “new low-priv API” bar). |
| **ACL templating `/` path widening** | Real medium path-authz issue (`identitytpl` ACL mode), adjacent to injection; omitted from the primary “injection classes” tally above but confirmed shape via independent ACL tests. |
| **KVv2 metadata `../` ACL vs `path.Clean`** | Path-authz mismatch (documented elsewhere); not file-backend FS traversal. |

---

## Summary

| ID | Finding | Severity |
| --- | --- | --- |
| 1 | Postgres `defaultDeleteUser` unquoted schema → multi-statement SQLi as Vault DB user | **High** |
| 2 | OIDC JSON templates: unescaped `identity.groups.*.name/metadata` → signed claim injection | **Medium** |
| 3 | SSH `allowed_users_template` comma split → unauthorized principals | **Medium** |

No validated medium+ command injection, physical-backend SQL injection, file-backend path traversal, unsafe deserialization, or low-priv plugin sandbox escape was established under this review’s bar.
