# AppSec review — authz bypass / injection (validated)

**Tree:** `/agent/repos/vault` @ `main`  
**Bar:** Medium+ auth/authorization bypass or SQL/LDAP/command/path-traversal injection with concrete E2E path.  
**Skipped (as requested):** KVv2 `../` ACL, DB static-role SQLi, identity ROOT, MFA/TOTP whitespace, SSH empty principals, userpass/LDAP lockout case, username_as_alias MFA, userpass bcrypt timing, AWS auth cache, audit→plugin RCE, cert CN/renew AND, raft bootstrap DoS.

Independent tests added/run:
- `vault/acl_template_slash_independent_test.go`
- `builtin/logical/ssh/allowed_users_comma_injection_independent_test.go`
- `plugins/database/postgresql/schema_sqli_independent_test.go`
- `vault/mfa_pending_ttl_independent_test.go` (near-miss / lifetime, not second-factor bypass)

---

## Validated findings

### 1. PostgreSQL default revoke unquoted schema → SQL injection — High

| Field | Value |
| --- | --- |
| **Title** | Dynamic Postgres revoke interpolates attacker-influenced schema names without quoting |
| **Severity** | **High** |
| **Attacker** | Client with `read` on `database/creds/<role>` for a Postgres role using **default** revocation |
| **Input** | Schema name via `ALTER SCHEMA … RENAME TO` / `CREATE SCHEMA` when creation grants allow an owned schema |
| **Reach** | `GET …/database/creds/<role>` → hostile schema in `role_column_grants` → lease revoke/expiry → `defaultDeleteUser` |
| **Impact** | Arbitrary SQL as Vault DB connection user (often elevated) via multi-statement simple protocol |
| **Location** | `plugins/database/postgresql/postgresql.go` |

Evidence: first `REVOKE … ON ALL TABLES IN SCHEMA %s` uses raw `(schema)`; sibling `REVOKE USAGE` uses `QuoteIdentifier(schema)`. Sink is `dbtxn.ExecuteDBQueryDirect` → `ExecContext` with zero args.

---

### 2. Templated ACL path slash injection — Medium

| Field | Value |
| --- | --- |
| **Title** | `/` in identity values widens templated ACL paths |
| **Severity** | **Medium** |
| **Attacker** | Authenticated principal who can set an identity field referenced by a templated policy |
| **Input** | Entity/alias/group metadata or name containing `/` |
| **Reach** | Policy `path "kv/data/{{identity.entity.metadata.department}}"` → metadata `admin/super-secret` → ACL allows `kv/data/admin/super-secret` |
| **Impact** | Authorization bypass / privilege escalation within templated path scope |
| **Location** | `sdk/helper/identitytpl/templating.go` (`aclTemplateHandler` returns strings verbatim; no slash deny) |

Validated by `TestIndependent_TemplatedACL_SlashWidensPath`.

---

### 3. SSH `allowed_users_template` comma injection — Medium

| Field | Value |
| --- | --- |
| **Title** | Commas in templated identity values expand SSH allowed principals |
| **Severity** | **Medium** |
| **Attacker** | Client with `ssh/sign|issue/<role>` where `allowed_users_template=true` references attacker-influenced identity data |
| **Input** | Alias name / metadata containing `,` (e.g. `alice,root`) |
| **Reach** | Render template → `ParseStringSlice(..., ",")` → request `valid_principals=root` → signed user cert |
| **Impact** | SSH cert valid for unintended principals (e.g. `root`) on hosts trusting the Vault SSH CA |
| **Location** | `builtin/logical/ssh/path_issue_sign.go` |

Distinct from skipped empty-principals issue. Validated by `TestIndependent_AllowedUsersTemplate_CommaInjection`.

---

## Near-misses ruled out / not counted as bypass

| Item | Why not reported as medium+ bypass/injection here |
| --- | --- |
| Login MFA pending TTL not checked on redeem | Still requires second factor; extends window only (`PopByKey` ignores TTL). Lifetime issue, not MFA bypass. |
| AppRole CIDR reject burns `secret_id_num_uses` | Availability/DoS against secret IDs, not authz bypass. |
| LDAP filter construction | Usernames escaped with `ldap.EscapeFilter` before templates. |
| DB static-role username SQLi | Explicitly skipped. |
| KVv2 `../` ACL vs `path.Clean` | Explicitly skipped. |
| X-Forwarded client cert import | Requires listener authorized-addrs config (admin trust). |
| Plugin `exec.Command` | Catalog write + sha256; `..` rejected; no shell. |
| HANA/MSSQL/Redshift DisplayName apostrophe revoke issues | No clean low-priv E2E beyond admin/static-role or IdP-controlled DisplayName boundary. |
