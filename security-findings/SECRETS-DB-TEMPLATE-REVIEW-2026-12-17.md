# AppSec review — secrets engines / DB plugins / template / exec (2026-12-17)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage (`main`)  
**Thoroughness:** very thorough  
**Focus:** secrets engines, database plugins, shell/exec, SQL construction, path traversal, deserialization, template injection in `builtin/logical` and `plugins/`  
**Bar:** NEW medium+ with concrete E2E path; not on the skip list; not already in `security-findings/*.md`

**Skip list honored:** Identity ROOT, MFA TOTP whitespace, Azure bound_locations, ACL case/LIST/mount/LDAP/templated ACL, form-urlencoded RLQ, OIDC JSON group injection, cert CN/SKID/AKID, AppRole CIDR, userpass/LDAP lockout/username_as_alias/bcrypt, AWS auth cache, plugin catalog jail, audit→plugin RCE / audit prefix injection, ACME SSRF/sign-verbatim, raft join SSRF/bootstrap DoS, KVv2 `../`, DB static-role/Postgres schema/HANA-MSSQL username SQLi, SSH principals/comma, generate-root/rekey DoS, MFA pending TTL, cert CRL SSRF.

---

## ACL `denied_parameters` type confusion — already documented

**Yes.** Documented as High in:

`security-findings/ACL-DENIED-PARAMS-TYPE-CONFUSION-2026-12-17.md`

(`valueInSlice` / JSON array vs denied string; independent test `TestIndependent_ACL_DeniedParameters_JSONArrayTypeBypass`). Not re-filed here.

---

## Verdict: no new medium+ findings

No new defendable medium-or-higher vulnerability with a concrete low-privilege E2E path was validated in this pass under the focus areas and skip list.

---

## Scope reviewed

### Database plugins (`plugins/database/*`)

| Area | Result |
| --- | --- |
| PostgreSQL `defaultDeleteUser` unquoted schema | Skip list (already validated High elsewhere) |
| MSSQL `dropUserSQL` `N'%s'` / `[%s]` username | Skip / prior near-miss (IdP DisplayName) |
| MSSQL `USE [%s]` **database name** from `sp_msloginmappings` | Real sink; see near-miss #1 |
| HANA unquoted `ALTER`/`DROP USER` | Skip / prior near-miss |
| Redshift `terminateloop('%s')` | Skip / prior near-miss; schemas quoted |
| MySQL default revoke/rotate | Quoted string literals; default password charset lacks `'`; `multiStatements` off by default |
| Cassandra / Influx `QueryHelper` | Admin statements + default username templates; no catalog-metadata injection like Postgres schema |
| MongoDB | Structured `createUser`/`dropUser` commands (not string-concat SQL) |
| Connection URL / `disable_escaping` | Admin config; default passwords are alnum+`-` only |
| `dbtxn` / `QueryHelper` | Raw `{{name}}`/`{{password}}` replace by design for role writers |

### Secrets engines (`builtin/logical/*`)

| Engine | Result |
| --- | --- |
| AWS | Role-admin policy/ARN fields; `normalizeDisplayName` strips SQL/shell metacharacters from DisplayName for IAM names; STS session policy is restrictive |
| Consul / Nomad | Policies/roles/identities from role config (privileged writers); DisplayName only in token name metadata |
| RabbitMQ | Vhost keys / tags from role writers; rabbit-hole path-escapes usernames/vhosts |
| SSH (beyond skipped principals/comma) | OTP verify returns stored username/IP (by design); `key_id` `substQuery` nested expand is metadata-only |
| Transit | Import/restore/BYOK/export gated by ACL + `Exportable`; batch items do not cross keys; no untrusted gob |
| PKI (non-ACME / non–sign-verbatim SAN) | Serial storage normalized to hex/`-`; fetch path regex blocks `../`; domain/URI templates are operator trust when pointing at identity fields |
| TOTP secrets | Key names `GenericNameWithAtRegex`; URL parse is local otpauth parsing only (no outbound fetch) |
| Database backend | WAL root-rotate rollback uses stored passwords; no low-priv injection into rotate SQL |

### Shell / exec / deserialization / path traversal

| Area | Result |
| --- | --- |
| `os/exec` in product paths | Plugin runner argv form; catalog jail on `Set` (Get jail skip = prior High / skip-adjacent); Agent exec from host config |
| `gob` / unsafe decode of attacker blobs | No production gob decode of untrusted API input in these engines |
| File / storage path traversal in engines | No `os.Open` of attacker paths in `builtin/logical` / DB plugins; PKI serial regex constrains fetch keys |
| Well-known redirect `ResolveReference` `../` | See near-miss #2 |
| Username / identity `text/template` | Template source is admin (`username_template`); DisplayName is data, not re-parsed as template |

---

## Near-misses (not counted as medium+)

### 1. MSSQL default revoke: unquoted `dbName` in `USE [%s]` (catalog metadata)

```412:420:plugins/database/mssql/mssql.go
const dropUserSQL = `
USE [%s]
IF EXISTS
  (SELECT name
   FROM sys.database_principals
   WHERE name = N'%s')
BEGIN
  DROP USER [%s]
END
`
```

`dbName` comes from `sp_msloginmappings` (same shape as Postgres schema-from-catalog). Bracket breakout (`]`) + `go-mssqldb` multi-statement `ExecContext` is real.

**Why it fails the bar:** In-tree / common creation SQL only grants table DML (`GRANT SELECT, INSERT, … ON SCHEMA::dbo`), not `db_owner` / `CREATE DATABASE`. Renaming or creating a hostile database name therefore needs elevated creation statements uncommon vs the Postgres `CREATE SCHEMA … AUTHORIZATION` pattern. Username interpolation in the same template remains the skipped HANA-MSSQL username class.

### 2. Well-known redirect destination `../` join

`vault/well_known_redirect.go` `Destination` uses `url.ResolveReference` on attacker-controlled remaining path segments under `/.well-known/…`. Rewritten request still hits normal mux/ACL. **No in-tree builtin calls `RequestWellKnownRedirect`**, so no default unauthenticated entry without an external plugin that registers a redirect.

### 3. Other hardening debt (already classified)

| Item | Why not medium+ here |
| --- | --- |
| HANA / MSSQL / Redshift username string sinks | Skip list / prior E2E bar failure (IdP DisplayName) |
| Custom `password_policy` emitting `'`/`@` into SQL/DSN templates | Operator-configured charset footgun |
| SSH `key_id` / MFA `formatUsername` nested `{{…}}` expansion via DisplayName/alias | Informational or MFA-lookup confusion; no Vault ACL escalation shown |
| Physical MySQL/Postgres table/DB name concat at process start | Operator storage config, not Vault API attacker input |

---

## Summary

| Outcome | Detail |
| --- | --- |
| ACL `denied_parameters` JSON-array type confusion | **Already documented** (`ACL-DENIED-PARAMS-TYPE-CONFUSION-2026-12-17.md`) |
| New validated medium+ in focus areas | **None** |
