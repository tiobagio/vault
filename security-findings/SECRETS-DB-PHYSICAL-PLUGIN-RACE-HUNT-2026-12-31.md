# AppSec hunt — secrets engines / DB plugins / physical / plugin catalog / races (2026-12-31)

**Tree:** `/agent/repos/vault` @ `4fc5119f0` (Vault **1.18.0-beta1** lineage)  
**Thoroughness:** very thorough  
**Bar:** NEW medium+ with concrete low-privilege E2E path, **not** already under `security-findings/*.md`, and **not** on the skip list.

**Skip list honored (not rehashed):** Postgres `defaultDeleteUser` unquoted schema SQLi; HANA/MSSQL username SQLi; OpenLDAP DisplayName LDIF; Elasticsearch `path.Join` username traversal; SSH empty `ValidPrincipals` / `allowed_users` comma / OTP verify race; ACME SSRF / unverified SANs; KVv2 `../` ACL; plugin catalog `Get` directory jail (CVE-2026-105816); audit file → `plugin_directory` RCE; Transit restore near-misses in `SSH-OTP-VERIFY-RACE-TRANSIT-RESTORE-2026-12-31.md`.

**Attacker model:** authenticated low-priv Vault client (creds-read / engine-use ACLs); IdP-influenced `DisplayName` where that class was previously accepted; unauthenticated only where the endpoint is unauthenticated. Role-/config-write equivalence is **not** counted as escalation.

---

## Verdict: NONE

No new defendable medium-or-higher vulnerability with a concrete low-privilege E2E attack path was validated in this pass beyond existing `security-findings/*.md` entries and the skip list.

---

## Surface covered

### 1. `plugins/database/*` (Cassandra, Influx, MySQL, Mongo, Redshift) + external Redis / Snowflake / Couchbase / ElastiCache / ES

| Sink | Result |
| --- | --- |
| Cassandra `QueryHelper` defaults `CREATE/DROP/ALTER USER '{{username}}'` | `;` split is **pre-substitution**; default template truncates DisplayName to 15 + lowercase. Quote/`--` SUPERUSER shapes do not fit a reliable password+SUPERUSER payload in the DisplayName budget; RoleName is `GenericNameRegex` (no quotes/spaces). Role writers can already set `SUPERUSER` in creation SQL → no escalation past role-write. |
| Influx `CREATE USER "{{username}}" WITH PASSWORD '{{password}}'` | Same truncation budget; `WITH ALL PRIVILEGES` injection does not fit cleanly under defaults; password charset is alnum+`-` (no `'`). |
| MySQL default revoke string-replace of `{{name}}` | Quoted literals; `multiStatements` off by default; stacked breakout fails closed. Own-user revoke integrity only. |
| MongoDB `createUser` / `dropUser` | Structured driver commands; roles from admin JSON creation statements. |
| Redshift `terminateloop('%s')` | Apostrophe breakout real; default DisplayName truncate **8** leaves no room for weaponized SQL; schemas correctly `QuoteIdentifier`’d (unlike Postgres). |
| Redis `ACL SETUSER` | RESP argv-separated; `credsutil.GenerateUsername` sanitizes; creation JSON → ACL args is role-admin. |
| Redis ElastiCache | AWS SDK `ModifyUser` on static usernames; endpoint/creds are config. |
| Snowflake `dbtxn` templates | No `WithMultiStatement` on the production path; default template truncates DisplayName; password charset lacks `'`. |
| Couchbase | Production path uses gocb `Users().UpsertUser` structured API; `DisplayName` is a typed field, not URL/SQL concat. |
| Elasticsearch `path.Join(.../user/, name)` | Skip (already documented). |

### 2. Secrets engines — rabbitmq / consul / nomad / aws / azure / gcp / terraform / openstack

| Engine | Result |
| --- | --- |
| RabbitMQ | Default username template embeds full `DisplayName` (no truncate), but rabbit-hole **PathEscapes** username/vhost in API paths; tags/vhosts/permissions come from role writers. |
| Consul / Nomad | `DisplayName` only in token **name/description**; policies/roles/identities from role storage (privileged writers). Connection address is config ACL. |
| AWS secrets | `sts_endpoint` / `iam_endpoint` are `config/root` only; creds-time `role_arn` exact allow-list match; caller `role_session_name` is normalized (`[^a-zA-Z0-9+=,.@_-]` → `_`) — by design for CloudTrail, not SSRF/injection. |
| Azure secrets (`v0.19.0`) | Graph/ARM hosts from cloud/environment config; OData `eq '%s'` at **role-write** time only (object/role ID paths already unrestricted for that ACL). |
| GCP secrets (`v0.19.0`) | IAM/CRM against admin credentials; impersonated-account scopes stored at account write; resource parser uses GCP resource names, not arbitrary caller URLs. |
| Terraform Cloud (`v0.8.0`) | `address` / `base_path` are mount `config/` only; org/team/user IDs from role storage. |
| OpenStack secrets | **Not present** in this CE tree (only go-discover OpenStack knobs on raft auto-join — already covered under raft join SSRF class). |

### 3. One-time credential races (beyond SSH OTP verify)

| Candidate | Result |
| --- | --- |
| TOTP secrets engine `usedCodes.Get` → `ValidateCustom` → `Add` | Real TOCTOU shape, but `cache.Add` is mutex-atomic and **fails if the key exists**. Concurrent second validate returns an error, not `valid=true`. Not double-accept. |
| Login MFA TOTP (`vault/login_mfa.go` `validateTOTP`) | Same Get→validate→`Add` pattern; second `Add` fails closed. Whitespace reuse already skipped (CVE-2025-6015). |
| OpenLDAP / AD library checkout | `CheckOut` is Get-then-Put, but HTTP handlers take `checkOutLocks` / `LockForKey` around the critical section (verified in both plugins). |
| AppRole `secret_id` num_uses | Uses `secretIDLock` with lock upgrade before delete/decrement. |
| Wrapping / token `NumUses` | `UseToken` takes per-token lock, re-looks up, then stores. |
| OIDC auth-code Get-then-Delete | Prior near-miss (PKCE/client-secret bound); not re-filed. |

### 4. `physical/*` backends

| Area | Result |
| --- | --- |
| File backend | `validatePath` rejects `..`; `expandPath` stays under data dir. |
| S3 / etcd / manta `path.Join(prefix, key)` | `path.Join` cleans `..`, but logical `StorageView.SanityCheck` already rejects `..` before keys reach physical; low-priv cannot choose raw physical keys (sys/raw is root). |
| MySQL physical | Prepared statements for keys; DB/table names validated at config time. |
| Cloud endpoints (Consul/etcd/S3/GCS/Azure/Swift) | Admin storage config only — not attacker-reachable after boot without host/config compromise. |
| Raft join / auto-join SSRF | Skip / already documented. |

### 5. `sdk/helper/keysutil`, `pluginutil`, plugin catalog

| Area | Result |
| --- | --- |
| keysutil `encryptPath` / `paths.Clean` | KVv2 `../` ACL class — skipped. |
| Transit restore blob `name` / `storage_prefix` | Privileged restore ACL; already marked near-miss. |
| `pluginutil` `exec.Command(command, args...)` | No shell; Env/Args from catalog registration (privileged). |
| Plugin catalog `Get` skips `EvalSymlinks` jail that `Set` enforces | Skip (CVE-2026-105816 / documented High). `Set` still stores **relative** `plugin.Command`; `Get` re-`Join`s without re-jailing — known. |
| gRPC `SystemView` | `LookupPlugin` / `NewPluginClient` denied from plugins (reconfirmed by prior passes). |

### 6. Command / agent network surfaces

| Area | Result |
| --- | --- |
| Agent/proxy static-secret cache | Served only if requesting token is in `index.Tokens`; capability refresh optimistic/pessimistic is operator config (default optimistic fails open only when Vault is unreachable) — prior near-miss / design. |
| Dynamic lease cache index | Includes Vault token in ID. |
| Listener / quit / metrics | Gated by listener role; local host-config trust. |
| Template/exec | Intended admin host feature; not an authz bypass of Vault ACLs. |

---

## Near-misses (not counted as medium+)

1. **Cassandra/Influx DisplayName quote / `--` comment shapes under default templates** — real string interpolation; DisplayName truncation + pre-substitution `;` split + missing password clause / invalid grammar prevent a clean SUPERUSER / `WITH ALL PRIVILEGES` E2E. Role writers can already grant those privileges in creation SQL.
2. **Redshift `terminateloop('%s')` apostrophe** — sink is real; 8-char DisplayName budget under the default template cannot carry a useful stacked payload. Custom `username_template` / static-role usernames are config/role-write privilege.
3. **MSSQL `USE [%s]` dbName from `sp_msloginmappings`** — bracket breakout is real if a mapped database name contains `]`; weaponization needs `CREATE DATABASE` / rename rights uncommon in default creation SQL (contrast Postgres owned-schema pattern).
4. **TOTP / login-MFA `usedCodes` Get-then-Add TOCTOU** — concurrent second attempt errors on `Add`, does not return a second successful validation (unlike SSH OTP Get-then-Delete, which returns success twice).
5. **RabbitMQ unsanitized DisplayName in default username template** — mitigated by PathEscape on API paths; no demonstrated tag/vhost/permission injection from DisplayName alone.
6. **AD/OpenLDAP unescaped search filters / Azure OData quote breakout** — privileged role/set writers already choose target accounts / object IDs (role-write equivalence).
7. **Agent static-cache optimistic capability refresh** — operator-selected; fails open only when Vault is unreachable.
8. **`dbtxn.parseQuery` nested `{{…}}` if DisplayName embeds `{{password}}`** — can leak the password into a username identifier depending on map iteration order; does not yield stacked SQL under default password charset (alnum+`-`).

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Modules traced this pass | In-tree Cassandra/Influx/MySQL/Mongo/Redshift/HANA/MSSQL/Postgres (confirm only); external Redis/ElastiCache/Snowflake/Couchbase/ES; RabbitMQ/Consul/Nomad/AWS/Azure/GCP/Terraform/AliCloud/MongoDB Atlas secrets; AD/OpenLDAP checkout locking; TOTP + login MFA usedCodes; AppRole/wrapping token locks; physical file/S3/etcd/manta/mysql; plugin catalog Get/Set + pluginutil runner; agent static/dynamic cache |
| Recommendation | Prefer defense-in-depth quoting on Redshift `terminateloop` and MSSQL `dbName`; keep treating Cassandra/Influx default-template metacharacters as hardening debt unless truncation is removed. Do not file without a cleaner low-priv E2E than role-write / IdP-admin equivalence already rejected for HANA/MSSQL. |
