# AppSec review — secrets engines / DB plugins (less-covered focus)

**Tree:** `/agent/repos/vault` @ `1.18.0-beta1` lineage (`main`)  
**Bar:** New validated medium+ with concrete end-to-end attack paths. Prefer false negatives over speculation.  
**Skip list applied:** ACME SSRF, raft join SSRF, PostgreSQL schema SQLi in `defaultDeleteUser`, DB static-role SQLi, SSH empty principals, SSH comma injection in `allowed_users_template`, TOTP whitespace, KVv2 `../` ACL, audit→plugin RCE.

**Hunt surface:** AWS / Consul / RabbitMQ / Nomad / Transit / PKI (non-ACME) / MySQL / MSSQL / HANA / MongoDB / Cassandra / unsafe deserialization.

---

## Verdict: (B) no new medium+ findings

No new medium-or-higher vulnerability with a concrete low-privilege E2E path was validated in this pass.

---

## Scope reviewed

### 1. `builtin/logical/aws`

| Area | Result |
| --- | --- |
| IAM `policy_document` / `policy_arns` / `iam_groups` | Role-admin authored. Session/`AssumeRole` Policy is a **restrictive** filter; combining group policies into the session document cannot expand beyond the Vault IAM principal’s own rights for federation, and is intentional for role writers. |
| `role_arn` selection at creds time | Exact `StrListContains` against role allow-list; no ARN-confusion bypass found. |
| `role_session_name` / `DisplayName` | `normalizeDisplayName` strips to `[a-zA-Z0-9+=,.@_-]`; username template uses data fields (not re-parsed as template). |
| STS/IAM custom endpoints | `config/root` only (privileged). |
| Static roles / rotate | Privileged role writers; GetUser ID/name checks present. |
| `session_token` credential type | By design returns STS session of configured root IAM user to anyone who can read that role — operator trust, not authz bypass. |

### 2. `builtin/logical/consul`

| Area | Result |
| --- | --- |
| ACL token create | Policies / roles / service & node identities / namespace / partition come from stored role config (privileged writers). |
| Legacy `token_type=management` | Explicit role field; same privilege boundary. |
| Token name | `DisplayName` only in description/name metadata; not a policy/URL/SQL sink. |
| `parseServiceIdentities` / `parseNodeIdentities` | Colon/comma split into API structs; no injection into Consul HTTP path from creds readers. |

### 3. `builtin/logical/rabbitmq`

| Area | Result |
| --- | --- |
| `vhosts` / `vhost_topics` / `tags` | JSON maps and tag string stored by role writers; applied at creds time. |
| Management API paths | `rabbit-hole` uses `url.PathEscape` for vhost and username on permissions endpoints — no path injection from role vhost keys for a creds reader. |
| Username template | Admin `config/connection`; DisplayName is template data, not template source. |
| Connection URI | Config-ACL only. |

### 4. `builtin/logical/nomad`

| Area | Result |
| --- | --- |
| Token `policies` / `type` / `global` | Role-admin fields passed through to Nomad `ACLTokens().Create`. |
| Token name truncation | Weakens uniqueness under short `max_token_name_length`; not medium+ authz impact. |
| Access address/token | Config-ACL only. |

### 5. `builtin/logical/transit`

| Area | Result |
| --- | --- |
| Export / BYOK | Private material gated on `Exportable`; public-key / cert-chain export intentionally allowed without that flag. |
| Encrypt upsert | Creates non-exportable keys when upsert enabled; ACL on `encrypt/<name>` is the control plane. |
| Batch encrypt/decrypt/rewrap | Single key name from path; batch items do not cross keys. Nonce gates via `nonceAllowed` (convergent v1 only). |
| Restore | Deserializes backup JSON into `KeyData`/`Policy`; requires restore ACL. Force overwrite is intentional. |
| `partial_failure_response_code` | Caller-chosen HTTP status for partial batch failure — not an authz bypass. |

### 6. `builtin/logical/pki` (non-ACME)

| Area | Result |
| --- | --- |
| `sign-verbatim` | Intentionally unrestricted (`SignVerbatimRole`: `AllowAnyName`, `AllowIPSANs`, `AllowedURISANs=*`, CSR SANs/CN). Access is ACL on that path — not a bypass of a tighter role. |
| `sign-verbatim/:role` | Still builds a sign-verbatim role; only TTL/NoStore/Issuer (etc.) come from the named role. Same trust model. |
| `sign/:role` / `issue/:role` | `useCSRValues=false`; CSR SANs validated via `ValidateNames` / `ValidateURISAN` / `ValidateOtherSANs` / `AllowIPSANs`. |
| `root/sign-intermediate` + `use_csr_values` | Privileged path; BasicConstraints stripped from CSR extras and set from params. |
| Cert storage | Serials normalized to hex/`-` via `NormalizeSerialForStorageFromBigInt` — no `../` storage key from issuance. |
| Identity templates on `allowed_domains` / URI SANs | Entity/alias metadata expansion is by-design when templates are enabled; writing that metadata is a separate identity ACL. |

*(ACME default `sign-verbatim` unverified email/URI SAN issue is already documented elsewhere as CVE-2026-105818 — out of this non-ACME hunt / skip-adjacent.)*

### 7. DB plugins — MySQL / MSSQL / HANA / MongoDB / Cassandra

| Area | Result |
| --- | --- |
| Statement `{{name}}`/`{{password}}` | Admin-authored; `dbtxn` / `QueryHelper` raw replace by design. |
| MySQL default revoke/rotate | Quotes username in string literals; default passwords are alphanumeric/`base62` (no `'`). `multiStatements` not enabled by default. |
| MySQL password in DSN (unescaped) | Confirmed `go-sql-driver/mysql` `ParseDSN` binds address after the **last** `@`; password containing `@tcp(evil…)` does **not** redirect the host. |
| MSSQL `dropUserSQL` (`N'%s'`) | Unquoted string interpolation of username — DisplayName/`'` breakout remains a **near-miss** (needs attacker-chosen auth username / IdP control or static-role username). Prior reviews correctly did not elevate this without a clean low-priv E2E. Contained-DB path uses `QuoteName`. |
| MSSQL `alterLoginSQL` | `PASSWORD = '{{password}}'` — injectable if a custom password policy emits `'`; default generator does not. Admin/policy trust. |
| HANA default revoke | Unquoted identifier in `PrepareContext`; dynamic template uppercases/`_`-sanitizes hyphens; multi-statement via prepare not shown as clean E2E. Static-role / custom-template username still admin boundary. |
| HANA default password update | `PASSWORD "{{password}}"` — same custom-policy quote footgun. |
| Cassandra CQL | `QueryHelper` into `session.Query(...).Exec()`; default username template lowercases and replaces `-`; password from Vault generator. |
| MongoDB | Creation/revocation are structured commands (`createUser`/`dropUser`), not string-concatenated JS; roles from admin JSON statements. |

### 8. Unsafe deserialization

| Area | Result |
| --- | --- |
| `encoding/gob` | No production `gob.NewDecoder` / `gob.Decode` / `gob.Register` usage found under this tree for these engines. |
| JSON into privileged types | Transit restore / role storage / WAL `mapstructure` decode trusted storage or backup blobs under privileged ACLs. AWS `StatementEntries` flexible JSON is for IAM policy merge only. |

---

## Near-miss notes (not counted as medium+)

1. **MSSQL / HANA / Redshift DisplayName or static-role username → string-built SQL** — real sink shape (`N'%s'`, unquoted identifiers, `terminateloop('%s')`), but weaponization needs attacker-controlled identity string (IdP username / static-role admin) and often multi-statement driver behavior; already flagged in prior DB reviews.
2. **Custom `password_policy` with quotes** → MySQL/MSSQL/HANA rotate templates that embed passwords in SQL string literals — operator-configured charset footgun, not a default-path vuln.
3. **Consul/Nomad/RabbitMQ/AWS role writers minting broad tokens** — capability of the role-write ACL, not an escalation past it.
4. **Transit upsert / restore / exportable flags** — powerful but ACL-gated; no cross-key batch decrypt or export-without-flag for private material.
5. **PKI `sign-verbatim` ExtraExtensions from CSR** (non-BasicConstraints) — only reachable with sign-verbatim (or intermediate `use_csr_values`) privilege, which already implies broad issuance trust.

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Recommendation | Treat MSSQL `dropUserSQL` quoting as hardening debt if not already tracked with the known static-role / DisplayName class; do not file as standalone medium+ without a cleaner E2E than prior reviews required. |
