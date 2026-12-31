# AppSec hunt — injection / SSRF / deserialization / command / path / secrets-engine (2026-12-31)

**Tree:** `/agent/repos/vault` @ `36d6397004e6e10d7fbe182ae74da9a73bb6ad37`  
**Thoroughness:** very thorough  
**Bar:** NEW medium+ with concrete low-privilege E2E path, **not** already under `security-findings/*.md`, and **not** on the skip list.

**Skip list honored (not rehashed):** ACME SSRF CVE-2026-5052, raft join SSRF, KVv2 `../`, DB static-role SQLi, Postgres schema SQLi, HANA/MSSQL username SQLi (known/near-miss class), OpenLDAP LDIF DisplayName injection, SSH empty principals / comma injection, audit device → plugin RCE, template/agent exec (intended admin features without authz bypass), secrets-engine SSRF that requires admin-configured URLs without attacker control after mount. Also treated as already documented when present under `security-findings/`: ES `path.Join` username traversal, JWT Azure `_claim_sources` fetch, OIDC JSON group claim injection, Radius case escalation.

**Attacker model:** authenticated low-priv Vault client; principal who can read `…/creds/<role>` they are allowed; IdP-influenced `DisplayName` / identity metadata where that class was previously accepted; unauthenticated only where applicable.

---

## Verdict: NONE

No new defendable medium-or-higher vulnerability with a concrete low-privilege E2E attack path was validated in this pass beyond existing `security-findings/*.md` entries and the skip list.

---

## Surface covered

### 1. SQL / CQL / Influx / Redis injection (`plugins/database/*` + external DB modules)

| Sink | Result |
| --- | --- |
| PostgreSQL `defaultDeleteUser` unquoted `schema` | Skip (known High; independent test present) |
| MSSQL `dropUserSQL` `N'%s'` / `[%s]` username | Skip (known HANA/MSSQL class) |
| MSSQL `USE [%s]` **dbName** from `sp_msloginmappings` | Real catalog-metadata sink; needs `CREATE DATABASE` / rename privileges uncommon in default creation SQL → near-miss (prior) |
| HANA unquoted `ALTER`/`DROP USER` | Skip / PrepareContext fails closed for stacked statements |
| Redshift `terminateloop('%s')` | Skip / near-miss; schemas quoted unlike Postgres |
| MySQL default revoke/rotate | Quoted literals; `multiStatements` off by default; Vault password charset lacks `'` |
| Cassandra / Influx `QueryHelper` | `;` split is on **admin statement templates before** substitution; default username templates truncate DisplayName; no clean SUPERUSER / `WITH ALL PRIVILEGES` E2E under defaults |
| MongoDB / MongoDB Atlas | Structured driver/API commands; username not string-concat SQL |
| Redis `ACL SETUSER` | RESP argv-separated; `credsutil.GenerateUsername` sanitizes |
| Redis ElastiCache | AWS SDK `ModifyUser` on static usernames only |
| Couchbase | gocb structured `Users()` API on production path |
| Snowflake | `dbtxn` string templates; no `WithMultiStatement`; default template truncates DisplayName |
| Elasticsearch `path.Join(securityPath,"user",name)` | Already documented Medium/High — not re-filed |
| `dbtxn.parseQuery` nested `{{…}}` replace | Map-order nested expand possible in theory; needs `{{` inside Vault-generated password / crafted username — no reliable escalation |

### 2. LDAP / LDIF / OData filter injection

| Sink | Result |
| --- | --- |
| OpenLDAP dynamic LDIF via DisplayName | Skip (documented 2026-12-30) |
| OpenLDAP/AD `toString` filters **unescaped** | Real sink shape; values are role/`service_account_name` / static username (privileged writers) → role-write equivalence, not low-priv escalation |
| Auth LDAP `sdk/helper/ldaputil` | Username escaped in filter construction |
| Azure secrets `displayName eq '%s'` / `roleName eq '%s'` | Role-write time only; writers can already supply object/role IDs |

### 3. SSRF — low-priv or claim-controlled fetches

| Engine / module | Result |
| --- | --- |
| AWS secrets `sts_endpoint` / `iam_endpoint` | Admin `config/root` only |
| AWS auth `iam_request_url` | Rebuilds request against admin STS endpoint; client URI is path/query only |
| Azure / GCP / Terraform Cloud / Consul / Nomad / RabbitMQ / AliCloud / MongoDB Atlas | Connection/API hosts from mount config or fixed cloud endpoints |
| Kubernetes secrets | `kubernetes_host` is config; namespace gated by allow-list / selector |
| PKI non-ACME AIA/OCSP/cluster URLs | Admin issuance metadata |
| Cert auth CRL `http.Get` | Admin-configured CDP |
| Okta / GitHub `base_url` | Admin config |
| Okta MFA poll `links.Poll.Href` | Absolute URL from Okta API (IdP compromise class) |
| JWT Azure `_claim_sources` | Already documented — skipped |
| ACME HTTP-01 / raft join | Skip list |

### 4. Path traversal (storage / API / HTTP clients)

| Area | Result |
| --- | --- |
| `StorageView.SanityCheck` | Rejects `..` substring for mount-relative keys |
| KVv2 encryptPath `../` | Skip (known) |
| Role/OTP/cert serial keys | `GenericNameRegex` / serial normalization |
| Lease revoke-prefix `../` | Does not cross lease ID trees |
| Well-known `Destination` + `../` | Latent; no in-tree `RequestWellKnownRedirect` registrant |
| Elasticsearch username `path.Join` | Already documented |
| Raft snapshot / file physical | Snapshot IDs not attacker-chosen API paths; file backend keys still under storage prefix |
| OpenLDAP role names allowing `/` | Intentional nested role paths; still under mount `StorageView` |

### 5. Unsafe template rendering / identity templates

| Area | Result |
| --- | --- |
| DB / RabbitMQ / AWS username templates | Template **source** is admin; DisplayName is data |
| SSH `substQuery` key_id / extensions templates | Metadata / operator-enabled identity templates; comma/principals skipped |
| PKI `allowed_domains_template` / URI SAN templates | Operator trust boundary when pointing at attacker-writable identity fields (prior design/near-miss) |
| OIDC JSON `identity.groups.*.name/metadata` unquoted | Already documented Medium |
| ACL templating `/` widening | Already documented / skipped |

### 6. Deserialization / YAML / gob / command execution

| Area | Result |
| --- | --- |
| `encoding/gob` | No production decode of untrusted API blobs in secrets engines |
| K8s secrets `generated_role_rules` / selectors | Role-admin YAML into typed k8s objects |
| MongoDB creation statements JSON | Role-admin |
| Transit restore/backup | ACL-gated |
| `os/exec` | Plugin runner argv form + catalog jail; agent/template exec skipped as intended admin feature |

### 7. Plugin / RPC authz boundaries

| Area | Result |
| --- | --- |
| gRPC `SystemView` | `LookupPlugin` / `NewPluginClient` denied from plugins |
| Storage | Per-request brokered view bound to mount `StorageView` |
| Plugin catalog `Get` jail skip | Already documented High class — skipped |

---

## Near-misses (not counted as medium+)

1. **MSSQL `USE [%s]` dbName** from `sp_msloginmappings` — bracket breakout is real; weaponization needs elevated DB DDL uncommon vs Postgres owned-schema pattern.
2. **Cassandra/Influx DisplayName quote characters** — `;` split is pre-substitution; single-query breakout under default truncation does not yield reliable privilege escalation.
3. **AD/OpenLDAP unescaped search filters** — privileged role/set writers already choose target accounts.
4. **Azure OData quote breakout** — role-write equivalence.
5. **Well-known redirect `../`** — mechanics real; no builtin registrant in this CE tree.
6. **SSH `substQuery` nested expansion** via DisplayName containing `{{…}}` — affects key_id metadata only.

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Modules traced this pass | In-tree DB plugins (Postgres/MSSQL/HANA/MySQL/Cassandra/Influx/Mongo/Redshift); external ES/Redis/ElastiCache/Snowflake/Couchbase/MongoDB Atlas; OpenLDAP/AD/Azure/GCP/K8s/Terraform/AliCloud/MongoDB Atlas secrets; AWS/Consul/Nomad/RabbitMQ/SSH/PKI/TOTP/Transit; auth AWS/cert/Okta/GitHub MFA poll; `sdk/logical` StorageView; plugin gRPC SystemView; identitytpl (confirm only) |
| Recommendation | Prefer hardening AD/OpenLDAP filter escaping and MSSQL `dbName` quoting as defense-in-depth; do not file without a cleaner low-priv E2E than role-write / DDL-equivalence. |
