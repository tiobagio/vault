# AppSec hunt — secrets engines / plugins / SSRF / injection / path / deser / cubby (2026-12-30)

**Tree:** `/agent/repos/vault` @ `50490199f989b8749d6f49d14483b7870cbe20dc` (Vault **1.18.0-beta1** lineage)  
**Thoroughness:** very thorough  
**Bar:** NEW medium+ with concrete E2E path, **not** already under `security-findings/*.md`, and **not** on the skip list.

**Skip list honored (not rehashed):** ACME SSRF, raft join SSRF, Postgres schema SQLi, HANA/MSSQL username SQLi, OpenLDAP DisplayName LDIF, ES `path.Join`, KVv2 `../` encryptPath, plugin catalog jail, audit RCE, cert CRL SSRF, SSH principals / `allowed_users` comma, database template issues already documented, Identity ROOT, MFA/TOTP whitespace / pending TTL, Azure auth `bound_locations`, JWT Azure `_claim_sources`, form RLQ, Radius case escalation, generate-root DoS, ACME sign-verbatim SAN, templated ACL slash.

**Attacker model applied:** authenticated low-priv Vault client; principal who can configure a role they may use; unauthenticated where applicable. IdP-influenced `DisplayName` / identity metadata counted when a prior finding of the same class was accepted (OpenLDAP / ES).

---

## Verdict: NONE

No new defendable medium-or-higher vulnerability with a concrete low-privilege E2E path was validated in this pass beyond existing `security-findings/*.md` entries and the skip list.

---

## Surface covered

### 1. User-controlled / role-influenced outbound URLs (SSRF)

| Engine / module | Result |
| --- | --- |
| AWS secrets (`sts_endpoint` / `iam_endpoint` / AssumeRole) | Admin `config/root` only; creds-time `role_arn` exact `StrListContains` against role allow-list |
| Azure secrets (`v0.19.0`) | Graph/ARM endpoints from admin `environment` / cloud config; no creds-time URL |
| GCP secrets (`v0.19.0`) | IAM/CRM calls against admin credentials + role-admin bindings; resource parser uses GCP resource names, not arbitrary http(s) fetches from callers |
| Terraform Cloud (`v0.8.0`) | `address` is mount `config/` only; org/team/user IDs from role storage |
| Consul / Nomad / RabbitMQ | Connection address/token are config-ACL; no low-priv URL |
| Kubernetes secrets (`v0.8.0`) | `kubernetes_host` is config; namespace selection gated by `allowed_kubernetes_namespaces` / label selector |
| AD / OpenLDAP secrets | LDAP URL from config (admin); OpenLDAP LDIF DisplayName **skipped** (already documented today) |
| MongoDB Atlas / AliCloud / GCP KMS | Admin API clients; no attacker URL at creds time |
| Redis ElastiCache (`v0.4.0`) | AWS API + admin endpoint; static-user rotate only |
| PKI non-ACME | AIA/OCSP/cluster URLs admin; ACME challenge SSRF skipped |
| In-tree `http.Get` in credential backends | Cert CRL / GitHub `base_url` / Okta org — admin or skipped CRL SSRF |

### 2. SQL / LDAP / command injection via templates / usernames

| Sink | Result |
| --- | --- |
| HANA / MSSQL / Redshift username string SQL | Skip / prior near-miss bar failure |
| Postgres schema revoke | Skip (known High) |
| OpenLDAP LDIF via DisplayName | Skip (documented 2026-12-30) |
| Elasticsearch `path.Join` username | Skip (documented) |
| Snowflake `ALTER USER … PASSWORD = '{{password}}'` / username | Plain `ctx` (no `WithMultiStatement`) → multi-statement fails closed; default template truncates DisplayName |
| Cassandra / Influx `QueryHelper` defaults | Quoted literals; default templates truncate/lowercase; no clean SUPERUSER / multi-statement E2E under default templates |
| Redis `ACL SETUSER` | RESP argv-separated; `credsutil.GenerateUsername` sanitizes DisplayName length |
| Couchbase | Production path uses gocb structured user API; `httputils` URL concat is **test-only** |
| AD secrets LDAP filter `userPrincipalName=%s` **unescaped** | Real sink shape, but value is role/`service_account_name` (privileged writers). Role writers can already target any UPN directly → no escalation past role-write ACL |
| Azure secrets OData `displayName eq '%s'` / `roleName eq '%s'` | Role-write time only; writers can already supply `object_id` / `role_id` → injection does not expand capability |
| AliCloud username / STS session name from DisplayName | Structured RAM/STS API; special chars fail API validation rather than inject policy |
| RabbitMQ default `{{.DisplayName}}-(uuid)` | rabbit-hole **PathEscapes** username/vhost; tags/vhosts from role writers |

### 3. Path traversal in storage keys (beyond KVv2)

| Area | Result |
| --- | --- |
| `StorageView.SanityCheck` | Rejects `..` for all mount-relative keys |
| Role/OTP/cert serial keys | `GenericNameRegex` / serial normalization; no `../` ACL bypass |
| AD/OpenLDAP checkout `password/`+serviceAccountName | Same SanityCheck; `/` creates nested keys under mount prefix only |
| Lease list/revoke-prefix `../` | Does not cross lease ID trees (reconfirmed) |
| Well-known `Destination` `../` | Latent; no in-tree `RequestWellKnownRedirect` registrant |

### 4. Shell / exec / unsafe deserialization

| Area | Result |
| --- | --- |
| `os/exec` | Plugin runner / CLI SSH / agent exec — host-config or catalog jail (skipped) |
| `gob` | No production decode of untrusted API blobs in secrets engines |
| YAML/JSON | K8s `generated_role_rules` / namespace selectors are role-admin; transit restore/backup ACL-gated; Redis creation statements JSON → ACL args (admin) |

### 5. Plugin multiplex / gRPC trust

| Area | Result |
| --- | --- |
| Storage | Per-request brokered `GRPCStorageServer` bound to mount `StorageView` |
| `SystemView` | `LookupPlugin` / `NewPluginClient` denied from plugin backends |
| Multiplex ID | Metadata-scoped; no cross-mount storage confusion found |

### 6. Transit / PKI quirks

| Area | Result |
| --- | --- |
| Transit export / BYOK / plaintext backup | Gated by `Exportable` / `AllowPlaintextBackup` + ACL |
| Transit encrypt upsert | Creates non-exportable keys when mount upsert enabled; ACL on `encrypt/<name>` is control plane |
| Transit batch | Single key from path; items do not cross keys |
| PKI `sign-verbatim` | Intentional unrestricted CSR copy; ACL is the gate |
| PKI `allowed_domains_template` + `allow_glob_domains` + identity `*` | **Reconfirmed near-miss / design** (already classified in `SECRETS-OIDC-TOKEN-CUBBY-2026-12-17.md`); URI SAN templates always glob by design |
| PKI ACME unverified email/URI SAN | Skip-adjacent (already validated CVE class) |

### 7. Cubbyhole / response wrapping isolation

| Area | Result |
| --- | --- |
| Token cubbyhole | Salt / `CubbyholeID` scopes keys; wrapping token uses `response-wrapping` policy |
| Unwrap | First-/third-party paths bind cubbyhole `ClientToken` to wrapping token ID; JWT wraps need ECDSA + `type=wrapping` |
| `path_suffix` | Rejects `..` |
| Cross-token read | Not demonstrated |

### 8. Kubernetes secrets request-time toggles

| Control | Result |
| --- | --- |
| `cluster_role_binding` | Caller-chosen when role `kubernetes_role_type=ClusterRole`; documented request option, default role type is `Role` (request rejected). Operator footgun if ClusterRole used for namespace-only intent — **not** counted as authz bypass of a role flag that never existed |
| `audiences` | Overrides `token_default_audiences` (defaults, not an allow-list) — by design |

---

## Near-misses (not counted as medium+)

1. **AD LDAP filter unsanitized `service_account_name`** — `toString` builds `(userPrincipalName=%s)` without `EscapeLDAPValue`. Weaponization requires role/set write, which already selects the target account.
2. **Azure OData quote breakout in group/role name lookup** — role-write only; ObjectID/RoleID paths already unrestricted for that ACL.
3. **PKI templated domain/URI → glob `*`** — requires operators to enable templates (and for DNS, `allow_glob_domains`) pointing at attacker-writable identity fields; prior reviews treat as design trust boundary (distinct from SSH delimiter injection).
4. **K8s `cluster_role_binding=true` on ClusterRole roles** — elevates RoleBinding→ClusterRoleBinding by request; documented capability, default `Role` type blocks it.
5. **Influx/Cassandra DisplayName quote characters under default templates** — theoretical single-statement confusion; no reliable privilege-escalation E2E under truncation + driver one-shot query behavior.
6. **Well-known redirect `../` rewrite** — mechanics real; no builtin registrant in this CE tree.
7. **Couchbase `httputils` username-in-URL** — not on the production create/rotate path.

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Modules additionally traced this pass | Azure/GCP/Terraform/AD/Kubernetes/AliCloud/MongoDB Atlas secrets; Couchbase/Snowflake/Redis/ElastiCache DB plugins; in-tree AWS/Consul/Nomad/RabbitMQ/Transit/PKI/SSH/TOTP; plugin gRPC SystemView/storage; cubbyhole/wrapping |
| Recommendation | Keep treating AD filter escaping and Azure OData quoting as hardening debt; do not file without a cleaner low-priv E2E than role-write equivalence. |
