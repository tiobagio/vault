# Vault attack-surface map (Go tree) — prioritized candidates

**Repo:** `/agent/repos/vault`  
**Method:** Pattern search + source tracing of authn/authz gates, credential methods, secrets engines, plugins, ACME/OIDC, path/ACL helpers.  
**Bar:** Concrete file paths and attacker-reachable sinks. No generic “Vault is powerful” notes.  
**Note:** Several items below are independently re-confirmed present in this tree (some already tracked as CVEs / prior `security-findings/*.md`).

---

## Prioritized candidates (1 = highest promise)

### 1. PKI ACME HTTP-01 / TLS-ALPN validation SSRF — **High priority / Medium impact**

| | |
| --- | --- |
| **Why risky** | Unauthenticated client chooses dial target; no private-IP block; redirects unrestricted by host |
| **Attacker** | Anyone who can hit ACME once enabled |
| **E2E** | `new-account` → `new-order` (IP/DNS) → `challenge/.../http-01` → Vault `http.Get` / TCP dial |
| **Impact** | Blind SSRF from Vault node (loopback/IMDS/RFC1918); dial errors can oracle reachability |

**Locations**
- `builtin/logical/pki/acme_challenges.go` — `ValidateHTTP01Challenge` (~125–170): builds `http://{domain}/.well-known/...`, `InsecureSkipVerify: true`, `CheckRedirect` only limits count/length
- `builtin/logical/pki/acme_wrappers.go` — registers unauth paths (`new-account`, `new-order`, `challenge/+/+`)
- `builtin/logical/pki/path_config_acme.go` — default `sign-verbatim`, `EabPolicyName: not-required`
- Independent PoC: `builtin/logical/pki/acme_ssrf_independent_validation_test.go`

---

### 2. Raft join `leader_api_addr` SSRF — **High priority / Medium impact**

| | |
| --- | --- |
| **Why risky** | Top-level mux route; **no token**; attacker-controlled URL becomes Vault HTTP client base |
| **Attacker** | Network client to sealed/uninitialized raft node |
| **E2E** | `POST /v1/sys/storage/raft/join` → `JoinRaftCluster` → `getRaftChallenge` → `api.Client` Write |

**Locations**
- `http/handler.go` (~200–201) — mux registers join outside `handleLogical`
- `http/sys_raft.go` (~49–89) — parses `leader_api_addr`, no ACL
- `vault/raft.go` (~923–946) — `config.Address = leaderInfo.LeaderAPIAddr`; unrestricted transport

---

### 3. PostgreSQL default revoke: unquoted schema → SQLi — **High priority / High impact**

| | |
| --- | --- |
| **Why risky** | Attacker-influenced DB schema name concatenated raw into SQL; pgx simple protocol executes multi-statements |
| **Attacker** | Creds reader for a dynamic Postgres role using **default** revocation |
| **E2E** | Lease → rename/create hostile schema → revoke → `defaultDeleteUser` |

**Locations**
- `plugins/database/postgresql/postgresql.go` (~445–453):  
  `REVOKE ... ON ALL TABLES IN SCHEMA %s` uses `(schema)` **unquoted**; sibling `REVOKE USAGE` correctly uses `QuoteIdentifier(schema)`
- `sdk/helper/dbtxn/dbtxn.go` — `ExecuteDBQueryDirect` → `ExecContext` with zero args
- Independent shape test: `plugins/database/postgresql/schema_sqli_independent_test.go`

**Sibling watch:** `plugins/database/hana/hana.go` (~348–359) interpolates `req.Username` into `ALTER USER` / `DROP USER` without quoting — deep-dive if username generation/custom statements allow injection characters.

---

### 4. Identity entity/group `ROOT` → root ACL — **High priority / High impact**

| | |
| --- | --- |
| **Why risky** | Case-sensitive reject of `"root"` vs later `SanitizePolicies` lowercasing → `"ROOT"` becomes root |
| **Attacker** | Identity-admin (not root) in root namespace with live entity-bound token |
| **E2E** | Write entity/group `policies:["ROOT"]` → next request merges identity policies → `a.root = true` |

**Locations**
- `vault/identity_store_entities.go` (~355–363) — `RemoveDuplicates(..., false)` + `StrListContains(..., "root")`
- `vault/identity_store_groups.go` (~249–257) — same exact `"root"` check after case-insensitive dedupe that **keeps** original casing
- `vault/request_handling.go` (~300–302) — `policyutil.SanitizePolicies`
- `sdk/helper/policyutil/policyutil.go` (~51–64) — lowercases and collapses to `["root"]`

---

### 5. SSH CA empty `ValidPrincipals` — **High priority / High impact**

| | |
| --- | --- |
| **Why risky** | Empty principals signed into user cert; OpenSSH treats as “any user” on trusting hosts |
| **Attacker** | Principal with `ssh/sign|issue/<role>` when role `default_user` empty / omitted principals |
| **E2E** | Sign/issue with empty `valid_principals` → cert with empty principals list |

**Locations**
- `builtin/logical/ssh/path_issue_sign.go` — `calculateValidPrincipals` (~192–196): `len(parsedPrincipals)==0` → `return nil, nil`
- No `allow_empty_principals` gate in this tree

**Related (strong follow-on):** identity-templated `allowed_users` split on commas with no sanitization  
- `path_issue_sign.go` `renderPrincipal` + `ParseStringSlice(rendered, ",")` (~153–187)  
- Shape test: `builtin/logical/ssh/allowed_users_comma_injection_independent_test.go`  
- Needs attacker-influenced identity metadata containing `,` → expand allow-list (e.g. `alice,root`)

---

### 6. KVv2 metadata ACL bypass via uncleaned `../` — **High priority / Medium impact**

| | |
| --- | --- |
| **Why risky** | Authz path ≠ storage path: ACL matches raw `../`, storage `path.Clean`s before encrypt |
| **Attacker** | Token with prefix-scoped KVv2 metadata ACL |
| **E2E** | `DELETE/GET .../metadata/team/public/../private/secret` |

**Locations**
- `http/logical.go` `buildLogicalPath` (~235) — raw URL path, no `path.Clean`
- `vault/acl.go` (~383) — `path := ns.Path + req.Path` (string/radix prefix)
- `sdk/helper/keysutil/encrypted_key_storage.go` `encryptPath` (~256–263) — `paths.Clean(path)` before segment encrypt
- KV plugin metadata pattern: `MatchAllRegex("path")` (accepts `..`)

---

### 7. Login MFA TOTP + TOTP secrets engine whitespace reuse — **Medium / Medium**

| | |
| --- | --- |
| **Why risky** | Cache key uses raw passcode; `totplib.ValidateCustom` trims → whitespace variants replay |
| **Attacker** | Mid-MFA client, or authenticated TOTP validate caller |

**Locations**
- `vault/login_mfa.go` `validateTOTP` (~2320–2398) — `usedName` / rate-limit keys untrimmed; success deletes rate-limit counter
- `builtin/logical/totp/path_code.go` (~105–127) — same TrimSpace mismatch

---

### 8. Form-urlencoded login bypasses role-based rate-limit quotas — **Medium / Medium**

| | |
| --- | --- |
| **Why risky** | RLQ role resolution JSON-only; form login (AppRole, AWS IAM) gets `Role=""` → role quota never matches |
| **Attacker** | Unauthenticated login client |

**Locations**
- `http/util.go` `rateLimitQuotaWrapping` (~95–111)
- `vault/core.go` `DetermineRoleFromLoginRequestFromReader` (~4225–4239) — `DecodeJSONFromReader` only; error → `""`
- `http/logical.go` / `http/handler.go` — form parse on real request path (`isForm` / `parseFormRequest`)

---

### 9. Cert auth CRL URL fetch SSRF (admin) — **Medium priority / Medium (admin→SSRF)**

| | |
| --- | --- |
| **Why risky** | `http.Get(crl.CDP.Url)` with no private-IP / redirect policy; periodic refresh |
| **Attacker** | Principal who can write `auth/cert/crls/:name` with `url=` |

**Locations**
- `builtin/credential/cert/path_crls.go` `pathCRLWrite` (~263–284) — only `url.Parse`, then fetch
- `builtin/credential/cert/backend.go` `fetchCRL` (~152–169) — `http.Get` (DefaultClient)
- Related: OCSP overrides in `path_certs.go` (`ocsp_servers_override`) → `sdk/helper/ocsp/client.go` outbound Do

---

### 10. AWS auth STS endpoint + signed request proxying — **Medium priority**

| | |
| --- | --- |
| **Why risky** | Admin-set `sts_endpoint` is the only destination guard; request URI/body/headers from client; Host header reconstruction is delicate |
| **Attacker** | Login clients (need admin mis-set endpoint for full SSRF); signature/header quirks for auth bypass research |

**Locations**
- `builtin/credential/aws/path_config_client.go` — `sts_endpoint` / `iam_endpoint` stored with little URL policy
- `builtin/credential/aws/path_login.go` `buildHttpRequest` / `submitCallerIdentityRequest` (~1702–1793) — rebuilds URL as `endpoint + RequestURI`, disables redirects, still worth deep-dive on header/query allowlists (`validateAllowedSTSHeaderValues`)

---

### 11. Plugin RPC / SystemView trust boundary — **Medium priority**

| | |
| --- | --- |
| **Why risky** | External plugins get Storage + SystemView over gRPC; wrapping and identity helpers are host-side |
| **Attacker** | Compromised or malicious plugin binary (catalog write + plugin dir), or plugin protocol bugs |

**Locations**
- `sdk/plugin/grpc_backend_server.go`, `grpc_storage.go`, `grpc_system.go` — especially `ResponseWrapData` (~83–107 client / ~285+ server)
- `vault/plugincatalog/plugin_catalog.go` `setInternal` (~962–979) — directory jail via `EvalSymlinks` (bypass research if symlink races / OCI path)
- `sdk/helper/pluginutil/run_config.go` — `exec.Command` for plugin process
- DB plugins: `sdk/database/dbplugin/v5/grpc_server.go` — untrusted SQL statement templates from role config

**Chain note:** audit file sink `file_path` (`audit/backend_file.go` ~48–84) has **no** plugin-dir exclusion — with `sys/audit` write + catalog, classic write-plugin-then-reload RCE class (privileged).

---

### 12. LDAP `UserFilter` / `GroupFilter` text/template — **Medium priority (config → LDAP injection)**

| | |
| --- | --- |
| **Why risky** | Admin-supplied Go templates executed with escaped username; template structure itself can change filter shape |
| **Attacker** | Auth method admin; login user if filter escapes ever skipped |

**Locations**
- `sdk/helper/ldaputil/client.go` `RenderUserSearchFilter` (~202–248) — `template.New(...).Parse(cfg.UserFilter)` then `Execute` with `ldap.EscapeFilter` on username
- Same pattern for group filters (~346+)
- Confirm no path where unescaped username/`UserAttr` reaches `Execute`

---

### 13. GitHub / Okta / Nomad / Consul / RabbitMQ outbound HTTP — **Lower–Medium (mostly admin SSRF)**

| Engine/Auth | Config URL field | Client construction |
| --- | --- | --- |
| GitHub auth | `base_url` | `builtin/credential/github/path_config.go` (~104–125); login uses that client |
| Okta auth | org/host via Okta SDK shims | `builtin/credential/okta/backend.go`, `path_config.go` |
| Nomad | `address` | `builtin/logical/nomad/backend.go` `clientFromConfig` |
| Consul | `address` | `builtin/logical/consul/` connection config |
| Rabbitmq | `connection_uri` | `builtin/logical/rabbitmq/path_config_connection.go` |

Worth auditing for: redirect following, TLS verify flags, and any **login-time** URL override (vs config-only).

---

### 14. Identity OIDC *provider* (issuer) + MFA Duo/Okta hosts — **Medium priority for logic bugs**

| | |
| --- | --- |
| **Why** | Complex token/authorize/userinfo; less classic SSRF (this tree’s identity OIDC is mostly *issuer*, not JWT auth RP) |
| **Locations** | `vault/identity_store_oidc.go`, `identity_store_oidc_provider.go`; MFA: `vault/login_mfa.go` (Duo/Okta verify paths ~2200+) |

**Note:** JWT/OIDC *auth method* lives outside `builtin/credential/` (external plugin) — not in this OSS builtin tree; review that plugin separately for JWKS/discovery SSRF.

---

### 15. HTTP authz gate + wrapping + namespace path handling — **Always-on foundation**

| Concern | Location |
| --- | --- |
| Request build / form vs JSON | `http/logical.go`, `http/handler.go` (`parseFormRequest`, `parseJSONRequest`, `shouldParseForm`) |
| Token + ACL | `vault/request_handling.go` `CheckToken`, `fetchACLTokenEntryAndEntity`, `handleRequest` |
| ACL radix / wildcards | `vault/acl.go` (~383+, `CheckAllowedFromNonExactPaths`) |
| Response wrapping | `vault/request_handling.go` (~1196–1223, ~1567–1592); `vault/wrapping.go` |
| Max body | `http/util.go` `MaxBytesReader` |
| Unauth special paths | Per-backend `PathsSpecial.Unauthenticated` (ACME, auth login, raft join, health, etc.) |

Deep-dive targets: LIST trailing-slash / case canonicalization (see existing `vault/acl_*_independent_test.go`), wrap-then-unwrap confuse, chroot namespace header handling.

---

## Clearly suspicious snippets worth deep-diving first

1. **ACME SSRF (unauth)** — `builtin/logical/pki/acme_challenges.go` `ValidateHTTP01Challenge` unrestricted dial + redirect.
2. **Raft join SSRF (unauth)** — `http/sys_raft.go` + `vault/raft.go` `getRaftChallenge`.
3. **Postgres schema SQLi** — unquoted `(schema)` in `plugins/database/postgresql/postgresql.go:445-448`.
4. **Identity `ROOT`** — exact `"root"` check vs `SanitizePolicies` lowercase.
5. **SSH empty principals** — early `return nil, nil` in `calculateValidPrincipals`.
6. **KVv2 `../`** — ACL raw path vs `encryptPath` Clean.
7. **TOTP whitespace** — raw cache key vs trimmed validate.
8. **Form RLQ bypass** — JSON-only role sniff before form login.

---

## Pattern search summary (this tree)

| Pattern | Highest-signal hits |
| --- | --- |
| `exec.Command` | Plugin runner (`sdk/helper/pluginutil/run_config.go`), Agent exec (`command/agent/exec`), CLI SSH — not secrets-engine user RCE |
| Outbound HTTP + user/admin URL | ACME challenges, raft join, cert CRL/OCSP, AWS STS, GitHub `base_url`, Nomad/Consul/RabbitMQ config |
| SQL `fmt.Sprintf` | Postgres revoke schema; HANA username; MSSQL session kill; custom DB statements via templates |
| `text/template` | LDAP filters; DB/AWS/RabbitMQ username templates (`sdk/helper/template`); SSH identity templates |
| Path / `../` | KVv2 encrypted storage Clean mismatch; physical file backend has `validatePath` against `..` (`sdk/physical/file/file.go:369-375`) |

---

## Suggested deep-dive order

1. Confirm exploitability / fix status of #1–#6 (several already CVE-class in this lineage).  
2. Finish E2E for SSH comma-in-metadata (#5 related) and HANA username (#3 sibling).  
3. Plugin wrap + audit→plugin-dir chain (#11) if looking for Critical privilege chains.  
4. AWS STS header/query allowlist correctness (#10) for auth bypass (not just SSRF).
