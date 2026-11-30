# Vault Application Security — Attack Surface Map

**Repo:** `tiobagio/vault` (HashiCorp Vault OSS fork)  
**Commit reviewed:** `0513545dd` / `21926da84` on `main`  
**Version:** `1.18.0-beta1` (`version/VERSION`)  
**Date:** 2026-11-30

This document maps highest-risk attack surfaces with concrete paths. It is an
orientation map for review, not a claim that every item is a confirmed CVE.

---

## 1. Architecture overview (request flow)

```
Client HTTP
  → listener (command/server/listener*.go) + optional WrapForwardedForHandler
  → http.handler() mux (http/handler.go)
      wrappers: help → CORS → rate-limit quotas → max body size → priority
               → printable-path check → redaction / request-limiter
  → /v1/* → handleRequestForwarding → handleLogical*
      buildLogicalRequest (http/logical.go)
        · parse JSON/form body
        · requestAuth / getTokenFromReq (X-Vault-Token or Authorization: Bearer)
        · wrap TTL / MFA / policy-override headers
  → vault.Core.HandleRequest (vault/request_handling.go)
        · PopulateTokenEntry
        · CheckToken → fetchACLTokenEntryAndEntity → policyStore.ACL
        · router dispatch to auth/secret/sys backends (incl. plugins)
  → response + audit
```

Special paths bypass or shorten the normal ACL path:

| Path | Handler | Notes |
|------|---------|--------|
| `/v1/sys/init`, `unseal`, `seal-status`, `health`, `leader` | dedicated `http/sys_*.go` | Often unauthenticated / pre-unseal |
| `/v1/sys/generate-root/*`, `rekey/*` | `http/sys_generate_root.go`, `sys_rekey.go` | Shamir / root ceremony |
| `/v1/sys/storage/raft/*` | `http/sys_raft.go` | Bootstrap/join/snapshot |
| `/v1/sys/raw/*` (recovery mode) | `handleLogicalRecovery` | Recovery token only |
| `/v1/sys/pprof/*`, `metrics`, `in-flight-req` | optional unauthenticated | Listener config gated |
| `/.well-known/*` | `vault/well_known_redirect.go` | Internal rewrite to `/v1/...` |
| `/ui/` | embedded UI assets | Separate from API ACL |

Auth method mounts live under `builtin/credential/{approle,aws,cert,github,ldap,okta,radius,userpass,token}/`.  
Secret engines under `builtin/logical/` and DB plugins under `plugins/database/`.  
External plugins are registered and executed via `vault/plugincatalog` + `sdk/helper/pluginutil`.

---

## 2. Top suspicious code locations (25)

### HTTP / routing / auth middleware

1. **`http/handler.go` (`handler`, ~154–282)**  
   Central mux: mounts `/v1/sys/*`, catch-all `/v1/`, optional unauthenticated pprof/metrics/in-flight. Any mis-wiring here widens unauthenticated surface.

2. **`http/handler.go` (`getTokenFromReq` / `requestAuth`, ~1155–1189)**  
   Accepts both `X-Vault-Token` and `Authorization: Bearer`. Bearer tokens interact with mount `passthrough_request_headers` (see #9).

3. **`http/handler.go` (`WrapForwardedForHandler`, ~515+)**  
   Mutates `RemoteAddr` (and optionally client certs) from `X-Forwarded-For` / custom headers when the peer is in `x_forwarded_for_authorized_addrs`. Misconfiguration → CIDR-bound auth bypass / spoofed cert identity.

4. **`http/logical.go` (`buildLogicalRequestNoAuth` / `buildLogicalRequest`, ~48–294)**  
   Parses attacker-controlled JSON/form into `logical.Request.Data`; attaches raw `http.Request` for binary/raft/pprof/monitor paths. Primary ingress into Core.

5. **`http/logical.go` (`handleLogicalRecovery`, ~320–345)**  
   Recovery-mode raw barrier access gated only by comparing request token to in-memory recovery token (equality). High impact if recovery mode is exposed.

6. **`vault/request_handling.go` (`HandleRequest` / `CheckToken` / `PopulateTokenEntry`)**  
   Token lookup, ACL construction, root privilege decisions. Core authz choke point for escalation bugs.

7. **`vault/router.go` (passthrough header filtering, ~716+)**  
   Forwards selected client headers into backends. Combined with Bearer auth, historically interesting for token leakage into plugins (deny-list must stay correct).

8. **`http/sys_raft.go` (`handleSysRaftJoinPost`)**  
   Accepts `auto_join` / leader join info on unsealed nodes — cluster membership / network trust boundary.

9. **`helper/forwarding/util.go` + `vault/request_forwarding.go`**  
   Serializes full HTTP requests to the active node. Large trust boundary between standby and active (headers, body, token).

10. **`vault/well_known_redirect.go`**  
    Maps `/.well-known/<src>` → `/v1/<mount>/<dest>`. Registration/`dest` relative-path rules matter for open redirects / unexpected API exposure (e.g. ACME).

### Authentication backends & tokens

11. **`builtin/credential/ldap/path_login.go`** (`Pattern: login/(?P<username>.+)`, `DisplayName: username`)  
    Unconstrained username path → DisplayName. Feeds DB username templates / audit metadata (SQLi chain with #15–17).

12. **`builtin/credential/okta/path_login.go`**  
    Same `.+` username → DisplayName pattern as LDAP.

13. **`builtin/credential/approle/path_login.go` + `path_role.go`**  
    Role-id/secret-id auth; role policy binding and secret-id CIDR/TTL constraints are classic privilege-boundary surfaces.

14. **`builtin/credential/cert/path_login.go` + `sdk/helper/ocsp/client.go`**  
    TLS client cert auth; OCSP fetches to URLs from cert AIA / config — SSRF-class outbound from auth path.

15. **`vault/token_store.go`** (`displayNameSanitize`, token create/orphan/role paths)  
    Token create sanitizes display names to `[a-zA-Z0-9-]`, but login DisplayNames from auth methods do not always get the same treatment — asymmetry used in DB SQLi chains.

### SQL / database secrets

16. **`sdk/helper/dbtxn/dbtxn.go` (`parseQuery`)**  
    `strings.ReplaceAll` of `{{name}}`/`{{username}}`/`{{password}}` with **no SQL escaping**. Shared by most DB plugins.

17. **`sdk/database/helper/dbutil/dbutil.go` (`QueryHelper`)**  
    Same unescaped substitution used for connection URLs and statements.

18. **`builtin/logical/database/path_creds_create.go`**  
    Passes `req.DisplayName` into plugin `UsernameMetadata` → rendered into default username templates → into #16/#17.

19. **`plugins/database/hana/hana.go` (`revokeUserDefault`, ~333–365)**  
    `fmt.Sprintf("ALTER USER %s ...", req.Username)` / `DROP USER %s` with **no quoting** — direct SQLi if username is attacker-influenced.

20. **`physical/mssql/mssql.go` (~142–157)**  
    Storage backend concatenates config `database`/`schema` into DDL (`CREATE DATABASE ` + database). Config-time, but classic injection class on physical backends.

### os/exec / command injection

21. **`sdk/helper/pluginutil/run_config.go` (`generateCmd`)**  
    `exec.Command(rc.command, rc.args...)` for catalog plugins. Path constrained by plugin catalog, but SHA256/catalog integrity is the trust root.

22. **`api/tokenhelper/helper_external.go` (`execScript`)**  
    Runs helper via `/bin/sh -c` (or `$SHELL`). Local CLI config; shell metacharacters in helper path are dangerous.

23. **`command/ssh.go`**  
    Spawns `ssh` / `sshpass` with user-influenced args/host. Local CLI; OTP/`sshpass` env handling is sensitive.

24. **`command/agent/exec/exec.go` (`restartChildProcess`)**  
    Agent exec runs configured command with Vault-rendered env. Config/template injection → local RCE as agent user.

### Path traversal / templates / SSRF / plugins / authz

25. **Additional high-value spots (grouped):**

| Path | Why interesting |
|------|-----------------|
| `builtin/logical/pki/acme_challenges.go` (`ValidateHTTP01Challenge`) | Server-side `http.Client.Get("http://"+domain+"/...")` with **no private/loopback/link-local block**; redirects allowed → **ACME HTTP-01 SSRF** when ACME enabled |
| `builtin/logical/pki/path_config_acme.go` | Defaults: ACME off, but `eab_policy=not_required`, `default_directory_policy=sign-verbatim` once enabled |
| `sdk/helper/keysutil/encrypted_key_storage.go` (`encryptPath` uses `paths.Clean`) | Non-canonical paths (`..`) cleaned before encrypt — interacts with ACL glob matching on raw paths (KVv2 traversal class) |
| `vault/acl.go` + `vault/policy_store.go` (templated ACL expansion ~863+) | Identity-templated policies; entity/group metadata in path rules → policy path injection / over-broad match |
| `vault/identity_store_entities.go` (~356–363) | Blocks policy `"root"` **case-sensitively** (`StrListContains`); `SanitizePolicies` later lowercases → **mixed-case `ROOT` root-escalation** pattern |
| `sdk/helper/policyutil/policyutil.go` (`SanitizePolicies`) | Lowercases then treats `"root"` as exclusive root policy — pairs with entity check asymmetry |
| `vault/identity_store_oidc.go` / `identity_store_oidc_provider.go` | Admin-controlled identity templates merged into JWT claims (`text/template` / JSON merge) |
| `sdk/helper/ldaputil/client.go` | LDAP filter `text/template` (`UserFilter`/`GroupFilter`); username LDAP-escaped, but template body is admin-controlled |
| `sdk/helper/template/template.go` | Shared Go `text/template` for DB usernames etc.; custom funcs only (no `env`), still attacker data via DisplayName |
| `vault/plugincatalog/plugin_catalog.go` (`Set` / `setInternal`) | Registers external binaries/OCI images; `..` checks + directory jail; wrong SHA256 acceptance = RCE as Vault |
| `vault/logical_raw.go` | Direct barrier R/W under `sys/raw` (root); small `protectedPaths` deny-list — root footgun / recovery surface |
| `http/sys_generate_root.go` / `http/sys_rekey.go` / `http/sys_seal.go` | Root/seal key ceremonies; unauthenticated attempt endpoints with share knowledge |
| `builtin/credential/github/path_config.go` | Admin `base_url` → outbound GitHub API calls (SSRF-to-internal if mount writable by attacker) |

---

## 3. Fork / custom code vs upstream HashiCorp Vault

| Observation | Detail |
|-------------|--------|
| Module / branding | Still `module github.com/hashicorp/vault`; README and licenses are upstream HashiCorp |
| Version pin | `1.18.0-beta1` at `0513545dd` (`[VAULT-27917] fix(enos): ... (#27380)`) |
| Remote | `github.com/tiobagio/vault` — **mirror/fork used for AppSec automation**, not a product fork with custom crypto/auth |
| Code delta on `main` | Only recent non-upstream commits were Cursor agents adding/reverting `SECURITY_REVIEW_APPSEC.md`; **no custom auth, plugin, or HTTP handler changes** relative to upstream `0513545dd` |
| Parallel review branches | Many `cursor/application-security-review-*` remotes with validation notes (ACME SSRF, DB SQLi, CVE-2025-5999 identity ROOT, KVv2 path traversal, etc.) — documentation only |

**Verdict:** Treat this tree as **upstream Vault OSS 1.18.0-beta1**. Prioritize upstream-class issues (ACME SSRF, DB template SQLi, identity root policy case check, plugin catalog, XFF, sys/raw/recovery) rather than fork-specific code.

---

## 4. Suggested review priority

1. **Unauthenticated / pre-auth outbound:** ACME HTTP-01 (`acme_challenges.go`), OCSP (`ocsp/client.go`), raft join.  
2. **Authz escalation:** identity entity policy `"root"` case check vs `SanitizePolicies`; templated ACLs; Approle policy binding.  
3. **Authenticated data → SQL:** LDAP/Okta DisplayName → database username templates → `dbtxn.parseQuery` / HANA revoke.  
4. **Trust boundaries:** plugin catalog + `run_config.go` exec; request forwarding; XFF + cert header import; `sys/raw` / recovery.  
5. **Path normalization:** KVv2 / `encrypted_key_storage.encryptPath` + ACL globs.

---

## 5. Explicitly lower priority (still listed for completeness)

- Physical storage SQL from **server config** only (Cassandra/MySQL/MSSQL table names).  
- Vault Agent / CLI `os/exec` requiring local config or operator action.  
- LDAP filter templates when username is properly LDAP-escaped and template is admin-set.  
- Predominant `json.Unmarshal` into fixed structs (no unsafe `yaml.Unmarshal` gadget path identified in production request handlers).
