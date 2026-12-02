# AppSec review — http / OIDC / wrapping / storage / agent

**Tree:** `main` @ Vault 1.18.0-beta1 lineage  
**Scope:** secrets leakage / unsafe logging; CORS/CSRF/headers/redirects in `http/`; token wrapping/cubbyhole; Identity OIDC provider; JWT auth validation; physical file path/symlink; agent/proxy auto-auth token handling  
**Bar:** Validated medium+ with concrete external or low-privilege E2E path. Prefer false negatives over speculation.

**Not re-reported (already under `security-findings/`):** Identity `ROOT`, MFA/TOTP whitespace, SSH empty principals, raft bootstrap DoS, ACME SSRF, raft join SSRF, KVv2 `../` ACL, AWS auth cache, audit→plugin RCE, AppRole CIDR-before-use-count burn, cert auth CN/renew, generate-root/rekey unauth DoS, ACME sign-verbatim SANs.

---

## Validated findings (medium+)

**NONE**

No new medium/high/critical issue in this focus set met the E2E bar for an external or low-privilege attacker.

---

## Near-misses (below bar)

### 1. CORS `*` reflects request `Origin` (no credentials header)

`http/cors.go` allows any Origin when `allowed_origins=["*"]`, then mirrors that Origin. `Authorization` / `X-Vault-Token` are in allowed headers. There is **no** `Access-Control-Allow-Credentials`. Vault auth is header-based (not cookies), so classic CSRF still needs a stolen token. Admin-enabled CORS `*` is a trust decision, not a novel bypass.

### 2. Standby / logical `Location` redirects

`respondStandby` builds `Location` from configured leader host + request path/query (no open redirect). `resp.Redirect` is unused in-tree for attacker-controlled URLs; plugin response headers are filtered by `allowed_response_headers`.

### 3. Well-known API redirect `../` rewrite

`well_known_redirect.Destination` uses `url.ResolveReference`, so remaining path segments can escape the mount prefix into other `/v1/...` paths. Rewritten requests still hit normal auth/ACL — no unauthenticated privilege gain over calling those paths directly.

### 4. Identity OIDC provider

`validRedirect` exact-match (loopback port-agnostic per RFC 8252); PKCE required for public clients; auth codes single-use and client-bound; confidential clients constant-time secret compare. No open-redirect or token-endpoint auth bypass found.

### 5. JWT auth (`vault-plugin-auth-jwt@v0.20.3`)

Login uses `hashicorp/cap/jwt` with explicit alg allow-list (no `none`/HMAC by default). Empty `bound_audiences` rejects tokens that still carry `aud`. OIDC `validRedirect` is case-insensitive for non-loopback URIs (path case folding) — only relevant if an allow-listed host serves distinct case-sensitive routes; not a reliable cross-tenant E2E. `formpostHTML` interpolates `path`/`state` into JS without HTML escaping, but values are Vault-generated mount/state under working flows (namespace-in-state + form_post is documented as unsupported together; cache lookup keys do not accept attacker-suffixed state).

### 6. Wrapping / cubbyhole

Wrap tokens are single-use, policy-scoped to unwrap/cubbyhole response; JWT wrapping verifies type claim + signature with cluster key; third-party unwrap decrements uses and revokes. Cubyhole keys are token-prefixed; `StorageView.SanityCheck` rejects `..`. Deprecated direct `cubbyhole/response` read is intentional and still use-count gated.

### 7. Physical file backend

`validatePath` rejects any key containing `..`; files `0600`, dirs `0700`. Symlink follow on Get/List requires local write into the Vault data directory (already host compromise / co-tenant FS access) — below remote/low-priv bar.

### 8. Agent/proxy auto-auth

- `static_secret_cache_updater.go` logs the Vault **token** at **Trace** on cache refresh errors. Default agent log level is not Trace; needs privileged log read. Unsafe-if-Trace near-miss, not default E2E leakage.
- Static secret cache lookup requires non-empty token and membership in `index.Tokens` before returning cached bodies.
- File sink default mode `0640`; JWT `remove_jwt_follows_symlinks` defaults false (symlink delete of targets is opt-in).
- `use_auto_auth_token` exposing the agent token on the proxy listener is documented local trust.

### 9. Audit HMAC

Request/response data HMAC’d unless mount `audit_non_hmac_*` or device `log_raw` — both admin-controlled. Unwrap path converts `HTTPRawBody` `[]byte`→string before hash.

---

## Areas reviewed

| Area | Primary paths |
| --- | --- |
| CORS / headers | `http/cors.go`, `vault/cors.go`, `http/handler.go` |
| Redirects | `http/logical.go`, `http/handler.go` (`respondStandby`), `vault/well_known_redirect.go` |
| Audit hashing | `audit/hashstructure.go`, `audit/entry_formatter.go` |
| Identity OIDC | `vault/identity_store_oidc_provider.go`, `*_util.go` |
| JWT/OIDC auth | module `vault-plugin-auth-jwt@v0.20.3` (`path_login.go`, `path_oidc.go`, `claims.go`) |
| Wrapping | `vault/wrapping.go`, `vault/logical_system.go` (`handleWrappingUnwrap`), `vault/logical_cubbyhole.go` |
| File physical | `sdk/physical/file/file.go` |
| Agent/proxy | `command/agentproxyshared/auth/jwt`, `sink/file`, `cache/handler.go`, `cache/lease_cache.go`, `cache/static_secret_cache_updater.go` |
EOF