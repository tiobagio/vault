# AppSec review — wrapping/cubbyhole · sys/raw/leases/rekey/seal · metrics/activity/events · headers/CORS/XFF · NS stubs · token store · OIDC provider · well-known · path helpers (2026-12-30)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage (`main`)  
**Thoroughness:** very thorough  
**Bar:** NEW medium/high/critical with a real end-to-end attack path, **not** already under `security-findings/*.md`, and **not** on the skip list.

**Skip list honored:** ACME SSRF, raft join SSRF, Postgres schema SQLi, Identity ROOT, SSH empty principals / allowed_users comma, KVv2 `../`, MFA TOTP whitespace, form-urlencoded RLQ, ACL case, LDAP case deny, denied_parameters type confusion, OIDC claim injection / prompt=none redirect, plugin catalog jail, audit→plugin RCE, ES path.Join, JWT Azure `_claim_sources`, AppRole CIDR burn, Azure bound_locations, generate-root DoS, cert renew SKID/AKID, cert non-CA CN, LIST trailing-slash, mount slash, AWS auth cache, raft bootstrap DoS, lockout case, username_as_alias MFA, bcrypt timing, templated ACL slash, Radius user map case→unregistered_user_policies, OpenLDAP DisplayName LDIF injection.

**Attacker model:** unauthenticated or authenticated low-priv Vault client. Admin-config-only SSRF and design-level privilege models discarded.

---

## Verdict

**NONE**

No new defendable medium+ E2E vulnerability was validated in this pass that is distinct from existing `security-findings/*.md` entries and outside the skip list.

---

## Focus areas traced

| # | Area | Outcome |
| --- | --- | --- |
| 1 | **Response wrapping / cubbyhole** | Router replaces cubbyhole `ClientToken` with double-salt or `CubbyholeID` from the authenticated `TokenEntry` (`vault/router.go` `routeCommon` ~650–683). Batch tokens rejected. `StorageView.SanityCheck` rejects `..` (`sdk/logical/storage_view.go` 98–101). Wrapping tokens carry only `response-wrapping`. `validateWrappingToken` (`vault/wrapping.go` 346–464) requires wrapping policy; JWT path verifies ECDSA via go-jose `Claims(*ecdsa.PublicKey)` and `type=wrapping`. Unwrap/lookup/rewrap gated in `handleCancelableRequest` (`vault/request_handling.go` 686–697) before login/auth dispatch. No cross-token cubbyhole read. |
| 2 | **sys/raw, leases revoke-prefix, rekey, seal/unseal** | `sys/raw` is root (`vault/logical_system.go` 114–115). `protectedPaths` = keyring + local cluster info (`vault/logical_raw.go` 22–26). Revoke-prefix is sudo (`logical_system.go` 128–131); prefix walk stays in the lease view. Seal requires root via `performPolicyChecks(..., RootPrivsRequired: true)` (`vault/core.go` 2236–2238). Unseal is share-authenticated by design. Rekey init/update unauthenticated but still needs current unseal shares to finish (availability class; generate-root DoS already skipped). |
| 3 | **Activity / metrics / events** | Activity query/export/config are ACL paths (`vault/logical_system_activity.go`); CE has no activity write path. Metrics unauth only if listener `unauthenticated_metrics_access` (`http/handler.go` 221–226). Events subscribe is Ent; CE stub returns nil (`http/events_stubs_oss.go` 17–19). Monitor/host-info/in-flight require ACL unless operator unauth flags. |
| 4 | **Custom headers, CORS, XFF / client cert** | UI headers block `X-Vault-*` (`vault/logical_system.go` 4013–4015). Listener custom headers skip `X-Vault-` (`vault/custom_response_headers.go` 39–41). CORS reflects allow-listed/`*` Origin and does **not** set `Access-Control-Allow-Credentials` (`http/cors.go` 56–57). XFF and forwarded client certs apply only after `RemoteAddr` matches `x_forwarded_for_authorized_addrs` (`http/handler.go` 557–573, 605–656). |
| 5 | **Namespace / chroot CE stubs** | `hasNamespaces` is false (`vault/core_util.go` 128). CE `adjustRequest` is a no-op (`http/handler_stubs_oss.go` 17–19). Non-empty namespace path is 403 (`vault/request_handling.go` 793–795). Listener chroot is stamped on the request (`http/logical.go` 273) with no CE namespace rewrite. No cross-NS escape surface. |
| 6 | **Token store** | Orphan/`no_parent`/custom ID/period require sudo (`vault/token_store.go` 3019–3032, 2848–2851, 3080–3083). `num_uses` parent cannot mint children (2625–2627). Child inherits parent `BoundCIDRs` unless a role is used (3046–3052). CIDR check fails closed on unparsable `RemoteAddr` (`request_handling.go` 261–278). Batch cannot be root/periodic/`num_uses` (2686–2712, 2998–3001). `entity_alias` only with a role + allow-list/glob (2727–2742). `path_suffix` rejects `..` (3697–3698). |
| 7 | **Identity OIDC provider** | `redirect_uri` allow-list + loopback port-agnostic match (`identity_store_oidc_provider.go` 1716–1718; `identity_store_oidc_provider_util.go` 22–49). Authorize requires entity + assignment (1769–1787). PKCE required for public clients (1808–1809). Token endpoint authenticates confidential clients with constant-time secret compare (1962–1965); code bound to client/provider/redirect_uri (2018–2035). Access token is a batch token with inline policy limited to that provider’s userinfo and `NoIdentityPolicies` (2080–2101). Client list omits `client_secret` (1216). Key read omits private material (`identity_store_oidc.go` 702–708). JWKS endpoints return public keys only. |
| 8 | **Well-known redirects** | HTTP rewrite exists (`http/handler.go` 429–451; `vault/well_known_redirect.go` 139–166). **No in-tree `RequestWellKnownRedirect` caller** outside tests / a database test stub. Rewritten `/v1/...` requests still hit mux + ACL. |
| 9 | **helper/ path sanitization** | CE `namespace.TrimmedPath` is prefix trim only. `StorageView.SanityCheck` blocks `..` on Get/Put/Delete/List. `framework.MatchAllRegex` is `(?P<name>.*)` with no clean; backends that persist keys still hit SanityCheck. Mount `validateMountPath` requires `path.Clean` equality (`logical_system.go` 1854–1864). No second Clean/ACL mismatch E2E beyond skipped KVv2. |

---

## Near-misses (failed medium+ E2E bar)

| Candidate | Why it failed |
| --- | --- |
| Well-known `Destination` `url.ResolveReference` `../` | Real join quirk (`well_known_redirect.go` 157–165). No builtin registrant; rewritten path still ACL-gated. |
| Unauthenticated rekey init/update | Anyone can start/cancel rekey (availability). Completing rekey still needs threshold current shares; new keys returned only then. Same class as skipped generate-root DoS. |
| OIDC UI `_handleError` → `decodedRedirect` | Invalid `redirect_uri` is special-cased and not redirected (`ui/app/routes/vault/cluster/oidc-provider.js` 153–160). Other errors after allow-list redirect to an already-approved URI. `server_error` before allow-list is not attacker-triggerable on a healthy node. Distinct from skipped `prompt=none` open redirect. |
| Wrapping JWT `ParseSigned` without alg allow-list | Server uses `jwt.ParseSigned(token)` then `Claims(&wrappingJWTKey.PublicKey)` (`wrapping.go` 412–419). go-jose v3.0.3 ECDSA verifier accepts only ES256/384/512 (`asymmetric.go` 562–573), so HS/none confusion fails closed. Token store TTL/`NumUses` still apply after JWT decode. |
| `sys/raw` `protectedPaths` prefix / unclean key | Root-only path. Root already holds barrier privilege; not a low-priv E2E. |
| XFF + forwarded client-cert header | Certs prepended only after authorized-proxy check. Misconfigured trust is admin config, not remote unauth E2E. |
| CORS `*` + reflected Origin | No ACAO credentials; auth is header token. Needs XSS or other token leak. |
| Unauthenticated metrics / pprof / in-flight | Operator listener flags, off by default. |
| In-flight log records raw `X-Forwarded-For` | Log spoof only (`http/handler.go` 478–484); authz still uses post-XFF `RemoteAddr` when trust is configured. |
| Seal-status unredacts cluster fields for any valid token | `LookupToken` success only (`http/sys_seal.go` 181–193). Informational, below medium. |
| Default policy `sys/wrapping/unwrap` + wrapping-token possession | Possession of the wrapping token is the capability. |
| Token role `BoundCIDRs` not inherited onto role-created tokens | Documented role privilege model. |
| Lease lookup/renew by lease ID | Default policy; lease IDs treated as secrets (base62). Design. |
| Token role `path_suffix` regex unanchored | `pathSuffixSanitize.MatchString` is substring-based, but `..` is rejected separately; role writers are privileged. |
| OIDC auth-code Get-then-defer-Delete race | Bound by client secret and/or PKCE. Double issuance of the same subject is hygiene, not privilege escalation. |
| OIDC PKCE `plain` allowed | Weaker than S256; public clients still need a matching verifier. Below medium. |
| CE events / namespace / chroot stubs | No Ent events handler; no namespace rewrite. Feature absence, not escape. |
| `sys/leases/revoke-prefix` `../` | Sudo-gated; `StorageView` / lease view do not resolve across trees. |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Skip / already-documented honored | Full skip list above, including wrapping/cubbyhole/raw/lease/CORS near-misses from 2026-12-17 and OIDC prompt=none |
