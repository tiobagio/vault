# AppSec review — http/ wrapping · namespaces · sys/raw · leases · quotas · MFA · UI · CORS/CSRF (2026-12-17)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage (`main`)  
**Scope:** `http/` (handler, logical, cors, util, assets/UI), wrapping/cubbyhole, CE namespaces/chroot stubs, `sys/raw`, leases, rate-limit quotas, Login MFA HTTP (`sys/mfa/validate` + headers), UI static serving, CORS/CSRF.  
**Bar:** NEW medium/high/critical with concrete E2E path, not already in `security-findings/*.md`, not on the skip list (form-urlencoded RLQ, LIST/mount slash ACL, Identity ROOT, MFA TOTP whitespace, MFA pending TTL, ACME SSRF, raft join SSRF, etc.).

**Method:** Source tracing of mux → wrappers → logical request build → ACL / special paths; re-read of prior HTTP/wrap/NS/MFA/quota docs to avoid duplicates.

---

## Verdict

**No new medium+ E2E vulnerability** in this pass.

---

## Areas re-traced (no new medium+)

| Area | Outcome |
| --- | --- |
| **HTTP mux / wrappers** | Unauth surface matches prior map (init/unseal/health/leader/raft join·bootstrap/generate-root/rekey/wrapping lookup·pubkey/mfa/validate/UI/feature-flags). Printable-path, max body, RLQ, CORS, help wrappers behave as previously reviewed. |
| **Token / headers** | `X-Vault-Token` / Bearer extraction; Bearer strip on authz-header source is unconditional (CVE-2026-4525 condition absent). MFA header parse is structural only. Policy-override is Sentinel/EGP-related, not CE ACL bypass. |
| **Wrapping** | `validateWrappingToken` requires wrapping policy + JWT ECDSA verify (`type=wrapping`); third-party vs first-party paths correct. JWT wrap format forces root NS (plugin/replication); no unwrap-without-token. `max_wrapping_ttl` enforced on `req.WrapInfo`. |
| **Namespaces** | CE `adjustRequest` is a no-op stub; no cross-NS surface in this OSS tree. |
| **sys/raw** | Root/`rawEnabled`; `protectedPaths` = keyring + local cluster info only. `..` is a distinct barrier key (no clean), so no keyring prefix bypass. Plugin-catalog jail gap already documented (UNDERREVIEWED / CVE-2026-105816) and needs snapshot/`sys/raw` privilege. |
| **Leases** | Renew/lookup ACL on `sys/leases/*` (default grants renew/lookup); no per-lease ownership — **by design** (lease ID secrecy). Revoke/prefix/force remain capability/sudo gated. Cross-NS via embedded nsID still ACL-gated after ctx swap. |
| **Quotas** | Role-based RLQ JSON-only body parse → form-urlencoded bypass **already documented**. Lease-count quotas are CE stubs (`quotas_util.go` `!enterprise`). Empty `ClientAddress` errors closed (no allow). XFF client IP needs authorized forwarder trust. |
| **Login MFA HTTP** | `sys/mfa/validate` unauthenticated but needs unguessable UUID + live second factor; NS ID must match cached request. Duo/Okta/Ping still require factor (beyond skipped TOTP whitespace / pending TTL). MFA create-token role from validate ctx is empty — only matters for Ent lease-count role quotas (not in CE). |
| **UI static** | Embedded `web_ui` FS; `UIAssetWrapper.Open` falls back to `index.html` only on `ErrNotExist` — no FS escape. UI custom headers block `X-Vault-*`; CSP override warns. Custom messages rendered with Ember escaping (not raw HTML). |
| **CORS / CSRF** | Reflects allow-listed/`*` Origin; **no** `Access-Control-Allow-Credentials`. Auth is header token (not cookies) → classic browser CSRF fails without XSS/token theft. StdAllowedHeaders include `Authorization` / `X-Vault-Token` for intentional CORS clients. |

---

## Best near-misses (failed medium+ E2E bar)

| # | Candidate | Why it fails |
| --- | --- |
| 1 | **Well-known `Destination` `url.ResolveReference` `../`** into other `/v1/...` paths | Real join quirk; rewritten request still hits normal mux/ACL. **No in-tree builtin calls `RequestWellKnownRedirect`**, so no default unauth entry. Already recorded as near-miss. |
| 2 | **MFA validate → `LoginMFACreateToken` with empty `Role`** | Would skip role-scoped **lease-count** quotas if those existed; CE `quotaTypes()` is rate-limit only and lease-count APIs panic/stub. Not exploitable in this tree. |
| 3 | **`X-Vault-Wrap-Format: jwt` on arbitrary wraps** | JWT wraps land in root NS; possession still required to unwrap. Intended plugin/replication use; no privilege escalation beyond wrapping one’s own readable response. |
| 4 | **Default policy `sys/leases/renew` + lease-ID knowledge** | Documented capability model; lease IDs treated as secret (base62 entropy). Not an authz bug. |
| 5 | **XFF + forwarded client-cert header** | Cert prepended to `PeerCertificates` only after reverse-proxy address is in `x_forwarded_for_authorized_addrs`. Misconfigured trusted proxy = admin trust, not remote unauth E2E. |
| 6 | **Help always allowed (`ACL` fast-path)** | Authenticated caller can read path help/schema on sudo paths; no secret material. Below medium. |
| 7 | **CORS `*` + reflected Origin** | Enables cross-origin API calls **if** the page already has the victim token; does not steal tokens (no cookies / no ACAO credentials). Needs XSS or other token leak for impact. |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Skip / already-documented items honored | Form RLQ, LIST/mount slash ACL, Identity ROOT, MFA TOTP whitespace, MFA pending TTL, ACME SSRF, raft join SSRF, plugin-catalog `sys/raw` jail, OIDC group JSON injection, etc. |
