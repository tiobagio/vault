# AppSec review — cubbyhole/wrapping · identity merge · MFA Duo/Okta/Ping · quotas · NS/path · agent/UI (2026-12-30)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage (`main`)  
**Thoroughness:** medium-high  
**Bar:** NEW medium/high/critical with concrete E2E path, **not** already under `security-findings/*.md`, and **not** on the skip list (ACME SSRF, raft SSRF, Postgres SQLi, Identity ROOT, SSH principals, KVv2 `../`, MFA TOTP whitespace, form RLQ, ACL case, LDAP case deny, denied_parameters type confusion, OIDC claim injection, OIDC prompt=none redirect, plugin catalog jail, audit RCE, ES path.Join, JWT Azure claim sources, AppRole CIDR burn, Azure bound_locations, generate-root DoS, cert renew SKID/AKID).

**Method:** Source tracing of focus areas prior passes called thinner / near-miss; re-read of wrapping/cubbyhole isolation, identity merge/alias upsert, Duo/Okta/Ping validate paths, RLQ role/path/exempt logic, MatchAllRegex sinks, CE namespace stubs, agent/proxy cache+template, UI custom-message rendering.

---

## Verdict

**NONE**

No new defendable medium+ E2E vulnerability was validated in this pass that is distinct from existing `security-findings/*.md` entries and outside the skip list.

---

## Checklist reviewed

| # | Area | Outcome |
| --- | --- | --- |
| 1 | **Cubbyhole / token store / response wrapping** | Router salts/`CubbyholeID`-scopes cubbyhole keys before backend; `StorageView.SanityCheck` rejects `..`. Wrapping unwrap first- vs third-party paths set cubbyhole `ClientToken` to wrapping token ID; JWT wraps require ECDSA verify + `type=wrapping`. `path_suffix` rejects `..`. No cross-token read/unwrap bypass. |
| 2 | **Identity merge / alias / group membership** | Manual `entity/merge` uses `mergePolicies=false`; automatic upsert merge merges policies but requires identity write or auth-driven alias collision (admin/IdP trust). Group membership transfer on merge is intentional. Namespace checks present. Beyond known ROOT — no new low-priv E2E. |
| 3 | **MFA Duo / Okta / Ping** | Duo/Okta/Ping still require push/passcode unless Duo preauth `allow` (Duo-side policy). Username from `entity.Name` / `username_format` templates; wrong-user push needs identity/alias control (fatigue, not silent bypass). Okta poll `Href` is IdP-returned (IdP/MITM). Ping `IDPURL` is admin settings. TOTP whitespace / pending TTL skipped. MFA validate re-fetches entity for factor check; disabled-entity token mint without re-check is moot (token unusable while disabled). |
| 4 | **Quota / rate-limit / lease-count** | Role RLQ still JSON-only role resolve → form-urlencoded bypass **already documented**. CE `quotaTypes()` is rate-limit only; lease-count stubs. Empty `ClientAddress` fails closed. Default exempt paths are health/unseal/generate-root/recovery only. PathManager `LongestPrefix` exempt quirks do not open auth login. XFF needs authorized forwarder trust. |
| 5 | **Namespace / chroot / path joining** | CE `adjustRequest` is a no-op stub; no cross-NS surface. Listener chroot stamped on request only. Well-known `Destination` + `../` still latent (no in-tree `RequestWellKnownRedirect` caller). Delegated-auth `path.Join` cleans `../` but no in-tree secrets engine emits delegated auth with attacker path. |
| 6 | **MatchAllRegex + storage clean (beyond KVv2)** | Cubbyhole/raw/leases/loggers/custom-messages/PKI OCSP accept `..` in pattern; storage uses literal keys + `SanityCheck` (no `path.Clean` except known KVv2 `encryptPath`). Lease list/revoke-prefix with `../` do not resolve across lease ID trees. Mount `sanitizePath` only forces trailing `/` (known trailing-slash deny class — skipped). |
| 7 | **Agent / proxy / templates** | Static-secret cache gated by per-token allow set; capability refresh optimistic/pessimistic is operator config (default optimistic only on Vault unreachable). Dynamic cache index includes token. Template/exec is host-config + consul-template trust. Quit/metrics gated by listener role. |
| 8 | **UI custom messages / XSS** | Ent custom messages: Ember text-escapes title/body; link `href` accepts arbitrary schemes at API (admin message-ACL + CSP — prior near-miss). `sanitized-html` uses DOMPurify; catch-fallback theoretical. Unauthenticated-messages path is intentional public read of configured banners. |

---

## Near-misses reconfirmed (not counted)

| Candidate | Why not medium+ here |
| --- | --- |
| Well-known `url.ResolveReference` `../` | No builtin registrant; rewritten path still ACL-gated |
| Delegated-auth `path.Join` cleans plugin-supplied path | No CE builtin secrets engine uses delegated auth |
| MFA validate after entity disable still mints token | Subsequent authenticated use denied while disabled |
| Custom-message `javascript:` / external `href` | Message-admin ACL + UI CSP; prior near-miss |
| Agent static-cache optimistic capability refresh | Operator-selected; fails open only when Vault unreachable |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Skip / already-documented honored | Form RLQ, KVv2 `../`, Identity ROOT, MFA TOTP whitespace, OIDC group JSON injection, OIDC prompt=none redirect, ES path.Join, JWT Azure claim sources, mount trailing-slash deny, etc. |
