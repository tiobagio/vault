# AppSec review — under-reviewed auth/authz surfaces (2026-12-30)

**Tree:** `/agent/repos/vault` @ `50490199f989b8749d6f49d14483b7870cbe20dc` (Vault **1.18.0-beta1** lineage)  
**Thoroughness:** very thorough  
**Bar:** NEW medium/high/critical with concrete end-to-end attack path, **not** already under `security-findings/*.md`, and **not** on the skip list.

**Skip list honored:** ACME SSRF, raft join SSRF, Postgres schema SQLi, Identity ROOT, SSH empty principals / allowed_users comma, KVv2 `../`, MFA TOTP whitespace / pending TTL, form-urlencoded RLQ role bypass, ACL case (CVE-2026-89322), LDAP case deny, denied_parameters type confusion, OIDC claim injection / group JSON, OIDC prompt=none redirect, plugin catalog jail, audit→plugin RCE, ES path.Join, JWT Azure `_claim_sources`, AppRole CIDR burn, Azure bound_locations, generate-root DoS, cert renew SKID/AKID, cert non-CA CN, LIST trailing-slash, mount slash, AWS auth cache, raft bootstrap DoS, lockout case, username_as_alias MFA, bcrypt timing, templated ACL slash, Radius user map case → unregistered_user_policies, OpenLDAP DisplayName LDIF injection, HTTP wrap/NS/raw/lease/quota/MFA/UI CORS near-misses already documented.

---

## Verdict

**NONE**

No new defendable medium+ E2E vulnerability was validated in this pass that is distinct from existing `security-findings/*.md` entries and outside the skip list.

---

## Method

Source tracing across focus areas that prior passes called thinner or only near-missed:

1. Auth methods (in-tree + pinned modules): cert, aws, azure (`v0.18.0`), gcp (`v0.18.0`), github, okta, kerberos (`v0.12.0`), cf (`v0.17.0`), alicloud (`v0.18.0`), oci (`v0.16.0`), jwt/oidc (`v0.20.3`), kubernetes (`v0.19.0`), approle, ldap, userpass, radius  
2. Token creation / orphan / periodic / bound CIDR / num_uses interactions (`vault/token_store.go`)  
3. Policy ACL templating / wildcards / path globs / root privileges (`vault/acl.go`, identitytpl)  
4. Identity entity/group/alias upsert beyond known ROOT  
5. MFA enforcement beyond TOTP whitespace (Duo/Okta/Ping validate, enforcement matching)  
6. Namespace / chroot CE paths (`helper/namespace`, CE stubs)

---

## Checklist reviewed

| # | Area | Outcome |
| --- | --- | --- |
| 1 | **Cert auth** (beyond CN / SKID-AKID / CRL SSRF) | Non-CA field match and renew `&&` binding skipped. `matchesConstraints` SAN/CN/OU/URI/ext use `glob.Glob`; OCSP uses AIA/`OcspServersOverride` (admin or CA-issued AIA — prior near-miss). Extension metadata dots→dashes for templates. No new low-priv E2E. |
| 2 | **AWS auth** (beyond cache CVE-2025-11621) | IAM dials admin STS endpoint; client `iam_request_url` supplies signed path/Host only. Role-tag policies must be subset of role. EC2 pkcs7 verify + instance API checks. No new cross-account/authz path beyond skipped cache bug. |
| 3 | **Azure auth** | `bound_locations` forge via login VM/RG fields **skipped** (CVE-2025-3879 / `v0.18.0`). |
| 4 | **GCP auth (`v0.18.0`)** | IAM/GCE JWTs verified against Google keys / SA keys; `authorizeIAMServiceAccount` / Compute `Get` for bounds. No attacker metadata-URL SSRF on login. WIF additions are operator-config. |
| 5 | **GitHub auth** | Org ID TOFU via `Organizations.Get(name)` then sticky ID; team name+slug → PolicyMap. Renew compares mapped policies only vs `TokenPolicies` (availability footgun when mount `token_policies` set — not privilege escalation). |
| 6 | **Okta auth** | Groups EqualFold (ACL case class). User map is case-exact on write and login (miss → fewer local policies, append-only — no Radius-style unregistered escalation). `verify/:nonce` returns number-challenge by design. `BypassOktaMFA` is admin config. |
| 7 | **Kerberos (`v0.12.0`)** | SPNEGO + LDAP group map. Realm check only when `UPNDomain` set; empty UPNDomain + cross-realm username collision is config-dependent near-miss. Group storage is case-sensitive (miss → de-escalation). |
| 8 | **CF (`v0.17.0`)** | Signature over role+cert+time; CA validate; CF API existence checks; IP match unless `DisableIPMatching`. Bound org/space/app/instance are exact lists. |
| 9 | **Alicloud (`v0.18.0`)** | `identity_request_url` host forced to regional STS endpoint + Action/Format checks; ARN membership is exact account+role name. |
| 10 | **OCI (`v0.16.0`)** | OCI Identity `AuthenticateClient` + `FilterGroupMembership`; alias name is **role name** (shared entity by design). Home tenancy validated. |
| 11 | **JWT/OIDC (`v0.20.3`)** | Policies from role only. Empty `bound_audiences` rejects any `aud` (post CVE-2024-5798 hardening in this pin). Azure `_claim_sources` SSRF **skipped**. UserInfo merges into claims (same OP — IdP trust near-miss). Redirect allow-list + client_nonce. |
| 12 | **Kubernetes (`v0.19.0`)** | TokenReview (or local keys); audience optional unless role sets it. Annotation→alias metadata gated; reserved keys blocked. `ns/name` alias can feed skipped templated-ACL slash class. |
| 13 | **Token store** | Orphan / custom ID / period sudo-gated; role orphan/period/CIDR non-inheritance is documented privilege model. `num_uses` parent cannot mint children. Root child requires root parent. `entity_alias` role allow-list/glob. `path_suffix` rejects `..`. Batch cannot be root/periodic/num_uses. |
| 14 | **ACL templating / globs** | Slash widening **skipped**. Beyond case/LIST/mount/`denied_parameters` type confusion — no new medium+ path matching E2E. |
| 15 | **Identity upsert** | Exact `"root"` reject + Sanitize→root on use is known ROOT CVE. Manual merge `mergePolicies=false`; auth-driven alias collision needs IdP/admin. External group membership refresh scoped by mount accessor (`router.go` stamps GroupAlias.MountAccessor). |
| 16 | **MFA (Duo/Okta/Ping)** | Still requires push/passcode unless Duo preauth `allow` (Duo-side). Username from entity / `username_format` via identitytpl. Enforcement match by entity/group/mount; nil entity + mount MFA fails closed. TOTP whitespace / pending TTL skipped. |
| 17 | **Namespace / chroot CE** | CE namespace helper is root-only stub; `adjustRequest` no-op. No cross-NS escape. Listener chroot is request stamp only. |

---

## Near-misses (not counted as medium+)

| Candidate | Why not medium+ here |
| --- | --- |
| Kerberos empty `UPNDomain` skips realm equality | Needs cross-realm keytab trust + colliding LDAP username; operator config |
| GitHub renew omits mount `token_policies` in `EquivalentPolicies` | Causes renew **failure**, not escalation |
| Okta / Kerberos case-exact user/group maps | Miss yields fewer policies (append model), unlike Radius `unregistered_user_policies` replacement |
| Cert OCSP AIA dial from leaf | CA-issued AIA or admin override; forged leaf needs skipped non-CA CN bug |
| JWT UserInfo overwrites ID-token claims | Same configured OP; user-editable UserInfo is IdP policy |
| OCI alias = role name (shared entity) | Intentional machine-auth model; MFA/entity sharing is design |
| Token role BoundCIDR non-inheritance | Documented role privilege model (prior notes) |
| Duo preauth `allow` | Duo-side policy, not Vault silent bypass |
| K8s `serviceaccount_name` alias with `/` | Feeds skipped templated ACL slash class |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Skip / already-documented honored | Full skip list above, including Radius case→unregistered and OpenLDAP LDIF from earlier 2026-12-30 passes |
