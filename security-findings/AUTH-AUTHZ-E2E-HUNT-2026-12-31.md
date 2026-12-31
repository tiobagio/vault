# AppSec review — AUTH/AUTHORIZATION E2E hunt (2026-12-31)

**Tree:** `/agent/repos/vault` @ `36d6397004e6e10d7fbe182ae74da9a73bb6ad37` (Vault **~1.18.0-beta1**)  
**Thoroughness:** very thorough  
**Bar:** NEW medium/high/critical with concrete end-to-end attack path, **not** already under `security-findings/*.md`, and **not** on the skip list.

**Skip list honored:** Identity ROOT (CVE-2025-5999); MFA TOTP whitespace (CVE-2025-6015); TOTP engine whitespace (CVE-2025-6014); SSH empty ValidPrincipals (CVE-2024-7594); Raft bootstrap DoS (CVE-2024-8185); Azure bound_locations forge (CVE-2025-3879); ACME SSRF (CVE-2026-5052) / unverified email/URI SAN; Raft join SSRF; KVv2 path traversal; DB static-role / Postgres schema SQLi; Cert SKID/AKID renew `&&` vs `||`; Cert CN (CVE-2025-6037); AppRole CIDR burn; ACL case (CVE-2026-89322); OIDC JSON group injection; AWS auth cache; audit→plugin RCE; templated ACL slash; userpass/LDAP lockout / username_as_alias MFA / bcrypt timing; Radius user case→unregistered escalation; OpenLDAP DisplayName LDIF; form-urlencoded RLQ role bypass; ACL denied_params type confusion.

**Attacker model:** unauthenticated or authenticated low-priv Vault client. Admin-config-only SSRF and documented privilege models discarded.

---

## Verdict

**NONE FOUND**

No new defendable medium+ E2E vulnerability was validated in this pass that is distinct from existing `security-findings/*.md` entries and outside the skip list.

---

## Method

Source tracing across the requested focus areas, including in-tree credential backends and pinned external auth modules from `go.mod`:

| Area | Surfaces |
| --- | --- |
| Auth login handlers | `builtin/credential/{approle,aws,cert,github,ldap,okta,radius,userpass,token}`; modules azure `v0.18.0`, gcp `v0.18.0`, jwt `v0.20.3`, kubernetes `v0.19.0`, kerberos `v0.12.0`, cf `v0.17.0`, alicloud `v0.18.0`, oci `v0.16.0` |
| ACL / policy / token / identity | `vault/acl.go`, `policy*.go`, `token_store.go`, `identity_store*.go`, `sdk/helper/policyutil` |
| Namespace / chroot / headers | `http/handler.go`, `http/handler_stubs_oss.go`, `vault/namespaces*.go`, `custom_response_headers.go` |
| MFA beyond TOTP whitespace | `vault/login_mfa.go` (Duo/Okta/Ping/TOTP validate, enforcement match, `sys/mfa/validate`) |
| Wrapping / cubbyhole | `vault/wrapping.go`, `logical_cubbyhole.go`, router cubbyhole salt/`CubbyholeID` |
| Case / Unicode / normalization | Auth map write vs login lookup; policy `SanitizePolicies`; entity/group `root` checks; ACL raw path |

---

## Checklist (outcomes)

| # | Focus | Outcome |
| --- | --- | --- |
| 1 | **AppRole** | Login HMAC secret-id; CIDR subset checks; renew no `EquivalentPolicies` (common machine-auth pattern — privilege retention after role policy shrink, not low-priv escalation). CIDR-before-use-count **skipped**. |
| 2 | **AWS auth** | IAM URL host forced / Action checks; role-tag policies must be subset of role. Beyond skipped cache CVE — no new cross-account path. |
| 3 | **Cert auth** | Non-CA CN / renew SKID/AKID / CN issues **skipped**. Constraint globs + OCSP fail-open are admin/CA trust. |
| 4 | **GitHub** | Org ID TOFU + sticky ID; team→PolicyMap. Renew compares mapped policies (can fail closed if mount `token_policies` diverge — not escalation). |
| 5 | **LDAP / Okta / userpass** | Policy maps append; case miss → fewer policies (unlike skipped Radius unregistered replacement). Lockout/MFA/bcrypt issues **skipped**. |
| 6 | **Radius** | User map case→unregistered **already documented / skipped**. |
| 7 | **JWT/OIDC (`v0.20.3`)** | Policies from role only. Empty `bound_audiences` rejects any `aud`. Azure `_claim_sources` **skipped**. UserInfo merges before `validateBoundClaims` (same OP — IdP trust near-miss). Float→`Itoa` truncation in `getClaim` can make `1.9` match bound `1` — needs fractional numeric authz claims from a trusted issuer; not defended as medium+ E2E here. |
| 8 | **Azure (`v0.18.0`)** | Classic `vm_name`/`resource_group_name` forge for `bound_locations` **skipped** (CVE-2025-3879). AppID/WIF path includes attacker `resource_group_name` in `rgChecks` and skips `BoundResourceGroups` when `wifMatch` — same vulnerable plugin pin / same fix lineage as CVE-2025-3879 (`verifyResourceGroup` claim bind); not filed as a separate novel finding. |
| 9 | **GCP / K8s / Kerberos / CF / Alicloud / OCI** | Bound checks + STS/host forcing as previously reviewed; Kerberos empty `UPNDomain` is config-dependent near-miss; K8s annotation metadata gated; OCI alias=role name by design. |
| 10 | **Token store** | Orphan/custom ID/period sudo-gated; `num_uses` parent cannot mint children; role `allowed_entity_aliases` lowercased for allow check; `allowed_policies*` sanitized. No new sudo/identity attach bypass. |
| 11 | **Identity** | Manual merge / external group refresh scoped by mount accessor. Beyond known ROOT — no new low-priv upsert. |
| 12 | **MFA** | Duo/Okta/Ping still require push/passcode (unless Duo preauth `allow` — Duo-side). `sys/mfa/validate` needs UUID + factor; NS must match cache. `LoginMFACreateToken` Role from validate ctx empty — only Ent lease-count role quotas; CE rate-limit only. TOTP whitespace / pending TTL **skipped**. |
| 13 | **Wrapping / cubbyhole** | Wrapping tokens only `response-wrapping`; JWT wrap ECDSA+`type=wrapping`; cubbyhole salt/`CubbyholeID` + `SanityCheck` `..`. No cross-token read. |
| 14 | **Namespace / headers / CORS / XFF** | CE stubs: no NS rewrite; non-empty NS path 403. XFF only after authorized addrs. CORS no credentials. |
| 15 | **ACL case / Unicode** | ACL case canonicalization **skipped**. No NFKC/homoglyph root bypass beyond skipped Identity ROOT. |

---

## Near-misses (not counted)

| Candidate | Why not medium+ here |
| --- | --- |
| JWT `getClaim` float64→`Itoa` truncation | Needs trusted issuer fractional numeric claim that truncates into a bound integer; uncommon authz shape |
| Azure AppID/`wifMatch` skips `Bound_resource_groups` | Same CVE-2025-3879 plugin lineage / fix (`verifyResourceGroup`); skip-adjacent |
| JWT/AppRole/Azure/K8s renew omit `EquivalentPolicies` | Token policy snapshot / machine-auth pattern; admin can revoke |
| MFA validate → empty Role on lease quota | CE has no lease-count quotas |
| OIDC UserInfo overwrites ID-token claims pre-`bound_claims` | Same configured OP; IdP profile trust |
| Kerberos empty `UPNDomain` | Needs cross-realm keytab + colliding LDAP user |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Skip / already-documented honored | Full skip list above |
