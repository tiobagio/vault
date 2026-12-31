# AppSec review — lease / wrapping / token store / capabilities / MFA IDs / cubbyhole / UI / unauth (2026-12-31)

**Tree:** `/agent/repos/vault` @ `4fc5119f0ff6192009edcfbc81e8ef0e57383b5f` (Vault **~1.18.0-beta1** lineage)  
**Thoroughness:** medium  
**Bar:** NEW medium/high/critical with a concrete end-to-end attacker path, **not** already under `security-findings/*.md`, and **not** on the skip list.

**Skip list honored:** SSH OTP verify race, Identity ROOT, MFA TOTP whitespace, ACME SSRF, raft join SSRF, Postgres schema SQLi, KVv2 `../`, ACL case/LIST/mount/denied_params, OIDC JSON injection, OIDC `prompt=none` redirect, plugin catalog jail, audit RCE, ES `path.Join`, JWT Azure claim sources, Radius case, OpenLDAP LDIF, form RLQ bypass, AppRole CIDR, Azure `bound_locations`, cert CN/SKID, generate-root DoS, HANA/MSSQL username SQLi, SSH empty/comma principals.

**Attacker model:** unauthenticated or authenticated low-priv Vault client. Documented privilege models (lease-ID secrecy, wrapping-token possession, sudo/role ACL) discarded.

---

## Verdict

**NONE**

No new defendable medium+ E2E vulnerability was validated in this pass that is distinct from existing `security-findings/*.md` entries and outside the skip list.

---

## Hunt results

### 1. Lease IDOR / revoke-prefix / lookup cross-token

| Check | Result |
| --- | --- |
| Lease ID entropy | `base62.Random(TokenLength)` with `TokenLength=24` (`vault/expiration.go` Register) |
| `sys/leases/lookup` | Default policy; returns times only (`handleLeaseLookup` / `FetchLeaseTimes` / `leaseTimesForExport`) |
| `sys/leases/renew` | Default policy; no ownership check — **by design** (lease ID is the capability). Renew of token leases rejected |
| `sys/leases/revoke` | Not in default policy |
| `sys/leases/lookup/*` list | Root (`logical_system.go` PathsSpecial.Root) |
| revoke-prefix / revoke-force | Root; prefix walk stays in the namespace lease view; `StorageView.SanityCheck` rejects `..` |

Cross-token lookup/renew of a known lease ID is the documented model, not an authz bug. Lease IDs are not guessable at medium+.

### 2. Response wrapping unwrap cross-token / JWT wrap forgery

| Check | Result |
| --- | --- |
| Unwrap / lookup / rewrap | `validateWrappingToken` before handler (`request_handling.go` ~686–697) |
| JWT wrap | `jwt.ParseSigned` + `Claims(&wrappingJWTKey.PublicKey)` + `type=wrapping`; inner ID then `IsWrappingToken` |
| `IsJWT` | Namespaced/service tokens (`hvs.` / `s.`) excluded by dot-position checks |
| First-party unwrap | Wrapping token is `ClientToken`; `UseToken` locks and marks `NumUses=-1` before cubbyhole read |
| Third-party unwrap | `UseTokenByID` on the wrapping token **before** cubbyhole read; concurrent second use fails closed |
| Lookup | Returns wrap metadata only (`creation_ttl` / `creation_time` / `creation_path`) |

Unwrap without the wrapping token (or a Vault-signed wrapping JWT) was not found. Possession of a wrapping token remains the capability.

### 3. Token store: orphan, create, role `allowed_policies`

| Check | Result |
| --- | --- |
| `no_parent` | Sudo required (`token_store.go` ~3019–3024) |
| `create-orphan` | Separate ACL path |
| Custom ID / period | Sudo required |
| Child policies | Subset of parent unless sudo, except token-role allowed/disallowed rules |
| Role `allowed_policies` / globs | Sanitized; requested policies must match allow list/glob and miss deny list/glob |
| `root` child | Parent must already have `root` |
| `num_uses` parent | Cannot mint children |
| `entity_alias` | Role + allow-list/glob only |

No low-priv orphan or policy-escalation path beyond the documented token-role privilege model.

### 4. `sys/capabilities-self` vs other; sudo path gaps

| Check | Result |
| --- | --- |
| `capabilities-self` | Forces `req.ClientToken`; default policy |
| `capabilities` / `capabilities-accessor` | Require ACL; query another token/accessor only with that privilege |
| Root/sudo paths | `auth/*`, audit, raw, remount, revoke-prefix/force, lease list, seal/step-down, etc. |
| `sys/mounts` | Not sudo in this tree; auth enable remains `auth/*` root. Matches documented secrets-mount model |

No capabilities-self confusion or new unprivileged sudo gap.

### 5. MFA pending login request ID predictability / reuse across namespaces

| Check | Result |
| --- | --- |
| ID generation | `uuid.GenerateUUID()` (`request_handling.go` ~1781) |
| Redeem | `sys/mfa/validate` pops by ID; NS ID must match `cachedResponseAuth.RequestNSID` (`login_mfa.go` ~727–729) |
| CE namespaces | OSS tree has no cross-NS surface |

IDs are UUID-random. Cross-namespace reuse is not reachable in this CE checkout. MFA pending TTL (CVE-2026-92738) is already documented and was not re-filed.

### 6. Cubbyhole cross-token via salt confusion

Router (`vault/router.go` ~650–683):

- Root NS tokens **without** `hvs.`/`s.` prefix (custom IDs): double-salt `ClientToken`
- Otherwise: `te.CubbyholeID` (generated at create for prefixed / non-root tokens)
- Batch tokens rejected
- Backend keys are `ClientToken + "/" + path`; `SanityCheck` rejects `..`

Custom token IDs cannot use `hvs.`/`s.` prefixes. Salt is SHA/HMAC hex, not attacker-chosen. No cross-token cubbyhole read.

### 7. UI XSS / open redirect beyond OIDC `prompt=none`

| Check | Result |
| --- | --- |
| KV diff | `jsondiffpatch` HTML passed through `sanitized-html` (DOMPurify) |
| Custom messages | Ember-escaped title/body; Ent-only banners |
| `redirect_to` | Ember `replaceWith` in-app routes |
| OIDC `_handleError` → `decodedRedirect` | Prior near-miss; `invalid_redirect_uri` / `invalid_client_id` special-cased; other errors generally occur after server allow-list |
| JWT `window.open(authUrl)` | `auth_url` from Vault role/OIDC config (admin) |

No new stored/reflected XSS or open redirect beyond skipped `prompt=none`.

### 8. Unauthenticated endpoints that return secrets or mutate state unsafely

Re-traced `PathsSpecial.Unauthenticated` plus HTTP mux routes outside `handleLogical`:

| Surface | Result |
| --- | --- |
| wrapping/lookup, wrapping/pubkey | Lookup still requires a valid wrapping token; pubkey is public material |
| mfa/validate | Needs UUID + second factor |
| decode-token | Needs generate-root encoded token + OTP |
| internal/ui/mounts | Unauth lists only `listing_visibility=unauth` mounts; type/description/options |
| internal/ui/mounts/* | Handler requires a valid token via `fetchACLTokenEntryAndEntity` |
| authenticated-messages | Empty list unless `LookupToken` succeeds |
| PKI cert/CA/CRL/OCSP | Public PKI material; serial regex `[0-9A-Fa-f-:]+` |
| SSH verify / public_key | Verify race already documented — skipped |
| OIDC provider token | Client auth + code/PKCE binding |
| generate-root / rekey / raft join / ACME | Skip list |
| DR secondary promote/disable | Listed unauth for Ent DR; CE has no handlers (`entUnauthenticatedPaths` empty) |

No new unauthenticated secret leak or unsafe state mutation beyond skipped items.

---

## Near-misses (not counted)

| Candidate | Why below medium+ here |
| --- | --- |
| Default-policy lease renew/lookup by lease ID | Documented; IDs treated as secrets |
| Wrapping unwrap by wrapping-token possession | Bearer wrapping token is the capability |
| Token-role `allowed_policies` disjoint from parent | Role ACL is the privilege grant |
| OIDC UI `_handleError` redirect | Prior near-miss; distinct from skipped `prompt=none` |
| MFA pending TTL not checked on redeem | Already documented CVE-2026-92738 |
| Seal-status unredacts cluster fields for any valid token | Informational; prior near-miss |
| Role-based RLQ JSON parse before quota | Form-urlencoded role bypass already documented; JSON parse only when role quotas exist |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Skip / already-documented honored | Full skip list above |
