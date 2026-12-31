# AppSec review — Identity OIDC provider · wrapping · MFA pending · well-known · unauth HTTP (2026-12-31)

**Tree:** `/agent/repos/vault` @ `4fc5119f0ff6192009edcfbc81e8ef0e57383b5f` (Vault **~1.18.0-beta1** lineage, `main`)  
**Thoroughness:** very thorough  
**Bar:** NEW medium/high/critical with a concrete end-to-end attack path, **not** already under `security-findings/*.md`, and **not** on the skip list.

**Skip list honored:** Identity ROOT (CVE-2025-5999); MFA TOTP whitespace; Login MFA pending TTL (CVE-2026-92738); OIDC JSON group claim injection; templated ACL slash; form-urlencoded RLQ; ACL denied_params type confusion; Identity OIDC authorize UI `prompt=none` open redirect (validated in `UI-PHYSICAL-SHAMIR-SDK-2026-12-17.md`); ACME SSRF; raft join SSRF; KVv2 `../`; and other titles already present under `security-findings/`.

**Attacker model:** unauthenticated or authenticated low-priv Vault client. Admin-config-only SSRF and documented privilege models discarded.

**Priors skimmed (avoid rehash):** `FOCUS-WRAP-RAW-TOKEN-OIDC-HEADERS-2026-12-30.md`, `FOCUS-CUBBY-IDENTITY-MFA-QUOTA-NS-AGENT-UI-2026-12-30.md`, `HTTP-WRAP-RAW-LEASE-QUOTA-MFA-FORWARD-ROOT-2026-12-31.md`, `SECRETS-OIDC-TOKEN-CUBBY-2026-12-17.md`, `UI-PHYSICAL-SHAMIR-SDK-2026-12-17.md`, `AUTH-HTTP-ACL-OIDC-WRAP-2026-12-02.md`, `SSRF-FETCH-DESER-PATH-CMD-2026-12-18.md`.

---

## Verdict

**NONE FOUND**

No new defendable medium+ E2E vulnerability was validated in this pass that is distinct from existing `security-findings/*.md` entries and outside the skip list.

---

## Focus digs

### 1. Identity OIDC provider (`identity_store_oidc*.go`)

| Surface | Outcome |
| --- | --- |
| **Authorize** | `validRedirect` allow-list; non-loopback exact string; loopback port-agnostic (RFC 8252). Requires entity + assignment. PKCE required for public clients. Default policy grants authorize only. |
| **Token (unauth)** | Listed in `PathsSpecial.Unauthenticated` (`identity_store.go` 112–117). Confidential clients: constant-time secret compare **before** auth-code Get. Code bound to client/provider/`redirect_uri`. Access token is batch + `NoIdentityPolicies` + inline policy limited to that provider’s `userinfo`. |
| **Userinfo** | Bearer batch token required; client from `InternalMeta`; assignment re-checked; ACL via inline policy pins provider name (`GenericNameRegex` → no policy injection). |
| **Auth-code Get + defer Delete** | Non-atomic; concurrent redeem can double-issue same subject. Bound by client_secret and/or PKCE — hygiene, not privilege escalation (prior near-miss). |
| **`validRedirect` probes** | Decimal/`127.1`/hex IPs, userinfo `@`, path `../`, and non-bracket `0:0:…:1` do **not** match a `127.0.0.1`/`localhost`/`::1` allow entry. Case-sensitive hostname for non-loopback. No allow-list bypass found beyond intentional loopback port ignore. |
| **UI redirects (beyond skip)** | `prompt=none` already validated Medium — skipped. `_handleError` → `decodedRedirect` only after allow-list for attacker-triggerable paths; `invalid_redirect_uri` / `invalid_client_id` special-cased (no redirect). |

### 2. Response wrapping (`wrapping.go` + unwrap handlers)

| Surface | Outcome |
| --- | --- |
| **`validateWrappingToken`** | Possession of wrapping token; JWT path `ParseSigned` + ECDSA `Claims` + `type=wrapping`; policy must be solely `response-wrapping` / `control-group`. |
| **First- vs third-party unwrap** | Third-party uses body token; cubbyhole read keyed by wrapping token ID; use-count + revoke after third-party read. |
| **Unauth `wrapping/lookup`** | Unauthenticated path still requires a valid wrapping token via `validateWrappingToken`; returns TTL/creation metadata only. |
| **`wrapping/pubkey`** | Publishes wrapping JWT **public** key material — intentional. |
| **`HasSuffix(..., "sys/wrapping/unwrap")`** | Namespace-context special case for wrapping-only tokens; ACL still exact-path gated. No low-priv bypass. |

### 3. Login MFA (`login_mfa.go`) — Duo / Okta / Ping + pending redeem

| Surface | Outcome |
| --- | --- |
| **Duo / Okta / Ping** | Still require push/passcode unless Duo preauth `allow` (Duo-side policy). Username from entity / `username_format` templates — wrong-user push needs identity control (fatigue, not silent bypass). Okta poll `Href` strip + SDK `OrgUrl+url` concat fails closed for absolute hostile Hrefs (IdP trust). Ping `IDPURL` admin config. |
| **Pending redeem race** | `PopByKey` under mutex; failed validate pushes back; concurrent second validate gets invalid ID. TTL-not-checked-on-redeem **skipped** (CVE-2026-92738). |
| **Validate → token Role** | Empty Role on validate ctx vs Ent lease-count role quotas — CE has rate-limit only (prior near-miss). |
| **Push-back after token mint** | `LoginMFACreateToken` can return err from `ackLeaseQuota` after successful `RegisterAuth`; named-return defer would re-queue. CE typically has `Access == nil` so path does not fire; Ent-shaped edge only. |

### 4. Well-known `Destination` `../` escape

```139:166:vault/well_known_redirect.go
func (a *wellKnownRedirect) Destination(remaining string) (string, error) {
	// ...
	u := url.URL{
		Path: destPath + "/",
	}
	r, err := url.Parse(remaining)
	// ...
	dest := u.ResolveReference(r)
	dest.Path = strings.TrimSuffix(dest.Path, "/")
	return dest.String(), nil
}
```

`GetWellKnownRedirect` then `path.Join("/v1", dest)`. Remaining `../../../sys/raw` can rewrite into `/v1/sys/raw` (etc.). Absolute `http://evil.com` / `//evil.com` become odd `/v1/...` paths via Join, not browser open redirects (`handler.go` sets `URL.Path` and re-enters the mux).

**Why not medium+:** No in-tree `RequestWellKnownRedirect` registrant (only tests / stubs). Rewritten `/v1/...` still hits normal mux + ACL. Latent join quirk — reconfirmed near-miss.

### 5. Unauthenticated special paths (fetch / mutate)

| Path class | Outcome |
| --- | --- |
| OIDC discovery / JWKS / token | Public by design; token still needs code + secret/PKCE. |
| `sys/mfa/validate` | Needs unguessable UUID + live second factor. |
| `wrapping/lookup`, `wrapping/pubkey` | Token possession / public key only. |
| generate-root / rekey / unseal / raft bootstrap·join | Ceremony / share / skipped SSRF·DoS classes. |
| Metrics / pprof / in-flight | Listener flags, off by default. |
| No new unauth outbound URL fetch | Beyond skipped ACME/raft — not introduced by these identity/HTTP surfaces. |

---

## Near-misses (not counted as medium+)

| Candidate | Why below medium+ here |
| --- | --- |
| OIDC auth-code Get-then-defer-Delete race | Client secret and/or PKCE bind redeem; double issuance is same-subject hygiene |
| OIDC PKCE `plain` allowed | Weaker than S256; verifier still required for public clients |
| UI `_handleError` → allow-listed / pre-allow-list `server_error` | Attacker-triggerable errors after allow-list; storage `server_error` before allow-list not healthy-node reachable. Distinct from skipped `prompt=none` |
| Well-known `Destination` `../` / absolute remaining | Latent; no builtin registrant; ACL still applies |
| Wrapping JWT `ParseSigned` without explicit alg allow-list | go-jose ECDSA verifier rejects HS/none; TTL/`NumUses` still apply |
| MFA pending TTL ignore on `PopByKey` | **Skipped** (CVE-2026-92738) |
| MFA validate empty Role vs Ent LCQ | CE has no lease-count quotas |
| MFA push-back after quota-ack failure post-mint | Ent-shaped; CE `Access` typically nil |
| Okta MFA poll Href / Duo APIHostname / Ping IDPURL | Admin or IdP trust; SDK URL concat fails closed for absolute poll URLs |
| Default policy unwrap + wrapping-token possession | Possession is the capability |
| Unauth rekey / generate-root init | Availability / ceremony; completion needs threshold shares |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Skip / already-documented honored | Full skip list above, including OIDC `prompt=none`, MFA pending TTL, OIDC JSON group injection, wrapping/cubbyhole near-misses from prior passes |
