# AppSec review — HTTP / wrapping / raw / lease / quota / MFA / UI / CORS / forwarding / generate-root / unseal / raft / plugin catalog (2026-12-31)

**Tree:** `/agent/repos/vault` @ `834e5ef4e47ce925d73ca6de84939097064a9536` (Vault **~1.18.0-beta1** lineage)  
**Thoroughness:** very thorough  
**Bar:** NEW medium/high/critical with a concrete end-to-end attacker path, **not** already under `security-findings/*.md`, and **not** on the skip list.

**Prior notes skimmed (avoid rehash):** `*2026-12-30*.md`, `*2026-12-17*.md`, `*HTTP*`, `AUTH-AUTHZ-E2E-HUNT-2026-12-31.md`, `INJECTION-SSRF-DESER-PATH-SECRETS-2026-12-31.md`, HANA/MSSQL and DB template reviews.

**Skip list honored:** raft bootstrap DoS, raft join SSRF, ACME SSRF, wrap/raw `protectedPaths` already reviewed safe for low-priv, CORS/UI asset issues already reviewed, form-urlencoded RLQ role bypass (documented), Identity ROOT, TOTP whitespace, plugin catalog `Get` jail (CVE-2026-105816 / documented High), generate-root/rekey DoS, Postgres schema SQLi, HANA/MSSQL username SQLi class, etc.

**Attacker model:** unauthenticated or authenticated low-priv Vault client. Admin-config-only SSRF and documented privilege models discarded.

---

## Verdict

**NONE FOUND**

No new defendable medium+ E2E vulnerability was validated in this pass that is distinct from existing `security-findings/*.md` entries and outside the skip list.

---

## Focus digs (requested)

### 1. JWT auth `getClaim` float→string truncation / type confusion

**Code:** `vault-plugin-auth-jwt@v0.20.3` `claims.go`

```55:66:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-auth-jwt@v0.20.3/claims.go
	// The claims unmarshalled by go-oidc don't use UseNumber, so there will
	// be mismatches if they're coming in as float64 since Vault's config will
	// be represented as json.Number. If the operator can coerce claims data to
	// be in string form, there is no problem. As an alternative, we try to
	// intelligently convert float32 and float64 to json.Number:
	switch v := val.(type) {
	case float32:
		return json.Number(strconv.Itoa(int(v)))
	case float64:
		return json.Number(strconv.Itoa(int(v)))
	}
```

**Behavior:** `1.9` → `json.Number("1")`. Out-of-range / NaN / Inf become the Go `int` conversion sentinel (`-9223372036854775808`). Truncation is applied **only** to a top-level float claim; list elements stay `float64` and then fail `json.Number` equality (availability footgun, not bypass).

**Bound-claim path:** `validateBoundClaims` → `getClaim` → `normalizeList` → `matchFound` (`==` for non-glob). Non-glob numeric bound values from the Vault API are `json.Number`, so truncated `1.9` can match bound `1`.

**Why not medium+ E2E:** Weaponization needs a **trusted issuer** to emit a fractional numeric authz claim that truncates into an allowed integer. Attacker-controlled UserInfo overwrite is same-OP IdP profile trust (prior near-miss). Glob matching does not treat `json.Number` as `string`, so truncation does not open glob widening. Already recorded as near-miss in `AUTH-AUTHZ-E2E-HUNT-2026-12-31.md`.

---

### 2. MFA validate empty `Role` → lease-count quota bypass

**Code traces:**

- `MFACachedAuthResponse` stores path/NS/auth/IP — **not** role (`vault/core.go` ~3812–3820).
- Two-phase MFA caches auth then returns early **before** `LoginCreateToken` role resolution (`vault/request_handling.go` ~1801–1822, 1838–1842).
- `LoginMFACreateToken` reads `CtxKeyRequestRole` from the **validate** request context (`vault/login_mfa.go` ~794–806). `sys/mfa/validate` is not a login path that runs `DetermineRoleFromLoginRequest`, so `role` is typically `""`.

**CE:** `vault/quotas/quotas_util.go` (`//go:build !enterprise`) — `quotaTypes()` is rate-limit only; lease-count APIs are stubs/`panic` placeholders. Empty Role cannot bypass a lease-count role quota that does not exist in this tree.

**Ent note (present in shared code, not exploitable here):** On Enterprise, empty Role on MFA completion would evaluate mount/NS lease-count quotas instead of a tighter role-scoped lease-count quota for the original login role. That is a real code-shape gap for Ent operators using role-scoped LCQ + login MFA; it is **not** a CE medium+ and is not newly filed as a standalone validated finding against this OSS tree.

---

### 3. Auth renewal without `EquivalentPolicies` (privilege retention)

| Method | Renew policy check |
| --- | --- |
| userpass / ldap / okta / radius / cert / github | `policyutil.EquivalentPolicies(...)` |
| AppRole | role existence + TTL refresh only (`approle/path_login.go` ~389–412) |
| JWT/OIDC (`v0.20.3`) | role existence + TTL refresh only (`path_login.go` ~207–226) |
| Azure / K8s (pinned modules) | same machine-auth renew pattern (no `EquivalentPolicies` on renew) |

**Why not medium+:** Token policies are snapshotted at login; renew retaining them after role tighten is the documented machine-auth model. Admin can revoke/tidy. Divergence from userpass-style methods is intentional for role-based machine auth, not a low-priv escalation path. Prior near-miss.

---

### 4. MSSQL `USE [%s]` / database-name injection

**Sink (real):**

```412:421:plugins/database/mssql/mssql.go
const dropUserSQL = `
USE [%s]
IF EXISTS
  (SELECT name
   FROM sys.database_principals
   WHERE name = N'%s')
BEGIN
  DROP USER [%s]
END
`
```

`dbName` comes from `sp_msloginmappings` (`mssql.go` ~280–301), not from a Vault role field the low-priv creds reader can write. Bracket breakout + `go-mssqldb` multi-statement `ExecContext` is real.

**Why not medium+:** Creating/renaming a hostile database name needs `CREATE DATABASE` / elevated DDL uncommon under default creation SQL (contrast Postgres owned-schema pattern that **was** validated High). Username interpolation in the same template remains the skipped HANA/MSSQL username class. Role writers who can set custom statements already have DB-admin equivalence. Prior near-miss / skip-adjacent.

---

### 5. Plugin catalog / mount path jail

**Plugin catalog `Get` skips Set’s `EvalSymlinks` jail** (`plugin_catalog.go` ~908–912 vs Set ~948–979): already documented High (`UNDERREVIEWED-VALIDATED-2026-12-02.md` / CVE-2026-105816). Needs snapshot/`sys/raw` barrier write. **Skipped.**

**Mount paths:** `validateMountPath` requires `path.Clean` equality and printable chars (`logical_system.go` ~1854–1874). No new jail escape from mount/remount APIs for low-priv callers (mount write is privileged).

---

### 6. `X-Forwarded-For` trusted incorrectly for auth CIDR

**Code:** `http/handler.go` `WrapForwardedForHandler` (~515–603).

- XFF is applied only after `RemoteAddr` matches `x_forwarded_for_authorized_addrs`.
- If not authorized and `reject_not_authorized` is false (default), headers are **ignored** and the real peer address is kept.
- AppRole/token `BoundCIDRs` consume `req.Connection.RemoteAddr` post this rewrite (`approle/path_login.go`, `request_handling.go` ~261–278).

**Forwarding:** standby copies already-processed `RemoteAddr` into the RPC payload (`helper/forwarding/util.go` ~69–74, 133–138). Leader re-serves via cluster handler; default non-reject path does not let a remote client spoof CIDR without being an authorized proxy (or a compromised HA peer — cluster trust).

**Why not medium+:** Misconfigured trusted-proxy lists are operator trust, not remote unauth E2E. Prior reviews agree.

---

### 7. `sys/generate-root`, rekey, unseal — race / authz gaps

| Surface | Authz / race notes |
| --- | --- |
| generate-root init/update/cancel | Unauthenticated by design; progress needs threshold shares + matching nonce |
| OTP | Returned only on init when server-generated; `GenerateRootConfiguration` strips OTP on later GET (`generate_root.go` ~109–129; `http/sys_generate_root.go` ~84) |
| Encoded token | Returned to the client that submits the final share |
| Cancel / re-init | Availability / ceremony-hijack class — **skipped** (generate-root DoS) |
| Rekey | Same unauth init/update; completion still needs threshold current shares |
| Unseal | Share-authenticated; sealed check; migrate/raft-join guards; duplicate-share checks on generate-root/rekey paths |
| Seal | Root via `RootPrivsRequired` |

No new authz gap that yields root without threshold material or without the skipped DoS class.

---

### 8. Other under-reviewed HTTP / wrap / raw / lease / raft / UI / CORS paths

Re-traced against prior HTTP/wrap docs; no new medium+:

| Area | Outcome |
| --- | --- |
| Response wrapping / cubbyhole | Wrapping policy + JWT ECDSA/`type=wrapping`; cubbyhole salt/`CubbyholeID`; `SanityCheck` rejects `..` |
| `sys/raw` `protectedPaths` | keyring + local cluster info only; root/`rawEnabled`; plugin-catalog write gap is skipped High |
| Leases renew/lookup | Default policy + lease-ID secrecy by design; revoke-prefix sudo |
| Rate-limit quotas | Form-urlencoded role bypass already documented; empty `ClientAddress` fails closed |
| CORS | Reflect allow-list/`*`; **no** `Access-Control-Allow-Credentials` |
| UI static | `UIAssetWrapper` index fallback on `ErrNotExist` only; no FS escape |
| Raft snapshot HTTP | ACL-gated `sys/storage/raft/snapshot{,-force}`; join/bootstrap SSRF/DoS skipped |
| Well-known redirect `../` | Latent join quirk; no in-tree registrant; rewritten path still ACL-gated |

---

## Near-misses (not counted)

| Candidate | Why below medium+ here |
| --- | --- |
| JWT float truncation into bound integer | Needs trusted issuer fractional authz claim |
| MFA validate empty Role vs Ent role LCQ | CE has no lease-count quotas; Ent-shaped gap only |
| JWT/AppRole/Azure/K8s renew omit `EquivalentPolicies` | Token snapshot / machine-auth model; revoke exists |
| MSSQL `USE [%s]` dbName from mappings | Needs elevated DDL uncommon vs Postgres schema pattern |
| Plugin catalog `Get` jail skip | Already documented High — skipped |
| XFF / forwarded client cert | Requires authorized forwarder trust |
| Unauth generate-root/rekey cancel·init | Skip-list availability / ceremony class |
| MFA validate uses validate-request IP for Duo | BoundCIDRs still on token for later use; Duo risk signal only |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Skip / already-documented honored | Full skip list above, including wrap/raw/lease/CORS/UI near-misses and plugin-catalog jail |
