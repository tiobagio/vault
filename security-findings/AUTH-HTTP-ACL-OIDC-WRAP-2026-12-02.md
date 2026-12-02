# AppSec review — auth / http / ACL / OIDC / wrapping

**Tree:** `main` @ Vault 1.18.0-beta1 lineage  
**Scope:** AppRole, GitHub, Okta, Radius, token store; `http/` CORS/CSRF/headers/redirects; ACL/sudo/namespace; Identity OIDC provider; response wrapping/cubbyhole  
**Bar:** Only NEW medium+ with concrete E2E path. Excluded known issues per prompt (ACME SSRF, raft join SSRF, KVv2 `../`, AWS auth cache, audit→plugin RCE, identity ROOT, MFA/TOTP whitespace, SSH empty principals, raft bootstrap DoS, cert CN/renew, userpass/LDAP lockout case, username_as_alias MFA, userpass bcrypt timing).

---

## Validated finding

### 1. AppRole finite `secret_id_num_uses` consumed before CIDR checks — Medium

| Field | Value |
| --- | --- |
| **Title** | AppRole login decrements/deletes finite secret IDs before CIDR enforcement |
| **Severity** | **Medium** |
| **Attacker** | Unauthenticated client who knows a valid `role_id` + `secret_id` but is outside `secret_id_bound_cidrs` / secret-ID `cidr_list` |
| **Controlled input** | `POST /v1/auth/approle/login` with stolen/leaked credentials from a disallowed source IP |
| **Path** | Login → HMAC lookup succeeds → **use-count mutated** → CIDR check fails → credential already burned |
| **Impact** | Bypass of CIDR as integrity protection for limited-use secret IDs: attacker permanently invalidates single-use (or drains multi-use) secret IDs without ever authenticating, causing auth DoS for legitimate in-CIDR clients |
| **Primary location** | `builtin/credential/approle/path_login.go` |

#### Attack path

1. Operator configures AppRole with `secret_id_bound_cidrs` (and/or per-secret `cidr_list`) and finite `secret_id_num_uses` (often `1` for CI/CD).
2. Attacker obtains `role_id` + `secret_id` (log leak, misdelivered wrap, backup) but cannot originate traffic from the allowed CIDR — CIDR is the remaining control.
3. Attacker calls login from an outside IP.
4. For `SecretIDNumUses > 0`, login **deletes** (when uses==1) or **decrements** the secret ID **before** secret-ID CIDR and role CIDR checks.
5. Login returns CIDR denial, but the secret ID is gone/depleted.
6. Legitimate host inside the CIDR then fails with `invalid role or secret ID`.

Unlimited-use secret IDs (`secret_id_num_uses=0`) are unaffected (CIDR checked without mutation).

#### Evidence

```277:329:builtin/credential/approle/path_login.go
			if entry.SecretIDNumUses == 1 {
				// Delete the secret IDs accessor first
				err = b.deleteSecretIDAccessorEntry(ctx, req.Storage, entry.SecretIDAccessor, role.SecretIDPrefix)
				// ...
				err = req.Storage.Delete(ctx, entryIndex)
				// ...
			} else {
				// If the use count is greater than one, decrement it ...
				entry.SecretIDNumUses -= 1
				// ... Put ...
			}

			// Ensure that the CIDRs on the secret ID are still a subset of that of
			// role's
			err = verifyCIDRRoleSecretIDSubset(entry.CIDRList, role.SecretIDBoundCIDRs)
			// ...
			// If CIDR restrictions are present on the secret ID, check if the
			// source IP complies to it
			if len(entry.CIDRList) != 0 {
				belongs, err := cidrutil.IPBelongsToCIDRBlocksSlice(req.Connection.RemoteAddr, entry.CIDRList)
				if err != nil || !belongs {
					return logical.ErrorResponse(...), nil
				}
			}
```

Role-level CIDR is also checked only **after** that block (`path_login.go` ~335–347), so the same burn occurs when only `role.SecretIDBoundCIDRs` is set.

Independent tests (PASS on this tree):

- `go test ./builtin/credential/approle/ -run TestIndependent_AppRole_CIDRRejectBurnsSecretIDUses -count=1`
- `go test ./builtin/credential/approle/ -run TestIndependent_AppRole_RoleCIDRRejectBurnsSecretIDUses -count=1`

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Finite `secret_id_num_uses` (≥1) | Yes |
| CIDR binding on role and/or secret ID | Yes (for the security-control bypass story) |
| Knowledge of `role_id` + `secret_id` | Yes |
| Ability to reach Vault API from outside allowed CIDR | Yes |

---

## Areas reviewed — no additional new medium+ E2E

| Area | Outcome |
| --- | --- |
| GitHub auth | Org ID TOFU + team name/slug policy mapping; needs valid GH token in org. `base_url` is admin trust. No new impersonation path. |
| Okta auth | Unauthenticated `verify/:nonce` returns number-challenge answer by design (CLI UX); nonce is 20-char base62. Password still required; not MFA bypass alone. |
| Radius auth | Username/password forwarded to configured RADIUS; policies from local user map / unregistered defaults. AliasLookahead uses body `username` only (lockout N/A — radius not in lockout auth methods). |
| Token store | Orphan / custom ID / period / policy subset / root child still sudo/root gated. `path_suffix` rejects `..`. Role `entity_alias` gated by `allowed_entity_aliases`. BoundCIDR non-inheritance under roles is documented privilege model. |
| `http/` CORS/CSRF | CORS reflects Origin only when enabled; no `Access-Control-Allow-Credentials`; header tokens. Standby `Location` uses configured leader host + request path. `X-Vault-Namespace` via `Header.Set` (no CR/LF injection). |
| ACL / sudo / namespace | No new unprivileged escape beyond excluded Identity `ROOT` + KVv2 `../`. |
| Identity OIDC provider | `redirect_uri` allow-list (loopback port-agnostic); PKCE required for public clients; auth code single-use + client binding. |
| Wrapping / cubbyhole | JWT signature + token-store TTL/uses; unwrap/lookup/rewrap validate wrapping token. No novel unwrap bypass. |
| Well-known API redirect | `Destination` uses `url.ResolveReference` and allows `../` to rewrite into other `/v1/...` paths, but rewritten requests still pass normal auth/ACL; no unauthenticated privilege gain over direct paths. Near-miss only. |
EOF