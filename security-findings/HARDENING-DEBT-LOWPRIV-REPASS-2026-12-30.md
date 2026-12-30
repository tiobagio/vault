# AppSec re-pass — hardening-debt surfaces (low-priv E2E bar) (2026-12-30)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage (`main`)  
**Thoroughness:** very thorough  
**Bar:** NEW medium+ with a real E2E path, **not** already in `security-findings/*.md`. Prefer unauthenticated or `read` on a creds/login/status path. Role-write equivalence does not count.

**Skip list honored:** ACME SSRF, raft join SSRF, Postgres schema SQLi, HANA/MSSQL username SQLi, Identity ROOT, SSH empty principals / allowed_users comma, KVv2 `../`, MFA TOTP whitespace / pending TTL, form-urlencoded RLQ, ACL case, LDAP case deny, denied_parameters type confusion, OIDC claim JSON injection, OIDC prompt=none redirect, plugin catalog jail, audit→plugin RCE, ES path.Join, JWT Azure `_claim_sources`, AppRole CIDR burn, Azure bound_locations, generate-root DoS, cert renew SKID/AKID, cert non-CA CN, LIST trailing-slash, mount slash, AWS auth cache, raft bootstrap DoS, lockout case, username_as_alias MFA, bcrypt timing, templated ACL slash, Radius unregistered case escalation, OpenLDAP DisplayName LDIF, audit log injection.

---

## Verdict: NONE

No new defendable medium-or-higher vulnerability with a concrete low-privilege E2E path was validated in this pass.

The strongest candidate — AD/OpenLDAP library `status` returning `borrower_client_token` — **failed live Vault E2E**. The value is a mount-salted token hash, not a reusable bearer token.

---

## Hunt results

### 1. AD secrets LDAP filter `userPrincipalName=%s`

**Sink is real.** `toString` interpolates filter values with no `EscapeLDAPValue`:

```114:123:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-secrets-ad@v0.18.0/plugin/client/client.go
// Ex. "(cn=Ellen Jones)"
func toString(filters map[*Field][]string) string {
	var fieldEquals []string
	for f, values := range filters {
		for _, v := range values {
			fieldEquals = append(fieldEquals, fmt.Sprintf("%s=%s", f, v))
		}
	}
	result := strings.Join(fieldEquals, ",")
	return "(" + result + ")"
}
```

Callers pass `serviceAccountName` into `UserPrincipalName`:

- Creds / rotate: `role.ServiceAccountName` (`path_creds.go` 190, `path_rotate_creds.go`)
- Library check-in / set create: stored set membership (`checkout_handler.go` 109, `path_checkout_sets.go` 160)

**Low-priv influence failed.** Creds and rotate take only a role name (`GenericNameRegex`). Checkout picks the next available stored account; the caller cannot supply the LDAP name. Check-in *does* accept `service_account_names`, but `LoadCheckOut` requires an existing `checkout/<name>` key (`checkout_handler.go` 146–151). A caller cannot plant that key without set-write. Set/role writers already choose the target UPN, so injection does not expand past role-write.

`UpdatePassword` also requires exactly one LDAP match (`client.go` 67–68), so multi-hit filters fail closed.

### 2. Azure secrets OData

`findRoles` / `findGroups` interpolate names into `roleName eq '%s'` / `displayName eq '%s'` (`vault-plugin-secrets-azure@v0.19.0/client.go` 287–294). Those lookups run only from `pathRoleUpdate` (`path_roles.go` 309–310). Creds-time `pathSPRead` uses stored `RoleID` / `ObjectID` (`path_service_principal.go` 147–155). A creds reader cannot supply the OData string.

### 3. RabbitMQ / Consul / Nomad / TOTP / AWS secrets

| Engine | Creds-time caller input | Result |
| --- | --- | --- |
| RabbitMQ | Role name only; username from template + `DisplayName` | rabbit-hole path-escapes user/vhost; tags/vhosts are role-write |
| Consul | Role name only; `DisplayName` only in token name | Policies from stored role |
| Nomad | Role name only; `DisplayName` only in token name | Policies/type from stored role |
| TOTP | Key name (`GenericNameWithAtRegex`) | Read/validate existing key; no injection sink |
| AWS secrets | Optional `role_arn` | Exact `StrListContains` against role allow-list (`path_user.go` 157); `normalizeDisplayName` strips charset |

### 4. SSH OTP / CA critical options / extension templates

- OTP `verify` is unauthenticated by design; storage key is `salt.SaltID(otp)` (`path_verify.go` 70–76). Path metacharacters never reach storage.
- Empty `allowed_critical_options` intentionally allows any user-supplied options (`path_roles.go` 233–239; `path_issue_sign.go` 288–301). Documented footgun; prior review already classified it as design.
- Empty `allowed_extensions` fails closed. Templated `default_extensions` render one identity value per map key (`path_issue_sign.go` 332–345); no comma-split widen of the skipped `allowed_users_template` class.

### 5. Cert auth OCSP / AIA / HTTP CRL

- OCSP dials `subject.OCSPServer` (leaf AIA) unless admin `ocsp_servers_override` is set (`sdk/helper/ocsp/client.go` 527–534). Login requires a chain to a registered CA, or a registered non-CA cert with public-key match (`path_login.go` 283–291). A low-priv client cannot choose the AIA URL without controlling issuance.
- HTTP CRL fetch uses the admin-configured CDP URL (`path_crls.go` 263–280; `backend.go` 152–153). No creds-time URL.

### 6. LDAP auth GetUserDN / group filters

Login uses `hashicorp/cap/ldap`. User and group templates escape username and DN (`cap/ldap@v0.0.0-20240403125925-c0418810d10e/client.go` 563–564, 806–815). In-tree `ldaputil` does the same (`sdk/helper/ldaputil/client.go` 227–236, 303, 356–357). No unescaped attacker username after bind.

### 7. AppRole accessors / wrap / CIDR beyond burn

Secret-id lookup is HMAC-indexed (`path_login.go` 162–173). Accessor read returns metadata, not the secret id (`path_role.go` 1876). Finite-use decrement-before-CIDR is the skipped burn bug. No additional low-priv accessor→secret or wrap confusion found.

### 8. Activity / sys/internal / metrics / pprof

Unauth metrics, pprof, and in-flight require listener flags (`http/handler.go` 221–244). Activity query/export are ACL paths. CE unauth `sys/internal` paths are UI mounts/messages/feature flags, not secret material.

### 9. Raft snapshot restore / unauth join beyond known SSRF

Restore writes the request body to a temp file (`logical_system_raft.go` 577–587); no user-controlled filesystem path. Join/bootstrap unauth SSRF/DoS are skip-list items. No new unauth join variant found.

### 10. UI XSS / postMessage / open redirects

- OIDC callback `postMessage` is accepted only when `event.origin === thisWindow.origin` and `event.data.source === 'oidc-callback'` (`ui/app/components/auth-jwt.js` 103–104).
- Snapshot service worker asks a same-origin window for the token over `MessageChannel` (`ui/lib/service-worker-authenticated-download/service-worker/index.js` 11–24). Cross-origin pages cannot subscribe to `navigator.serviceWorker` messages.
- `redirect_to` is passed to Ember `replaceWith` (`ui/app/routes/vault/cluster/redirect.js` 21–23), which resolves application routes. The skipped `prompt=none` open redirect remains the UI issue.

### 11. helper/forwarding / request forwarding

Standby forwards the reconstructed HTTP request over the cluster listener (`vault/request_forwarding.go` 339–375; `helper/forwarding/util.go` 128–167). Cluster TLS uses the cluster keyring. The active node re-runs normal token/ACL checks on the forwarded request. No auth confusion found for a remote unauth client.

### 12. MatchAllRegex + path.Clean beyond KVv2

KVv2 `encryptPath` still `paths.Clean`s (`sdk/helper/keysutil/encrypted_key_storage.go` 263) — skipped. Other `MatchAllRegex` sinks (cubbyhole, raw, leases, PKI OCSP, custom messages) persist literal keys and hit `StorageView.SanityCheck`, which rejects `..` (`sdk/logical/storage_view.go` 98–101). No second Clean/ACL mismatch E2E.

### 13. MongoDB / Redshift / MySQL CREATE USER + DisplayName

- MongoDB uses structured `createUser` commands (`plugins/database/mongodb/mongodb.go` 141–148). Username metacharacters do not become extra commands.
- MySQL default revoke interpolates `{{name}}` inside quotes (`plugins/database/mysql/mysql.go` 21–24, 180–181). Default template truncates DisplayName to 10 and the whole username to 32 (`mysql.go` 32). Creation statements in docs quote `'{{name}}'`. A DisplayName quote typically breaks `CREATE USER` so no lease is issued. `multiStatements` is off by default. No clean default-template privilege-escalation E2E.
- Redshift `call terminateloop('%s')` (`redshift.go` 451) is the known near-miss; default template truncates DisplayName to 8.

### 14. Identity OIDC provider

Server authorize enforces `validRedirect` exact match, with loopback port-agnostic compare (`identity_store_oidc_provider.go` 1716–1718; `identity_store_oidc_provider_util.go` 22–48). Token endpoint constant-time compares confidential client secrets (`identity_store_oidc_provider.go` 1962–1965) and binds code to client/provider/redirect_uri (2018–2035). Access tokens are batch tokens with inline policy limited to that provider’s userinfo and `NoIdentityPolicies` (2078–2101). Userinfo requires Bearer + batch token (2238–2252). No token confusion found.

---

## Strongest near-misses (failed medium+ E2E)

### A. AD / OpenLDAP library status returns `borrower_client_token`

**Why it looked like High:** checkout stores `req.ClientToken` and status returns it to any caller with `read` on `library/<set>/status`.

AD:

```76:80:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-secrets-ad@v0.18.0/plugin/path_checkouts.go
	newCheckOut := &CheckOut{
		IsAvailable:         false,
		BorrowerEntityID:    req.EntityID,
		BorrowerClientToken: req.ClientToken,
	}
```

```352:354:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-secrets-ad@v0.18.0/plugin/path_checkouts.go
		if checkOut.BorrowerClientToken != "" {
			status["borrower_client_token"] = checkOut.BorrowerClientToken
		}
```

Same pattern: `vault-plugin-secrets-openldap@v0.13.0/path_checkouts.go` 83–86 and 385–386.

**Why it failed live E2E:** Vault’s router salts `req.ClientToken` before any secrets backend except token/sys/identity/cubbyhole:

```685:686:vault/router.go
	default:
		req.ClientToken = re.SaltID(req.ClientToken)
```

Live test (Vault test cluster + local OpenLDAP, victim checkout, attacker with only `read` on `openldap/library/acct-team/status`):

1. Status returned a 40-char hex value, not the victim `hvs.` token.
2. Presenting that value as `X-Vault-Token` returned `403 invalid token`.
3. Victim cubbyhole stayed inaccessible to the attacker.

Plugin-only `HandleRequest` tests that inject a raw `ClientToken` do **not** model this router salt and must not be treated as E2E. The stored value is a mount-salted identifier used for check-in enforcement, not a reusable bearer secret. Returning a hash is hygiene debt (prefer accessor), not token theft.

### B. AD LDAP filter unescaped `service_account_name`

Real sink; weaponization needs set/role write, which already selects the target account. Check-in cannot introduce a new filter string unless that exact name is already managed.

### C. Azure OData quote breakout

Role-write only; writers can already supply `role_id` / `object_id`.

### D. MySQL / Redshift DisplayName quotes under default templates

Unsafe interpolation exists; default templates plus quoted `CREATE USER` fail a clean low-priv SQLi E2E. Same class as the skipped HANA/MSSQL username review.

### E. SSH empty `allowed_critical_options`

Documented: empty allow-list means any caller-supplied critical option, and a supplied map replaces defaults. Operator role config, not a silent bypass of a tighter default.

### F. Cert OCSP AIA dial

Requires a CA-issued leaf (or admin override). Forging a leaf needs the skipped non-CA CN class.

---

## Validation notes

| Check | Result |
| --- | --- |
| AD plugin `HandleRequest` status leak with raw `ClientToken` | Returns the injected string (plugin does not salt) |
| OpenLDAP plugin `HandleRequest` same | Same |
| Live Vault + OpenLDAP: status-only token reuses returned value | **Failed** — salted hash, `403 invalid token` |
| AD creds/checkout/rotate/check-in attacker control of LDAP filter | No low-priv path |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Strongest near-miss | Library status `borrower_client_token` — real field, but router-salted; live reuse failed |
| Other near-misses | AD filter / Azure OData role-write; DB DisplayName quoting; SSH critical-options footgun; OCSP AIA |
