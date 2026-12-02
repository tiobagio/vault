# Auth/authorization focus review — validated medium+ findings

**Tree:** `/agent/repos/vault` @ `84ad297173d8e3777c0e72cc2156cf6eda69ffe6`  
**Method:** Independent Go source E2E tracing + local experiments (`pquerna/otp` TrimSpace; `SanitizePolicies` / `StrListContains`; `TestIndependent_ACL_*` / AppRole / cert renew).  
**Bar:** Only findings with a defendable end-to-end attack path. Speculative issues omitted.

Azure / JWT credential plugins are **not present** in this OSS tree’s `builtin/credential/` (OIDC is Identity-provider side under `vault/`). Namespace isolation is CE-stubbed (`adjustRequest` no-op) — no cross-NS medium+ path found. Wrapping unwrap requires a valid wrapping token / JWT signature — no novel unwrap bypass found.

---

## 1. Identity entity/group `ROOT` → root ACL (CVE-2025-5999) — High

| Field | Value |
| --- | --- |
| **Title** | Case-sensitive root deny on identity policies; request path lowercases to built-in root |
| **Severity** | **High** |
| **Attacker** | Non-root principal with write on root-namespace `identity/entity` and/or `identity/group` |
| **Controlled input** | `policies: ["ROOT"]` (any casing/spacing that is not exactly `"root"`) |
| **Reach** | `POST /v1/identity/entity` (or update / group twin) → next API call with an already-issued entity-bound token |
| **Impact** | Live entity-bound token inherits built-in `root` for remaining TTL (full ACL bypass) |
| **Primary location** | `vault/identity_store_entities.go` |

### Attack path

1. Attacker is an identity admin (not root) in the **root** namespace and already holds (or targets) a token with `EntityID` set.
2. Writes `"policies":["ROOT"]` on that entity (or a group containing it).
3. Write-time check is exact `strutil.StrListContains(..., "root")` → allows `ROOT` / `Root` / `" root "`.
4. Entity path keeps case (`RemoveDuplicates(..., false)`). Group path uses `RemoveDuplicatesStable(..., true)` (case-insensitive dedupe) but **stores the original string**; same exact `"root"` check still allows `ROOT`.
5. Login minting rejects already-root identity policies (`auth methods cannot create root tokens`). Escalation is **post-login policy update** against a live token.
6. On the next request, `fetchACLTokenEntryAndEntity` merges identity policies through `policyutil.SanitizePolicies` → lowercases/trims → collapses to `["root"]`.
7. `PolicyStore.GetPolicy` special-cases ACL name `root` in the root namespace; `NewACL` sets `a.root = true`; `AllowOperation` fast-paths allow-all.

Independent experiment on this tree’s `SanitizePolicies` / `StrListContains` semantics:

| Input | Exact `"root"` blocked? | After sanitize | Exploitable |
| --- | --- | --- | --- |
| `ROOT` | no | `[root]` | yes |
| `Root` | no | `[root]` | yes |
| ` root ` | no | `[root]` | yes |
| `root` | yes | `[root]` | no (write rejected) |

### Evidence

```355:363:vault/identity_store_entities.go
		entityPoliciesRaw, ok := d.GetOk("policies")
		if ok {
			entity.Policies = strutil.RemoveDuplicates(entityPoliciesRaw.([]string), false)
		}

		if strutil.StrListContains(entity.Policies, "root") {
			return logical.ErrorResponse("policies cannot contain root"), nil
		}
```

```249:257:vault/identity_store_groups.go
	policiesRaw, ok := d.GetOk("policies")
	if ok {
		group.Policies = strutil.RemoveDuplicatesStable(policiesRaw.([]string), true)
	}

	if strutil.StrListContains(group.Policies, "root") {
		return logical.ErrorResponse("policies cannot contain root"), nil
	}
```

```300:302:vault/request_handling.go
	for nsID, nsPolicies := range identityPolicies {
		policyNames[nsID] = policyutil.SanitizePolicies(append(policyNames[nsID], nsPolicies...), false)
	}
```

```51:64:sdk/helper/policyutil/policyutil.go
		policies[i] = strings.ToLower(strings.TrimSpace(p))
		// ...
		if policies[i] == "root" {
			policies = []string{"root"}
```

```104:113:vault/acl.go
		if policy.Name == "root" {
			if ns.ID != namespace.RootNamespaceID {
				return nil, fmt.Errorf("root policy is only allowed in root namespace")
			}
			// ...
			a.root = true
		}
```

```355:367:vault/acl.go
	if a.root {
		ret.Allowed = true
		ret.RootPrivs = true
		ret.IsRoot = true
		// ...
		return
	}
```

**Why exploitable (not just unsafe-looking):** Write path and read/eval path disagree on policy-name normalization. The deny only matches exact `"root"`; evaluation always lowercases before treating the name as the built-in root policy. Child namespaces cannot receive root (`NewACL` rejects), which bounds blast radius to the root namespace but does not remove the High impact there.

---

## 2. Login MFA TOTP reuse + rate-limit reset via whitespace (CVE-2025-6015) — Medium

| Field | Value |
| --- | --- |
| **Title** | Login MFA TOTP used-code / rate-limit keys use raw passcode; validator TrimsSpace |
| **Severity** | **Medium** |
| **Attacker** | Client mid login-MFA who knows or has already used a valid TOTP once |
| **Controlled input** | Whitespace variant of the same passcode (`"123456 "`, `"\t123456"`, …) on MFA validate |
| **Reach** | First factor succeeds → `POST …/sys/mfa/validate` with padded OTP |
| **Impact** | Replay MFA inside the validity window; successful padded replay also `Delete`s the per-entity attempt counter |
| **Primary location** | `vault/login_mfa.go` |

### Attack path

1. MFA validate parses passcodes via `parseMfaFactors` with **no** trim.
2. `validateTOTP` builds `usedName = configID + "_" + passcode` from the raw string and checks the used-code cache.
3. `totplib.ValidateCustom` → `hotp.ValidateCustom` does `strings.TrimSpace(passcode)` before compare, so padded variants validate as the same OTP.
4. On success, the padded string is stored as used, and `usedCodes.Delete(rateLimitID)` resets MaxValidationAttempts.

Local check against this tree’s `pquerna/otp` (`v1.2.1-0.20191009055518-468c2dd2b58d`): `"773372"`, `" 773372"`, `"773372 "`, `"\t773372"`, `"773372\n"` all return `ok=true`.

Same TrimSpace / used-cache mismatch exists in the TOTP secrets engine (`builtin/logical/totp/path_code.go`) — once-per-period anti-reuse bypass for consumers of `totp/code/:name` (CVE-2025-6014).

### Evidence

```2320:2398:vault/login_mfa.go
	passcode := mfaFactors.passcode
	usedName := fmt.Sprintf("%s_%s", configID, passcode)
	_, ok := usedCodes.Get(usedName)
	// ...
	valid, err := totplib.ValidateCustom(passcode, key, time.Now(), validateOpts)
	// ...
	err = usedCodes.Add(usedName, nil, validityPeriod)
	usedCodes.Delete(rateLimitID)
```

`github.com/pquerna/otp/.../hotp/hotp.go`:

```go
func ValidateCustom(passcode string, counter uint64, secret string, opts ValidateOpts) (bool, error) {
	passcode = strings.TrimSpace(passcode)
```

**Why exploitable:** Replay protection and rate limiting key on a different string than the cryptographic validator accepts. One observed OTP yields many distinct cache keys that still verify.

---

## 3. ACL vs case-insensitive auth resources → deny bypass (CVE-2026-89322) — High

| Field | Value |
| --- | --- |
| **Title** | ACL matches raw path casing; AppRole/GitHub/Okta/policy store canonicalize → specific deny skipped |
| **Severity** | **High** |
| **Attacker** | Authenticated principal with delegated broad allow on an auth resource class plus a more-specific deny on a protected resource |
| **Controlled input** | Request path (or `denied_parameters` string value) using non-canonical case |
| **Reach** | ACL `AllowOperation` on raw `req.Path` → backend loads lowercase / EqualFold resource |
| **Impact** | Read/issue credentials for a denied AppRole (login → that role’s policies); rewrite denied GitHub team / Okta group mappings; mutate denied ACL policy names; assign denied policy names via case-variant `denied_parameters` |
| **Primary location** | `vault/acl.go` |

### Attack path (AppRole — primary E2E)

1. Operator delegates AppRole ops with wildcard allow, protecting one role:
   - allow `auth/approle/role/+/role-id`, `…/secret-id`
   - deny `auth/approle/role/privileged/role-id`, `…/secret-id`
2. Attacker cannot read `…/role/privileged/role-id` (exact deny wins).
3. Attacker requests `…/role/Privileged/role-id` and `…/role/PRIVILEGED/secret-id`.
4. ACL matches the wildcard allow (path string ≠ denied path). AppRole `roleEntry` loads `role/` + `strings.ToLower(roleName)`.
5. Attacker logs in with obtained `role_id` + `secret_id` → token carries the privileged role’s policies.

Same pattern: GitHub `map/teams|users/*` (PolicyMap lowercases keys); Okta `groups/*` (`Group()` uses `EqualFold`); `sys/policies/acl/*` (`sanitizeName` lowercases + trims).

Independent tests on this tree: `TestIndependent_ACL_AppRoleRolePath_CaseBypass` and related cases in `vault/acl_case_canonicalization_independent_test.go` — **PASS**.

### Evidence

```383:393:vault/acl.go
	path := ns.Path + req.Path
	// only strips leading '/' — no Clean / ToLower
```

```1471:1472:builtin/credential/approle/path_role.go
	if entry, err := s.Get(ctx, "role/"+strings.ToLower(roleName)); err != nil {
```

**Why exploitable:** Authorization and resource resolution use different equality rules. Exact deny is a string match on the caller-supplied path; the backend still resolves the protected object under a case-folded key.

---

## 4. Cert auth non-CA field match → CN/entity impersonation (CVE-2025-6037) — Medium

| Field | Value |
| --- | --- |
| **Title** | Trusted non-CA leaf matched by serial+AKID+pubkey, not full certificate equality; alias is presented CN |
| **Severity** | **Medium** |
| **Attacker** | Principal who possesses a trusted **non-CA** leaf certificate and its private key |
| **Controlled input** | Newly crafted certificate keeping serial, AuthorityKeyId, and public key but with a chosen CommonName |
| **Reach** | `POST …/auth/cert/login` presenting the crafted cert |
| **Impact** | Impersonate another entity alias (victim CN) → inherit that entity’s policies and group memberships |
| **Primary location** | `builtin/credential/cert/path_login.go` |

### Attack path

1. Operator registers a non-CA leaf as a trusted cert role.
2. Attacker holding that leaf key mints a new certificate with the **same** serial, AKID, and public key, but a **different CN** (victim).
3. Match accepts on serial + AKID + pubkey — not `Certificate.Equal`.
4. With empty name constraints (default allow-all), `matchesConstraints` succeeds.
5. Alias is the **presented** CN → entity/policy takeover for that alias name.

Related same-file renew bug (Medium): `pathLoginRenew` rejects only when **both** SKID and AKID differ (`&&` instead of `||`), so a same-CA client cert sharing AKID can renew a stolen cert-auth token without the original leaf (`TestIndependent_CertAuth_RenewUsesAndNotOr` — PASS).

### Evidence

```279:309:builtin/credential/cert/path_login.go
		for _, trustedNonCA := range trustedNonCAs {
			tCert := trustedNonCA.Certificates[0]
			if tCert.SerialNumber.Cmp(clientCert.SerialNumber) == 0 &&
				bytes.Equal(tCert.AuthorityKeyId, clientCert.AuthorityKeyId) {
				pkMatch, err := certutil.ComparePublicKeysAndType(tCert.PublicKey, clientCert.PublicKey)
				// ...
				if matches {
					return trustedNonCA, nil, nil
				}
			}
		}
```

```160:168:builtin/credential/cert/path_login.go
	auth := &logical.Auth{
		// ...
		Alias: &logical.Alias{
			Name: clientCerts[0].Subject.CommonName,
		},
	}
```

```215:217:builtin/credential/cert/path_login.go
		if req.Auth.InternalData["subject_key_id"] != skid && req.Auth.InternalData["authority_key_id"] != akid {
			return nil, fmt.Errorf("client identity during renewal not matching client identity used during login")
		}
```

**Why exploitable:** Identity for non-CA trust is bound to key material fields that an attacker who already holds the private key can preserve while changing the CN that becomes the Vault alias.

---

## Additional validated medium paths in focus (not expanded)

These were traced and confirmed present on this commit; omitted from the primary four only for brevity:

| Issue | Severity | Primary location |
| --- | --- | --- |
| Userpass/LDAP lockout bypass via AliasLookahead raw case (`CVE-2025-6004`) | Medium | `builtin/credential/userpass/path_login.go`, `builtin/credential/ldap/path_login.go` |
| LDAP `username_as_alias` MFA whitespace alias split (`CVE-2025-6013`) | Medium | `builtin/credential/ldap/backend.go` |
| Userpass bcrypt `"dummy"` timing/username oracle (`CVE-2025-6011`) | Medium | `builtin/credential/userpass/path_login.go` |
| OIDC JSON templates: group name/metadata unquoted → claim injection | Medium | `sdk/helper/identitytpl/templating.go` |
| Templated ACL `/` in identity values widens path segments | Medium | `sdk/helper/identitytpl/templating.go` / `vault/policy.go` |

---

## Summary

| # | Finding | Severity | Focus area |
| --- | --- | --- | --- |
| 1 | Identity `ROOT` case → root ACL | **High** | Identity policy assignment |
| 2 | Login MFA TOTP whitespace reuse | **Medium** | Login MFA TOTP |
| 3 | ACL / auth resource case deny bypass | **High** | ACL matching + AppRole/GitHub/Okta |
| 4 | Cert non-CA CN impersonation (+ renew `&&`) | **Medium** | Cert auth |
