# AuthZ/AuthN validated findings — Vault 1.18.0-beta1 (`main`)

**Method:** Independent static E2E tracing of ACL/policy, request handling, identity, namespaces, HTTP path construction, and credential backends; re-ran in-tree `TestIndependent_*` harnesses (PASS).  
**Bar:** Medium+ with concrete attacker → input → code → impact path. Prefer false negatives over speculation.  
**Excluded as already-root/admin with no further escalation:** root-token-only footguns (`sys/raw`, audit enable as operator trust).

Independent tests executed this pass (all PASS):

```
go test ./vault/ -run 'TestIndependent_' -count=1
go test ./builtin/credential/{approle,ldap,github,okta,cert}/ -run 'TestIndependent_' -count=1
```

---

## Validated findings (medium+)

### 1. Identity entity/group `ROOT` → root ACL — High (CVE-2025-5999 / HCSEC-2025-13)

| Field | Value |
| --- | --- |
| **Attacker** | Non-root token with write on root-namespace `identity/entity` or `identity/group` |
| **Controlled input** | `policies: ["ROOT"]` (any case/spacing that is not exactly `"root"`) |
| **Reach** | `POST /v1/identity/entity` (or group) → next API call with live entity-bound token |
| **Impact** | Existing entity-bound token inherits built-in `root` for remaining TTL |
| **Primary location** | `vault/identity_store_entities.go` |

#### Attack path

1. Attacker has identity-admin (not root) in the **root** namespace and a live token with `EntityID` set.
2. Writes `"policies":["ROOT"]` on that entity (or a group containing it).
3. Entity write: `RemoveDuplicates(..., false)` keeps case; check is exact `StrListContains(..., "root")` → allows `ROOT`.
4. On the next request, `fetchACLTokenEntryAndEntity` merges identity policies through `policyutil.SanitizePolicies`, which lowercases → collapses to `["root"]`.
5. `PolicyStore.GetPolicy` / `NewACL` set `a.root = true` → full root ACL.

#### Evidence

```355:363:vault/identity_store_entities.go
		entityPoliciesRaw, ok := d.GetOk("policies")
		if ok {
			entity.Policies = strutil.RemoveDuplicates(entityPoliciesRaw.([]string), false)
		}

		if strutil.StrListContains(entity.Policies, "root") {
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

Group twin: `vault/identity_store_groups.go` (~249–257) uses `RemoveDuplicatesStable(..., true)` but still stores the original casing and only rejects exact `"root"`.

---

### 2. ACL vs case-insensitive auth resource names → deny bypass — High (CVE-2026-89322 / HCSEC-2026-43)

| Field | Value |
| --- | --- |
| **Attacker** | Delegated admin with broad allow on a resource class + more-specific exact deny |
| **Controlled input** | Request path casing (e.g. `Privileged` vs `privileged`) or `denied_parameters` policy string case |
| **Reach** | ACL `AllowOperation` on raw `req.Path` → backend lowercases / EqualFold → protected resource |
| **Impact** | Read AppRole RoleID/SecretID for a denied role → login with that role’s policies; rewrite denied GitHub team / Okta group mappings; mutate denied ACL policy names; assign denied policy names via case-variant `denied_parameters` |
| **Primary location** | `vault/acl.go` |

#### Attack path (AppRole)

1. Policy allows `auth/approle/role/+/role-id` + `…/secret-id`; denies `…/role/privileged/…`.
2. Canonical path is denied; `…/role/Privileged/role-id` misses exact deny, matches `+`.
3. AppRole loads `role/` + `strings.ToLower(roleName)` → same privileged role.
4. Attacker issues SecretID and logs in → privileged policies.

Same pattern: GitHub `map/teams|users` (PolicyMap `CaseSensitive=false`), Okta groups (`EqualFold`), `sys/policies/acl/*` (`sanitizeName` lowercases+trims), `denied_parameters` string match via case-sensitive `GlobbedStringsMatch` while `SanitizePolicies` lowercases.

#### Evidence

```383:397:vault/acl.go
	path := ns.Path + req.Path
	// only strips leading '/' — no ToLower / Clean
	raw, ok := a.exactRules.Get(path)
```

```1419:1419:builtin/credential/approle/path_role.go
	entry, err := logical.StorageEntryJSON("role/"+strings.ToLower(roleName), role)
```

Independent tests PASS: `TestIndependent_ACL_AppRoleRolePath_CaseBypass`, `TestIndependent_AppRole_RoleNameCaseAlias`, GitHub/Okta/policy-store/denied_parameters variants in `vault/acl_case_canonicalization_independent_test.go`.

---

### 3. LDAP user/group ACL deny bypass via case — Medium (CVE-2026-128100 / HCSEC-2026-58)

| Field | Value |
| --- | --- |
| **Attacker** | Delegated admin with `auth/ldap/users/+` (or `groups/+`) write + exact deny on a privileged user/group |
| **Controlled input** | Path casing (`users/Admin`) |
| **Reach** | ACL allow on case variant → LDAP lowercases storage key (`case_sensitive_names=false` default) |
| **Impact** | Overwrite policies on the protected LDAP user/group → subsequent logins inherit escalated policies |
| **Primary location** | `builtin/credential/ldap/path_users.go` |

#### Attack path

1. Deny `auth/ldap/users/admin`; allow `auth/ldap/users/+`.
2. `POST auth/ldap/users/Admin` with `policies=admin-policy`.
3. ACL path ≠ denied string → allow; LDAP writes `user/admin`.
4. Login as admin receives escalated policies.

#### Evidence

```148:163:builtin/credential/ldap/path_users.go
	if !*cfg.CaseSensitiveNames {
		username = strings.ToLower(username)
		lowercaseGroups = true
	}
	// ...
	entry, err := logical.StorageEntryJSON("user/"+username, &UserEntry{
```

Independent tests PASS: `TestIndependent_ACL_LDAPUserPath_CaseBypass`, `TestIndependent_LDAP_UserWrite_CaseAlias` (+ group twin). Distinct CVE from Finding 2 (LDAP was out of HCSEC-2026-43 scope).

---

### 4. LIST trailing-slash strip skips more-specific deny — Medium (CVE-2026-12624 / HCSEC-2026-26)

| Field | Value |
| --- | --- |
| **Attacker** | Authenticated principal with broad LIST allow + more-specific wildcard deny |
| **Controlled input** | `LIST` path ending in `/` (normal HTTP LIST form) |
| **Reach** | `AllowOperation` early-returns on slash-stripped non-exact match |
| **Impact** | LIST enumerates entry names under a denied prefix (reads of children remain denied) |
| **Primary location** | `vault/acl.go` |

#### Attack path

1. Allow `kv/+` or `kv/*` list; deny `kv/private/*`.
2. Attacker `LIST kv/private/` (HTTP adds trailing slash).
3. Evaluator runs `CheckAllowedFromNonExactPaths("kv/private")` first → broader allow; never consults prefix deny key `kv/private/`.

#### Evidence

```415:420:vault/acl.go
	if op == logical.ListOperation && strings.HasSuffix(path, "/") {
		permissions = a.CheckAllowedFromNonExactPaths(strings.TrimSuffix(path, "/"), false)
		if permissions != nil {
			capabilities = permissions.CapabilitiesBitmap
			goto CHECK
		}
	}
```

Prefix deny `kv/private/*` is stored as prefix key `kv/private/` (`vault/policy.go` strips trailing `*`). Independent tests PASS.

---

### 5. Exact ACL deny vs trailing slash on mount/auth disable — Medium (CVE-2026-93335 / HCSEC-2026-56)

| Field | Value |
| --- | --- |
| **Attacker** | Principal with broad `delete` (and `sudo` for auth) on `sys/mounts/+` or `sys/auth/+`, plus exact deny on a protected mount |
| **Controlled input** | DELETE using the alternate trailing-slash form vs the deny rule |
| **Reach** | Exact ACL miss → broader `+` allow → `sanitizePath` forces `/` → unmount/disable |
| **Impact** | Disable protected secrets engine or auth method |
| **Primary location** | `vault/acl.go` |

#### Attack path

1. Allow `sys/mounts/+` delete; deny `sys/mounts/protected/`.
2. `DELETE sys/mounts/protected` misses exact deny, matches `+`.
3. Backend `sanitizePath("protected")` → `"protected/"` → mount disabled.

#### Evidence

```397:402:vault/acl.go
	raw, ok := a.exactRules.Get(path)
	// exact only; no slash-alternate for non-LIST
```

Independent tests PASS (`TestIndependent_ACL_MountDisable_TrailingSlashDenyBypass`, auth twin).

---

### 6. KVv2 metadata ACL bypass via uncleaned `../` — Medium

| Field | Value |
| --- | --- |
| **Attacker** | Client with prefix-scoped KVv2 metadata ACL (e.g. `secret/metadata/team/public/*`) |
| **Controlled input** | Path segments containing `../` |
| **Reach** | HTTP builds raw logical path → ACL prefix match → KVv2 `encryptPath` / `paths.Clean` |
| **Impact** | Metadata ops (and deletes of versions) against sibling keys outside the ACL prefix |
| **Primary location** | `sdk/helper/keysutil/encrypted_key_storage.go` |

#### Attack path

1. Policy allows only `secret/metadata/team/public/*`.
2. `DELETE /v1/secret/metadata/team/public/../private/secret`.
3. `http/logical.go` / ACL keep `../` intact → still matches prefix `…/public/`.
4. `encryptPath` does `paths.Clean` → storage key `team/private/secret`.

#### Evidence

```256:263:sdk/helper/keysutil/encrypted_key_storage.go
func (s *encryptedKeyStorage) encryptPath(path string) (string, error) {
	// ...
	path = paths.Clean(path)
```

```235:235:http/logical.go
	path := ns.TrimmedPath(strings.TrimPrefix(r.URL.Path, "/v1/"))
```

Independent ACL harness PASS: `TestIndependent_KVv2_ACL_DotDot_PrefixBypass`.

---

### 7. Cert auth non-CA field match → CN/entity impersonation — Medium (CVE-2025-6037 / HCSEC-2025-18)

| Field | Value |
| --- | --- |
| **Attacker** | Holder of a trusted **non-CA** leaf cert + private key |
| **Controlled input** | Newly crafted cert keeping serial, AKID, and public key but chosen CN |
| **Reach** | `POST …/auth/cert/login` |
| **Impact** | Impersonate another entity alias (victim CN) → inherit that entity’s policies/groups |
| **Primary location** | `builtin/credential/cert/path_login.go` |

Match accepts serial + AKID + pubkey — not `Certificate.Equal`. Alias uses presented CN.

```279:309:builtin/credential/cert/path_login.go
			if tCert.SerialNumber.Cmp(clientCert.SerialNumber) == 0 &&
				bytes.Equal(tCert.AuthorityKeyId, clientCert.AuthorityKeyId) {
				pkMatch, err := certutil.ComparePublicKeysAndType(...)
				// ...
				if matches {
					return trustedNonCA, nil, nil
				}
```

---

### 8. Cert auth renew SKID/AKID binding uses `&&` — Medium

| Field | Value |
| --- | --- |
| **Attacker** | Holder of stolen renewable cert-auth token who can present another trusted client cert |
| **Controlled input** | Alternate client certificate on renew (same-CA → shared AKID typical) |
| **Reach** | Token renew against cert auth |
| **Impact** | Extend stolen session without original leaf (survives victim cert rotation if another accepted cert shares AKID) |
| **Primary location** | `builtin/credential/cert/path_login.go` |

```215:217:builtin/credential/cert/path_login.go
		if req.Auth.InternalData["subject_key_id"] != skid && req.Auth.InternalData["authority_key_id"] != akid {
			return nil, fmt.Errorf("client identity during renewal not matching client identity used during login")
		}
```

Independent test PASS: `TestIndependent_CertAuth_RenewUsesAndNotOr`.

---

### 9. Login MFA TOTP reuse via whitespace — Medium (CVE-2025-6015 / HCSEC-2025-14)

| Field | Value |
| --- | --- |
| **Attacker** | Client mid login-MFA who knows/used a valid TOTP once |
| **Controlled input** | Whitespace variant of the same passcode |
| **Reach** | First factor → `sys/mfa/validate` with padded OTP |
| **Impact** | Replay MFA inside validity window; success also deletes per-entity attempt counter |
| **Primary location** | `vault/login_mfa.go` |

`usedName` uses raw passcode; `totplib.ValidateCustom` trims before compare.

```2331:2398:vault/login_mfa.go
	usedName := fmt.Sprintf("%s_%s", configID, passcode)
	_, ok := usedCodes.Get(usedName)
	// ...
	valid, err := totplib.ValidateCustom(passcode, key, time.Now(), validateOpts)
	// ...
	usedCodes.Delete(rateLimitID)
```

---

### 10. Userpass/LDAP lockout bypass via AliasLookahead case — Medium (CVE-2025-6004 / HCSEC-2025-16)

| Field | Value |
| --- | --- |
| **Attacker** | Unauthenticated password guesser |
| **Controlled input** | Username case variants |
| **Reach** | Failed logins with rotated casing |
| **Impact** | Bypass per-user lockout / brute-force protection |
| **Primary location** | `builtin/credential/userpass/path_login.go` |

Lockout keys use `aliasNameFromLoginRequest` → `AliasLookaheadOperation`. Userpass **login** lowercases; **AliasLookahead** returns raw username → separate counters per casing.

```50:66:builtin/credential/userpass/path_login.go
func (b *backend) pathLoginAliasLookahead(...) (*logical.Response, error) {
	username := d.Get("username").(string)
	// Alias.Name: username — NOT lowercased
}
func (b *backend) pathLogin(...) (*logical.Response, error) {
	username := strings.ToLower(d.Get("username").(string))
```

LDAP AliasLookahead likewise returns raw username (ignores `case_sensitive_names`).

---

### 11. LDAP `username_as_alias` MFA bypass via whitespace — Medium (CVE-2025-6013 / HCSEC-2025-20)

| Field | Value |
| --- | --- |
| **Attacker** | LDAP user under login MFA when mount has `username_as_alias=true` |
| **Controlled input** | Username with leading/trailing whitespace still accepted by LDAP |
| **Reach** | Login with padded username |
| **Impact** | MFA bound to canonical alias not applied; duplicate entity aliases |
| **Primary location** | `builtin/credential/ldap/backend.go` |

```157:167:builtin/credential/ldap/backend.go
	if usernameAsAlias {
		return username, policies, ldapResponse, allGroups, nil
	}
```

---

### 12. Templated ACL path widened by `/` in entity metadata — Medium (CVE-2026-5006 class)

| Field | Value |
| --- | --- |
| **Attacker** | Principal who can set `identity.entity.metadata` (or equivalent template source) used in a templated ACL path |
| **Controlled input** | Metadata value containing `/` (e.g. `admin/super-secret`) |
| **Reach** | Policy template render → ACL grants multi-segment path |
| **Impact** | Access path segments outside the intended single-segment bound |
| **Primary location** | `vault/acl_template_slash_independent_test.go` / policy templating path render |

Independent test PASS: `TestIndependent_TemplatedACL_SlashWidensPath` renders `kv/data/{{identity.entity.metadata.department}}` → `kv/data/admin/super-secret`.

---

### 13. OIDC JSON templates: unescaped group name/metadata → claim injection — Medium

| Field | Value |
| --- | --- |
| **Attacker** | Principal who can set a group’s name/metadata and obtain an OIDC token from a role/scope JSON template referencing that field |
| **Controlled input** | Group name/metadata with JSON metacharacters |
| **Reach** | `PopulateString(JSONTemplating)` → `mergeJSONTemplates` |
| **Impact** | Inject/overwrite non-reserved claims in signed ID tokens consumed by RPs |
| **Primary location** | `sdk/helper/identitytpl/templating.go` |

Group selectors return raw values (no `jsonTemplateHandler` / `strconv.Quote`); entity fields are safely quoted.

```297:308:sdk/helper/identitytpl/templating.go
		case trimmed == "name":
			// ...
			return found.Name, nil

		case strings.HasPrefix(trimmed, "metadata."):
			val, ok := found.Metadata[strings.TrimPrefix(trimmed, "metadata.")]
			// ...
			return val, nil
```

---

## Discarded / near-miss candidates (not medium+ E2E here)

| Candidate | Why discarded |
| --- | --- |
| MFA pending `PopByKey` ignores TTL | Request ID is unguessable UUID; extends window only if ID already known — near-miss, not clean medium+ alone |
| HelpOperation always allowed | By design; does not grant data |
| CE namespace escape | OSS namespace helper is a stub; no unprivileged root-NS escape beyond Finding 1 |
| Wrapping unwrap without token | `validateWrappingToken` + cubbyhole binding; no novel unwrap bypass |
| Token orphan / custom ID / period | Still sudo/root or path-ACL gated |
| RADIUS case ACL | Write often stores raw case while login lowercases → incomplete E2E vs AppRole/LDAP |
| Userpass bcrypt `"dummy"` timing | Username enumeration (Medium advisory CVE-2025-6011) — authn oracle, not authz bypass; listed for completeness only if counting enumeration |
| Form-urlencoded role RLQ bypass | Rate-limit quota, not authorization |
| Lease renew without ownership | Documented capability model (lease ID secrecy) |
| Sudo path case alone | Needs a case-insensitive backend behind the sudo path; covered by Findings 2–3 where applicable |

---

## Summary

| # | Finding | Severity | Advisory |
| --- | --- | --- | --- |
| 1 | Identity `ROOT` → root ACL | **High** | CVE-2025-5999 |
| 2 | ACL / case-canonicalization deny bypass (AppRole/GitHub/Okta/policies/`denied_parameters`) | **High** | CVE-2026-89322 |
| 3 | LDAP user/group ACL case deny bypass | **Medium** | CVE-2026-128100 |
| 4 | LIST trailing-slash deny skip | **Medium** | CVE-2026-12624 |
| 5 | Mount/auth disable trailing-slash deny miss | **Medium** | CVE-2026-93335 |
| 6 | KVv2 metadata `../` ACL vs Clean | **Medium** | (documented class) |
| 7 | Cert non-CA CN impersonation | **Medium** | CVE-2025-6037 |
| 8 | Cert renew SKID/AKID `&&` | **Medium** | fixed upstream 1.21.3-class |
| 9 | Login MFA TOTP whitespace reuse | **Medium** | CVE-2025-6015 |
| 10 | Userpass/LDAP lockout AliasLookahead case | **Medium** | CVE-2025-6004 |
| 11 | LDAP `username_as_alias` MFA whitespace | **Medium** | CVE-2025-6013 |
| 12 | Templated ACL `/` path widening | **Medium** | CVE-2026-5006 class |
| 13 | OIDC JSON group template claim injection | **Medium** | (in-tree) |

No **additional novel** medium+ authz/authn E2E path beyond the classes above was validated in wrapping misuse, CE namespace escape, sudo-only gates, or unauthenticated sensitive endpoints under this pass’s bar.
