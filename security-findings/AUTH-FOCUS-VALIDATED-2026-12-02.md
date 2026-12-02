# Auth/authz focus-area validated findings — Vault 1.18.0-beta1

**Tree:** `main` @ 1.18.0-beta1 lineage  
**Scope:** (1) Auth/authorization bypasses (policy, ACL, namespace, sudo), (2) injection (SQL/LDAP/command), (3) unsafe deserialization / path traversal elsewhere, (4) token/entity privilege escalation beyond known ROOT bypass  

**Bar:** Medium+ with concrete E2E attacker path. Prefer false negatives over speculation.

**Not re-reported (already under `security-findings/`):** Identity `ROOT` (CVE-2025-5999), login MFA TOTP whitespace (CVE-2025-6015), TOTP engine whitespace (CVE-2025-6014), SSH empty principals (CVE-2024-7594), raft bootstrap DoS (CVE-2024-8185), ACME SSRF (CVE-2026-5052), raft join SSRF (CVE-2026-92735), KVv2 `../` ACL, AWS auth cache (CVE-2025-11621 — see `FOCUS-SSRF-SECRETS-AUTH-2026-12-02.md`), audit→plugin RCE (CVE-2025-6000 — same).

---

## Validated findings (medium+)

### 1. Cert auth non-CA match by fields → CN/entity impersonation (CVE-2025-6037 / HCSEC-2025-18) — Medium

| Field | Value |
| --- | --- |
| **Severity** | **Medium** (HashiCorp CVSS 6.8) |
| **Attacker** | Principal who possesses a trusted **non-CA** leaf certificate and its private key |
| **Controlled input** | Newly crafted certificate keeping serial, AuthorityKeyId, and public key but with a chosen CommonName |
| **Path** | `POST …/auth/cert/login` presenting the crafted cert |
| **Impact** | Impersonate another entity alias (victim CN) → inherit that entity’s policies and group memberships |
| **Primary location** | `builtin/credential/cert/path_login.go` (non-CA branch of `verifyCredentials`) |
| **Upstream** | Fixed CE 1.20.1 / Ent 1.18.12 (full cert equality). **Absent here.** |

#### Attack path

1. Operator registers a non-CA leaf as a trusted cert role.
2. Attacker holding that leaf key mints a new certificate with the **same** serial, AKID, and public key, but a **different CN** (victim).
3. Match accepts on serial + AKID + pubkey — not `Certificate.Equal`.
4. With empty name constraints (default allow-all), `matchesConstraints` succeeds.
5. Alias is the **presented** CN → entity/policy takeover for that alias name.

#### Evidence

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

---

### 2. Cert auth renewal binding uses `&&` instead of `||` — Medium

| Field | Value |
| --- | --- |
| **Severity** | **Medium** |
| **Attacker** | Holder of a stolen renewable cert-auth token who can present any client cert that passes `verifyCredentials` and shares **either** SubjectKeyId **or** AuthorityKeyId with the login cert |
| **Controlled input** | Client certificate on renew (same-CA cert → shared AKID is typical) |
| **Path** | Token renew against cert auth with alternate client cert |
| **Impact** | Extend stolen session without the original client certificate (survives victim cert rotation/revocation) |
| **Primary location** | `builtin/credential/cert/path_login.go` (`pathLoginRenew`) |
| **Upstream** | Hardened in 1.21.3 (“certificate being renewed matches the certificate attached to the session”). **Absent here.** |

#### Attack path

1. Victim logs in with cert A (`SKID=X`, `AKID=Y`); both stored in token `InternalData`.
2. Attacker obtains the renewable token.
3. On renew, presents cert B from the same CA (`AKID=Y`) that still satisfies `verifyCredentials` for some trusted role.
4. Binding rejects only when **both** identifiers differ:

```215:217:builtin/credential/cert/path_login.go
		if req.Auth.InternalData["subject_key_id"] != skid && req.Auth.InternalData["authority_key_id"] != akid {
			return nil, fmt.Errorf("client identity during renewal not matching client identity used during login")
		}
```

5. Renew continues with original `Metadata["cert_name"]` policies/TTL.

---

### 3. Userpass / LDAP lockout bypass via AliasLookahead case (CVE-2025-6004 / HCSEC-2025-16) — Medium

| Field | Value |
| --- | --- |
| **Severity** | **Medium** |
| **Attacker** | Unauthenticated password guesser against userpass or case-insensitive LDAP |
| **Controlled input** | Username case variants (`admin` / `Admin` / `ADMIN`) |
| **Path** | Repeated failed logins with rotated casing → eventual success without lockout |
| **Impact** | Bypass per-user lockout / brute-force protection |
| **Primary location** | `builtin/credential/userpass/path_login.go`, `builtin/credential/ldap/path_login.go` (`pathLoginAliasLookahead`); `vault/core.go` (`aliasNameFromLoginRequest`) |
| **Upstream** | Fixed CE 1.20.1 / Ent 1.18.12. **Absent here.** |

#### Attack path

1. Lockout keys use `aliasNameFromLoginRequest` → `AliasLookaheadOperation`.
2. Userpass **login** lowercases; **AliasLookahead** returns the raw username.
3. LDAP AliasLookahead also returns raw username (ignores `case_sensitive_names`).
4. Each casing is a separate lockout counter → attacker stays under `lockout_threshold`.

#### Evidence

```50:66:builtin/credential/userpass/path_login.go
func (b *backend) pathLoginAliasLookahead(...) (*logical.Response, error) {
	username := d.Get("username").(string)
	// Alias.Name: username  — NOT lowercased
}
func (b *backend) pathLogin(...) (*logical.Response, error) {
	username := strings.ToLower(d.Get("username").(string))
```

```47:58:builtin/credential/ldap/path_login.go
func (b *backend) pathLoginAliasLookahead(...) (*logical.Response, error) {
	username := d.Get("username").(string)
	// Alias.Name: username  — no case_sensitive_names normalize
}
```

```4288:4298:vault/core.go
	resp, err := matchingBackend.HandleRequest(ctx, &logical.Request{
		Operation: logical.AliasLookaheadOperation,
		Data:      req.Data,
	})
	return resp.Auth.Alias.Name, nil
```

---

### 4. LDAP `username_as_alias` MFA bypass via whitespace (CVE-2025-6013 / HCSEC-2025-20) — Medium

| Field | Value |
| --- | --- |
| **Severity** | **Medium** |
| **Attacker** | LDAP user under login MFA when mount has `username_as_alias=true` |
| **Controlled input** | Username with leading/trailing whitespace still accepted by LDAP |
| **Path** | Login with padded username → MFA bound to canonical alias not applied |
| **Impact** | MFA enforcement bypass; duplicate entity aliases |
| **Primary location** | `builtin/credential/ldap/backend.go` (`Login`) |
| **Upstream** | Fixed CE 1.20.2 / Ent 1.18.13. **Absent here.** |

#### Attack path

1. MFA is tied to entity alias identity.
2. With `username_as_alias=true`, alias is the **raw** request username, not the LDAP-normalized attribute:

```157:167:builtin/credential/ldap/backend.go
	if usernameAsAlias {
		return username, policies, ldapResponse, allGroups, nil
	}
	userAttrValues := c.UserAttributes[cfg.UserAttr]
	entityAliasAttribute := userAttrValues[0]
	return entityAliasAttribute, policies, ldapResponse, allGroups, nil
```

3. LDAP may bind successfully for `"alice"` and `"alice "` while Vault treats them as distinct aliases → MFA on the canonical alias is skipped.

---

### 5. Userpass bcrypt `"dummy"` timing oracle (CVE-2025-6011 / HCSEC-2025-15) — Medium

| Field | Value |
| --- | --- |
| **Severity** | **Medium** |
| **Attacker** | Unauthenticated client against userpass |
| **Controlled input** | Username on login |
| **Path** | `POST …/auth/userpass/login/:username` with wrong password; compare latency |
| **Impact** | Reliable username enumeration (and `ErrInvalidCredentials` only for existing users) |
| **Primary location** | `builtin/credential/userpass/path_login.go` |
| **Upstream** | Fixed CE 1.20.1. **Absent here.** |

#### Attack path

1. Unknown user → `userPassword = []byte("dummy")` then `bcrypt.CompareHashAndPassword`.
2. `"dummy"` is not a valid bcrypt hash → fails in **nanoseconds**.
3. Existing user → real bcrypt verify (~tens of ms).
4. Timing (and error-code difference) enumerates valid usernames.

#### Evidence

```88:106:builtin/credential/userpass/path_login.go
	} else {
		userPassword = []byte("dummy")
	}
	case !legacyPassword:
		if err := bcrypt.CompareHashAndPassword(userPassword, passwordBytes); err != nil {
			if user == nil || userError != nil {
				return logical.ErrorResponse("invalid username or password"), nil
			}
			return logical.ErrorResponse("invalid username or password"), logical.ErrInvalidCredentials
		}
```

Local measurement (`golang.org/x/crypto/bcrypt` as used by this tree):

| Hash input | Duration |
| --- | --- |
| `"dummy"` | ~0.5µs |
| Real bcrypt (wrong password) | ~54ms |

---

## Focus areas — no *additional* novel medium+ E2E

| Area | Outcome |
| --- | --- |
| ACL / sudo / namespace | No new unprivileged escape beyond documented Identity `ROOT` + KVv2 `../`. |
| LDAP filter injection | Username passed through `ldap.EscapeFilter` in `sdk/helper/ldaputil/client.go` before filter templates. |
| DB SQL injection | Static-role username + custom statements are admin trust. Default PG revoke leaves schema names from `information_schema` unquoted — needs CREATE-capable dynamic role + hostile schema; not validated as medium+ under default configs. HANA default revoke interpolates username without quoting — same admin/static-role boundary. |
| Command injection | No attacker-controlled `os/exec` in reviewed secrets engines. |
| Deserialization | No new unauth/low-priv unsafe decode → RCE path. |
| Token store | Orphan / custom ID / periodic / policy-superset still sudo/root gated. |
| Entity merge | Namespace-scoped; requires identity write (same class as known ROOT issue, not distinct). |
| AWS auth cache | Validated independently in `FOCUS-SSRF-SECRETS-AUTH-2026-12-02.md` (CVE-2025-11621) — not duplicated here. |

---

## Summary

| ID | Finding | Severity | Advisory |
| --- | --- | --- | --- |
| 1 | Cert non-CA field match → CN/entity impersonation | Medium | CVE-2025-6037 / HCSEC-2025-18 |
| 2 | Cert renew SKID/AKID binding uses `&&` | Medium | Fixed 1.21.3 (session cert match) |
| 3 | Userpass/LDAP lockout AliasLookahead case bypass | Medium | CVE-2025-6004 / HCSEC-2025-16 |
| 4 | LDAP `username_as_alias` MFA whitespace bypass | Medium | CVE-2025-6013 / HCSEC-2025-20 |
| 5 | Userpass bcrypt `"dummy"` timing oracle | Medium | CVE-2025-6011 / HCSEC-2025-15 |

No additional **novel** (non-advisory) medium+ findings were validated in SQL/LDAP/command injection, unsafe deserialization, path traversal beyond documented KVv2, or token/entity escalation beyond documented Identity `ROOT`.
