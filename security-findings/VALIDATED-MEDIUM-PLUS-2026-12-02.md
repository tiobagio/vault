# Validated medium+ findings — Vault 1.18.0-beta1 (`0513545dd`)

**Method:** Independent static E2E tracing + local `pquerna/otp` TrimSpace experiment.  
**Excluded (not rehashed):** ACME SSRF (CVE-2026-5052), raft join SSRF (CVE-2026-92735), KVv2 path traversal / DB static-role SQLi.

Also reviewed without a new medium+ E2E path beyond the findings below: agent/proxy cache & template/exec, plugin catalog jail, audit devices, identity OIDC provider authorize/token/userinfo, wrapping unwrap, `sys/raw` protectedPaths, UI asset serving, namespace/chroot header handling, MFA Duo/Okta host config sinks.

---

## 1. Identity entity/group `ROOT` → root ACL (CVE-2025-5999) — High

| Field | Value |
| --- | --- |
| **Attacker** | Non-root token with write on root-namespace `identity/entity` or `identity/group` |
| **Input** | `policies: ["ROOT"]` (any case/spacing variant that is not exactly `"root"`) |
| **Path** | `POST /v1/identity/entity` (or update / group twin) → next request with an already-issued entity-bound token |
| **Impact** | Existing entity-bound token inherits built-in `root` for remaining TTL |
| **Location** | `vault/identity_store_entities.go` (~355–363); groups: `vault/identity_store_groups.go` (~249–257) |

### Attack path

1. Attacker has identity-admin (not root) in the **root** namespace and a live token with `EntityID` set.
2. Writes `"policies":["ROOT"]` on that entity (or a group containing it).
3. Entity write: `RemoveDuplicates(..., false)` keeps case; check is exact `StrListContains(..., "root")` → allows `ROOT`.
4. Group write: `RemoveDuplicatesStable(..., true)` dedupes case-insensitively but **stores the original string**; same exact `"root"` check → allows `ROOT`.
5. On the next API call, `fetchACLTokenEntryAndEntity` merges identity policies through `policyutil.SanitizePolicies`, which lowercases → collapses to `["root"]`.
6. `PolicyStore.GetPolicy` / `NewACL` grant `a.root = true`.

Login minting rejects already-root identity policies; escalation is **post-login policy update** against a live token (matches HCSEC-2025-13). Child namespaces cannot receive root (`NewACL` rejects).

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

---

## 2. Login MFA TOTP reuse + rate-limit reset (CVE-2025-6015) — Medium

| Field | Value |
| --- | --- |
| **Attacker** | Client mid login-MFA who knows/used a valid TOTP once |
| **Input** | Whitespace variant of the same passcode (`"123456 "`, `"\t123456"`, …) on MFA validate |
| **Path** | First factor → `sys/mfa/validate` with padded OTP |
| **Impact** | Replay MFA inside validity window; success also deletes per-entity attempt counter |
| **Location** | `vault/login_mfa.go` (`validateTOTP`, ~2320–2400) |

### Attack path

1. `usedName` / rate-limit keys use the **raw** passcode string (no trim).
2. `totplib.ValidateCustom` (via `hotp.ValidateCustom`) does `strings.TrimSpace(passcode)` before compare → whitespace variants validate as the same code.
3. Local check against `pquerna/otp@v1.4.0`: `"315062"`, `" 315062"`, `"315062 "`, `"\t315062"`, `"315062\n"` all `ok=true`.
4. Successful padded replay calls `usedCodes.Delete(rateLimitID)` → resets MaxValidationAttempts.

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

No digit-length gate before validation in this tree (added upstream in 1.20.1 / Ent 1.18.12).

---

## 3. TOTP secrets engine code reuse via whitespace (CVE-2025-6014) — Medium

| Field | Value |
| --- | --- |
| **Attacker** | Authenticated client with `update` on `totp/code/:name` |
| **Input** | Same OTP with whitespace padding |
| **Path** | `POST /v1/totp/code/<name>` twice with `code` / `code+" "` |
| **Impact** | Once-per-period anti-reuse bypass for anything trusting Vault TOTP validate |
| **Location** | `builtin/logical/totp/path_code.go` (~105–127) |

Same TrimSpace mismatch as Finding 2:

```105:127:builtin/logical/totp/path_code.go
	usedName := fmt.Sprintf("%s_%s", name, code)
	_, ok := b.usedCodes.Get(usedName)
	// ...
	valid, err := totplib.ValidateCustom(code, key.Key, time.Now(), totplib.ValidateOpts{...})
	err = b.usedCodes.Add(usedName, nil, time.Duration(...))
```

---

## 4. SSH CA empty `ValidPrincipals` (CVE-2024-7594) — High

| Field | Value |
| --- | --- |
| **Attacker** | Principal allowed to `ssh/sign/<role>` or `ssh/issue/<role>` |
| **Input** | Omitted/empty `valid_principals` when role `default_user` is empty |
| **Path** | SSH secrets engine CA role (`allow_user_certificates=true`) |
| **Impact** | Cert with empty principals → OpenSSH accepts **any** username on trusting hosts |
| **Location** | `builtin/logical/ssh/path_issue_sign.go` (`calculateValidPrincipals`, ~192–196) |

```192:196:builtin/logical/ssh/path_issue_sign.go
	case len(parsedPrincipals) == 0:
		// There is nothing to process
		return nil, nil
```

Empty slice is signed into the cert. Repo has **no** `allow_empty_principals` gate (fix landed 1.17.6; absent on this 1.18.0-beta1 tree).

---

## 5. Unauthenticated raft bootstrap challenge memory DoS (CVE-2024-8185) — High

| Field | Value |
| --- | --- |
| **Attacker** | Unauthenticated client to a raft-backed API |
| **Input** | Many `POST /v1/sys/storage/raft/bootstrap/challenge` with unique `server_id` |
| **Path** | Listed in `PathsSpecial.Unauthenticated` |
| **Impact** | Unbounded `pendingRaftPeers` + per-request seal work → OOM/outage |
| **Location** | `vault/logical_system.go` (~165–166), `vault/logical_system_raft.go` (`handleRaftBootstrapChallengeWrite`) |

Distinct from excluded raft **join** SSRF (CVE-2026-92735).

---

## Areas reviewed — no additional new medium+ E2E beyond above

| Area | Outcome |
| --- | --- |
| Agent/proxy lease & static-secret cache | Static cache gated by per-token allow set; dynamic index includes token. Cache-clear on agent listener is local DoS only. |
| Agent template/exec | Config-driven consul-template / child process; operator trust boundary. |
| Plugin catalog | `..` blocked; command jailed under plugin directory via `EvalSymlinks`. |
| Audit file/socket/syslog | Privileged enable; destination is operator-chosen. |
| Identity OIDC provider | `redirect_uri` allow-list checked before auth response; no server-side fetch of client URLs. |
| Wrapping unwrap | Token/cubbyhole binding; no novel unwrap bypass found. |
| `sys/raw` | Root/recovery gated; small `protectedPaths` deny-list is intentional footgun for root, not unprivileged. |
| UI `/ui/` assets | `embed.FS` + `http.FileServer`; no FS escape off Vault process tree. |
| Namespace / chroot | Listener chroot + header canonicalization; no unprivileged root-namespace escape found beyond Finding 1. |
| Auth methods (approle/aws/cert/github/ldap/okta/radius/userpass) | Known CVEs (cert renew AND, cert non-CA CN, LDAP `username_as_alias` MFA, lockout case) present; no distinct new E2E beyond Findings 1–5. |
