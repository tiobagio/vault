# AppSec review — SSRF / secrets engines / physical storage / leakage / CVEs

**Tree:** Vault `1.18.0-beta1` (`main`)  
**Bar:** Validated medium+ with concrete E2E attack paths. Skip list from review brief applied (ACME SSRF, raft join SSRF, KVv2 `../` ACL, AWS auth cache, audit→plugin RCE, identity `ROOT`, TOTP whitespace ×2, SSH empty principals, raft bootstrap DoS, cert auth / renew AND, lockout, username_as_alias MFA, userpass bcrypt timing).

**Focus outcomes without new medium+ E2E:** non-ACME/raft SSRF (OCSP AIA, AWS/GCP credential URLs, webhook dials, user-controlled `http.Get`), transit batch/key misuse, physical file/raft symlink escape for low-priv remote attackers, unprivileged log/audit/error secret disclosure beyond Finding 4’s class.

---

## 1. Unauthenticated generate-root / rekey slot DoS (CVE-2026-5807) — High

| Field | Value |
| --- | --- |
| **Title** | Unauthenticated init/cancel of generate-root and rekey occupies the single in-progress slot |
| **Severity** | **High** (HashiCorp CNA CVSS 7.5) |
| **Attacker** | Unauthenticated network client to an unsealed active node |
| **Controlled input** | HTTP verbs on `sys/generate-root/attempt`, `sys/rekey/init`, `sys/rekey-recovery-key/init` (OTP optional — server can generate) |
| **Path** | `PUT /v1/sys/generate-root/attempt` and/or `DELETE` same; twin on `sys/rekey/init` / `sys/rekey-recovery-key/init` |
| **Impact** | Legitimate operators cannot start or finish root generation / unseal-key rekey while attacker holds or continuously cancels the singleton slot |
| **Location** | `vault/logical_system.go` (`PathsSpecial.Unauthenticated`); `http/sys_generate_root.go`; `http/sys_rekey.go`; `vault/generate_root.go`; `vault/rekey.go` |
| **Upstream** | HCSEC-2026-08 / CVE-2026-5807; fixed by requiring auth on these endpoints in 2.0.0 (`enable_unauthenticated_access` opt-in). **Absent here.** |

### Attack path

1. Attacker with API reachability (no token) sends `PUT /v1/sys/generate-root/attempt` with empty body → server generates OTP and sets `c.generateRootConfig` (singleton). Further legitimate inits return `"root generation already in progress"`.
2. Alternately, attacker `DELETE /v1/sys/generate-root/attempt` whenever an operator starts a ceremony → `GenerateRootCancel` clears progress with no auth check.
3. Same pattern on `sys/rekey/init` / `sys/rekey-recovery-key/init` (`RekeyInit` / `RekeyCancel`): unauthenticated init fills `barrierRekeyConfig` / `recoveryRekeyConfig`; unauthenticated DELETE aborts operator rekeys.
4. Paths are listed in `PathsSpecial.Unauthenticated` and registered on the HTTP mux without token gates.

### Evidence

```172:180:vault/logical_system.go
				"generate-root/attempt",
				"generate-root/update",
				"decode-token",
				"rekey/init",
				"rekey/update",
				"rekey/verify",
				"rekey-recovery-key/init",
				"rekey-recovery-key/update",
				"rekey-recovery-key/verify",
```

```178:181:vault/generate_root.go
	if c.generateRootConfig != nil {
		return fmt.Errorf("root generation already in progress")
	}
```

```224:227:vault/rekey.go
	if c.barrierRekeyConfig != nil {
		return logical.CodedError(http.StatusBadRequest, "rekey already in progress")
	}
```

### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Unsealed active Vault listening | Yes |
| Network access to API | Yes |
| Authentication | **No** |

---

## 2. ACME default `sign-verbatim` issues unverified email/URI/other SANs (CVE-2026-105818) — Medium

| Field | Value |
| --- | --- |
| **Title** | ACME finalize under default directory policy copies CSR email/URI/other SANs that challenges never validate |
| **Severity** | **Medium** (HashiCorp CNA CVSS 5.9) |
| **Attacker** | ACME client (unauthenticated to Vault ACLs; EAB only if required) |
| **Controlled input** | Order DNS/IP identifier attacker controls + CSR that also contains `EmailAddresses` / `URIs` / Other SANs |
| **Path** | Enable ACME (default `default_directory_policy=sign-verbatim`) → complete challenge for attacker DNS/IP → finalize CSR with extra SANs |
| **Impact** | Certificate asserts identities never proven by ACME (email, URI, otherName) → impersonation toward consumers that trust those SAN types from this PKI |
| **Location** | `builtin/logical/pki/path_config_acme.go` (default); `path_acme_order.go` (`validateCsrMatchesOrder`); `issuing/roles.go` (`SignVerbatimRole`); `issuing/issue_common.go` |
| **Upstream** | HCSEC-2026-40 / CVE-2026-105818; fixed by rejecting those SAN types under `sign-verbatim` (opt-in `sign-verbatim-unsafe`). **Absent here.** |

### Attack path

1. PKI mount has ACME enabled; `default_directory_policy` defaults to `sign-verbatim`.
2. Attacker creates an ACME order for a DNS/IP they can satisfy (HTTP-01 / DNS-01 / TLS-ALPN-01).
3. On finalize, `validateCsrMatchesOrder` only compares DNS and IP identifier sets — **email, URI, and other SANs are not part of the check**.
4. Issuance uses `SignVerbatimRole()` with `UseCSRSANs: true`, `AllowedURISANs: ["*"]`, `AllowedOtherSANs: ["*"]`, so `issue_common` copies `csr.EmailAddresses`, `csr.URIs`, and other SANs into the leaf.
5. Systems that authorize on email/URI SANs from this CA accept the unverified claims.

### Evidence

```46:46:builtin/logical/pki/path_config_acme.go
	DefaultDirectoryPolicy: "sign-verbatim",
```

```379:406:builtin/logical/pki/path_acme_order.go
func validateCsrMatchesOrder(csr *x509.CertificateRequest, order *acmeOrder) error {
	csrDNSIdentifiers, csrIPIdentifiers := getIdentifiersFromCSR(csr)
	// ... only DNS/IP length + membership checks ...
}
```

```370:381:builtin/logical/pki/issuing/roles.go
	entry := &RoleEntry{
		// ...
		UseCSRSANs:                true,
		AllowedOtherSANs:          []string{"*"},
		AllowedURISANs:            []string{"*"},
```

```119:122:builtin/logical/pki/issuing/issue_common.go
		if csr != nil && role.UseCSRSANs {
			dnsNames = csr.DNSNames
			emailAddresses = csr.EmailAddresses
		}
```

### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| ACME enabled on PKI | Yes |
| Default directory policy `sign-verbatim` (default) | Yes |
| Attacker can complete ACME challenge for some DNS/IP | Yes |
| Relying party trusts email/URI/other SANs from this CA | Yes for impact |

---

## 3. Templated ACL path slash injection (CVE-2026-5006) — Medium

| Field | Value |
| --- | --- |
| **Title** | Attacker-controlled identity values with `/` widen templated ACL paths |
| **Severity** | **Medium** (HashiCorp CNA CVSS 6.8) |
| **Attacker** | Authenticated principal who can set an identity value referenced by a templated policy (entity/alias/group metadata or name) |
| **Controlled input** | Identity field containing `/` (e.g. metadata `department=admin/super-secret`) |
| **Path** | Policy `path "kv/data/{{identity.entity.metadata.department}}" { capabilities=["read"] }` → attacker updates metadata → subsequent requests authorized to `kv/data/admin/super-secret` |
| **Impact** | Authorization bypass / privilege escalation within templated path scope |
| **Location** | `sdk/helper/identitytpl/templating.go` (`PopulateString` emits values verbatim in ACL mode); no `deny_slash_in_templated_paths` in this tree |
| **Upstream** | HCSEC-2026-32 / CVE-2026-5006; fixed in 2.0.4 + config flag. **Mitigation absent here.** |

### Attack path

1. Operator ships a templated policy intending one path segment from identity metadata/alias name.
2. Attacker can write that identity value (self-service metadata, alias naming, or compromised IdP claim mapped into metadata).
3. Value `admin/super-secret` is substituted without rejecting `/`.
4. Rendered ACL path gains extra segments; capabilities apply to the unintended resource.

### Evidence

```153:160:sdk/helper/identitytpl/templating.go
			if !p.ValidityCheckOnly {
				tmplStr, err := performTemplating(strings.TrimSpace(splitPiece[0]), &p)
				// ...
				b.WriteString(tmplStr)
```

`deny_slash_in_templated_paths` / `DenySlash` symbols: **not present** in this tree.

### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Templated ACL using attacker-influenced identity field | Yes |
| Attacker can modify that field | Yes |
| Intended single-segment semantics | Yes (policy author assumption) |

---

## 4. SSH `allowed_users_template` comma injection → extra principals — Medium

| Field | Value |
| --- | --- |
| **Title** | Identity-templated SSH `allowed_users` splits on commas after render, adding unauthorized principals |
| **Severity** | **Medium** |
| **Attacker** | Client with `ssh/sign/<role>` (or issue) where role has `allowed_users_template=true` and template references attacker-influenced identity data |
| **Controlled input** | Identity value containing `,` (e.g. alias/metadata `alice,root`) |
| **Path** | Render `allowed_users` template → `ParseStringSlice(..., ",")` → request `valid_principals=root` (or both) → signed user cert accepted by OpenSSH for injected principal |
| **Impact** | SSH certificate valid for principals beyond the operator’s intended single identity (e.g. `root`), beyond CVE-2024-7594 empty-principals |
| **Location** | `builtin/logical/ssh/path_issue_sign.go` (`renderPrincipal`, `calculateValidPrincipals`) |

### Attack path

1. Role: `allow_user_certificates=true`, `allowed_users_template=true`, `allowed_users="{{identity.entity.aliases.<accessor>.name}}"` (or metadata).
2. Attacker’s alias name / metadata is set to `alice,root` (IdP username, entity update, etc.).
3. On sign, `renderPrincipal` returns `alice,root`; `ParseStringSlice` yields `["alice","root"]` as **allowed** principals.
4. Attacker requests `valid_principals=root` (or `alice,root`); validation succeeds; cert is signed with `root`.
5. Trusting SSH hosts with that CA treat the cert as authorized for `root`.

### Evidence

```153:187:builtin/logical/ssh/path_issue_sign.go
func (b *backend) renderPrincipal(principal string, req *logical.Request) (string, error) {
	// ...
			renderedPrincipal, err := framework.PopulateIdentityTemplate(principal, req.EntityID, b.System())
	// ...
}
	if enableTemplating {
		rendered, err := b.renderPrincipal(principalsAllowedByRole, req)
		// ...
		allowedPrincipals = strutil.RemoveDuplicates(strutil.ParseStringSlice(rendered, ","), false)
```

No sanitization of `,` (or other syntax-significant chars) in rendered identity values before comma-split. Distinct from skipped CVE-2024-7594 (empty `ValidPrincipals`).

### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| SSH CA role with `allowed_users_template=true` | Yes |
| Template references attacker-influenced identity field | Yes |
| Hosts trust Vault SSH CA and honor principals | Yes |

---

## 5. Login MFA pending request lifetime not enforced on redeem (CVE-2026-92738) — Medium

| Field | Value |
| --- | --- |
| **Title** | Two-phase Login MFA pending requests remain redeemable after intended 5-minute TTL |
| **Severity** | **Medium** (HashiCorp CNA CVSS 6.8) |
| **Attacker** | User who completed first factor and can still satisfy the second factor |
| **Controlled input** | Many first-factor logins to backlog the expiry sweeper; delayed `sys/mfa/validate` with cached request ID |
| **Path** | First-factor login → retain `mfa_request_id` → wait beyond 300s while backlog delays `RemoveExpiredMfaAuthResponse` → validate still succeeds (`PopByKey` does not check age) |
| **Impact** | Obtain Vault token after pending MFA should have expired (e.g. after primary credential rotation), without bypassing the second factor |
| **Location** | `vault/core.go` (`setupCachedMFAResponseAuth`, `defaultMFAAuthResponseTTL`); `vault/mfa_auth_resp_priority_queue.go` |
| **Upstream** | HCSEC-2026-59 / CVE-2026-92738; fixed in 2.2.2 with redeem-time expiry check + pending caps. **Absent here.** |

### Attack path

1. Two-phase Login MFA is enforced. Attacker (or compromised session) completes first factor; Vault caches `MFACachedAuthResponse` with `TimeOfStorage`.
2. Intended lifetime is `defaultMFAAuthResponseTTL` (300s). Expiry runs every 5s but **`RemoveExpiredMfaAuthResponse` removes at most one queue head per tick**.
3. Attacker inflates the priority queue with many pending first-factor responses so older/newer expired entries are not drained promptly.
4. On `sys/mfa/validate`, `PopByKey` returns the entry **without comparing `TimeOfStorage` to TTL**.
5. Valid second factor still required; after success, Vault issues a token even though the pending request should have expired (including after password/IdP credential rotation).

### Evidence

```111:113:vault/core.go
	// defaultMFAAuthResponseTTL is the default duration that Vault caches the
	// ...
	defaultMFAAuthResponseTTL = 300 * time.Second
```

```3830:3841:vault/core.go
	go func() {
		ticker := time.Tick(5 * time.Second)
		for {
			// ...
				err := mfaQueue.RemoveExpiredMfaAuthResponse(defaultMFAAuthResponseTTL, time.Now())
```

```74:102:vault/mfa_auth_resp_priority_queue.go
func (pq *LoginMFAPriorityQueue) RemoveExpiredMfaAuthResponse(...) error {
	// pops a single head item; if not expired, pushes back and returns
}
```

```62:71:vault/mfa_auth_resp_priority_queue.go
func (pq *LoginMFAPriorityQueue) PopByKey(reqID string) (*MFACachedAuthResponse, error) {
	// no TTL check on redeem
```

### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Two-phase Login MFA enabled | Yes |
| Attacker completed first factor and can satisfy second | Yes |
| Ability to create pending-request backlog (helps) | Typical for long overstay |

---

## Summary

| ID | Finding | Severity | Focus |
| --- | --- | --- | --- |
| 1 | Unauthenticated generate-root/rekey DoS (CVE-2026-5807) | High | Known CVE / availability |
| 2 | ACME unverified email/URI/other SANs (CVE-2026-105818) | Medium | PKI beyond ACME SSRF |
| 3 | Templated ACL `/` injection (CVE-2026-5006) | Medium | Authz / identity templates |
| 4 | SSH templated `allowed_users` comma injection | Medium | SSH beyond empty principals |
| 5 | Login MFA pending TTL not enforced (CVE-2026-92738) | Medium | Auth / MFA lifetime |

No additional validated medium+ E2E paths in non-ACME/raft SSRF, transit, TOTP-beyond-whitespace, physical storage symlink/traversal for remote low-priv attackers, or generic unprivileged error/audit secret dumps in this pass.
