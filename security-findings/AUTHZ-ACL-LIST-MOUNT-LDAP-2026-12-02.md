# AppSec review — authz bypass (ACL / LDAP)

**Tree:** `/agent/repos/vault` @ `main` (Vault 1.18.0-beta1 lineage)  
**Scope:** identity policies, ACL evaluation, token paths, MFA, auth backends, namespace/chroot, wrapping/cubbyhole  
**Bar:** NEW medium+ with concrete E2E path.  
**Skipped (as requested):** Identity ROOT (CVE-2025-5999), login MFA TOTP whitespace (CVE-2025-6015), TOTP engine whitespace (CVE-2025-6014), cert renew AND / non-CA CN, LDAP username_as_alias MFA, lockout case.

Independent tests (PASS):

- `vault/acl_list_trailing_slash_deny_independent_test.go`
- `vault/acl_mount_trailing_slash_deny_independent_test.go`
- `vault/acl_ldap_case_deny_independent_test.go`
- `builtin/credential/ldap/ldap_acl_case_independent_test.go`

---

## 1. LIST ACL trailing-slash strip skips more-specific deny — Medium (CVE-2026-12624)

| Field | Value |
| --- | --- |
| **Title** | LIST with trailing slash evaluates only slash-stripped path → deny bypass |
| **Severity** | **Medium** (HashiCorp CVSS 4.3) |
| **Attacker** | Authenticated principal with broad LIST allow + more-specific wildcard deny on a subpath |
| **Controlled input** | `LIST` request path ending in `/` (normal HTTP LIST form) |
| **Path** | ACL `AllowOperation` early-returns on trimmed non-exact match → LIST enumerates denied prefix |
| **Impact** | Authorization bypass limited to LIST: enumerate entry names under a denied path |
| **Primary location** | `vault/acl.go` |
| **Upstream** | HCSEC-2026-26 / CVE-2026-12624; fixed CE 2.0.3 / Ent 2.0.3, 1.21.8, 1.20.13, 1.19.19. **Absent here.** |

### Attack path

1. Operator grants `path "kv/+" { capabilities = ["list"] }` (or `kv/*`) and protects a carve-out with `path "kv/private/*" { capabilities = ["deny"] }`.
2. Attacker issues `LIST kv/private/` (HTTP list adds trailing slash).
3. Vulnerable evaluator runs `CheckAllowedFromNonExactPaths("kv/private")` first and returns that allow.
4. Full-path lookup `kv/private/` would have selected prefix deny key `kv/private/` — never consulted.
5. LIST response discloses child names under the denied prefix. Reads of those children remain denied.

### Evidence

```403:420:vault/acl.go
	if op == logical.ListOperation {
		raw, ok = a.exactRules.Get(strings.TrimSuffix(path, "/"))
		// ...
	}
	if op == logical.ListOperation && strings.HasSuffix(path, "/") {
		permissions = a.CheckAllowedFromNonExactPaths(strings.TrimSuffix(path, "/"), false)
		if permissions != nil {
			capabilities = permissions.CapabilitiesBitmap
			goto CHECK
		}
	}
```

Prefix deny `kv/private/*` is stored as prefix key `kv/private/` (`vault/policy.go` strips trailing `*`).

---

## 2. Exact ACL deny vs trailing slash on mount/auth disable — Medium (CVE-2026-93335)

| Field | Value |
| --- | --- |
| **Title** | Exact-path deny missed when request omits/adds trailing slash; disable still succeeds |
| **Severity** | **Medium** |
| **Attacker** | Authenticated principal with broad `delete` (and `sudo` for auth/audit) on `sys/mounts/+` or `sys/auth/+`, plus a more-specific exact deny on a protected mount |
| **Controlled input** | DELETE path using the alternate trailing-slash form vs the deny rule |
| **Path** | ACL exact match fails on alternate form → broader `+` allow → `sanitizePath` forces `/` → unmount/disable |
| **Impact** | Disable protected secrets engine (data/leases gone) or auth method (issued tokens revoked) / audit device |
| **Primary location** | `vault/acl.go` |
| **Upstream** | HCSEC-2026-56 / CVE-2026-93335; fixed CE/Ent 2.2.2 (+ Ent 1.21.14, 1.19.25). **Absent here.** |

Distinct from Finding 1: this is exact-path / segment-wildcard slash asymmetry for non-LIST ops, not LIST prefix-trim ordering.

### Attack path

1. Policy: allow `sys/mounts/+` delete; deny `sys/mounts/protected/`.
2. `DELETE sys/mounts/protected` misses exact deny, matches `+` allow.
3. `handleUnmount` → `sanitizePath("protected")` → `"protected/"` → mount disabled.

### Evidence

```397:420:vault/acl.go
	raw, ok := a.exactRules.Get(path)
	// ... exact only; no slash-alternate for non-LIST
```

```6099:6108:vault/logical_system.go
func sanitizePath(path string) string {
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	// ...
	return path
}
```

---

## 3. LDAP user/group ACL deny bypass via case variant — Medium (CVE-2026-128100)

| Field | Value |
| --- | --- |
| **Title** | LDAP case-insensitive user/group writes bypass exact ACL deny |
| **Severity** | **Medium** |
| **Attacker** | Authenticated delegated admin with `auth/ldap/users/+` (or `groups/+`) write plus exact deny on a privileged user/group |
| **Controlled input** | Request path casing (`users/Admin`, `groups/Admins`) |
| **Path** | ACL allows case variant → LDAP lowercases storage key (default `case_sensitive_names=false`) → overwrites protected entry policies |
| **Impact** | Privilege escalation: rewrite policies on a protected LDAP user/group; subsequent logins inherit those policies |
| **Primary location** | `builtin/credential/ldap/path_users.go` |
| **Upstream** | HCSEC-2026-58 / CVE-2026-128100; fixed CE/Ent 2.2.2 (+ Ent 1.21.14, 1.19.25). LDAP was **out of scope** of HCSEC-2026-43 / CVE-2026-89322. **Absent here.** |

Distinct from AppRole/GitHub/Okta case finding (CVE-2026-89322): different CVE, LDAP-specific normalization, outside that remediation’s covered surfaces.

### Attack path

1. Deny `auth/ldap/users/admin`; allow `auth/ldap/users/+`.
2. Attacker `POST auth/ldap/users/Admin` with `policies=admin-policy`.
3. ACL: path ≠ denied string → allow.
4. LDAP write lowercases → updates `user/admin`.
5. LDAP login as admin receives escalated policies.

### Evidence

```148:163:builtin/credential/ldap/path_users.go
	if !*cfg.CaseSensitiveNames {
		username = strings.ToLower(username)
		lowercaseGroups = true
	}
	// ...
	entry, err := logical.StorageEntryJSON("user/"+username, &UserEntry{
```

Groups: `builtin/credential/ldap/path_groups.go` (same fold). ACL half: raw path match in `vault/acl.go`.

RADIUS was cited upstream when `case_insensitive_names` is enabled; that flag is **not** present in this tree’s RADIUS backend (write stores raw case; read lowercases — incomplete E2E), so RADIUS is not counted here.

---

## Areas checked — no additional new medium+ E2E

| Area | Outcome |
| --- | --- |
| Identity entity/group policies | Known ROOT case bypass excluded; merge requires identity write; no new distinct root-escalation path. |
| Token create/renew/lookup | Orphan / custom ID / period / root-child still sudo/root gated; entity_alias gated by allow-list; subset checks sanitize. |
| MFA | TOTP whitespace excluded; pending-TTL lifetime issue already documented elsewhere; Duo/Okta/Ping still require second factor. |
| AppRole / GitHub / Okta / cert / AWS / userpass | Prior/excluded CVEs (case ACL 89322 surfaces, cert, lockout, AWS cache, etc.) not re-filed. |
| Wrapping / cubbyhole | JWT signature + wrapping-token binding; StorageView rejects `..`; no unwrap bypass. |
| Namespace / chroot | CE stub; listener chroot; no unprivileged root-NS escape beyond excluded identity ROOT. |
| OIDC/JWT auth method | External plugin package; in-tree Identity OIDC provider redirect allow-list + PKCE reviewed previously. |
