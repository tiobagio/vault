# Auth-methods review — AppRole / GitHub / Okta / Radius / token / OIDC

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage  
**Scope:** `builtin/credential/{github,okta,approle,radius,token}`, Identity OIDC provider / JWT claims (`vault/`, `sdk/`), token-store privilege escalation  
**Bar:** NEW medium+ with concrete E2E path. Skipped known issues per prompt.

---

## Validated finding

### 1. ACL evaluates raw casing while auth resources canonicalize — High (CVE-2026-89322 / HCSEC-2026-43)

| Field | Value |
| --- | --- |
| **Title** | Inconsistent ACL vs case-insensitive auth resource names → deny bypass / privilege escalation |
| **Severity** | **High** (upstream CVSS 7.2) |
| **Attacker** | Authenticated principal with **delegated** broad allow on an auth resource class (e.g. `auth/approle/role/+/role-id`) plus a more-specific **deny** on a protected resource |
| **Controlled input** | Request path (or `denied_parameters` string value) using non-canonical case / surrounding whitespace |
| **Reach** | ACL `AllowOperation` on raw `req.Path` → backend resolves lowercase / EqualFold → protected RoleID/SecretID, team map, Okta group, or policy |
| **Impact** | Obtain credentials for a denied AppRole (login → that role’s policies); rewrite denied GitHub team / Okta group policy mappings; mutate a denied ACL policy name; assign a denied policy name via case-variant `denied_parameters` |
| **Upstream** | Fixed CE **2.1.2** / Ent **2.1.2, 1.21.12, 1.20.17, 1.19.23**. **Absent in this tree** (`request_handling.go` has no resource-name lowercasing). Okta/LDAP/RADIUS remain outside that fix’s scope per HCSEC-2026-43. |

#### Attack path (AppRole — primary E2E)

1. Operator delegates AppRole ops with wildcard allow, protecting one role:
   - allow `auth/approle/role/+/role-id`, `…/secret-id`
   - deny `auth/approle/role/privileged/role-id`, `…/secret-id`
2. Attacker cannot read `…/role/privileged/role-id` (exact deny wins).
3. Attacker requests `…/role/Privileged/role-id` and `…/role/PRIVILEGED/secret-id`.
4. ACL matches the wildcard allow (path string ≠ denied path); AppRole `roleEntry` loads `role/` + `strings.ToLower(roleName)`.
5. Attacker logs in with obtained `role_id` + `secret_id` → token carries the privileged role’s policies.

Same pattern: GitHub `map/teams|users/*` (PolicyMap lowercases keys); Okta `groups/*` (`Group()` uses `EqualFold`); `sys/policies/acl/*` (`sanitizeName` lowercases + trims).

#### Evidence

ACL uses raw path (no case fold):

```383:393:vault/acl.go
	path := ns.Path + req.Path
	// only strips leading '/' — no Clean / ToLower
```

AppRole storage is case-insensitive:

```1471:1472:builtin/credential/approle/path_role.go
	if entry, err := s.Get(ctx, "role/"+strings.ToLower(roleName)); err != nil {
```

GitHub PolicyMap defaults `CaseSensitive=false` → keys lowercased in `sdk/framework/path_map.go`.

Okta groups resolve case-insensitively:

```72:98:builtin/credential/okta/path_groups.go
// We look up groups in a case-insensitive manner since Okta is case-preserving
// but case-insensitive for comparisons
func (b *backend) Group(...) {
	// EqualFold scan when exact key miss
}
```

`denied_parameters` string values matched case-sensitively (`GlobbedStringsMatch` / `val == item`) while `SanitizePolicies` lowercases before assignment (`sdk/helper/policyutil/policyutil.go`).

#### Independent tests (PASS on this tree)

```
go test ./vault/ -run 'TestIndependent_ACL_' -count=1
go test ./builtin/credential/approle/ -run TestIndependent_AppRole_RoleNameCaseAlias -count=1
go test ./builtin/credential/github/ -run TestIndependent_GitHub_TeamMapCaseInsensitive -count=1
go test ./builtin/credential/okta/ -run TestIndependent_Okta_GroupCaseInsensitiveWrite -count=1
```

| Prerequisite | Required? |
| --- | --- |
| Delegated allow + more-specific deny (or value `denied_parameters`) on affected paths | Yes |
| Existing protected resource (role / map / group / policy) | Yes |
| Unauthenticated attacker | No |

---

## Near-misses / no additional new medium+ E2E in scope

| Area | Outcome |
| --- | --- |
| AppRole CIDR-before-use-count | Already reported (`AUTH-HTTP-ACL-OIDC-WRAP`); DoS against finite secret IDs, not re-filed. |
| Radius users | Write stores raw case; login/`user()` lowercases — case-variant ACL write often creates a **non-login** key. Incomplete E2E vs AppRole/Okta. Still avoid deny+wildcard patterns (HCSEC notes RADIUS outside fix). |
| Token orphan / `no_parent` / custom ID / period | Still sudo/root or path-ACL gated; role `entity_alias` gated by `allowed_entity_aliases`. BoundCIDR non-inheritance under roles is documented privilege model. |
| Identity OIDC provider | `validRedirect` allow-list (+ loopback port-agnostic); PKCE required for public clients; auth code single-use + client binding. |
| OIDC JSON group claim injection | Already documented in `HTTP-ACL-WRAP-NS-STORAGE-MFA-QUOTA-2026-12-02.md` — not re-reported. |
| Okta `verify/:nonce` | Unauthenticated correct-answer leak by design (CLI UX); still needs password + push approval. |
| GitHub org ID TOFU | First-login sets `organization_id`; requires valid GH membership for configured org name / admin `base_url`. |

---

## Summary

| # | Finding | Severity | Surfaces in hunt scope |
| --- | --- | --- | --- |
| 1 | ACL / case-canonicalization deny bypass (CVE-2026-89322) | **High** | AppRole, GitHub maps, Okta groups, token `denied_parameters`, policy store paths |
