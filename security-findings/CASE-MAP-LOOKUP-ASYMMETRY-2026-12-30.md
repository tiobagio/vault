# AppSec hunt — case / map-lookup asymmetries vs Radius unregistered fallthrough (2026-12-30)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage  
**Thoroughness:** very thorough  
**Bar:** NEW medium+ with concrete E2E path, **not** already under `security-findings/*.md`, and **not** on the skip list.

**Skip list honored:** Radius user map case → unregistered escalation; ACL path case vs auth canonicalization (CVE-2026-89322); LDAP user/group ACL deny case; userpass/LDAP lockout AliasLookahead case; Okta/GitHub/Kerberos case-exact maps that only APPEND policies (no unregistered/default replacement).

---

## Validated findings

### 1. Userpass mixed-case `users/<name>/policies` write misses the login key — Medium

| Field | Value |
| --- | --- |
| **Title** | Userpass `users/<Name>/policies` stores the raw path case while create/login lowercase the username, so a mixed-case policy restriction writes a shadow key that login never reads and the previous broader policies remain |
| **Severity** | **Medium** |
| **Attacker** | Userpass principal whose operator intended to **reduce** token policies (e.g. `admin` → `readonly`) via `auth/userpass/users/<Name>/policies` using a mixed-case username |
| **Controlled input** | None at login (attacker keeps authenticating as usual). Trigger is operator/API path case on the policies (and password) sub-resource |
| **Reach** | `POST /v1/auth/userpass/users/Alice/policies` after `users/alice` was created; subsequent `POST /v1/auth/userpass/login/alice` (any case) |
| **Impact** | Intended restrictive policy set is stored under `user/Alice` while login always loads `user/alice`. Token continues to receive the prior broader policies → privilege retention / escalation relative to operator intent |
| **Primary location** | `builtin/credential/userpass/path_user_policies.go` (`pathUserPoliciesUpdate` → `setUser` with raw username), `path_users.go` (`user` / `userCreateUpdate` lowercase), `path_login.go` (login lowercases) |
| **Novelty** | Distinct from skipped userpass lockout AliasLookahead case and from known Radius write/login case. Prior notes said userpass lowercases write+login; that is true for `users/<name>` CRUD, **not** for `users/<name>/policies` or `users/<name>/password`. |

#### Attack path

1. Operator creates `auth/userpass/users/alice` with `token_policies=admin`. Write lowercases → storage key **`user/alice`**.
2. `alice` logs in; login lowercases and loads `user/alice` → token policies include `admin`.
3. Operator restricts the account using mixed-case (display name / copied identifier):  
   `vault write auth/userpass/users/Alice/policies token_policies=readonly`.
4. `pathUserPoliciesUpdate` looks up via `user()` which lowercases → finds `user/alice`, then `setUser(..., "Alice", ...)` writes **`user/Alice`**.
5. Login as `alice` or `Alice` still lowercases → loads **`user/alice`** → still `admin`. The `readonly` mapping is invisible to login.
6. Contrast: `users/alice/policies` updates the canonical key and subsequent login receives `readonly`.

The same raw-case `setUser` is used by `users/<name>/password`: a mixed-case password rotation writes a shadow hash; login still accepts the old password. That is failed credential rotation, not the policy-escalation path.

`READ users/Alice` lowercases, so a careful operator who re-reads the canonical user still sees the old policies. The update API itself returns success.

#### Evidence

Create/login lowercase:

```213:214:builtin/credential/userpass/path_users.go
func (b *backend) userCreateUpdate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	username := strings.ToLower(d.Get(paramUsername).(string))
```

```65:66:builtin/credential/userpass/path_login.go
func (b *backend) pathLogin(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	username := strings.ToLower(d.Get("username").(string))
```

Lookup lowercases; policies update stores the raw path name:

```54:82:builtin/credential/userpass/path_user_policies.go
func (b *backend) pathUserPoliciesUpdate(...) {
	username := d.Get("username").(string)
	userEntry, err := b.user(ctx, req.Storage, username) // lowercases inside user()
	// ...
	return nil, b.setUser(ctx, req.Storage, username, userEntry) // raw case
}
```

```156:157:builtin/credential/userpass/path_users.go
func (b *backend) setUser(ctx context.Context, s logical.Storage, username string, userEntry *UserEntry) error {
	entry, err := logical.StorageEntryJSON("user/"+username, userEntry)
```

#### Independent test (PASS)

```
go test ./builtin/credential/userpass/ -run TestIndependent_Userpass_MixedCasePoliciesUpdateMissesLoginKey -count=1
```

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Userpass auth; user created (always stored lowercase) | Yes |
| Policy restriction issued via mixed-case `users/<Name>/policies` | Yes |
| Previous policies broader than the intended replacement | Yes (for escalation / retention story) |
| Attacker-controlled login case | No — login always lowercases |

---

### 2. LDAP mixed-case user/group delete misses the canonical mapping — Medium

| Field | Value |
| --- | --- |
| **Title** | With default `case_sensitive_names=false`, LDAP user/group writes lowercase storage keys while delete uses the raw path name, so mixed-case deletes succeed without removing the mapping that login still applies |
| **Severity** | **Medium** |
| **Attacker** | LDAP-authenticated principal whose operator intended to **revoke** extra local user/group policies by deleting `users/<Name>` or `groups/<Name>` using directory-style mixed case |
| **Controlled input** | None at login. Trigger is operator delete path case |
| **Reach** | `DELETE /v1/auth/ldap/users/JSmith` or `.../groups/Vault-Admins` after lowercase canonical writes; subsequent LDAP login |
| **Impact** | Delete is a no-op on the canonical key. Login still lowercases and applies the leftover mapping → extra local policies persist after intended revocation |
| **Primary location** | `builtin/credential/ldap/path_users.go` (`pathUserDelete` vs write/read/login), `path_groups.go` (`pathGroupDelete`), `backend.go` (`Login` canonicalization) |
| **Novelty** | Distinct from skipped LDAP ACL deny case (write canonicalization vs ACL path). This is delete vs canonical storage/login lookup. |

#### Attack path

1. LDAP configured with default `case_sensitive_names=false`.
2. Operator writes `users/jsmith policies=admin-extra` and `groups/vault-admins policies=admin-extra` (stored lowercase).
3. Operator revokes using directory case: `DELETE auth/ldap/users/JSmith` and `DELETE auth/ldap/groups/Vault-Admins`.
4. Delete uses the raw name → `user/JSmith` / `group/Vault-Admins` (absent). Canonical keys remain.
5. Login lowercases username/groups and still loads the leftover mappings.

`READ users/JSmith` lowercases and still returns the mapping, so verification catches the failed delete. The delete API returns success.

#### Evidence

Write/read lowercase when `case_sensitive_names=false`; delete does not:

```98:100:builtin/credential/ldap/path_users.go
func (b *backend) pathUserDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	err := req.Storage.Delete(ctx, "user/"+d.Get("name").(string))
```

```89:91:builtin/credential/ldap/path_groups.go
func (b *backend) pathGroupDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	err := req.Storage.Delete(ctx, "group/"+d.Get("name").(string))
```

Login lookup uses the lowercased canonical name (`backend.go` `Login`).

#### Independent test (PASS)

```
go test ./builtin/credential/ldap/ -run TestIndependent_LDAP_MixedCaseDeleteLeavesCanonicalMapping -count=1
```

Storage + `User()` / `Group()` login lookups were exercised. Live LDAP bind was not required: `Login` uses those same lookups after canonicalization.

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| LDAP `case_sensitive_names=false` (default for new configs) | Yes |
| Mapping stored under the lowercased key | Yes |
| Delete issued with a non-lowercase path name | Yes |

---

## Areas traced (no additional new medium+)

| # | Area | Outcome |
| --- | --- | --- |
| 1 | **GitHub user/team PolicyMap** | `CaseSensitive=false`; write and `Policies()` both lowercase. `DefaultKey=default` is **append**, not miss-replacement. Team name+slug both queried. Miss → fewer policies. |
| 2 | **Okta user maps** | Write and login both case-exact on the request username. Miss → fewer local policies (append). Groups use EqualFold. No unregistered replacement. |
| 3 | **Okta / LDAP / Kerberos / GitHub group maps** | Append-only. Kerberos group storage is case-exact both sides. LDAP default lowercases write and login group lookup together. |
| 4 | **LDAP user maps (login)** | Write and login both honor `case_sensitive_names`. Login miss of a local user map only drops additive local policies. |
| 5 | **Cert / AWS / AppRole / GCP / Azure / K8s / OCI / AliCloud / CF / JWT roles** | Role/cert names canonicalized consistently on write and login, or miss fails closed. No unregistered fallthrough. |
| 6 | **Identity entity/group aliases** | Default memdb `Lowercase: true` on alias factors; login aliases with mixed case still match. Case-sensitive identity is legacy duplicate-name mode only. |
| 7 | **JWT/OIDC `bound_claims` / `user_claim`** | Claim keys and string/glob matches are case-sensitive and untrimmed (fail closed). `user_claim` is not trimmed; whitespace yields a different alias, not a bound_claims bypass. Role names and `default_role` use `TypeLowerCaseString`. No new case/whitespace authz bypass beyond skipped TOTP/LDAP alias issues. |
| 8 | **Radius** | Known finding; skipped. |

### Near-misses (not counted)

| Candidate | Why not additional medium+ here |
| --- | --- |
| Userpass mixed-case `/password` shadow write | Old password remains valid; credential-rotation failure, not policy escalation |
| Okta/GitHub/Kerberos case-exact append maps | Miss yields fewer policies; skip list |
| JWT bound_claims case/whitespace | Fail closed; attacker does not control IdP claim canonicalization in the general case |
| Cert `allowed_*` glob is case-sensitive | Constraint miss fails that role; login without `name` can match another role, but that is first-match role selection, not a write/login map asymmetry |
| AliCloud login role field is not `TypeLowerCaseString` | Mixed-case login misses the lowercased stored role and fails closed |
| LDAP `pathUserDelete` success on missing key | Covered as Finding 2 when the canonical key remains |

---

## Summary

| ID | Finding | Severity |
| --- | --- | --- |
| 1 | Userpass mixed-case `users/<name>/policies` write misses login key | **Medium** |
| 2 | LDAP mixed-case user/group delete leaves canonical mapping | **Medium** |
