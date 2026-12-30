# AppSec review — Radius mixed-case user map miss → unregistered policy escalation (2026-12-30)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage (`main`)  
**Thoroughness:** very thorough  
**Bar:** NEW medium/high/critical with concrete E2E path, **not** already under `security-findings/*.md`, and **not** on the skip list.

**Skip list honored:** ACME SSRF, raft join SSRF, Postgres schema SQLi, Identity ROOT, SSH principals, KVv2 `../`, MFA TOTP whitespace, form RLQ, ACL case (CVE-2026-89322), LDAP case deny, denied_parameters type confusion, OIDC claim injection, OIDC prompt=none redirect, plugin catalog jail, audit RCE, ES path.Join, JWT Azure claim sources, AppRole CIDR burn, Azure bound_locations, generate-root DoS, cert renew SKID/AKID, cert non-CA CN, LIST trailing-slash, mount slash, AWS auth cache, raft bootstrap DoS, lockout case, username_as_alias MFA, bcrypt timing, templated ACL slash.

---

## Validated finding

### 1. Radius user map write/read case asymmetry → unregistered policy escalation — Medium

| Field | Value |
| --- | --- |
| **Title** | Radius `users/<Name>` stores raw case while login lowercases the lookup key, so mixed-case user mappings are skipped and `unregistered_user_policies` apply instead |
| **Severity** | **Medium** |
| **Attacker** | RADIUS-authenticated principal whose Vault operator intended a **restrictive** per-user policy mapping (e.g. corporate username `JSmith` → `readonly`) while broader `unregistered_user_policies` are configured as the baseline for unmapped users |
| **Controlled input** | Login username case as accepted by RADIUS (typically the directory username, often mixed-case) |
| **Reach** | `POST /v1/auth/radius/login` (or `login/<username>`) after admin `write auth/radius/users/JSmith policies=readonly` |
| **Impact** | Intended restrictive per-user ACL mapping is never applied; token receives `unregistered_user_policies` (+ mount `token_policies`) instead → privilege escalation relative to operator intent |
| **Primary location** | `builtin/credential/radius/path_users.go` (`pathUserWrite` vs `user`), `builtin/credential/radius/path_login.go` (`RadiusLogin`) |
| **Novelty** | Prior notes flagged Radius write/read case as an incomplete near-miss (`AUTH-METHODS-CASE-ACL-2026-12-02.md`). This pass completes the E2E via `unregistered_user_policies` replacement semantics. Distinct from skipped ACL/LDAP case-deny and userpass/LDAP lockout case. |

#### Attack path

1. Operator configures Radius with a broad baseline for users not in the local map, e.g. `unregistered_user_policies=app-access`.
2. Operator restricts a known principal by writing a local mapping with the directory username as commonly typed:  
   `vault write auth/radius/users/JSmith policies=readonly`.
3. Write stores barrier key **`user/JSmith`** (case preserved).
4. `JSmith` authenticates successfully against the RADIUS server (Access-Accept).
5. `RadiusLogin` calls `user(ctx, storage, "JSmith")`, which does `Get("user/"+strings.ToLower(username))` → looks up **`user/jsmith`** → miss.
6. Because the local entry is invisible, policies remain `cfg.UnregisteredUserPolicies` (`app-access`) instead of being replaced by the restrictive `readonly` mapping.
7. Contrast: `LIST auth/radius/users` still shows `JSmith`, while `READ` of that name returns empty (same lowercased miss) — operator believes the mapping exists.

Lowercase writes (`users/alice`) are reachable from any login case and are unaffected.

#### Evidence

Write preserves case:

```140:148:builtin/credential/radius/path_users.go
	entry, err := logical.StorageEntryJSON("user/"+d.Get("name").(string), &UserEntry{
		Policies: policies,
	})
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, err
	}
```

Lookup always lowercases:

```85:93:builtin/credential/radius/path_users.go
func (b *backend) user(ctx context.Context, s logical.Storage, username string) (*UserEntry, error) {
	if username == "" {
		return nil, fmt.Errorf("missing username")
	}

	entry, err := s.Get(ctx, "user/"+strings.ToLower(username))
```

Login policy selection replaces unregistered only when lookup hits:

```211:220:builtin/credential/radius/path_login.go
	policies := cfg.UnregisteredUserPolicies

	// Retrieve user entry from storage
	user, err := b.user(ctx, req.Storage, username)
	if err != nil {
		return nil, logical.ErrorResponse("could not retrieve user entry from storage"), err
	}
	if user != nil {
		policies = user.Policies
	}
```

userpass (for contrast) lowercases on **both** write and read:

```213:214:builtin/credential/userpass/path_users.go
func (b *backend) userCreateUpdate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	username := strings.ToLower(d.Get(paramUsername).(string))
```

#### Independent test (PASS)

```
go test ./builtin/credential/radius/ -run TestIndependent_Radius_MixedCaseUserMissesRestrictivePolicies -count=1
```

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Radius auth configured | Yes |
| `unregistered_user_policies` more privileged than the intended per-user mapping (or any case where missing the mapping changes effective policies) | Yes (for escalation story) |
| Local user entry written with non-lowercase name | Yes |
| Successful RADIUS authentication for that username | Yes |

---

## Areas traced (no additional new medium+ beyond Finding 1)

| # | Area | Outcome |
| --- | --- | --- |
| 1 | **JWT/OIDC auth** (`vault-plugin-auth-jwt@v0.20.3`) | Policies from role `PopulateTokenAuth` only. `bound_claims` after identity materialization. `claim_mappings` → alias metadata (templated ACL `/` already skipped). JWKS/discovery admin-config SSRF. Azure `_claim_sources` SSRF **skipped**. UserInfo JSON merge can overwrite ID-token claims (IdP trust / near-miss). |
| 2 | **Kubernetes auth** (`vault-plugin-auth-kubernetes@v0.19.0`) | TokenReview required; unsigned JWT path still reconciled against review result. Audience empty → review uses token audiences (by design). `alias_name_source=serviceaccount_name` → `ns/name` feeds known templated-ACL slash class if operators template on it. |
| 3 | **GitHub / Okta / userpass** | GitHub org-ID TOFU + PolicyMap lowercasing previously covered. Okta user map case-exact on both sides; group EqualFold known. userpass lowercases write+login; bcrypt timing / lockout skipped. |
| 4 | **Token store** | Orphan/`no_parent`/custom ID sudo-gated; batch cannot be root/periodic/num_uses; `entity_alias` role allow-list/glob; `path_suffix` rejects `..`; non-assignable `response-wrapping`/`control-group` blocked at mint. |
| 5 | **Policy path matching** | Beyond skipped case/slash/LIST/mount/denied_parameters-type: no new medium+ E2E. |
| 6 | **LDAP filter injection** | Active path is `hashicorp/cap/ldap`: `renderUserSearchFilter` uses `EscapeFilter`; `getUserDN` still uses `escapeValue` inside a filter when `UPNDomain` set — needs a directory account whose UPN local-part contains `*()\` **and** successful bind (prior near-miss; not elevated). |
| 7 | **AWS secrets** | `role_arn` allow-list exact match; session name normalized; admin STS/IAM endpoints. GCP/Azure **secrets** engines not in CE tree. |
| 8 | **Transit / PKI** | Export/backup gated by ACL + exportable flags; PKI constraints as previously reviewed; ACME skipped. |
| 9 | **path.Clean / path.Join ACL≠storage** | KVv2 `../` skipped; ES `path.Join` skipped; StorageView `SanityCheck` rejects `..`; mount `validateMountPath` uses Clean. No new sibling beyond those. |
| 10 | **Wrapping / cubbyhole** | Router salts/`CubbyholeID` isolation; JWT wrap ECDSA + `type=wrapping`; unwrap validates wrapping token; no cross-token hole found. |

### Near-misses (not counted)

| Candidate | Why not medium+ here |
| --- | --- |
| cap/ldap `getUserDN` `escapeValue` in filter | Weaponization needs UPN local-part with filter metacharacters + successful bind; atypical for AD |
| Snowflake default username template embeds DisplayName with `;`/`'` | gosnowflake multi-statement requires explicit `WithMultiStatement` context; plugin uses plain ctx → fail closed on hostile identifiers |
| OpenLDAP secrets `toString` unescaped filter values | Username/DN from admin static-role / checkout config |
| JWT UserInfo overwrites ID-token claims | Same configured OP; user-editable UserInfo attributes are IdP policy |
| OIDC `NamespaceInState` embeds client-supplied `namespace` query into state | CE has no namespaces; Ent client strips/routes — no CE privilege path |
| Radius AliasLookahead body-username only | Lockout N/A for Radius; no authz bypass |

---

## Summary

| ID | Finding | Severity |
| --- | --- | --- |
| 1 | Radius mixed-case user map miss → `unregistered_user_policies` escalation | **Medium** |
