# AppSec review — templated ACL glob/`+` injection and deny fail-open (2026-12-31)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage (`main`)  
**Thoroughness:** very thorough  
**Bar:** NEW medium/high/critical with concrete E2E path, **not** already under `security-findings/*.md`, and **not** on the skip list.

**Skip list honored:** Identity ROOT via `"ROOT"`, ACL case CVE, LDAP case deny, denied_parameters type confusion, MFA TOTP whitespace/pending TTL, form RLQ role bypass, OIDC claim injection/group JSON/prompt=none, AppRole CIDR burn, Azure bound_locations, AWS auth cache, cert renew SKID/AKID, cert non-CA CN, LIST trailing-slash, mount slash, lockout case, username_as_alias MFA, templated ACL slash, Radius case→unregistered_user_policies, JWT Azure `_claim_sources`.

---

## Verdict

Two new medium findings in ACL identity templating. Both are distinct from skipped slash injection (CVE-2026-5006): one interprets `*` / `+` in rendered values as ACL wildcards; the other drops templated **deny** rules when the identity value is missing or empty.

---

## 1. Templated ACL paths treat identity `*` / `+` as wildcards — Medium

| Field | Value |
| --- | --- |
| **Attacker** | Authenticated principal who can present an identity value referenced by a templated policy (`*` suffix or a full `+` segment): cert CN, JWT/OIDC `user_claim`, LDAP username, alias metadata |
| **Input** | Identity value `*` / `foo*` (trailing glob) or `+` (segment wildcard) |
| **Path** | Login → entity/alias populated → next request renders templated ACL → `NewACL` treats trailing `*` as prefix and `/+/` as a segment wildcard |
| **Impact** | Read/write on paths the policy author intended to bind to a single identity segment |
| **Location** | `sdk/helper/identitytpl/templating.go` (`aclTemplateHandler` emits values verbatim); `vault/policy.go` `parsePaths` (~415–426); cert alias name = CN (`builtin/credential/cert/path_login.go` ~168) |

### Attack path

1. Operator attaches a templated policy, e.g. `path "kv/data/home/{{identity.entity.aliases.<cert_accessor>.name}}" { capabilities = ["read"] }`, to a cert (or JWT/LDAP) role.
2. Cert role leaves `allowed_names` / `allowed_common_names` empty (defaults allow any CN on a CA-signed client cert).
3. Attacker authenticates with a CA-signed client cert whose CN is `*` (or `finance*` when the template is the last path segment).
4. Login stores alias name = CN. ACL render produces `kv/data/home/*`.
5. `parsePaths` sees a trailing `*`, sets `IsPrefix`, and strips it to `kv/data/home/`.
6. Attacker reads `kv/data/home/victim`.

`+` variant: policy `kv/data/{{alias.name}}/secret` with alias `+` renders `kv/data/+/secret`, which matches `kv/data/<any-one-segment>/secret`.

Userpass URL usernames cannot contain `*`/`+` (`GenericNameRegex`). Cert CN, JWT claims, and LDAP `login/(?P<username>.+)` can.

### Evidence

Independent tests (PASS):

- `go test ./vault/ -run TestIndependent_TemplatedACL_StarWidensToPrefix -count=1`
- `go test ./vault/ -run TestIndependent_TemplatedACL_PlusWidensSegment -count=1`
- `go test ./vault/ -run TestIndependent_TemplatedACL_AliasStarFromCertCN -count=1`

```54:60:sdk/helper/identitytpl/templating.go
func aclTemplateHandler(v interface{}, keys ...string) (string, error) {
	switch t := v.(type) {
	case string:
		if t == "" {
			return "", ErrTemplateValueNotFound
		}
		return t, nil
```

```415:426:vault/policy.go
		if pc.Path == "+" || strings.Count(pc.Path, "/+") > 0 || strings.HasPrefix(pc.Path, "+/") {
			pc.HasSegmentWildcards = true
		}

		if strings.HasSuffix(pc.Path, "*") {
			if !pc.HasSegmentWildcards {
				pc.Path = strings.TrimSuffix(pc.Path, "*")
				pc.IsPrefix = true
			}
		}
```

---

## 2. Templated ACL deny rules fail open when the identity value is missing — Medium

| Field | Value |
| --- | --- |
| **Attacker** | Authenticated principal who can log in without an identity attribute a templated **deny** rule depends on (optional JWT/OIDC claim omitted from `claim_mappings`; empty metadata value) |
| **Input** | Login that leaves the templated metadata key unset or `""` |
| **Path** | ACL build → `PopulateString` error → `parsePaths` `continue` drops the deny stanza → broader allow remains |
| **Impact** | Bypass of identity-templated deny rules; access to paths a present attribute would have denied |
| **Location** | `vault/policy.go` `parsePaths` (~349–358); `sdk/helper/identitytpl/templating.go` empty-string → `ErrTemplateValueNotFound`; JWT `extractMetadata` skips missing claims (`vault-plugin-auth-jwt@v0.20.3` `claims.go` ~77–88) |

### Attack path

1. Operator grants `path "kv/data/*" { capabilities = ["read"] }` and a templated deny `path "kv/data/{{identity.entity.metadata.department}}/admin" { capabilities = ["deny"] }` (or the alias-metadata equivalent).
2. Users whose `department` is `eng` cannot read `kv/data/eng/admin`.
3. JWT role maps claim `dept` → alias/entity metadata `department`. `extractMetadata` omits the key when the claim is absent.
4. Attacker authenticates with an otherwise valid JWT that lacks `dept` (optional claim).
5. Deny template fails (`ErrTemplateValueNotFound` / missing map key). `parsePaths` skips the rule instead of failing closed.
6. Broader `kv/data/*` allow applies; `GET kv/data/eng/admin` succeeds.

Empty string is treated as missing (`aclTemplateHandler`), so a present-but-empty claim has the same effect.

### Evidence

Independent test (PASS): `go test ./vault/ -run TestIndependent_TemplatedACL_MissingValueSkipsDeny -count=1`

Control: with `department=eng`, deny blocks `kv/data/eng/admin`.  
Attack: empty metadata drops the deny rule (0 paths) and the same read is allowed.

```349:358:vault/policy.go
		if performTemplating {
			_, templated, err := identitytpl.PopulateString(identitytpl.PopulateStringInput{
				Mode:        identitytpl.ACLTemplating,
				String:      key,
				Entity:      identity.ToSDKEntity(entity),
				Groups:      identity.ToSDKGroups(groups),
				NamespaceID: result.namespace.ID,
			})
			if err != nil {
				continue
			}
```

---

## Other areas traced (no additional new medium+)

| Area | Outcome |
| --- | --- |
| Auth methods (cert/aws/azure/gcp/github/okta/kerberos/cf/alicloud/oci/jwt/k8s/approle/ldap/userpass/radius) | Skip-list CVEs still present. K8s TokenReview still binds JWT claims. GCP JWT key type matches alg. Azure unbound VM fields = skipped `bound_locations` class. |
| Token store | Orphan/period/custom ID sudo-gated; `num_uses` parent cannot mint children; root child requires root parent; `entity_alias` role-gated; `path_suffix` rejects `..`. |
| Identity merge/alias | Manual merge does not merge policies; alias factors are case-sensitive; CreateOrFetchEntity locked. ROOT skipped. |
| HTTP wrap/CORS/XFF/NS/sys unauth | Wrapping JWT ECDSA + `type=wrapping`; CORS no credentials; XFF/cert forward only after authorized proxy; CE NS stubs. |
| MFA Duo/Okta/Ping | Push/passcode still required except Duo preauth `allow`. TOTP whitespace/pending TTL skipped. |
| Cubbyhole | Router salts/`CubbyholeID`-scopes keys; `SanityCheck` rejects `..`. |

## Near-misses

| Candidate | Why not counted |
| --- | --- |
| Default policy `identity/entity/name/{{identity.entity.name}}` + name `*` | Entity names are auto `entity_<hex>` unless identity-admin rename |
| Kerberos empty `UPNDomain` | Cross-realm + colliding username; operator config (prior near-miss) |
| JWT UserInfo overwrite of ID-token claims | Same OP; IdP trust |
| Okta MFA poll `Href` | IdP-returned |
