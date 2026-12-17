# AppSec review — NEW medium+ (2026-12-17)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage (`main`)  
**Bar:** NEW medium/high/critical with concrete E2E path, not on the skip list and not already documented under `security-findings/*.md`.  
**Skip list honored:** Identity ROOT, MFA TOTP whitespace, Azure bound_locations, ACL case/LIST/mount/LDAP/templated ACL, form-urlencoded RLQ, OIDC JSON group injection, cert CN/SKID/AKID, AppRole CIDR burn, userpass/LDAP lockout/username_as_alias MFA/bcrypt timing, AWS auth cache, plugin catalog jail, audit→plugin RCE, ACME SSRF, raft join SSRF, KVv2 `../`, DB SQLi variants, SSH principals, raft bootstrap DoS, generate-root/rekey DoS, MFA pending TTL, ACME sign-verbatim SAN, cert CRL SSRF.

**Note on adjacent skip:** CVE-2026-89322 covers **case-sensitive** `denied_parameters` string matching. This finding is a **type-confusion** bypass of the same ACL parameter gate (JSON array vs denied string). Mechanistically distinct; official Go API client sends `policies` as a JSON array by default.

---

## Validated finding

### 1. ACL `denied_parameters` value match fails for JSON arrays — High

| Field | Value |
| --- | --- |
| **Title** | `denied_parameters` string values do not match JSON-array (or `[]string`) request parameters, so value-specific denies are skipped |
| **Severity** | **High** |
| **Attacker** | Authenticated principal whose policy allows a path (e.g. `auth/token/create`) but uses value-specific `denied_parameters` to block privileged policy names (or other sensitive parameter values) |
| **Controlled input** | Request body field typed as a JSON array (normal Vault API / Go client shape for `policies`) instead of a scalar string |
| **Reach** | `POST /v1/auth/token/create` with `{"policies":["high-priv"]}` → `AllowOperation` → `valueInParameterList` / `valueInSlice` |
| **Impact** | Bypass intended parameter deny → create a child token (or perform other gated writes) with a policy/value the ACL author explicitly denied |
| **Primary location** | `vault/acl.go` (`valueInSlice` / `valueInParameterList`) |

#### Attack path

1. Operator grants delegated token creation but tries to stop privilege escalation with:

```hcl
path "auth/token/create" {
  capabilities = ["create", "update"]
  denied_parameters = {
    policies = ["high-priv"]
  }
}
```

2. A string body `{"policies":"high-priv"}` is correctly denied (`GlobbedStringsMatch` on two strings).
3. The **normal** JSON / official Go API client form is `Policies []string`, which marshals to `{"policies":["high-priv"]}`.
4. HTTP JSON decode puts `[]interface{}{"high-priv"}` into `req.Data` **before** ACL evaluation (`http/logical.go` → `parseJSONRequest`).
5. `valueInSlice` only does string/glob compare when **both** sides are strings; otherwise `reflect.DeepEqual` of a string vs a slice fails → deny not triggered → `Allowed=true`.
6. Token store `TypeCommaStringSlice` accepts the slice; `SanitizePolicies` assigns `high-priv` → privilege escalation past the denied parameter.

Empty-value denies (`policies = []`) still deny any presence of the parameter (`valueInParameterList` short-circuits on `len(list)==0`). Value-specific denies are the broken control.

#### Evidence

```767:797:vault/acl.go
func valueInParameterList(v interface{}, list []interface{}) bool {
	// Empty list is equivalent to the item always existing in the list
	if len(list) == 0 {
		return true
	}

	return valueInSlice(v, list)
}

func valueInSlice(v interface{}, list []interface{}) bool {
	for _, el := range list {
		// ...
		} else if reflect.TypeOf(el).String() == "string" && reflect.TypeOf(v).String() == "string" {
			item := el.(string)
			val := v.(string)

			if strutil.GlobbedStringsMatch(item, val) {
				return true
			}
		} else if reflect.DeepEqual(el, v) {
			return true
		}
	}

	return false
}
```

Official client sends arrays:

```364:364:api/auth_token.go
	Policies        []string          `json:"policies,omitempty"`
```

#### Independent test (PASS)

```
go test ./vault/ -run TestIndependent_ACL_DeniedParameters_JSONArrayTypeBypass -count=1
```

(`vault/acl_denied_params_type_confusion_independent_test.go`)

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Policy with capability allow + **value-specific** `denied_parameters` (non-empty value list) | Yes |
| Ability to call that path (token create or other write with denied values) | Yes |
| Request encodes the parameter as a non-string JSON type (array) | Yes (default for Go/JSON API) |

---

## Near-misses (not counted as medium+ here)

| Item | Why it failed the bar |
| --- | --- |
| Well-known `Destination` `url.ResolveReference` `../` escape to `/v1/sys/...` | Real path join quirk; rewritten request still hits normal mux/ACL. No builtin in this tree calls `RequestWellKnownRedirect` by default, so no unauth entry without a registering plugin. |
| LDAP `GetUserDN` uses `EscapeLDAPValue` inside a filter | Filter metacharacters not escaped; needs UPN local-part with `*()\` **and** successful bind — not a clean default AD E2E. |
| Identity `response-wrapping` / `control-group` assignable via entity policies | Login minting blocks non-assignable; post-login identity update can attach them, but CE impact is low vs skipped Identity ROOT. |
| OIDC access-token `InlinePolicy` `fmt.Sprintf` with provider `name` | `GenericNameRegex` blocks quotes/whitespace; no injection. |
| Delegated auth accessor selection | No in-tree builtin uses it; mount tunable allow-list required. |

Additional areas re-traced without a new medium+ E2E beyond the finding above: wrapping JWT validate, CE chroot/namespace stubs, token `entity_alias` allow-list, MFA Duo/Okta/Ping (beyond skipped TOTP/pending TTL), raft remove-peer (DR op-token gated), Identity OIDC redirect/PKCE, AppRole beyond skipped CIDR burn, plugin SystemView, Transit/Consul/RabbitMQ/Nomad admin-trust sinks, audit prefix (already documented separately).

---

## Summary

| ID | Finding | Severity |
| --- | --- | --- |
| 1 | ACL `denied_parameters` string vs JSON-array type confusion → privilege escalation | **High** |
