# AppSec review — HTTP / ACL / wrapping / namespaces / storage / MFA / quotas / identitytpl

**Tree:** `main` @ Vault 1.18.0-beta1 lineage  
**Scope:** `http/handler.go` (+ related), `vault/acl.go`, wrapping/cubbyhole, namespaces, `physical/`, `vault/expiration.go`, Login MFA (Duo/Okta/PingID), `sdk/helper/identitytpl` beyond slash, quotas/rate-limit  
**Bar:** Only NEW medium+ with concrete E2E path.  
**Skipped (as requested):** Identity `ROOT`, ACL template slash, KVv2 `../`, MFA pending TTL near-miss, audit→plugin, raft bootstrap DoS, CORS/CSRF.

---

## Validated finding

### 1. OIDC JSON identity templates: group name/metadata unescaped → claim injection — Medium

| Field | Value |
| --- | --- |
| **Title** | `identity.groups.{ids,names}.*` bypasses `jsonTemplateHandler` → OIDC claim injection |
| **Severity** | **Medium** |
| **Attacker** | Principal who can set a group's **name** or **metadata** (e.g. `identity/group` update) and obtain an OIDC token from a role/scope whose JSON template references that group field |
| **Controlled input** | Group name or metadata value containing `"` / JSON metacharacters (e.g. `evil","admin":true,"x":"`) |
| **Path** | Configure/update group → request OIDC token / authorize → `PopulateString(JSONTemplating)` → `mergeJSONTemplates` merges attacker-injected top-level claims into ID token |
| **Impact** | Arbitrary non-reserved OIDC claims injected or overwritten in signed ID tokens (e.g. `admin`, `roles`, `email`, `groups`) consumed by relying parties — authz bypass at RPs that trust those claims |
| **Primary location** | `sdk/helper/identitytpl/templating.go` (`performGroupsTemplating`) |
| **Consumers** | `vault/identity_store_oidc.go`, `vault/identity_store_oidc_provider.go` (`JSONTemplating`) |

#### Attack path

1. Operator configures an Identity OIDC role or provider scope template that uses documented group selectors, e.g.  
   `{"department":"{{identity.groups.ids.<GROUP_ID>.name}}"}`  
   or `{"role":"{{identity.groups.ids.<GROUP_ID>.metadata.role}}"}`  
   (same selectors are documented for ACL templating in Vault docs).
2. Attacker with write on that group sets `name` or `metadata.role` to a value that breaks out of the JSON string, e.g. `ops","admin":true,"x":"`.
3. Attacker (member of the group / bound entity) mints an ID token.
4. `performGroupsTemplating` returns the value **verbatim** (does not call `jsonTemplateHandler` / `strconv.Quote`), unlike `identity.entity.*` fields.
5. Populated template parses as JSON with an extra `"admin": true` claim; `mergeJSONTemplates` copies non-reserved keys into the signed token payload.

Entity fields in the same mode are safely quoted — only the group-selector path is broken.

#### Evidence

```293:308:sdk/helper/identitytpl/templating.go
		switch {
		case trimmed == "id":
			return found.ID, nil

		case trimmed == "name":
			if found.Name == "" {
				return "", ErrTemplateValueNotFound
			}
			return found.Name, nil

		case strings.HasPrefix(trimmed, "metadata."):
			val, ok := found.Metadata[strings.TrimPrefix(trimmed, "metadata.")]
			if !ok {
				return "", ErrTemplateValueNotFound
			}
			return val, nil
		}
```

Contrast entity/alias handling via `jsonTemplateHandler` (`strconv.Quote` / `json.Marshal`).

```1166:1179:vault/identity_store_oidc.go
func mergeJSONTemplates(logger hclog.Logger, output map[string]interface{}, templates ...string) error {
	for _, template := range templates {
		var parsed map[string]interface{}
		if err := json.Unmarshal([]byte(template), &parsed); err != nil {
			logger.Warn("error parsing OIDC template", "template", template, "err", err)
		}

		for k, v := range parsed {
			if !strutil.StrListContains(reservedClaims, k) {
				output[k] = v
			}
```

`reservedClaims` only blocks `iat/aud/exp/iss/sub/namespace/nonce/auth_time/at_hash/c_hash` — not `email`, `groups`, `roles`, custom RP claims, etc.

Independent test (PASS in isolated harness copying `templating.go`):  
`TestIndependent_JSONTemplating_GroupFieldsUnquoted` in `sdk/helper/identitytpl/json_group_injection_independent_test.go`.

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| OIDC role/scope JSON template uses `identity.groups.ids\|names.*.(name\|metadata.*)` | Yes |
| Ability to set that group's name or metadata | Yes |
| Entity membership (or equivalent) so the group appears in PopulateString `Groups` | Yes |
| RP trusts injected claim keys | Yes (for practical impact) |

Distinct from skipped ACL **slash** widening (ACL mode / path segments). This is JSON-mode claim injection into signed OIDC tokens.

---

## Areas reviewed — no additional new medium+ E2E

| Area | Outcome |
| --- | --- |
| **HTTP handler** | UI `FileServer` + embedded assets; `Open` falls back to `index.html` only on `ErrNotExist` — no FS escape. Token from `X-Vault-Token` / Bearer; no smuggling past Go header canonicalization. `X-Vault-*` wrap TTL/format/MFA/policy-override parsed as intended; policy-override is Sentinel-related, not ACL bypass on CE. |
| **Unwrap / raw body** | Third-party vs first-party wrapping validated (`validateWrappingToken`); JWT signature checked with wrapping key. Raw-body restore path only affects already-wrapped payload encoding for audit/HTTP — no authz bypass. |
| **ACL sudo/root/path** | Beyond skipped Identity `ROOT` + KVv2 `../`, no new unprivileged sudo/root/path-matching escape. Segment `+` / prefix priority logic reviewed; Help always allowed by design. |
| **Wrapping / cubbyhole** | Response-wrapping policy gated; unwrap/lookup/rewrap validate wrapping token; NS special-case only for those paths. No novel unwrap-without-token path. |
| **Namespaces** | CE stub (`adjustRequest` no-op); no cross-NS surface in this OSS tree. |
| **Physical storage** | File backend `validatePath` rejects `..`; ZooKeeper `filepath.Join` cleans. Attacker-influenced logical keys still hit `StorageView.SanityCheck` (`..` denied). Symlink follow in data dir ≈ host FS write — not remote/low-priv E2E (same dismissal as prior focus review). |
| **Lease expiration authz** | Renew/revoke/lookup authorize via ACL on `sys/leases/*` (default policy grants renew/lookup). No per-lease ownership check — **by design** (lease ID secrecy). Cross-NS renew rejected. No new medium+ beyond that model. |
| **Login MFA Duo/Okta/PingID** | Duo/Okta/Ping push/passcode still required unless Duo preauth `allow` (Duo-side bypass policy). Username built via identity templates; wrong-user push requires controlling entity/alias identity mapping (identity write / IdP) — MFA fatigue, not Vault factor skip. TOTP whitespace / pending TTL explicitly skipped. `sys/mfa/validate` is unauthenticated but needs unguessable UUID request id + live second factor. |
| **Quotas / rate limit** | Empty `ClientAddress` errors (no allow). XFF spoofing needs authorized forwarder misconfig (admin trust). Default exempt paths are recovery/health/unseal only — not auth login. No validated unauth brute-force bypass of RLQ at medium+. |
| **identitytpl (other)** | Nested `{{` / unbalanced `}}` rejected. JSON mode correctly quotes entity/alias/metadata and marshals `groups.names/ids` slices. Only the **per-group selector** path (`identity.groups.ids\|names.<id\|name>.*`) skips the handler (finding above). ACL slash already documented/skipped. |

---

## Near-misses (not counted as medium+ here)

| Item | Why not medium+ E2E |
| --- | --- |
| Default policy `sys/leases/renew` + lease-ID knowledge | Documented capability model; lease IDs treated as secret. |
| Duo preauth result `allow` | Duo administrator bypass configuration, not Vault logic bug. |
| MFA username_format → push to another Duo user | Needs identity/alias control; social-engineer/fatigue, not silent bypass. |
| Rate-limit XFF client IP | Requires `x_forwarded_for_authorized_addrs` trust misconfiguration. |
| Well-known `../` redirect into other `/v1` paths | Still subject to normal auth/ACL (prior near-miss). |
| Wrapping JWT `ParseSigned` + ECDSA key | Signature required; no alg=none path observed. |

---

## Summary

| ID | Finding | Severity |
| --- | --- | --- |
| 1 | OIDC JSON templates: unescaped `identity.groups.*.name/metadata` → claim injection | **Medium** |

No additional validated medium+ E2E paths in HTTP auth bypass/header smuggling/UI escape, ACL sudo beyond known issues, wrapping unwrap authz, CE namespaces, physical storage traversal for remote attackers, lease authz beyond design, Duo/Okta/Ping MFA bypass, or quota brute-force bypass under this pass’s bar.
