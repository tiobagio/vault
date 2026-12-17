# AppSec review — PKI / transit / SSH / cloud secrets / KMIP / transform / rabbitmq / consul / nomad / cubbyhole / OIDC provider / token store (2026-12-17)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage (`main`)  
**Bar:** NEW medium/high/critical with concrete E2E path, not already under `security-findings/*.md`.  
**Skip list honored:** ACME SSRF, ACME sign-verbatim SAN, SSH empty/comma principals, Identity ROOT, ACL `denied_parameters` type confusion and case, KVv2 `../`, plus other already-documented items in those files.

---

## Verdict

**no new medium+**

No new medium+ E2E vulnerability was validated in this pass that is distinct from existing `security-findings/*.md` entries and outside the skip list.

---

## Scope reviewed

### PKI (`builtin/logical/pki`) — beyond ACME SSRF / sign-verbatim

| Area | Result |
| --- | --- |
| Role name constraints (`allowed_domains`, bare/sub/glob/any, CN validations) | Constraint logic in `issuing/issue_common.go`; templated domains/URIs treat rendered identity values as single patterns (no comma-split widen of the SSH class). Operator-trust of identity fields + `allow_glob_domains` is design, not a new bypass. |
| Fetch / OCSP / CRL unauth paths | Public cert/CRL/OCSP by design; serial fetch regex blocks path traversal. |
| `resign-crls` / `sign-intermediate` / ExtraExtensions | Privileged issuance paths; CA/`use_csr_values` trust already scoped to those capabilities. |
| AIA / cluster URLs | Admin-configured; no low-priv outbound fetch sink beyond skipped ACME. |

### Transit (`builtin/logical/transit`)

| Area | Result |
| --- | --- |
| Encrypt/decrypt/rewrap/batch | Batch items stay on the named key; convergent nonce gates present. |
| Import / BYOK / backup / restore / export | Gated by ACL + `Exportable` / `allow_plaintext_backup`; restore rename/force is privileged. |
| Wrapping key | Non-exportable wrapping material for import. |

### SSH (`builtin/logical/ssh`) — beyond empty/comma principals

| Area | Result |
| --- | --- |
| Critical options vs defaults | Empty `allowed_critical_options` **intentionally** allows any user-supplied options (API docs); user-supplied map **replaces** defaults (including `source-address`). Documented footgun, not a novel bypass. |
| Extensions | Empty `allowed_extensions` fails closed (post-1.9); `*` required for arbitrary overrides. |
| OTP `verify` | Unauthenticated by design for agent; OTP is salted UUID; echo probe is intentional. |
| CIDR / zero-address / username lists | Role-admin configuration; OTP username allow-list is exact match (no template path here). |

### AWS secrets (`builtin/logical/aws`)

| Area | Result |
| --- | --- |
| Creds/STS role selection | `role_arn` must be in role allow-list; session policy from role config. |
| `role_session_name` / DisplayName | `normalizeDisplayName` strips dangerous charset for IAM/STS names. |
| Root/config / rotate | Privileged mount config. |

### Azure secrets / GCP secrets / KMIP / Transform

| Area | Result |
| --- | --- |
| Azure / GCP **secrets engines**, KMIP, Transform | **Not present** in this CE tree (UI stubs / Ent-only). Azure **auth** `bound_locations` is already documented elsewhere — out of scope for secrets engines. |

### RabbitMQ / Consul / Nomad

| Area | Result |
| --- | --- |
| Connection URI / management token | Admin config (SSRF would require config ACL). |
| Role tags / policies / identities | Privileged role writers; creds readers only mint configured entitlements. |
| RabbitMQ username | Template + `url.PathEscape` in rabbit-hole client. |
| Consul `parseServiceIdentities` | Colon/comma split into API structs; no creds-reader injection. |

### Cubbyhole (`vault/logical_cubbyhole.go` + router)

| Area | Result |
| --- | --- |
| Isolation | Router replaces `ClientToken` with salted ID or `CubbyholeID` before backend; storage keys are opaque. |
| `..` in path | `StorageView.SanityCheck` rejects `..`; batch tokens rejected for cubbyhole. |
| Revoke / tidy | Token-store driven; no cross-token read path found. |

### Identity OIDC provider (`vault/identity_store_oidc_provider.go`)

| Area | Result |
| --- | --- |
| `redirect_uri` | Allow-list + loopback port-agnostic match (RFC 8252); no open redirect past allow-list. |
| AuthZ | `entityHasAssignment` on authorize, token, and userinfo; PKCE required for public clients. |
| Auth code | Single-use via cache delete; client_id / redirect_uri / provider rebound on exchange. |
| Access token | Batch token + inline policy limited to that provider’s `userinfo`; `NoIdentityPolicies: true`. Provider name from `GenericNameRegex` (no ACL metacharacters). |
| Scope templates | Group JSON injection already documented — not re-reported. |

### Token store edge cases (`vault/token_store.go`)

| Area | Result |
| --- | --- |
| Policy subset / root child / custom ID / orphan | Sudo/root gated except role-configured orphan/period (role ACL trust). |
| `path_suffix` | Sanitizer + explicit `..` reject. |
| `entity_alias` | Only with role; allow-list / glob; aliases bound to token mount accessor. |
| Batch restrictions | No period/num_uses/renewable/root batch. |

---

## Near-misses (not counted as medium+)

### 1. SSH `default_critical_options` replaced (not merged) when caller supplies `critical_options`

If an operator relies on `default_critical_options` (e.g. `source-address`) for enforcement but leaves `allowed_critical_options` empty (default = allow any) **or** allows any override key, a signer can submit a different options map and **drop** the defaults. API docs describe this as defaults-only-when-unset and empty allow-list = allow any. Hardening debt / footgun, not a policy-engine bug.

### 2. OIDC auth-code Get-then-defer-Delete race

`pathOIDCToken` does non-atomic `oidcAuthCodeCache.Get` + `defer Delete`. Concurrent exchanges of the same code could theoretically mint two token sets. Bound by client_secret and/or PKCE `code_verifier`; double issuance of the same subject/scopes is a single-use hygiene issue, not a clean privilege-escalation E2E at medium+.

### 3. PKI / SSH identity templates as attacker-influenced allow patterns

`allowed_domains_template` / `allowed_uri_sans_template` render entity fields into allow patterns (and SSH host `allowed_domains_template` comma-splits like users). Comma host-domain widening is the same class as skipped SSH comma principals. Glob/`*` via attacker-controlled metadata requires operators to point templates at untrusted fields with glob enabled — design trust boundary.

### 4. Transit restore of attacker-supplied backup blob

Anyone with `restore` (+ optional `force`) can install key material from a backup string (including exportable flags from the blob). That is the intended capability of the restore ACL, not escalation past it.

### 5. Enterprise-only engines absent here

Azure/GCP secrets, KMIP, and Transform have no builtin Go implementation in this CE checkout to review for E2E vulns.

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Closest near-misses | SSH critical-options default strip (documented), OIDC auth-code race (PKCE/secret bound), template/glob operator trust |
