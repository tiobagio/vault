# AppSec review — HTTP / request handling / secrets leakage focus

**Tree:** Vault `main` (1.18.0-beta1 lineage)  
**Scope:** Unauth HTTP surface, Host/CORS/headers, secrets in errors/logs, audit HMAC redaction, wrapping, rate-limit/lockout (beyond TOTP whitespace), `sys/config` / `sys/storage` / replication CE stubs  
**Bar:** Only NEW validated medium+ with concrete E2E attack path.  
**Skip list honored:** ACME SSRF, raft join SSRF, raft bootstrap DoS (CVE-2024-8185), Identity ROOT, MFA/TOTP whitespace, SSH empty principals, LIST ACL slash, mount disable slash, LDAP case ACL.

---

## Validated finding

### 1. Role-based rate-limit quotas bypassed via `application/x-www-form-urlencoded` login — Medium

| Field | Value |
| --- | --- |
| **Title** | HTTP RLQ role resolution JSON-only → form-urlencoded login skips role-scoped quotas |
| **Severity** | **Medium** |
| **Attacker** | Unauthenticated client who can call an auth mount `/login` that accepts form bodies (AppRole, AWS IAM, etc.) |
| **Controlled input** | `Content-Type: application/x-www-form-urlencoded` + form body (`role_id=…&secret_id=…`, AWS IAM form fields, …) |
| **Path** | Role-scoped `sys/quotas/rate-limit` on auth mount → login with form encoding instead of JSON |
| **Impact** | Role-based rate-limit / `block_interval` never applied; credential stuffing / login flooding against that role proceeds as if the quota did not exist (mount/ns/global RLQs still apply if present) |
| **Location** | `http/util.go` (`rateLimitQuotaWrapping`); `vault/core.go` (`DetermineRoleFromLoginRequestFromReader`); quota match in `vault/quotas/quotas.go` (`queryQuota`) |

#### Attack path

1. Operator creates a role-scoped rate-limit quota for a hot login role, e.g.  
   `POST /v1/sys/quotas/rate-limit/approle-deploy` with  
   `path=auth/approle/`, `role=deploy`, `rate=1`, `interval=1m`, `block_interval=5m`  
   (documented purpose: restrict logins for that role — see rate-limit quotas API).
2. Attacker (or normal AWS IAM client) posts login as form-urlencoded, which Vault’s logical layer accepts (`isForm` + `parseFormRequest` in `http/logical.go` / `http/handler.go`).
3. Before the handler runs, `rateLimitQuotaWrapping` tees the body and calls `DetermineRoleFromLoginRequestFromReader`, which **only** `jsonutil.DecodeJSONFromReader`s the body.
4. Form bodies fail JSON decode → function returns `Role=""`; body is restored from the tee buffer for the real handler.
5. `Manager.queryQuota` looks up `indexNamespaceMountRole` with empty role → **no match** for the role-scoped quota; falls through to mount/ns/global (none in this scenario) → `Allowed=true`.
6. Logical layer parses the same bytes as a form, resolves the real role, and completes login. Repeated attempts are never blocked by the role RLQ.

Same early JSON-only resolution also means **AWS IAM** logins (normally form-urlencoded) never attach a role to the HTTP RLQ check, so a role-scoped RLQ on an AWS auth mount is ineffective for the standard client Content-Type.

#### Evidence

```95:111:http/util.go
		if requiresResolveRole {
			buf := bytes.Buffer{}
			teeReader := io.TeeReader(r.Body, &buf)
			role := core.DetermineRoleFromLoginRequestFromReader(r.Context(), mountPath, teeReader)
			// Reset the body if it was read
			if buf.Len() > 0 {
				r.Body = io.NopCloser(&buf)
                // ...
			}
			r = r.WithContext(context.WithValue(r.Context(), logical.CtxKeyRequestRole{}, role))
			quotaReq.Role = role
		}
```

```4225:4239:vault/core.go
func (c *Core) DetermineRoleFromLoginRequestFromReader(ctx context.Context, mountPoint string, reader io.Reader) string {
	// ...
	data := make(map[string]interface{})
	err := jsonutil.DecodeJSONFromReader(reader, &data)
	if err != nil {
		return ""
	}
	return c.doResolveRoleLocked(ctx, mountPoint, matchingBackend, data)
}
```

Form accepted on the real request path:

```130:138:http/logical.go
			if isForm(head, contentType) {
				formData, err := parseFormRequest(r)
				// ...
				data = formData
```

Quota match requires non-empty `req.Role` to hit the role index (`queryQuota` → `indexNamespaceMountRole`).

Independent test (PASS):  
`TestIndependent_FormURLEncodedBypassesRoleBasedRLQ` in `vault/quotas/form_urlencoded_role_rlq_independent_test.go` — with only a role-scoped RLQ installed, `QueryQuota` matches when `Role=deploy` and returns **nil** when `Role=""` (failed JSON / form case).

Local check: JSON decode of `role_id=abcd&secret_id=secret` errors; `ParseForm` recovers both fields; tee buffer restores the body for the later form parse.

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Role-scoped rate-limit quota on an auth mount (no broader mount/ns/global RLQ that would still catch the request) | Yes |
| Auth method `/login` accepts form-urlencoded (AppRole, AWS IAM, …) | Yes |
| Attacker can issue login requests to that mount | Yes (unauthenticated by design for login) |

Distinct from skipped TOTP whitespace lockout/MFA issues and from XFF spoofing (needs trusted forwarder misconfig).

---

## Areas reviewed — no additional new medium+ E2E

| Area | Outcome |
| --- | --- |
| **Unauth endpoints (beyond raft bootstrap)** | Seal-status/health/leader/init/unseal/rekey/generate-root/wrapping lookup/pubkey/UI mounts/messages/feature-flags/openapi/replication status CE stub/`mfa/validate` reviewed. OpenAPI unauth only expands mounts with `listing_visibility=unauth`. Feature-flags leaks presence of `VAULT_CLOUD_ADMIN_NAMESPACE` only (low). No new expensive unauth DoS validated beyond skipped bootstrap. |
| **Host / CORS / header injection** | Standby `Location` uses configured leader host + request path (not client `Host`). CORS reflects allow-listed/`*` Origin without `Access-Control-Allow-Credentials`; Vault uses header tokens. UI custom headers block `X-Vault-*`; CSP override warns. No medium+ injection E2E. |
| **Secrets in errors / server logs** | Login failures return generic messages; wrapping validation errors do not echo token material. No new secret-in-error path at medium+. |
| **Audit HMAC redaction** | `HashStructure` strings-only; `HTTPRawBody` []byte coerced to string before hash. Request headers filtered via audit header config. `OuterErr` / Warnings / Auth.Metadata plaintext by design. Response `Headers` not HMAC’d but default `allowed_response_headers` empty. No new attacker-triggered redaction bypass at medium+. |
| **Wrapping** | `validateWrappingToken` + JWT sig with wrapping key; cubbyhole binding; unwrap/lookup/rewrap paths reviewed. No novel unwrap-without-token / third-party bypass. |
| **Lockout** | Userpass/LDAP AliasLookahead case bypass is known (CVE-2025-6004) — skipped. No distinct new lockout bypass validated. |
| **sys/config, sys/storage, replication CE** | CORS/UI headers/auditing headers are root/`sys/config/*`. Replication status CE returns `mode=disabled`. DR-secondary raft paths gated. No new CE replication/storage medium+. |

---

## Summary

| ID | Finding | Severity |
| --- | --- | --- |
| 1 | Form-urlencoded (JSON-only role resolve) bypasses role-based rate-limit quotas | **Medium** |
