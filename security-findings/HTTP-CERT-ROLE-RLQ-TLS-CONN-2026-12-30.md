# AppSec review — http/ vault/ plugin/ agent/UI/ physical/ command (2026-12-30)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage (`main` / review branch)  
**Thoroughness:** very thorough  
**Bar:** NEW medium/high/critical with concrete E2E path, **not** already under `security-findings/*.md`.  
**Skip list honored:** form-urlencoded RLQ, ACME/raft SSRF, Identity ROOT, KVv2 `../`, plugin catalog jail, audit→plugin RCE, ACL case/slash/LDAP, MFA TOTP whitespace / pending TTL, OIDC JSON/prompt=none, ES `path.Join`, JWT Azure `_claim_sources`, generate-root DoS, and other items already recorded in `security-findings/*.md`.

**Method:** Source tracing of `http/` (Host, redirects, CORS/CSRF, path rewrite, well-known, forwarding, proxy), `vault/` request handling / sudo / raw / leases / quotas beyond form RLQ, plugin RPC/multiplex, Agent/UI static serving, physical backends, command helpers, plus independent E2E validation of the surviving candidate.

---

## Validated finding

### 1. Cert auth role-scoped rate-limit quotas never match because HTTP role resolution omits the TLS client certificate — Medium

| Field | Value |
| --- | --- |
| **Title** | Cert auth role RLQ bypass: `ResolveRole` runs without `req.Connection` / TLS peer certificates |
| **Severity** | **Medium** |
| **Attacker** | Unauthenticated client that can present a TLS client certificate accepted by a cert auth mount (cert login is unauthenticated by design) |
| **Controlled input** | TLS client certificate (and optional JSON `name`) on `POST /v1/auth/cert/login` |
| **Path** | Role-scoped `sys/quotas/rate-limit` on `auth/cert/` → repeated cert logins |
| **Impact** | Role-based rate-limit / `block_interval` never applied to that cert role; login flooding against the role proceeds as if the quota did not exist (mount/ns/global RLQs still apply if present) |
| **Primary locations** | `http/util.go` (`rateLimitQuotaWrapping`); `vault/core.go` (`DetermineRoleFromLoginRequestFromReader`, `doResolveRoleLocked`); `builtin/credential/cert/path_login.go` (`pathLoginResolveRole`, `verifyCredentials`) |
| **Novelty** | Distinct from the known form-urlencoded RLQ bypass (JSON-only body parse). Cert login can use a JSON body; the failure is missing TLS connection state on the synthetic ResolveRole request. |

#### Attack path

1. Operator enables cert auth and a role, e.g. `auth/cert/certs/web`, then creates a role-scoped quota:
   `POST /v1/sys/quotas/rate-limit/cert-web` with `path=auth/cert/`, `role=web`, `rate=1`, `interval=3600`.
2. Attacker connects with a client certificate that matches role `web` and calls `POST /v1/auth/cert/login`.
3. Before the logical handler runs, `rateLimitQuotaWrapping` sees a role-based quota on the mount and calls `DetermineRoleFromLoginRequestFromReader`, which JSON-decodes the body and invokes `doResolveRoleLocked`.
4. `doResolveRoleLocked` builds a synthetic `ResolveRole` request with `Path=login` and body data only. It does **not** copy `Connection` / `r.TLS`.
5. Cert `pathLoginResolveRole` → `verifyCredentials` returns `"tls connection required"` when `req.Connection` is nil. `doResolveRoleLocked` treats the error / missing `role` as `Role=""`.
6. `queryQuota` looks up `indexNamespaceMountRole` with empty role → the role-scoped quota does not match. With no broader mount/ns/global RLQ, `Allowed=true`.
7. The real login path later builds `logical.Request` **with** `getConnection(r)` (`ConnState: r.TLS`), matches role `web`, and issues a token.
8. Repeat step 2. The role quota never increments, so `rate=1` does not produce HTTP 429.

A subsequent **mount-scoped** RLQ on `auth/cert/` still throttles, confirming quotas themselves work and the miss is role resolution.

#### Evidence

HTTP quota wrapper resolves the role from the body only:

```93:110:http/util.go
		if requiresResolveRole {
			buf := bytes.Buffer{}
			teeReader := io.TeeReader(r.Body, &buf)
			role := core.DetermineRoleFromLoginRequestFromReader(r.Context(), mountPath, teeReader)
			// ...
			quotaReq.Role = role
		}
```

Synthetic ResolveRole request has no Connection:

```4244:4256:vault/core.go
func (c *Core) doResolveRoleLocked(ctx context.Context, mountPoint string, matchingBackend logical.Backend, data map[string]interface{}) string {
	resp, err := matchingBackend.HandleRequest(ctx, &logical.Request{
		MountPoint: mountPoint,
		Path:       "login",
		Operation:  logical.ResolveRoleOperation,
		Data:       data,
		Storage:    c.router.MatchingStorageByAPIPath(ctx, mountPoint+"login"),
	})
	if err != nil || resp.Data["role"] == nil {
		return ""
	}
	return resp.Data["role"].(string)
}
```

Cert role identity comes from the TLS client certificate, not the JSON body:

```71:86:builtin/credential/cert/path_login.go
func (b *backend) pathLoginResolveRole(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	var matched *ParsedCert

	if verifyResp, resp, err := b.verifyCredentials(ctx, req, data); err != nil {
		return nil, err
	} else if resp != nil {
		return resp, nil
	} else {
		matched = verifyResp
	}
	// ...
	return logical.ResolveRoleResponse(matched.Entry.Name)
}
```

```241:245:builtin/credential/cert/path_login.go
func (b *backend) verifyCredentials(ctx context.Context, req *logical.Request, d *framework.FieldData) (*ParsedCert, *logical.Response, error) {
	// Get the connection state
	if req.Connection == nil || req.Connection.ConnState == nil {
		return nil, logical.ErrorResponse("tls connection required"), nil
	}
```

The real HTTP login path *does* attach TLS state (`http/logical.go` `getConnection` sets `ConnState: r.TLS`). Role RLQ matching requires a non-empty `req.Role` (`vault/quotas/quotas.go` `queryQuota` → `indexNamespaceMountRole`).

Independent E2E test (PASS):  
`TestIndependent_CertAuthRoleRLQBypassedBecauseRoleResolveLacksTLSConn` in `http/cert_role_rlq_independent_test.go`

- `DetermineRoleFromLoginRequestFromReader(..., "auth/cert/", ...)` returns `""`.
- Two successful `auth/cert/login` calls with a matching client cert while a role-scoped RLQ of `rate=1` / `interval=3600` is installed.
- After adding a mount-scoped RLQ on `auth/cert/`, the second subsequent login is rejected.

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Role-scoped rate-limit quota on a cert auth mount | Yes |
| No broader mount/ns/global RLQ that would still catch the request | Yes |
| Cert auth login reachable with a client certificate that maps to the quota role | Yes |
| Listener accepts TLS client certificates (`tls_disable_client_certs` not set; default Vault listeners request client certs) | Yes |

#### Notes

- Same impact class as the documented form-urlencoded RLQ bypass, different root cause and auth method.
- AppRole/AWS role RLQs still resolve from JSON body fields when the body is JSON; those paths do not need `Connection`.
- Forwarded client-cert headers (`x_forwarded_for_client_cert_header`) would also be absent from the synthetic ResolveRole request.

---

## Areas reviewed — no additional new medium+ E2E

| Area | Outcome |
| --- | --- |
| **HTTP Host / redirects / CORS / CSRF** | Standby `Location` uses configured leader URL + request path, not client `Host`. UI `/` → `/ui/` is relative. CORS reflects allow-listed/`*` Origin without `Access-Control-Allow-Credentials`; API auth is header token, not cookies. `resp.Redirect` is unused by in-tree backends. |
| **Path rewriting / well-known** | `.well-known` `Destination` + `url.ResolveReference` can collapse `../` into other `/v1` paths, but rewritten requests still hit mux/ACL and **no in-tree `RequestWellKnownRedirect` registrant** exists (prior near-miss). `GetWellKnownRedirect` then `path.Join`s under `/v1`. |
| **Request forwarding / cluster proxy** | Forwarding RPC is cluster-mTLS + ALPN. Client `X-Vault-No-Request-Forwarding` only disables forward. `allow_forwarding_via_header` is operator config. |
| **X-Forwarded-For / client cert header** | Trusted only for `x_forwarded_for_authorized_addrs`. Mis-set trust is admin config (prior near-miss). |
| **Sudo / raw / leases** | `sys/raw` remains root + `rawEnabled`; `protectedPaths` prefix checks; `..` is a distinct barrier key. Lease renew/lookup remain ACL-on-`sys/leases/*` with lease-ID secrecy (prior design notes). CE `checkRaw` is a no-op stub. |
| **Quotas beyond form RLQ** | Cert TLS-less role resolve is Finding 1. Path-suffix/glob matching uses the raw request path; unclean `../` paths fail mount routing rather than yielding a clean E2E quota skip. Exempt-path prefix matching does not open auth login. |
| **JSON complexity DoS (CVE-2025-6203 class)** | This tree has no `max_json_*` listener limits; `jsonutil.DecodeJSONFromReader` is unbounded except `max_request_size`. A local decode of ~6.5MiB / 400k keys took ~1.8s and ~42MiB. Not counted: no demonstrated Vault unauthenticated hang/crash E2E in this pass (prefer false negative). |
| **Plugin RPC / multiplex** | Host `StorageView.SanityCheck` still applies on brokered storage. Plugins cannot `LookupPlugin` / `NewPluginClient`. Multiplex IDs are host metadata; fallback to `single` is not attacker-controlled. Catalog `Get` jail gap remains the known snapshot/`sys/raw` issue. |
| **Agent / UI static** | UI is embedded `web_ui` with `index.html` fallback only on `ErrNotExist`. Default CSP present. Agent/proxy listeners default to localhost; cache/token injection remains operator bind/config. Known UI OIDC `prompt=none` open redirect skipped. |
| **Physical backends** | File `validatePath` rejects `..`. Consul/DynamoDB/S3/etc. are server storage config, not a low-priv remote API. Raft join/bootstrap issues skipped. Snapshot restore is sudo/root. |
| **Command helpers** | `vault write @file`, snapshot inspect, SSH wrapper process **local** operator input. No new remote unauth command-injection sink. |
| **PKI fetch / ACME URLs** | Raw cert/CRL responses use fixed content types. ACME directory URLs come from configured cluster `path`, not client `Host`. ACME challenge SSRF skipped. |

---

## Near-misses (not counted)

| Candidate | Why not medium+ here |
| --- | --- |
| Well-known `../` rewrite | No builtin registrant; rewritten path still ACL-gated |
| Unbounded JSON decode | Resource cost measured locally; no full Vault unresponsive E2E in this pass |
| In-flight request list trusts raw `X-Forwarded-For` for display | Only when unauthenticated in-flight access is enabled; no authz impact |
| `pathInternalUIMountRead` is unauth-listed but calls `fetchACLTokenEntryAndEntity` | Empty token fails closed |
| Plugin multiplex fallback to `single` | Host-controlled IDs; compromised plugin already holds its mount |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **1** — Cert auth role-scoped RLQ bypass via ResolveRole without TLS connection |
| Skip / already-documented honored | Form RLQ, ACME/raft SSRF, Identity ROOT, KVv2 `../`, catalog jail, audit RCE, UI OIDC redirect, etc. |
