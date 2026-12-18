# AppSec hunt — SSRF / unsafe fetch / secret disclosure / deser / path / command injection (2026-12-18)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage (`main`)  
**Thoroughness:** very thorough  
**Bar:** NEW candidates with E2E attack paths **not** already covered under `security-findings/*.md`.

**Skip list honored (not rehashed):** ACME challenge SSRF, raft join `leader_api_addr` SSRF, Postgres revoke SQLi, documented DB plugin username/schema issues (HANA/MSSQL/static-role), cert CRL admin SSRF, AWS auth cache, Identity ROOT, MFA/TOTP whitespace, KVv2 `../`, plugin-catalog jail, audit→plugin RCE, known ACL/OIDC/UI open-redirect items.

**Method:** Pattern scan (`http.Get`/`Client`/`NewRequest`, `exec.Command`, `filepath`/`os.Open`, templates, `json`/`yaml`/`gob`, `fmt.Sprintf` SQL/shell, redirects, `X-Forwarded-*`) plus focused review of PKI (non-ACME), JWT/OIDC module (`vault-plugin-auth-jwt@v0.20.3`), AWS auth/secrets, `helper/proxyutil`, agent/proxy, and external DB plugins (ES/Redis/Snowflake/Couchbase).

---

## Ranked NEW candidates

### 1. Elasticsearch DB plugin: username → `path.Join` API path traversal — Medium/High

| Field | Value |
| --- | --- |
| **Title** | Dynamic Elasticsearch username is joined into REST paths with `path.Join`, so `../` in DisplayName escapes `/_security/user/` |
| **Severity** | **Medium** with default username template (weird/`/_security/role/…` paths); **High** when `username_template` passes through DisplayName (e.g. `{{.DisplayName}}`) |
| **Attacker** | Principal who can read `database/creds/<role>` **and** influence token `DisplayName` (JWT/OIDC `user_claim`, cert CN, etc.). Token-create `display_name` is sanitized and is **not** a vector. |
| **Controlled input** | Auth-derived `req.DisplayName` embedded in generated username |
| **Path** | Auth login (DisplayName=`../user/elastic` or `../role/<victim>`) → `database/creds/<role>` → plugin `CreateUser`/`CreateRole`/`DeleteUser` |
| **Impact** | Vault’s Elasticsearch admin credentials issue HTTP calls outside the intended user resource: overwrite/delete arbitrary ES users or roles; with a passthrough template, reset `elastic` (or any) user password and receive it in the Vault creds response |
| **Location** | `github.com/hashicorp/vault-plugin-database-elasticsearch@v0.15.0` `client.go` (`CreateUser`/`DeleteUser`/`CreateRole`/`DeleteRole`) |
| **Evidence** | See below |
| **Novelty** | Not in any `security-findings/*.md` (ES/`path.Join` never mentioned). Distinct from HANA/MSSQL/Postgres SQL username sinks. |
| **Confidence** | **High** on the sink; **Medium–High** on E2E when template is DisplayName-passthrough (present in plugin tests); **Medium** on default template (escapes into `/_security/role/…` or sibling paths but random suffix reduces targeting) |
| **Verification gaps** | Live ES 8.x behavior for PUT user-JSON onto role API / DELETE of traversed role names; which IdPs allow `../` in the claim used as DisplayName |

#### Attack path

1. Operator mounts Database engine with Elasticsearch plugin; connection uses privileged ES user.
2. Role uses a username template that preserves path metacharacters in DisplayName (plugin test uses `{{.DisplayName}}-{{random 10}}`; worst case `{{.DisplayName}}`).
3. Attacker authenticates so Vault token `DisplayName` is e.g. `../user/elastic` (JWT `user_claim`, etc.).
4. Attacker calls `database/creds/<role>`.
5. Plugin builds `path.Join(securityPath, "user", username)` → Clean collapses to `/_security/user/elastic` (or `/_security/role/<victim>`).
6. Vault PUTs a new password for that principal using admin basic auth; password is returned to the attacker as dynamic credentials. Lease revoke issues DELETE on the same traversed path.

#### Evidence

```168:180: (module) vault-plugin-database-elasticsearch@v0.15.0/client.go
func (c *Client) CreateUser(ctx context.Context, name string, user *User) error {
	endpoint := path.Join(c.securityPath, "user", name)
	method := http.MethodPost
	// ...
	req, err := http.NewRequest(method, c.baseURL+endpoint, bytes.NewReader(userJson))
```

Same pattern for `DeleteUser`, `CreateRole`, `DeleteRole`, `ChangePassword`.

Go `path.Join` + `Clean` collapses traversal (verified):

| username | `path.Join("/_security","user",username)` |
| --- | --- |
| `../user/elastic` | `/_security/user/elastic` |
| `../role/superuser` | `/_security/role/superuser` |
| `v-foo/../../role/-myrole-…` (default-template style) | `/_security/role/-myrole-…` |
| `../../role/superuser` | `/role/superuser` (escapes `/_security` entirely) |

DisplayName → username:

```126:127:builtin/logical/database/path_creds_create.go
			UsernameConfig: v5.UsernameMetadata{
				DisplayName: req.DisplayName,
```

JWT sets `Auth.DisplayName` from the user claim (not token-create sanitizer):

```191:191: (module) vault-plugin-auth-jwt@v0.20.3/path_login.go
		DisplayName:  alias.Name,
```

Token-create path **does** sanitize (`[^a-zA-Z0-9-]` → `-`) and is correctly non-viable.

---

### 2. JWT Azure provider: `_claim_sources` endpoint fetched without host allowlist — Medium

| Field | Value |
| --- | --- |
| **Title** | Azure `GroupsFetcher` dials `_claim_sources.*.endpoint` from the ID token with only deprecated AAD-graph host remapping — no Microsoft-Graph allowlist |
| **Severity** | **Medium** (SSRF from Vault + forwards OAuth access token to attacker URL when distributed claims are used) |
| **Attacker** | OIDC login client whose OP returns distributed group claims (`_claim_names` / `_claim_sources`) pointing at an attacker URL, while mount has `provider_config.provider=azure` |
| **Controlled input** | ID token claims `_claim_sources.<src>.endpoint` (and absence of inline `groups`) |
| **Path** | OIDC `auth_url` → IdP login → `oidc/callback` → `createIdentity` → `AzureProvider.FetchGroups` → `getAzureGroups` → `http.Client.Do(POST endpoint)` with `Authorization: Bearer <access_token>` |
| **Impact** | Vault node SSRF (incl. RFC1918/IMDS if reachable); access-token exfiltration to attacker-controlled host |
| **Location** | `vault-plugin-auth-jwt@v0.20.3/provider_azure.go` (`getClaimSource`, `getAzureGroups`) |
| **Novelty** | Prior findings explicitly skipped JWT auth (“external plugin / not in tree”) or only noted admin JWKS/discovery URLs. This sink is **claim-sourced**, not admin config. |
| **Confidence** | **High** that arbitrary URLs are fetched (unit test uses local httptest URL as claim endpoint). **Low–Medium** that stock Azure AD emits non-Graph endpoints; **Medium** if azure provider is paired with a non-Azure OP or a malicious/compromised OP |
| **Verification gaps** | Whether any real Azure AD / B2C / CIAM policy can place a non-Graph URL in `_claim_sources`; whether JWT-only login can ever supply a non-nil `tokenSource` (currently `pathLogin` passes `nil`, so distributed fetch errors closed on pure JWT login) |

#### Evidence

```111:131: (module) vault-plugin-auth-jwt@v0.20.3/provider_azure.go
	urlParsed, err := url.Parse(fmt.Sprintf("%v", val))
	// ...
	if urlParsed.Host == azureADGraphHost {
		urlParsed.Host = microsoftGraphHost
		// ...
	} else if urlParsed.Host == azureADGraphUShost {
		urlParsed.Host = microsoftGraphUSHost
		// ...
	}
	// No else: non-Graph hosts used as-is
	return urlParsed.String(), nil
```

```150:162: (module) vault-plugin-auth-jwt@v0.20.3/provider_azure.go
	req, err := http.NewRequest("POST", urlParsed.String(), payload)
	// ...
	token.SetAuthHeader(req)
	// ...
	res, err := client.Do(req)
```

Plugin test confirms claim-controlled URL is dialed:

```135:156: (module) vault-plugin-auth-jwt@v0.20.3/provider_azure_test.go
		"_claim_sources": H{
			"src1": H{
				"endpoint": aServer.server.URL + "/getMemberObjects",
			},
		},
	// ...
	groupsResp, err := b.(*jwtAuthBackend).fetchGroups(ctx, provider, allClaims, role, tokenSource)
```

---

### 3. Well-known internal rewrite: `Destination` + `../` (latent) — Low/Medium (near-miss)

| Field | Value |
| --- | --- |
| **Title** | `wellKnownRedirect.Destination` uses `url.ResolveReference` on remaining path; `../` can escape the mount prefix before `/v1` handling |
| **Severity** | **Low–Medium** latent (ACL still applies on rewritten path) |
| **Attacker** | Unauthenticated client hitting `/.well-known/<registered>/../../…` **if** some mount registered a redirect |
| **Path** | `http/handler.go` `.well-known` → `Core.GetWellKnownRedirect` → `Destination(remaining)` → internal mux |
| **Impact** | Path rewrite into other `/v1/...` routes (still authz-gated); useful as unauth entry to other unauth routes if a short mount prefix is registered |
| **Location** | `vault/well_known_redirect.go` |
| **Novelty** | Already recorded as near-miss in `SECRETS-DB-TEMPLATE-REVIEW-2026-12-17.md`; **reconfirmed**, still no in-tree `RequestWellKnownRedirect` caller |
| **Confidence** | **High** on mechanics; **Low** on product E2E without an external plugin that registers redirects |
| **Verification gaps** | Enterprise/external plugins that call `SystemView.RequestWellKnownRedirect` |

```157:166:vault/well_known_redirect.go
	u := url.URL{
		Path: destPath + "/",
	}
	r, err := url.Parse(remaining)
	// ...
	dest := u.ResolveReference(r)
```

Example: mount prefix `pki`, remaining `../../sys/generate-root/attempt` → `/sys/generate-root/attempt` → `/v1/sys/generate-root/attempt` (unauth generate-root already a known issue class).

---

## Examined — not reported as new medium+ E2E

| Area | Why not |
| --- | --- |
| PKI AIA / OCSP / cluster URLs / unified CRL | Admin-configured issuance metadata; no low-priv outbound fetch beyond skipped ACME |
| AWS secrets `sts_endpoint` / `iam_endpoint` / AssumeRole | Admin mount config only; no `external_id` user override on secrets engine in this tree |
| AWS auth `iam_request_url` / Host stitching | Dials admin STS (or StrictMatching regional STS); client controls path/Host only — already dismissed |
| AWS auth `external_id` on `config/sts` | Admin STS role assumption helper, not login SSRF |
| `helper/proxyutil` | PROXY protocol peer authz for listeners; config-time |
| Agent/proxy API proxy | Forwards to configured Vault address; quit/metrics gated by listener role |
| Agent exec / consul-template | Host config trust; `CommandPrep` without remote API injection sink |
| JWT JWKS / OIDC discovery URL | Admin config SSRF (same class as GitHub `base_url`) |
| Cert OCSP AIA | CA-signed AIA / admin overrides; login client cannot forge AIA without breaking signatures |
| Okta MFA poll `links.Poll.Href` | Absolute URL from Okta API; requires IdP/MITM compromise |
| Redis `ACL SETUSER` | RESP argv-separated; spaces do not inject ACL rules |
| `yaml`/`gob` production sinks | No untrusted gob/yaml decode → RCE path found |
| `exec.Command` | Plugin runner / CLI SSH / agent — no new low-priv RCE beyond skipped catalog/audit classes |
| `X-Forwarded-*` client cert import | Requires `x_forwarded_for_authorized_addrs` |
| Identity OIDC provider redirects | Allow-list + loopback rules; UI `prompt=none` open redirect already documented |
| enos/scripts | Test-only; skipped |

---

## Summary ranking

| Rank | Candidate | Severity | Confidence | Novel vs `security-findings/` |
| --- | --- | --- | --- | --- |
| 1 | Elasticsearch `path.Join` username traversal | Medium / High (template-dependent) | High sink / Med–High E2E | **Yes** |
| 2 | JWT Azure `_claim_sources` unbounded fetch | Medium | High sink / Low–Med Azure-AD E2E | **Yes** (JWT module previously skipped) |
| 3 | Well-known `../` Destination rewrite | Low–Medium latent | High mechanics / Low product E2E | Reconfirmed near-miss |

**Top actionable finding:** Elasticsearch database plugin path traversal via dynamic usernames — fix by rejecting `..` / `/` in generated usernames or using `url.PathEscape` / non-Clean joining for the final path segment only.
