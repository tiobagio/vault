# AppSec review — authz bypass / injection sinks (focus A–E) (2026-12-17)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage (`main` / `10dee1523`)  
**Thoroughness:** very thorough  
**Bar:** NEW medium/high/critical with concrete E2E attack path; not already in `security-findings/*.md`; skip list honored.

**Skip list honored (not rehashed):** ACL-DENIED-PARAMS-TYPE-CONFUSION; AUTHZ-* (LIST trailing-slash, mount slash, LDAP case); AUTH-* (case ACL CVE-2026-89322, Azure `bound_locations`, AppRole CIDR, userpass/LDAP lockout/username_as_alias/bcrypt, cert CN/SKID/AKID, AWS auth cache); HANA-MSSQL username SQLi; DATABASE-PLUGIN (Postgres schema SQLi, static-role); Identity ROOT; MFA/TOTP whitespace; form-urlencoded RLQ; OIDC JSON group injection; templated ACL slash; ACME/raft SSRF; KVv2 `../`; SSH principals; plugin-catalog jail; audit prefix; cert CRL SSRF; MFA pending TTL.

**Method:** Grep for `fmt.Sprintf` SQL, `exec.Command`, `http.Get`, form vs JSON body parse, `valueInSlice` / ACL path matching, `template.Execute` / `text/template`, auth outbound clients; then traced call sites to HTTP/RPC entry points. Re-read JWT (`vault-plugin-auth-jwt@v0.20.3`), GCP (`vault-plugin-auth-gcp@v0.18.0`), AWS/cert/LDAP builtins, `http/` + `vault/acl.go` + DB plugins.

---

## Verdict

**No new validated medium+ findings** in this pass.

---

## A) `http/` / `vault/` request handling

| Area | Outcome |
| --- | --- |
| **Form vs JSON ACL** | `parseFormRequest` joins multi-values with `,` (string); `parseJSONRequest` preserves arrays. Value-specific `denied_parameters` bypass for JSON arrays is **already documented** (ACL-DENIED-PARAMS-TYPE-CONFUSION). Form `policies=high-priv` is correctly string-matched; form `policies=a&policies=b` becomes `"a,b"` which bypasses a value deny **but** `TypeStringSlice` keeps a single policy name `"a,b"` — no privilege escalation for token `policies`. `parseQuery` multi-values become `[]string` (same type-confusion class as JSON arrays) but token create is POST-body, not GET. |
| **Role RLQ + form** | JSON-only role resolution → form login skips role RLQ — **already documented** (HTTP-RLQ-FORM-URLENCODED). |
| **Wrapping** | `validateWrappingToken` / response-wrapping policy paths; JWT wrap format forces root NS (possession still required). `HasSuffix(req.Path, "sys/wrapping/unwrap")` NS-context special case only applies when the token’s sole policy is `response-wrapping` / `control-group` — no low-priv ACL bypass. |
| **Raw forward** | `X-Vault-Forward: active-node` gated by `AllowForwardingViaHeader()`. |
| **Namespace header** | CE `adjustRequest` is a no-op stub (`http/handler_stubs_oss.go`) — no cross-NS surface. |
| **X-Forwarded-For** | `WrapForwardedForHandler` requires authorized proxy addrs before rewriting `RemoteAddr` / importing forwarded client certs. In-flight request metrics use raw XFF without that gate — informational only (below medium). |
| **Printable paths** | `cleanhttp.PrintablePathCheckHandler` unless listener disables it; mount path API also rejects non-printable. |

### Evidence (form join vs JSON array — not a new E2E)

```835:857:http/handler.go
func parseFormRequest(r *http.Request) (map[string]interface{}, error) {
	// ...
			switch len(v) {
			case 1:
				data[k] = v[0]
			default:
				data[k] = strings.Join(v, ",")
			}
```

```786:800:http/handler.go
func parseQuery(values url.Values) map[string]interface{} {
	// ...
		default:
			data[k] = v // []string when multi-valued
```

```767:797:vault/acl.go
func valueInSlice(v interface{}, list []interface{}) bool {
	// string↔string glob; else reflect.DeepEqual — slices miss string denies
```

---

## B) Policy evaluation / GlobPath / `+` / `*`

| Area | Outcome |
| --- | --- |
| **Segment `+`** | Detection via `path == "+"` / `"/+"` / `"+/"`; matcher requires exact segment `+`. Trailing `*` without `+` becomes prefix radix. `+*` rejected at parse. |
| **Priority** | `CheckAllowedFromNonExactPaths` prefers later first-wildcard / fewer wildcards / longer paths — deny-vs-allow interactions match prior reviews. LIST trailing-slash and exact mount slash denies remain **skipped known issues**. |
| **Control chars** | Non-printable request paths blocked by default listener wrapper; no new matching oracle found. |
| **Middle `*`** | Literal (only trailing `*` is glob) — by design. |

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

## C) Auth methods (`builtin/credential/` + JWT/GCP modules)

| Area | Outcome |
| --- | --- |
| **JWT/OIDC (`vault-plugin-auth-jwt@v0.20.3`)** | Policies come from **role** `PopulateTokenAuth`, not raw claims. `bound_claims` validated after identity materialization but before successful auth return. `claim_mappings` → alias metadata only (templated ACL `/` widening already documented). JWKS/discovery URLs are admin config. |
| **AWS IAM** | `submitCallerIdentityRequest` dials **admin** `sts_endpoint` (or StrictMatching regional STS); client `iam_request_url` supplies path/query + `Host` for SigV4 — not an open proxy. |
| **GCP (`v0.18.0`)** | GCE path uses signed instance JWT + GCP Compute `GetVerifiedInstance`; no attacker-controlled metadata URL SSRF in plugin login. CLI metadata fetch is client-local. |
| **Azure** | `bound_locations` forge via login VM name — **skip / already validated** (AUTH-*). |
| **Cert** | SAN/CN/OU/URI checks use `glob.Glob`; CRL `http.Get` is admin CDP URL (CRL SSRF skipped). Renew SKID/AKID skipped. |
| **LDAP** | `RenderUserSearchFilter` EscapeFilter’s username before `text/template` Execute; UserFilter source is admin. |

```1769:1774:builtin/credential/aws/path_login.go
func submitCallerIdentityRequest(...) (*GetCallerIdentityResult, error) {
	// NOTE: ... only call the endpoint specified in the client config ...
	request := buildHttpRequest(method, endpoint, parsedUrl, body, headers)
```

```202:228:sdk/helper/ldaputil/client.go
	// Username EscapeFilter'd into template context before Execute
```

---

## D) SQL concatenation (`builtin/logical/database`, `plugins/database`)

| Sink | Outcome |
| --- | --- |
| Postgres `defaultDeleteUser` unquoted `schema` in one `REVOKE` | **Skip** (known High / schema SQLi). |
| HANA `ALTER/DROP USER %s`, MSSQL `N'%s'` / `[ %s ]`, Redshift `terminateloop('%s')` | **Skip / prior near-miss** (IdP DisplayName / static-role admin). |
| MySQL/Cassandra/Mongo defaults | Quoted / structured commands; QueryHelper is admin creation-statement trust. |
| Token `display_name` | Sanitized `[^a-zA-Z0-9-]` before use — cannot smuggle SQL metacharacters into username templates via token create. |
| `QuoteIdentifier` NUL truncate | Same truncation on create/revoke paths when both use it; no new low-priv E2E. |

No **new** unsafe role/username concatenation with a defendable low-privilege E2E beyond the skip list.

---

## E) `template.Execute` / `text/template`

| Area | Outcome |
| --- | --- |
| **Username templates** (`sdk/helper/template`) | Template **source** is admin (`username_template`); DisplayName/RoleName are data. FuncMap is truncate/hash/random — no FS/exec. |
| **LDAP UserFilter / GroupFilter** | Admin template + escaped user/DN inputs. |
| **Identity ACL/JSON templating** | Slash widening + OIDC JSON group injection **already documented**. |
| **Agent template server** | Host-configured; not a Vault API injection sink for remote low-priv clients. |

```136:158:sdk/helper/template/template.go
	tmpl, err := template.New("template").Funcs(up.funcMap).Parse(up.rawTemplate)
	// ...
	err := up.tmpl.Execute(str, data)
```

---

## Near-misses (failed medium+ E2E bar)

| # | Candidate | Why it fails |
| --- | --- |
| 1 | Form comma-join bypass of value-specific `denied_parameters` | ACL allow ≠ usable `policies` slice for `TypeStringSlice` (single `"a,b"` name). |
| 2 | `parseQuery` multi-value `[]string` type confusion | Same mechanism as skipped JSON-array finding; primary privileged writers are POST JSON. |
| 3 | Wrapping `HasSuffix(..., "sys/wrapping/unwrap")` | Only for wrapping/control-group-only tokens. |
| 4 | XFF used for in-flight request display without authz | Metrics/UI only; CIDR binding uses wrapped handler. |
| 5 | AWS `buildHttpRequest` sets `Host` from client URL | Dial target remains configured STS endpoint. |
| 6 | Entity merge `mergePolicies` without re-checking `root` | Propagates `ROOT` variants already covered by Identity ROOT CVE class. |
| 7 | MSSQL `USE [%s]` with catalog `dbName` | Needs uncommon elevated creation grants (prior near-miss). |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Focus areas covered | A http/wrap/NS/XFF/form-JSON · B ACL `+`/`*` · C JWT/AWS/GCP/Azure/cert/LDAP · D DB SQL · E templates |
| Skip list | Honored; known issues not re-filed |
