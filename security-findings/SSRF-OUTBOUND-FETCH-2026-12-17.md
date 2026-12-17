# AppSec review — SSRF / outbound HTTP(S) / webhooks / callbacks (2026-12-17)

**Tree:** `/agent/repos/vault` @ `129b99782`  
**Scope:** SSRF, outbound HTTP(S) fetches, webhooks, callbacks, URL redirects, DNS-rebinding-style sinks, attacker-influenced network fetches in `http/`, `vault/`, `builtin/`, `command/`, `physical/`, `sdk/` (plus pinned auth plugins under `go.mod`).  
**Bar:** NEW medium+ with concrete E2E attack path.  
**Skipped (known classes):** ACME SSRF (CVE-2026-5052), raft join SSRF, cert CRL SSRF, Identity ROOT, MFA/TOTP whitespace, Azure `bound_locations`, plugin catalog Get jail, ACL/LIST/LDAP/templated ACL classes, form-urlencoded RLQ, KVv2 `../`, DB/SSH/OIDC/cert renew/AWS cache/audit→plugin/raft bootstrap/userpass-LDAP lockout/ACME SAN/generate-root DoS/MFA pending TTL as listed in the review brief.

---

## Verdict

**No new medium+ SSRF / outbound-fetch findings** with a defendable low-privilege (or unauthenticated) end-to-end path beyond the skipped known classes.

Outbound dials that remain in this tree are either (a) the skipped ACME/raft/CRL sinks, (b) admin/mount-config hosts, (c) CA-bound AIA/OCSP URLs inside trusted certs, or (d) sinks whose attacker-controlled URL field cannot be reached without already controlling a trusted IdP/signing key or privileged config write.

---

## Top near-misses (fail the medium+ bar)

| # | Candidate | Location | Why it fails the bar |
| --- | --- | --- | --- |
| 1 | **JWT Azure distributed-claims fetch lacks host allowlist** | `vault-plugin-auth-jwt@v0.20.3` `provider_azure.go` (`getClaimSource` → `getAzureGroups`) | Sink POSTs to `_claim_sources.*.endpoint` from token claims with **no** Microsoft-Graph host allowlist (only remaps deprecated `graph.windows.net`). JWT login passes `tokenSource=nil` so the fetch does not run; OIDC login only runs when groups are missing. Claim contents are controlled by the configured IdP that signs the token — a normal Azure AD deployment cannot be steered to IMDS/RFC1918 by a login client. Needs malicious/misconfigured IdP or forged tokens. Hardening gap, not clean E2E SSRF. |
| 2 | **Cert auth OCSP via leaf AIA** | `sdk/helper/ocsp/client.go` `GetRevocationStatus`; cert auth `ocsp_enabled` | Dials `subject.OCSPServer` (or admin `ocsp_servers_override`). Login client cannot rewrite AIA inside a CA-signed leaf. Overriding servers / registering hostile trust material requires cert-auth config write (same privilege as setting CRL URL — skipped class). |
| 3 | **AWS IAM `iam_request_url` Host / RequestURI** | `builtin/credential/aws/path_login.go` `buildHttpRequest` / `submitCallerIdentityRequest` | Dial target is admin STS endpoint (or DefaultResolver regional STS when `use_sts_region_from_client`). Client URL only supplies path/query + `Host` for SigV4. Redirects disabled (`ErrUseLastResponse`). Not SSRF. |
| 4 | **Well-known `../` internal rewrite** | `vault/well_known_redirect.go` `Destination`; `vault/core.go` `GetWellKnownRedirect`; `http/handler.go` | `url.ResolveReference` allows `../` so remaining path can rewrite into other `/v1/...` paths. Rewritten request still hits normal auth/ACL. Absolute URL remnants are neutralized by `path.Join("/v1", ...)`. No unauthenticated privilege gain; not an outbound fetch. |
| 5 | **Okta `org_name` host shaping** | `builtin/credential/okta/path_config.go`; MFA Okta in `vault/login_mfa.go` | `https://{org}.{base_url}` — an `org_name` containing `/` can shift `url.URL.Host` (e.g. `evil.com/`). Requires write to Okta auth / MFA method config (privileged operator egress), same class as GitHub `base_url` / PingID `idp_url` / Duo `api_hostname`. |
| 6 | **PingID / Duo / GitHub / JWT JWKS·OIDC discovery / Consul·Nomad·RabbitMQ·DB URLs** | various config paths | All dial targets come from mount/admin configuration. No login-time host override for low-priv clients. |
| 7 | **Keybase PGP fetch** | `helper/pgpkeys/keybase.go` | Fixed `https://keybase.io/...`. Invoked from **CLI** flag parsing (`helper/pgpkeys/flag.go`), not from unauthenticated server `sys/init` / generate-root (server expects base64 key material). |
| 8 | **Identity OIDC provider `redirect_uri`** | `vault/identity_store_oidc_provider*.go` | Allow-listed browser redirect (loopback port-agnostic). Vault does **not** server-side fetch the client URI. Open-redirect phishing only if allow-list is mis-set — not SSRF. |
| 9 | **HCP Link policy fetch** | `vault/hcp_link/.../token_manager.go` | Fixed HCP policy URL + HCP bearer token; not attacker-controlled. |
| 10 | **Agent Azure/GCP metadata** | `command/agentproxyshared/auth/{azure,gcp}` | Fixed link-local/metadata endpoints on the agent host; local agent trust boundary. |

---

## Scan method (this pass)

- Inventory production `http.Get` / `Client.Do` / `cleanhttp` / `retryablehttp` / `url.Parse`+dial sinks under scoped trees and pinned `vault-plugin-auth-{jwt,azure,gcp,kubernetes}`.
- For each sink: identify who sets the host/URL, auth boundary, redirect policy, response reflection, private-IP controls.
- Re-checked AWS STS URL rebuild, well-known rewrite, Azure claim-source fetch, OCSP AIA, Okta/Ping/Duo/GitHub, Keybase call sites, raft join (skipped), ACME (skipped).

---

## Summary

| Result | Count |
| --- | --- |
| NEW medium+ E2E SSRF / outbound-fetch | **0** |
| Near-misses documented | 10 |
