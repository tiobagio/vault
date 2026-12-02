# SSRF / outbound dial AppSec review summary

Scope: HashiCorp Vault at this tree (`1.18.0-beta1`), focusing on SSRF, unsafe outbound HTTP/TCP, and webhook/callback/OIDC/redirect flows. Excluded from deep re-investigation: ACME HTTP-01/TLS-ALPN SSRF (`builtin/logical/pki/acme_challenges.go`, CVE-2026-5052) — see `CVE-2026-5052-ACME-SSRF-VALIDATION.md`.

## Medium+ findings with defended E2E path

### 1. Raft join unauthenticated outbound + credential disclosure (CVE-2026-92735)

- **Severity:** Medium–High (env-dependent)
- **Attacker:** Unauthenticated client with network access to an uninitialized, sealed Raft-storage node
- **Input:** `leader_api_addr` / `auto_join` on `POST /v1/sys/storage/raft/join`
- **Impact:** Blind SSRF; may exfiltrate `VAULT_TOKEN` and/or cloud discover credentials
- **Primary location:** `http/sys_raft.go`
- **Detail:** `CVE-2026-92735-RAFT-JOIN-SSRF-VALIDATION.md`

## Areas reviewed — no additional medium+ finding

| Area | Outcome |
| --- | --- |
| JWT/OIDC auth (`vault-plugin-auth-jwt` v0.20.3) | Discovery/JWKS URLs are admin-configured. Azure `_claim_sources` fetch uses claim URL + access token without host allowlist, but a valid IdP-signed token is required; against real Azure AD the endpoint is IdP-controlled. Not treated as medium+ E2E without IdP compromise/misconfig. |
| AWS IAM auth | User-supplied `iam_request_url` is **not** dialed; Vault dials admin `sts_endpoint` (default STS) and disables redirects. |
| GitHub / Okta / CF / K8s / Azure / GCP / OCI auth | Outbound targets come from privileged auth config. Expected operator capability, not unprivileged SSRF. |
| Cert auth CRL (`http.Get`) | Admin-configured CDP URL; privileged. |
| Cert auth OCSP | Fetches after trust validation; OCSP URL comes from trusted cert / override. No unprivileged URL control. |
| Identity store OIDC provider | Vault is the IdP; browser `redirect_uri` checks only — no server-side fetch of client URLs. |
| MFA Duo/Okta/Ping | Hostnames from privileged MFA method config. |
| LDAP / RADIUS | Dial targets from privileged config. |
| Plugin catalog | No remote URL download path in this tree (local/OCI image registration is privileged). |
| Raft snapshots | Upload/download via authenticated API body/stream; no remote URL fetch. |
| Audit socket/syslog | Privileged device enable; operator-chosen destination. |
| Consul/K8s service registration | Config-file / startup configuration, not request-time attacker input. |

## Preference note

Admin-configured outbound endpoints (auth method `base_url` / `sts_endpoint` / `jwks_url`, database `connection_url`, etc.) were not reported as vulnerabilities: an operator who can write those configs can already redirect Vault traffic by design.
