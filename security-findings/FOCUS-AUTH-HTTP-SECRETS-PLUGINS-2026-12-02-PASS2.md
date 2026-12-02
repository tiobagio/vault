# AppSec review — auth / HTTP / secrets / plugins (pass 2)

**Tree:** `/agent/repos/vault` @ Vault 1.18.0-beta1 lineage  
**Scope:** Auth under `builtin/credential/{github,okta,radius,userpass,token}` + JWT/OIDC plugin `vault-plugin-auth-jwt@v0.20.3`; HTTP/`vault` request handling; secrets engines consul/nomad/rabbitmq/aws/ssh; plugin catalog/multiplexing.  
**Bar:** NEW medium+ with concrete E2E attacker path. Prefer false negatives over speculation.

**Skip list honored (not rehashed):** Postgres schema SQLi; ACME SSRF / unverified SANs; raft join SSRF; KVv2 `../` ACL; Identity ROOT; MFA/TOTP reuse; SSH CA empty principals / `allowed_users_template` comma injection; templated ACL slash injection; Azure auth `vm_name`/`bound_locations`; cert SKID/AKID `&&`; AppRole CIDR-after-consume; ACL trailing slash LIST/mount / LDAP case; HTTP RLQ form-urlencoded role bypass; OIDC `identity.groups` jsonTemplateHandler; AWS auth client cache; audit→plugin_directory RCE; generate-root/rekey slot DoS; raft bootstrap challenge memory DoS.

---

## Verdict: none

No **new** validated medium/high/critical finding with a real end-to-end attack path was established in this pass beyond issues already documented under `security-findings/` or listed in the skip list.

---

## Near-misses (not counted as medium+ E2E)

| Item | Location | Why not medium+ here |
| --- | --- | --- |
| JWT Azure provider distributed `_claim_sources` fetch | `vault-plugin-auth-jwt@v0.20.3` `provider_azure.go` (`getClaimSource` / `getAzureGroups`) | Endpoint URL comes from signed JWT claims; only `graph.windows.net` / `graph.microsoftazure.us` are rewritten. **No host allowlist** for other hosts, so a malicious signed claim source would be dialed — but forging that requires IdP signing keys or an IdP that reflects attacker URLs into `_claim_sources`. Standard Azure AD does not. Hardening gap, not clean low-priv E2E. |
| Okta unauthenticated `verify/<nonce>` returns `correct_answer` | `builtin/credential/okta/path_login.go` | By design for CLI number challenge. Nonce is client-chosen; CLI uses 20-char base62. Guessing concurrent login nonces is not practical. |
| Okta login forwards client `X-Forwarded-For` to Okta MFA verify | `builtin/credential/okta/backend.go` | Can influence Okta network-zone evaluation if Vault sits behind a trusting proxy path; requires password + MFA context. Treated as Okta-policy footgun, not Vault auth bypass. |
| GitHub `organization_id` trust-on-first-use on login | `builtin/credential/github/path_login.go` | Only when stored ID is `0` (legacy/misconfig). Resolution uses configured org **name** via caller token; org names are unique on github.com. GHE `base_url` is admin-configured. |
| RADIUS user storage key case ≠ login lookup | `builtin/credential/radius/path_users.go` (`Put` raw name; `user()` uses `ToLower`) | Functional inconsistency / orphaned policy maps; does not yield login privilege escalation. ACL case carve-outs for RADIUS users overlap the already-reported auth resource case class (CVE-2026-89322 / LDAP case). |
| Cert OCSP via AIA / CRL URL dial | `sdk/helper/ocsp/client.go`, `builtin/credential/cert/backend.go` | AIA is CA-controlled in signed certs; CRL URL is admin-configured. Login client cannot rewrite signed AIA without a separate cert-forgery primitive (known non-CA cert issues already skipped). |
| AWS IAM login `iam_request_url` Host/path | `builtin/credential/aws/path_login.go` `buildHttpRequest` | Vault dials **admin** STS endpoint only; client URL supplies path/query + `Host` for SigV4. Not open SSRF. |
| Identity mount default `passthrough_request_headers=Authorization` + `X-Vault-Token` priority | `vault/mount.go`, `vault/request_handling.go` `CheckToken` | When token is taken from `X-Vault-Token`, Bearer is **not** stripped from `Authorization` before passthrough. Identity OIDC uses Basic for client auth / Bearer only when `ClientTokenSource` is Authz. CVE-2026-4525-style conditional strip is **not** present as an authz bypass on this tree (Bearer strip is unconditional when source is Authz). Residual: possible Bearer leakage into backend/audit when both headers are sent — not demonstrated privilege escalation. |
| RabbitMQ / Nomad / Consul secrets | `builtin/logical/{rabbitmq,nomad,consul}` | Connection URI / ACL policy / token_type are role/config ACL. RabbitMQ usernames PathEscape’d. No cross-role escalation past role-write privilege. |
| Plugin catalog path jail | `vault/plugincatalog/plugin_catalog.go` | `..` rejected; `EvalSymlinks` requires resolved dir == plugin directory. Args are not shell-interpreted. Audit→plugin RCE already skipped. |
| Physical storage backends | `physical/*` | Config-time only; no request-path attacker influence found. |
| JWT/OIDC JWKS/discovery SSRF by lower-priv roles | `vault-plugin-auth-jwt` `path_config.go` | URLs are mount **config** (admin). Login triggers fetch to those fixed URLs; roles cannot set JWKS/discovery. |
| LDAP `GetUserDN` uses `EscapeLDAPValue` in UPN filter | `sdk/helper/ldaputil/client.go` | Filter metacharacters `*()` not escaped by `EscapeLDAPValue`; weaponization needs successful bind with a username containing those chars — not a clean default AD E2E (prior near-miss). |

---

## Areas reviewed (summary)

1. **Auth:** GitHub login/org TOFU/base_url; Okta MFA push/number/verify; RADIUS login/user map; userpass login/CIDR; token store create/orphan/sudo/period; JWT login, bound_claims, Azure/GSuite providers, redirect validation.
2. **HTTP/vault:** Path building (no Clean — known KVv2 class); forwarded-for / client-cert import (listener trust); well-known internal rewrite; standby Location; unauth sys paths (generate-root/rekey already skipped); CheckToken Authorization stripping vs identity passthrough.
3. **Secrets:** Consul token create (client vs management); Nomad ACL token; RabbitMQ user/vhost perms + username template; AWS assume-role `role_arn` allow-list; SSH OTP CIDR / extensions / domains (comma template already skipped).
4. **Plugins:** Catalog Set/Get symlink jail; multiplexing ID context wrapping.

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **None** |
| Recommendation | Optional hardening: allowlist Microsoft Graph hosts in JWT Azure `_claim_sources` fetch; always strip Bearer from `Authorization` when ClientToken came from `X-Vault-Token` before passthrough; RADIUS user keys should `ToLower` on write/delete to match login. |
