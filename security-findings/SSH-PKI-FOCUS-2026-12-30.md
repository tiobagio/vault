# AppSec review — SSH + PKI / pkiext (2026-12-30)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1**  
**Thoroughness:** medium-high  
**Bar:** NEW medium/high/critical with concrete E2E path, **not** already under `security-findings/*.md`, and **not** on the skip list.

**Skip list honored:** SSH empty principals / `allowed_users` comma injection; PKI ACME SSRF; ACME sign-verbatim SAN; PKI `allowed_domains_template` + identity `*` near-miss; KVv2 `../`; Identity ROOT.

**Attacker model:** authenticated Vault client with limited ACL (`ssh/sign|issue/<role>` or `pki/issue|sign/<role>`), without role/config write.

---

## Verdict

**One new validated Medium finding:** PKI `issue`/`sign` accept a request-supplied `not_after` that is **not** capped by the role `max_ttl` or the mount max lease TTL.

No other new medium+ E2E path was validated in SSH, PKI (non-skip), or `pkiext`.

---

## Finding: PKI request `not_after` bypasses role `max_ttl` — Medium

| Field | Value |
| --- | --- |
| **Title** | PKI leaf issuance honors request `not_after` without enforcing role/mount maximum TTL |
| **Severity** | **Medium** |
| **Attacker** | Authenticated client allowed to call `pki/issue/<role>` or `pki/sign/<role>` |
| **Controlled input** | `not_after=2040-01-01T00:00:00Z` (or any RFC3339 time within the issuing CA lifetime) |
| **Path** | `issue/:role` or `sign/:role` → `GenerateCreationBundle` → `GetCertificateNotAfter` |
| **Impact** | Issued certificate lifetime exceeds the operator’s role `max_ttl` (and mount max lease TTL), up to the issuing CA’s `NotAfter`. Undercuts short-lived cert policy; stolen keys remain usable far longer than intended. Default issuer `leaf_not_after_behavior=err` still blocks lifetimes past the CA certificate. |
| **Location** | `builtin/logical/pki/issuing/issue_common.go` (`GetCertificateNotAfter`); `builtin/logical/pki/fields.go` (`not_after` on non-CA issue/sign) |
| **PoC** | `go test ./builtin/logical/pki/ -run TestIndependent_PKI_NotAfterBypassesRoleMaxTTL -count=1` → **PASS** |

### Why this is in-scope

- `ttl` **is** capped: values above `max_ttl` are reduced (with a warning).
- `not_after` is parsed and applied with **no** comparison to `maxTTL`.
- Role writers are not required. A client who can only issue/sign for a short-lived role can mint a long-lived leaf.
- Distinct from admin-configured role `not_after` (used for 802.1AR / Y10K device certs). The request field is caller-controlled.

Upstream later treated this as a bug ([hashicorp/vault#29928](https://github.com/hashicorp/vault/issues/29928); cap landed in later 1.19+/1.20+/1.21+/2.0+ releases). This tree is still unfixed. Not previously recorded under `security-findings/`.

### Attack path

1. Operator mounts PKI, creates a long-lived CA, and a role such as `max_ttl=1h`, `allowed_domains=example.com`, `allow_bare_domains=true`.
2. Attacker token has update on `pki/issue/short` (or `pki/sign/short`) only.
3. Control: `issue/short` with `ttl=48h` is capped to ~1h.
4. Attack: `issue/short` with `common_name=example.com` and `not_after=2040-01-01T00:00:00Z`.
5. Vault returns a CA-signed leaf whose `NotAfter` is exactly `2040-01-01T00:00:00Z`, well beyond role `max_ttl=1h` and the test mount max lease TTL (48h).

The same `GetCertificateNotAfter` helper is used by `sign/:role`. ACME finalize does not take a client `not_after` field.

### Evidence

```971:983:builtin/logical/pki/issuing/issue_common.go
	if ttl > maxTTL {
		warnings = append(warnings, fmt.Sprintf("TTL %q is longer than permitted maxTTL %q, so maxTTL is being used", ttl, maxTTL))
		ttl = maxTTL
	}

	if notAfterAlt != "" {
		notAfter, err = time.Parse(time.RFC3339, notAfterAlt)
		if err != nil {
			return notAfter, warnings, errutil.UserError{Err: err.Error()}
		}
	} else {
		notAfter = time.Now().Add(ttl)
	}
```

`notAfterAlt` comes from the role `not_after` if set; otherwise from the request (`GetOptionalNotAfter`). After parse, only `ApplyIssuerLeafNotAfterBehavior` runs (CA expiry), not role/mount max TTL.

Independent test result:

```
=== RUN   TestIndependent_PKI_NotAfterBypassesRoleMaxTTL
--- PASS: TestIndependent_PKI_NotAfterBypassesRoleMaxTTL
```

Observed issued `NotAfter=2040-01-01T00:00:00Z` for a role with `max_ttl=1h`.

### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| PKI mount with issuing CA | Yes |
| Role the attacker can issue/sign against | Yes |
| Role `not_after` unset (otherwise role value wins) | Yes |
| Requested `not_after` ≤ issuing CA `NotAfter` (default leaf behavior `err`) | Yes |
| Role/config write | **No** |

### Notes

- If the role itself sets `not_after`, the request field is ignored; that is admin policy, not this bug.
- `sign-verbatim` is a privileged path and is out of the limited-ACL model.
- Revocation still works if the cert was stored (`no_store=false`).

---

## Near-misses (not counted as medium+)

1. **PKI empty templated `allowed_domains` + trailing-dot names**  
   After identity templating, an empty rendered domain is not skipped. With `allow_subdomains`, `ValidateNames` accepts `victim.com.` because `HasSuffix("victim.com.", ".")`. E2E issue succeeded (`DNSNames=[victim.com.]`). **Go `VerifyHostname("victim.com")` and OpenSSL `-verify_hostname victim.com` both reject the cert** (`hostname mismatch`). Standard TLS clients do not treat the trailing-dot SAN as `victim.com`. Requires templating + attacker-influenced empty metadata. Independent test: `TestIndependent_PKI_EmptyTemplatedDomainTrailingDot`.

2. **SSH host `allowed_domains` empty comma element + trailing-dot principal**  
   `validateValidPrincipalForHosts` would match `victim.com.` against allowed `""` via suffix `"."`, but `calculateValidPrincipals` runs `RemoveDuplicates`, which drops empty elements. Sign rejects `victim.com.`. Independent test: `TestIndependent_SSH_HostEmptyAllowedDomainTrailingDot`.

3. **SSH empty `allowed_critical_options` replacing defaults** — already classified as documented footgun in `SECRETS-OIDC-TOKEN-CUBBY-2026-12-17.md`.

4. **PKI `allowed_domains_template` / URI SAN template rendering `*`** — skip / prior near-miss.

5. **SSH empty principals / templated `allowed_users` comma split** — skip.

6. **ACME SSRF and ACME sign-verbatim unverified SANs** — skip.

---

## Surface reviewed with no new medium+

| Area | Result |
| --- | --- |
| SSH CA sign/issue principals, host subdomain checks, key types, key_id | Constraints hold for limited sign/issue ACL aside from skip-list items |
| SSH OTP creds / unauth `verify` | Username allow-list exact match; OTP is salted UUID; verify is unauth by design |
| SSH storage keys (`roles/`, `otp/`) | Literal keys; `SanityCheck` rejects `..` |
| PKI domain/SAN/URI/otherSAN/user_id/serial checks | Role-gated; templates previously classified |
| PKI `sign-verbatim` / `use_csr_values` / intermediate | Privileged issuance; ACL is the gate |
| PKI fetch serial paths | Regex `[0-9A-Fa-f-:]+`; no `../` |
| PKI OCSP | Unauth responder; parses request, does not fetch attacker AIA/OCSP URLs |
| PKI AIA / cluster URLs | Admin `config/urls` / issuer AIA; templating is `{{cluster_path}}` / `{{issuer_id}}` only |
| PKI revoke / revoke-with-key | `revoke` is ACL-gated; `revoke-with-key` requires matching private key |
| Command injection | No `os/exec` on SSH/PKI production paths |
| `pkiext` | Docker/integration tests only; no additional production handlers |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **1** — PKI request `not_after` bypasses role/mount max TTL (Medium) |
| SSH new medium+ | None beyond skip list |
| pkiext | Tests only |
