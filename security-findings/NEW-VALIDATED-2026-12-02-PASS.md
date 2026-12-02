# AppSec review — NEW validated medium+ (not on skip list)

**Tree:** Vault `1.18.0-beta1` lineage (`main`), `github.com/hashicorp/vault-plugin-auth-azure v0.18.0`  
**Bar:** Concrete E2E attack path; prefer false negatives over speculation.  
**Skip list honored** (not rehashed): ACME SSRF CVE-2026-5052, raft join SSRF, KVv2 `../`, DB static-role SQLi, Postgres schema SQLi, Identity ROOT, MFA/TOTP whitespace, SSH empty principals / comma injection, raft bootstrap DoS, cert CN CVE-2025-6037, AppRole CIDR burn, ACL case CVE-2026-89322, OIDC JSON group injection, AWS auth cache, audit→plugin RCE, templated ACL slash, userpass/LDAP lockout / username_as_alias MFA / bcrypt timing.

---

## 1. Azure auth: forged `vm_name` / `vmss_name` / `resource_group_name` bypasses `bound_locations` (and related resource binds) — Medium/High

| Field | Value |
| --- | --- |
| **Title** | Azure auth does not bind login `vm_name`/`vmss_name`/`resource_group_name` to Azure AD token claims |
| **Severity** | **Medium** (HashiCorp CNA CVSS 6.6 for CVE-2025-3879); practical impact can be High when geo/resource binds are the only placement control |
| **CVE / advisory** | CVE-2025-3879 / HCSEC-2025-07 — fix in Azure plugin ≥ v0.19.3 / Vault CE 1.19.1 (Ent 1.18.7+). **Absent in this tree (`v0.18.0`).** |
| **Attacker** | Principal who can obtain a valid Azure AD / MSI JWT accepted by the role (`oid`/`groups` / shared user-assigned identity) |
| **Controlled input** | Login fields `subscription_id`, `resource_group_name`, `vm_name` / `vmss_name` |
| **Path** | `POST …/auth/azure/login` with attacker JWT + victim-placement VM/VMSS name |
| **Impact** | Bypass `bound_locations` (and, by the same missing claim bind, forge resource-group / scale-set placement used for Azure API metadata) while authenticating as an otherwise-allowed identity |
| **Location** | Module `vault-plugin-auth-azure@v0.18.0` `path_login.go` (`verifyResource`); `additionalClaims` lacks `xms_mirid` / `xms_az_rid` checks |

### Attack path

1. Operator configures Azure auth with placement restrictions, e.g. `bound_locations=["eastus"]` (often with `bound_resource_groups` / scale sets). Policies on the role are sensitive.
2. Attacker holds a JWT whose `oid` (or shared user-assigned identity) is accepted — e.g. same UAI attached to VMs in **westus** (attacker) and **eastus** (allowed), or SP listed in `bound_service_principal_ids` that is also present on an allowed-location VM.
3. Attacker calls login with their real JWT but sets `vm_name` / `resource_group_name` to the **eastus** VM (not validated against token claims in v0.18.0).
4. `verifyResource` calls Azure Compute `Get` for the attacker-chosen VM, takes **that** VM’s `Location` / identities, and compares `claims.ObjectID` to identities on the named VM.
5. `bound_locations` (and related API-derived checks) pass based on the forged placement. Fixed plugins call `claims.verifyVM` / `verifyVMSS` / `verifyResourceGroup` against `xms_mirid` / `xms_az_rid` **before** trusting those fields.

### Evidence

Pinned dependency:

```
github.com/hashicorp/vault-plugin-auth-azure v0.18.0
```

v0.18.0 trusts login fields and never matches them to token resource claims (`additionalClaims` only has `nbf`/`oid`/`appid`/`groups`):

```501:506: (module) vault-plugin-auth-azure@v0.18.0/path_login.go
type additionalClaims struct {
	NotBefore jsonTime `json:"nbf"`
	ObjectID  string   `json:"oid"`
	AppID     string   `json:"appid"`
	GroupIDs  []string `json:"groups"`
}
```

```336:352: (module) vault-plugin-auth-azure@v0.18.0/path_login.go
	case vmName != "":
		client, err := b.provider.ComputeClient(subscriptionID)
		// ...
		vm, err := client.Get(ctx, resourceGroupName, vmName, &options)
		// ...
		location = vm.Location
```

```466:473: (module) vault-plugin-auth-azure@v0.18.0/path_login.go
	if len(role.BoundLocations) > 0 {
		if location == nil {
			return errors.New("location is empty")
		}
		if !strListContains(role.BoundLocations, convertPtrToString(location)) {
			return errors.New("location not authorized")
		}
	}
```

Contrast fixed `v0.19.3` (downloaded for comparison): `claims.verifyVM(vmName)` / `verifyVMSS` / `verifyResourceGroup` against `xms_mirid`/`xms_az_rid` — **symbols absent from v0.18.0**.

In-tree unit test `TestLogin_BoundLocation` already shows success/failure driven solely by the login `vm_name` string (`good` vs `bad`) with a fixed `oid` claim — no token resource-id bind.

### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Azure auth mounted; role uses `bound_locations` (and/or relies on login-supplied RG/VM for placement) | Yes |
| Attacker JWT `oid`/`appid` accepted for that role and present on an identity attached to a VM/VMSS in the allowed placement | Yes |
| Vault Azure credentials can `Get` the named compute resource | Yes (normal) |

---

## 2. ACME default `sign-verbatim`: CSR email/URI/other SANs never challenged — Medium

| Field | Value |
| --- | --- |
| **Title** | ACME finalize under default directory policy copies unverified email/URI/other SANs into the leaf |
| **Severity** | **Medium** (CVE-2026-105818 / HCSEC-2026-40) |
| **Attacker** | ACME client (no Vault ACL token; EAB only if required) |
| **Controlled input** | Order DNS/IP the attacker can prove + CSR with extra `EmailAddresses` / `URIs` / Other SANs |
| **Path** | ACME enabled → challenge for attacker DNS/IP → finalize CSR with extra SANs |
| **Impact** | Leaf asserts identities ACME never validated → impersonation toward RPs that trust email/URI/other SANs from this CA |
| **Location** | `builtin/logical/pki/path_config_acme.go`, `path_acme_order.go` (`validateCsrMatchesOrder` / `getIdentifiersFromCSR`), `issuing/roles.go` (`SignVerbatimRole*`), `issuing/issue_common.go` |

Distinct from skipped ACME **SSRF** (CVE-2026-5052).

### Attack path

1. PKI ACME enabled; `default_directory_policy` defaults to `sign-verbatim`.
2. Attacker completes a challenge only for a DNS/IP they control.
3. `validateCsrMatchesOrder` compares **only** DNS and IP identifier sets (`getIdentifiersFromCSR` ignores email/URI/other).
4. Issuance uses `SignVerbatim` role defaults: `UseCSRSANs: true`, `AllowedURISANs: ["*"]`, `AllowedOtherSANs: ["*"]`.
5. `issue_common` copies `csr.EmailAddresses` (and URI/other SANs via the same verbatim path) into the certificate.

### Evidence

```46:46:builtin/logical/pki/path_config_acme.go
	DefaultDirectoryPolicy: "sign-verbatim",
```

```379:406:builtin/logical/pki/path_acme_order.go
func validateCsrMatchesOrder(csr *x509.CertificateRequest, order *acmeOrder) error {
	csrDNSIdentifiers, csrIPIdentifiers := getIdentifiersFromCSR(csr)
	// ... only DNS/IP length + membership ...
}
```

```440:453:builtin/logical/pki/path_acme_order.go
func getIdentifiersFromCSR(csr *x509.CertificateRequest) ([]string, []net.IP) {
	dnsIdentifiers := append([]string(nil), csr.DNSNames...)
	ipIdentifiers := append([]net.IP(nil), csr.IPAddresses...)
	// email / URI / other SANs intentionally unused
```

```370:382:builtin/logical/pki/issuing/roles.go
		UseCSRSANs:                true,
		AllowedOtherSANs:          []string{"*"},
		AllowedURISANs:            []string{"*"},
```

```119:122:builtin/logical/pki/issuing/issue_common.go
		if csr != nil && role.UseCSRSANs {
			dnsNames = csr.DNSNames
			emailAddresses = csr.EmailAddresses
		}
```

### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| ACME enabled | Yes (default off) |
| Default (or role) policy equivalent to sign-verbatim | Yes (default) |
| Attacker can pass ACME challenge for some DNS/IP | Yes |
| RP trusts email/URI/other SAN from this CA | Yes for impact |

---

## 3. Cert auth renewal: SKID/AKID binding uses `&&` instead of `||` — Medium

| Field | Value |
| --- | --- |
| **Title** | Cert-auth renew accepts a different client cert if **either** SubjectKeyId **or** AuthorityKeyId still matches |
| **Severity** | **Medium** |
| **Attacker** | Holder of a stolen renewable cert-auth token who can present another trusted client cert sharing AKID (typical same-CA) or SKID |
| **Controlled input** | Alternate client certificate on renew |
| **Path** | Token renew against cert auth |
| **Impact** | Session extension without the original leaf (survives victim cert rotation/revocation if another accepted cert shares AKID) |
| **Location** | `builtin/credential/cert/path_login.go` (`pathLoginRenew`) |

Distinct from skipped **CN impersonation** (CVE-2025-6037). Upstream hardened renew to require the session certificate to match; absent here.

### Attack path

1. Victim logs in with cert A (`SKID=X`, `AKID=Y`); both stored in token `InternalData`.
2. Attacker obtains the renewable token.
3. On renew, presents cert B from the same CA (`AKID=Y`) that still passes `verifyCredentials` for some trusted role.
4. Rejection only when **both** identifiers differ (`&&`), so shared AKID alone allows renew.
5. Renew keeps original `Metadata["cert_name"]` policies/TTL.

### Evidence

```215:217:builtin/credential/cert/path_login.go
		if req.Auth.InternalData["subject_key_id"] != skid && req.Auth.InternalData["authority_key_id"] != akid {
			return nil, fmt.Errorf("client identity during renewal not matching client identity used during login")
		}
```

### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Renewable cert-auth token | Yes |
| Ability to present another cert accepted by cert auth sharing SKID or AKID | Yes |

---

## Near-misses (not counted as medium+ E2E)

| Item | Why not medium+ here |
| --- | --- |
| LDAP `GetUserDN` builds UPN search filter with `EscapeLDAPValue` (does not escape `*()\\\0`) instead of `ldap.EscapeFilter` | Real sink mismatch in `sdk/helper/ldaputil/client.go`; weaponization needs a directory account whose UPN local-part contains filter metacharacters **and** a successful bind with that name — not a clean default AD/path E2E |
| JWT/OIDC auth `validRedirect`, claim mappings, GSuite group fetch | Allow-list / admin-config sinks; no new unauthenticated bypass validated beyond skipped Identity OIDC JSON group issue |
| Kubernetes auth `DontVerifySignature` when no public keys | By design with TokenReview; audience optional unless role sets it |
| GCP auth bound_* | Admin role fields; no cache-style cross-project bypass validated analogous to skipped AWS CVE |
| MySQL/MSSQL/HANA/Mongo/Cassandra/Redis | No Redis plugin; remaining SQLi shapes need static-role/IdP DisplayName/`'` (near-miss class already excluded) |
| RabbitMQ/Nomad/Consul secrets | Connection/policy fields are role/config ACL; PathEscape on RabbitMQ usernames |
| Transit / wrapping / CORS / plugin multiplexing / raft path beyond join SSRF / agent exec | Operator-trust or already covered; CVE-2026-4525 Authz passthrough condition **not** present in this tree (Bearer strip is unconditional in `CheckToken`) |

---

## Summary

| ID | Finding | Severity |
| --- | --- | --- |
| 1 | Azure auth forged VM/RG login fields bypass `bound_locations` (CVE-2025-3879) | Medium/High |
| 2 | ACME sign-verbatim issues unverified email/URI/other SANs (CVE-2026-105818) | Medium |
| 3 | Cert auth renew SKID/AKID `&&` binding | Medium |
