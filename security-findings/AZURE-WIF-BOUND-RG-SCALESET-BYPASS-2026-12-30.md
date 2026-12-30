# AppSec review — Azure auth WIF bypass of bound_resource_groups / bound_scale_sets (2026-12-30)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage; Azure auth plugin `github.com/hashicorp/vault-plugin-auth-azure@v0.18.0`  
**Thoroughness:** very thorough  
**Bar:** NEW medium+ with concrete E2E path, **not** already under `security-findings/*.md`, and **not** on the skip list.

**Skip list honored (not rehashed):** ACME SSRF, raft join SSRF, Postgres schema SQLi, HANA/MSSQL username SQLi, OpenLDAP DisplayName LDIF, ES `path.Join`, KVv2 `../`, plugin catalog jail, audit RCE, cert CRL SSRF, SSH principals/comma, Identity ROOT, MFA/TOTP whitespace / pending TTL, Azure auth `bound_locations` (CVE-2025-3879), JWT Azure `_claim_sources`, form RLQ, Radius case, generate-root DoS, ACME sign-verbatim SAN, templated ACL slash, ACL case, LDAP case deny, denied_parameters type confusion, OIDC claim/group JSON, OIDC prompt=none, AppRole CIDR, AWS auth cache, raft bootstrap DoS, lockout case, username_as_alias MFA, bcrypt timing, LIST trailing-slash, mount slash, cert renew SKID/AKID, cert non-CA CN.

This finding is **distinct** from skipped CVE-2025-3879 (`bound_locations` / unbound VM placement fields). On VM/VMSS login, `bound_resource_groups` is still enforced against the claimed RG name. The WIF/`appid` path skips that check.

---

## Validated finding

### Azure auth WIF login skips `bound_resource_groups` and `bound_scale_sets` — Medium/High

| Field | Value |
| --- | --- |
| **Title** | Azure auth workload-identity (`appid`) login matches a user-assigned identity in a caller-chosen resource group, then skips `bound_resource_groups`; `bound_scale_sets` is never checked on that path |
| **Severity** | **Medium**; **High** when `bound_resource_groups` or `bound_scale_sets` is the primary placement control and the role grants sensitive policies |
| **Attacker** | Holder of a valid Azure AD JWT whose `appid` is the client ID of a user-assigned managed identity that lives in a resource group **outside** the role’s `bound_resource_groups` (or any identity when the role is constrained only by `bound_scale_sets`) |
| **Controlled input** | Login body: `jwt`, `role`, `subscription_id`, `resource_group_name` (no `vm_name` / `vmss_name` / `resource_id` required) |
| **Path** | `POST …/auth/azure/login` → JWT verify → `verifyResource` default/WIF branch → MSI `ListByResourceGroup` on caller RG + bound RGs → `wifMatch=true` → bound RG check skipped → token issued |
| **Impact** | Authenticate to an Azure auth role and receive its policies despite failing the role’s resource-group or scale-set placement binds |
| **Location** | `vault-plugin-auth-azure@v0.18.0` `path_login.go` (`verifyResource`) |
| **Novelty** | Not in `security-findings/*.md`. Distinct from skipped `bound_locations` forge via `vm_name`/`vmss_name`. |
| **Confidence** | **High** — independent plugin tests PASS |

#### Attack path

1. Operator mounts Azure auth and creates a role whose placement control is `bound_resource_groups=["prod-rg"]` (optionally also `bound_subscription_ids`). Policies on the role are sensitive. `bound_locations` is unset (WIF leaves location empty, so `bound_locations` fails closed).
2. Attacker obtains a valid Azure AD JWT for a user-assigned identity whose client ID equals the token `appid`, and that identity exists in `dev-rg`, not `prod-rg`.
3. Attacker calls login with `resource_group_name=dev-rg` and **no** VM/VMSS/resource_id.
4. `verifyResource` does not return early because `BoundResourceGroups` is non-empty. With no VM fields, it takes the WIF default branch.
5. Token `oid` is not in `principalIDs` (empty on this path), so the code falls through to appid matching.
6. `rgChecks` is `[caller resource_group_name] + BoundResourceGroups` = `["dev-rg","prod-rg"]`. Vault lists user-assigned identities in `dev-rg` and finds the attacker `appid`.
7. `wifMatch=true`. The later check `if !wifMatch && bound RG not in allow-list` is skipped.
8. Vault issues a token with the role’s policies.

Scale-set variant: role has only `bound_scale_sets=["prod-vmss"]`. Same WIF login never inspects `BoundScaleSets` (those checks exist only on the VM/VMSS/`resource_id` branches). Independent test PASSed.

#### Evidence

WIF default branch — no VM required if `appid` is present:

```401:407:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-auth-azure@v0.18.0/path_login.go
	default:
		// in some cases (particularly WIF), a vm/vmss/resource_id might not be provided, in that case
		// we'll try to authenticate by matching the claim's app_id to the list of managed identities
		if claims.AppID == "" {
			return errors.New("one of vm_name, vmss_name, resource_id, or an appid JWT claim must be provided")
		}
	}
```

Caller-supplied RG is searched, then bound-RG enforcement is skipped on match:

```428:463:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-auth-azure@v0.18.0/path_login.go
		rgChecks := []string{resourceGroupName}
		rgChecks = append(rgChecks, role.BoundResourceGroups...)
		for _, rg := range rgChecks {
			pager := c.NewListByResourceGroupPager(rg, ...)
			// ... collect ClientIDs ...
		}
		if _, ok := clientIDs[claims.AppID]; !ok {
			return errors.New("neither token object id nor token app id match expected identities")
		}
		wifMatch = true
	}
	// ...
	if !wifMatch && len(role.BoundResourceGroups) > 0 && !strListContains(role.BoundResourceGroups, resourceGroupName) {
		return errors.New("resource group not authorized")
	}
```

`bound_scale_sets` is enforced only for `vmss_name` / `vm_name` / `resource_id`, not on the WIF default path.

Independent tests against the pinned plugin (mock MSI list; JWT signature mocked as in plugin unit tests):

- `TestIndependent_WIF_BoundResourceGroupBypass` — WIF login with `resource_group_name=dev-rg` against `bound_resource_groups=["prod-rg"]` **succeeds** when the identity is listed in `dev-rg`. **PASS**
- `TestIndependent_WIF_BoundScaleSetBypass` — WIF login with no `vmss_name` against `bound_scale_sets=["prod-vmss"]` **succeeds**. **PASS**
- `TestIndependent_WIF_UnboundIdentityDeniedWhenAppIDMissing` — same WIF login **fails** if the appid is not listed in any searched RG. **PASS**
- `TestIndependent_OIDLogin_BadResourceGroupDenied` — classic `oid`+`vm_name` login with unbound RG still **fails**. **PASS**
- `TestIndependent_WIF_BoundLocationsFailsClosed` — WIF + `bound_locations` **fails** because location is unset. **PASS**

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Azure auth role with `bound_resource_groups` and/or `bound_scale_sets` | Yes |
| Role does **not** set `bound_locations` | Yes for this WIF path (location stays empty → deny) |
| Valid Azure JWT with `appid` matching a user-assigned identity client ID | Yes |
| Identity exists in the caller-supplied resource group (RG bypass) or in the RG named at login (scale-set bypass) | Yes |
| If `bound_subscription_ids` is set, caller supplies an allowed subscription | Yes |
| `bound_service_principal_ids` / `bound_group_ids`, if set, still apply in `verifyClaims` | Yes |

#### Why this is not the skipped `bound_locations` CVE

CVE-2025-3879 / prior finding: VM login trusts caller `vm_name`/`resource_group_name` without binding them to token resource claims, so an otherwise-allowed identity can point at a VM in an allowed location/RG.

This bug: WIF login never requires a VM, searches the caller-named RG, and then **does not apply** `bound_resource_groups`. OID+VM login with an unbound RG still fails in this tree; WIF login with an unbound RG succeeds.

#### Fix direction

- On WIF match, still require `resource_group_name` ∈ `bound_resource_groups` when that bind is set; search only bound RGs (or require the matched identity’s RG to be bound).
- Enforce `bound_scale_sets` on the WIF path, or reject WIF login when scale-set binds are configured unless `vmss_name` is present and authorized.
- Keep `bound_locations` fail-closed unless location is actually loaded from Azure metadata.

---

## Near-misses (not counted as medium+)

| Candidate | Why not medium+ here |
| --- | --- |
| Snowflake / Cassandra / Influx / MySQL DisplayName → quoted SQL | Default templates truncate DisplayName; Snowflake multi-statement requires `WithMultiStatement` (Vault uses plain ctx); MySQL `multiStatements` off by default |
| Redshift `terminateloop('%s')` | Skip / prior near-miss; default DisplayName truncate 8 |
| AD / OpenLDAP static `toString` LDAP filters unescaped | Filter values are role-writer `service_account_name` / static `username` (admin-equivalent for that engine) |
| OpenLDAP dynamic LDIF DisplayName | Skip — already documented 2026-12-30 |
| RabbitMQ default username template unsanitized DisplayName | `rabbit-hole` `url.PathEscape` on user/vhost paths |
| Kubernetes secrets generated SA name from DisplayName | Default template truncates/lowercases; client-go structured API, not `path.Join` |
| AliCloud auth `identity_request_url` | Host forced to regional STS endpoint; HTTPS + Action/Format checks |
| GCP auth SA public-key fetch from unverified JWT `sub` | `url.PathEscape(serviceAccount)` against configured Google API endpoint |
| Kerberos empty `UPNDomain` | Config-dependent cross-realm near-miss, already classified |
| OCI `(request-target)` mount segment not validated | Signature still proves OCI principal; role binds still apply |
| Transform secrets engine | Enterprise; not present in this CE tree |
| MongoDB / MongoDB Atlas / Redis / Couchbase | Structured APIs; Atlas default username template omits DisplayName |
| Consul / Nomad / AWS DisplayName | Token/IAM name metadata only; AWS `normalizeDisplayName` strips metacharacters |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **Azure auth WIF login bypass of `bound_resource_groups` / `bound_scale_sets`** |
| Independent tests | PASS (`/tmp/azure-plugin`, plugin v0.18.0 mocks) |
| Skip / already-documented honored | Including Azure `bound_locations` CVE-2025-3879 |
