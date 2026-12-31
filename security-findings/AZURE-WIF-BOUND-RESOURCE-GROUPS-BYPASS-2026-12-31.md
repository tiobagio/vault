# AppSec review — Azure WIF / AppID path skips `bound_resource_groups` (2026-12-31)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage (`main`)  
**Pin:** `github.com/hashicorp/vault-plugin-auth-azure v0.18.0`  
**Bar:** NEW medium/high/critical with concrete E2E path, **not** already under `security-findings/*.md`, **not** on the skip list as a distinct issue.

**Distinct from skip / prior docs:** CVE-2025-3879 / HCSEC-2025-07 is **`bound_locations`** bypass via forged `vm_name`/`vmss_name`/`resource_group_name` not bound to `xms_mirid`/`xms_az_rid` (classic Compute `Get` path). This finding is the **WIF/AppID branch**: login without VM/VMSS, AppID matched via attacker-supplied RG, then **`BoundResourceGroups` is explicitly skipped** (`wifMatch`). Same plugin pin, different control and code path.

---

## Validated finding

### Azure auth WIF/AppID login skips `bound_resource_groups` — High

| Field | Value |
| --- | --- |
| **Title** | Azure auth AppID/WIF match path treats attacker-chosen `resource_group_name` as an MSI search scope and then skips `bound_resource_groups` |
| **Severity** | **High** (placement control intended to restrict which RGs may authenticate is removed after AppID match) |
| **Attacker** | Principal that can obtain a valid Azure AD token accepted by the mount (OIDC/`aud`/`iss`) for a user-assigned managed identity (UAI) whose ClientID/`appid` lives in a non-bound resource group |
| **Controlled input** | Login fields `subscription_id`, `resource_group_name` (no `vm_name` / `vmss_name` / `resource_id`); JWT with `appid` (+ `oid`) |
| **Path** | `POST …/auth/azure/login` |
| **Impact** | Bypass `bound_resource_groups` (and, when that is the sole placement constraint, authenticate as an identity outside the allowed RGs) → Vault token with the role’s policies |
| **Location** | Module `vault-plugin-auth-azure@v0.18.0` `path_login.go` (`verifyResource`) |

### Attack path

1. Operator creates an Azure auth role whose **placement** gate is resource groups, e.g. only:

   - `bound_resource_groups = ["prod-rg"]`
   - policies = sensitive prod policies  

   Role creation in v0.18.0 allows this: validation only requires *any* bound constraint (`path_role.go`), not specifically `bound_service_principal_ids` / `bound_group_ids`.  
   Even when SP/group bounds are set, `bound_resource_groups` is still meant to further restrict placement.

2. Attacker controls (or can use) a UAI in `attacker-rg` in an allowed subscription, and obtains a normal MSI/WIF access token for Vault’s Azure resource whose claims include `appid=<uai-client-id>` and `oid=<uai-principal-id>`.

3. Attacker calls login **without** `vm_name` / `vmss_name` / `resource_id`, with:

   - `resource_group_name=attacker-rg`
   - `subscription_id=<shared or allowed subscription>`
   - `jwt=<token>`
   - `role=<prod role>`

4. `verifyClaims` runs. If the role has **no** `bound_service_principal_ids` / `bound_group_ids`, any valid token for the tenant passes that stage. If those lists are set, the attacker still needs an allowed `oid`/group — but **`bound_resource_groups` remains the intended placement control**.

5. `verifyResource` takes the WIF/AppID branch (`default` case when no VM/VMSS/resource id):

   - `principalIDs` stays empty → ObjectID not found.
   - Builds `rgChecks = [attacker-supplied resourceGroupName] + role.BoundResourceGroups`.
   - Lists UAIs in **`attacker-rg`**, finds ClientID == JWT `appid` → sets `wifMatch = true`.

6. Bound subscriptions may still apply. Then:

   ```go
   if !wifMatch && len(role.BoundResourceGroups) > 0 && !strListContains(...) {
       return errors.New("resource group not authorized")
   }
   ```

   Because `wifMatch` is true, **`bound_resource_groups` is not enforced**.

7. Login succeeds; attacker receives the role’s token policies despite authenticating from a non-bound RG.

### Evidence (pinned module)

```401:464:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-auth-azure@v0.18.0/path_login.go
	default:
		// in some cases (particularly WIF), a vm/vmss/resource_id might not be provided, in that case
		// we'll try to authenticate by matching the claim's app_id to the list of managed identities
		if claims.AppID == "" {
			return errors.New("one of vm_name, vmss_name, resource_id, or an appid JWT claim must be provided")
		}
	}

	var wifMatch bool
	if _, ok := principalIDs[claims.ObjectID]; !ok {
		// ...
		rgChecks := []string{resourceGroupName}
		rgChecks = append(rgChecks, role.BoundResourceGroups...)
		// list UAIs in each rgChecks entry; match claims.AppID → wifMatch = true
	}

	// Check bound resource groups unless we matched due to WIF (if we matched a valid clientID/appID by resource group, the
	// group validity is implict)
	if !wifMatch && len(role.BoundResourceGroups) > 0 && !strListContains(role.BoundResourceGroups, resourceGroupName) {
		return errors.New("resource group not authorized")
	}
```

Comment claims RG validity is “implicit” after AppID match, but AppID was allowed to match in the **attacker-supplied** `resource_group_name`, not only in `role.BoundResourceGroups`. Matching solely in a bound RG would be implicit; matching in an unbound attacker RG is not.

Role factory permits RG-only constraints:

```349:356:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-auth-azure@v0.18.0/path_role.go
	if len(role.BoundServicePrincipalIDs) == 0 &&
		len(role.BoundGroupIDs) == 0 &&
		len(role.BoundSubscriptionsIDs) == 0 &&
		len(role.BoundResourceGroups) == 0 &&
		len(role.BoundLocations) == 0 &&
		len(role.BoundScaleSets) == 0 {
		return logical.ErrorResponse("must have at least one bound constraint when creating/updating a role"), nil
	}
```

v0.18.0 has **no** `verifyResourceGroup` / `xms_mirid` claim bind (that arrives with the CVE-2025-3879 fix line). Note: upstream `main` still retains the `!wifMatch && BoundResourceGroups` skip; claim-bind helpers for the no-VM case primarily compare attacker-controlled `resource_id` ↔ `resource_group_name` strings. This tree’s pin is enough for the High finding above.

### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Azure auth mounted; role uses `bound_resource_groups` as a real placement restriction | Yes |
| Valid Azure AD JWT for a UAI/`appid` that Vault’s Azure creds can see via MSI list-by-RG | Yes |
| Login omits `vm_name`/`vmss_name` (WIF/AppID path) and supplies attacker RG | Yes |
| If role also sets `bound_service_principal_ids` / `bound_group_ids`, attacker identity must still satisfy those | Yes (does not restore RG enforcement) |
| `bound_locations` set | Blocks this path (`location` is nil → `"location is empty"`) |

### Why not CVE-2025-3879

| | CVE-2025-3879 | This finding |
| --- | --- | --- |
| Control bypassed | `bound_locations` (geo) | `bound_resource_groups` |
| Login shape | Forged `vm_name`/`vmss_name` (+ RG) → Compute/VMSS `Get` | No VM; AppID + MSI list-by-RG |
| Key bug | Login fields not bound to token resource claims | Attacker RG in `rgChecks` + `wifMatch` skips RG allow-list |
| Needs victim VM with attacker OID attached | Typical | No |

---

## Near-misses from this pass (not counted as additional medium+)

| Candidate | Why not filed |
| --- | --- |
| JWT `getClaim` float64→`Itoa` truncation (`1.9`→`1`) | Needs trusted issuer fractional numeric authz claims; uncommon |
| Kerberos empty `UPNDomain` skips realm equality | Needs cross-realm keytab trust + LDAP short-name collision |
| Machine-auth renew without `EquivalentPolicies` | Privilege *retention* after role shrink; admin can revoke |
| OIDC UserInfo overwrites ID-token claims pre-`bound_claims` | Same configured OP / IdP trust |
| Token role `allowed_policies_glob` / orphan | Documented role privilege model; create path ACL is the gate |
| CE namespace header stubs | Non-root NS path 403; no rewrite |
| Cubbyhole salt / `CubbyholeID` | No cross-token read found |
| ACL `+` / unicode / `GlobbedStringsMatch("*")` | `*` alone does not match all; no new medium+ glob/unicode bypass beyond skipped case/LIST/`denied_parameters` |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **1 — Azure WIF/AppID `bound_resource_groups` bypass (High)** |
| Skip list / already-documented honored | Including Azure **bound_locations** forge (CVE-2025-3879) as a separate issue |
