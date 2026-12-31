# AppSec review — external Vault plugins pinned in go.mod (2026-12-31)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage  
**Thoroughness:** very thorough  
**Bar:** NEW medium+ with concrete E2E path, **not** already under `security-findings/*.md`.

**Skip list honored:** OpenLDAP DisplayName LDIF; Elasticsearch `path.Join` username; Azure auth WIF `bound_resource_groups` / `bound_locations`; JWT Azure `_claim_sources`; OIDC JSON group injection.

**Pins reviewed:**
- `vault-plugin-secrets-ad@v0.18.0`
- `vault-plugin-secrets-azure@v0.19.0`
- `vault-plugin-secrets-gcp@v0.19.0`
- `vault-plugin-secrets-kubernetes@v0.8.0`
- `vault-plugin-auth-kubernetes@v0.19.0`
- `vault-plugin-auth-gcp@v0.18.0`
- `vault-plugin-auth-cf@v0.17.0`, `kerberos@v0.12.0`, `oci@v0.16.0`, `alicloud@v0.18.0`
- `vault-plugin-database-elasticsearch@v0.15.0`
- `vault-plugin-secrets-openldap@v0.13.0`
- `vault-plugin-auth-jwt@v0.20.3`

---

## Validated findings

### 1. AD / OpenLDAP library status returns the borrower’s live Vault client token — High

| Field | Value |
| --- | --- |
| **Title** | `library/<set>/status` returns `borrower_client_token` in plaintext, which is the victim’s Vault token (`req.ClientToken`) |
| **Severity** | **High** (session hijack / impersonation of the checkout borrower; impact follows the stolen token’s policies) |
| **Attacker** | Principal with `read` on `ad/library/<set>/status` or `openldap/library/<set>/status` |
| **Controlled input** | None beyond the status GET; the leaked value is stored at check-out from the victim request |
| **Path** | Victim `POST …/library/<set>/check-out` → plugin stores `req.ClientToken` → attacker `GET …/library/<set>/status` → attacker presents stolen token as `X-Vault-Token` |
| **Impact** | Attacker authenticates as the borrower for the remaining lifetime of that Vault token, including any policies the victim holds beyond library status |
| **Location** | `vault-plugin-secrets-ad@v0.18.0` `plugin/path_checkouts.go` (`operationSetCheckOut`, `operationSetStatus`); same pattern in `vault-plugin-secrets-openldap@v0.13.0` `path_checkouts.go` |
| **Novelty** | Not present in `security-findings/*.md`. Distinct from CVE-2024-8365 (audit-log token leak). |
| **Confidence** | **High** |

#### Attack path

1. Operator mounts AD or OpenLDAP secrets and creates a library set of service accounts.
2. Victim with check-out rights borrows an account. The plugin stores the caller’s Vault token:

```76:80:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-secrets-ad@v0.18.0/plugin/path_checkouts.go
	newCheckOut := &CheckOut{
		IsAvailable:         false,
		BorrowerEntityID:    req.EntityID,
		BorrowerClientToken: req.ClientToken,
	}
```

3. Vault’s HTTP stack fills `logical.Request.ClientToken` with the raw caller token (`http/handler.go` `requestAuth`).
4. Any principal who can read status receives that token while the account is checked out:

```352:357:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-secrets-ad@v0.18.0/plugin/path_checkouts.go
		if checkOut.BorrowerClientToken != "" {
			status["borrower_client_token"] = checkOut.BorrowerClientToken
		}
		if checkOut.BorrowerEntityID != "" {
			status["borrower_entity_id"] = checkOut.BorrowerEntityID
		}
```

5. OpenLDAP status uses the same fields:

```385:390:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-secrets-openldap@v0.13.0/path_checkouts.go
		if checkOut.BorrowerClientToken != "" {
			status["borrower_client_token"] = checkOut.BorrowerClientToken
		}
		if checkOut.BorrowerEntityID != "" {
			status["borrower_entity_id"] = checkOut.BorrowerEntityID
		}
```

6. Check-in authorization compares the live request token to the stored value, confirming the stored string is the usable client token, not an accessor:

```365:376:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-secrets-ad@v0.18.0/plugin/path_checkouts.go
func checkinAuthorized(req *logical.Request, checkOut *CheckOut) bool {
	if checkOut.BorrowerEntityID != "" && req.EntityID != "" {
		if checkOut.BorrowerEntityID == req.EntityID {
			return true
		}
	}
	if checkOut.BorrowerClientToken != "" && req.ClientToken != "" {
		if checkOut.BorrowerClientToken == req.ClientToken {
			return true
		}
	}
	return false
}
```

A typical library policy grants check-out/check-in plus status so borrowers can see which accounts are free. Status read is enough to steal every currently checked-out borrower’s Vault token.

---

### 2. AD / OpenLDAP library check-in is not scoped to the named set — Medium

| Field | Value |
| --- | --- |
| **Title** | Check-in looks up service accounts in global checkout storage and never verifies membership in the set named in the path |
| **Severity** | **Medium** (force password rotation / invalidate another set’s checked-out credential; take the account if the attacker can also check out from the victim set) |
| **Attacker** | Principal with `update` on `library/manage/<set>/check-in`, **or** `update` on `library/<set>/check-in` when that set has `disable_check_in_enforcement=true` |
| **Controlled input** | `service_account_names` on the check-in request |
| **Path** | Victim checks out SA from set B → attacker check-in on set A naming that SA → `CheckIn` rotates the AD/LDAP password and marks the account available |
| **Impact** | Victim’s checked-out password stops working; if the attacker can check out from set B, they receive the rotated password |
| **Location** | `vault-plugin-secrets-ad@v0.18.0` `plugin/path_checkouts.go` (`operationCheckIn`); same in OpenLDAP `path_checkouts.go` |
| **Novelty** | Not present in `security-findings/*.md`. Distinct from finding 1. |
| **Confidence** | **High** on the missing membership check; **Medium–High** on E2E because manage/check-in or disabled enforcement is required |

#### Attack path

1. Operator creates set `low` and set `high`. Manage check-in on `low` is granted to an operator, or `low` has `disable_check_in_enforcement=true`.
2. Victim checks out `high-sa@example.com` from set `high`.
3. Attacker calls check-in on set `low` with `service_account_names=high-sa@example.com`.
4. The handler loads checkout state by service-account name only. Enforcement is skipped for manage check-in (`operationCheckIn(true)`) or when the **path** set has enforcement disabled. There is no test that the SA belongs to the path set:

```273:287:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-secrets-ad@v0.18.0/plugin/path_checkouts.go
		} else {
			for _, serviceAccountName := range serviceAccountNames {
				checkOut, err := b.checkOutHandler.LoadCheckOut(ctx, req.Storage, serviceAccountName)
				if err != nil {
					return nil, err
				}
				// First guard that they should be able to do anything at all.
				if !checkOut.IsAvailable && !disableCheckInEnforcement && !checkinAuthorized(req, checkOut) {
					return logical.ErrorResponse("%q can't be checked in because it wasn't checked out by the caller", serviceAccountName), nil
				}
				if checkOut.IsAvailable {
					continue
				}
				toCheckIn = append(toCheckIn, serviceAccountName)
			}
		}
```

5. `CheckIn` rotates the directory password for that service account (`checkout_handler.go`), so the victim’s borrowed secret is invalidated.

OpenLDAP has the same unscoped lookup:

```301:313:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-secrets-openldap@v0.13.0/path_checkouts.go
			for _, serviceAccountName := range serviceAccountNames {
				checkOut, err := b.LoadCheckOut(ctx, req.Storage, serviceAccountName)
				if err != nil {
					return nil, err
				}
				// First guard that they should be able to do anything at all.
				if !checkOut.IsAvailable && !disableCheckInEnforcement && !checkinAuthorized(req, checkOut) {
					return logical.ErrorResponse("%q can't be checked in because it wasn't checked out by the caller", serviceAccountName), nil
				}
				if checkOut.IsAvailable {
					continue
				}
				toCheckIn = append(toCheckIn, serviceAccountName)
			}
```

When `service_account_names` is omitted, the handler only walks the path set’s own accounts. The cross-set path requires the caller to name the victim SA.

---

## Per-plugin results (no additional medium+)

### vault-plugin-secrets-ad@v0.18.0

| Area | Result |
| --- | --- |
| LDAP filter `userPrincipalName=%s` unescaped (`client/client.go` `toString`) | Sink is real. Value is role/set `service_account_name` (privileged writers). Role-write equivalence. |
| Password rotate | `UpdatePassword` searches by role SA name, then `Modify` of `unicodePwd`. Creds readers do not supply the SA name or password. |
| Creds / rotate-role | Static passwords; username is the UPN local-part. No DisplayName template. |
| Checkout locking | Per-set `LockForKey` around check-out/in. |
| **New** | Findings 1 and 2. |

### vault-plugin-secrets-azure@v0.19.0

| Area | Result |
| --- | --- |
| OData `displayName eq '%s'` / `roleName eq '%s'` | Role-write only; writers can already pass object/role IDs. |
| Role assignment / groups | Scope, role ID, and group object ID come from stored role config. Creds path does not accept caller Azure targets. |
| WIF | `identity_token_audience` is mount config; `GenerateIdentityToken` is plugin identity, not a creds-time URL. |
| Static SP | Adds a password to the role’s application object ID. No creds-time app selector. |

### vault-plugin-secrets-gcp@v0.19.0

| Area | Result |
| --- | --- |
| Impersonation | Target SA and scopes stored at account write. Token path takes only the Vault account name. |
| IAM bindings | Parsed from role-writer HCL; resource parser uses GCP resource names, not caller HTTP URLs. |
| SSRF | API handles use admin credentials and generated Google REST configs. |

### vault-plugin-secrets-kubernetes@v0.8.0

| Area | Result |
| --- | --- |
| Namespace allow | Caller `kubernetes_namespace` is gated by allow-list and/or selector. Official API docs define list+selector as **OR**; code matches that. Plugin field text saying “conjuncted” is inconsistent, not a bypass of the documented OR contract. |
| YAML `generated_role_rules` | Role-writer input, parsed into structured `PolicyRule` objects. Creds readers cannot supply rules. |
| `cluster_role_binding` | Request flag only when role type is ClusterRole; default Role rejects it. |
| `service_account_name` + caller namespace | Token is minted for the role’s SA name in an allowed namespace. Cross-namespace privilege depends on that SA existing with extra bindings — operator config. |
| Name template | Default truncates DisplayName to 8; objects are created via the structured client, not YAML concat. |

### vault-plugin-auth-kubernetes@v0.19.0

| Area | Result |
| --- | --- |
| TokenReview | Login always calls TokenReview after local claim checks. `lookup` requires TokenReview username/UID/namespace to match JWT claims. |
| Unsigned JWT when no public keys | Signature skip is followed by TokenReview; forged claims fail the match. |
| Alias | UID by default; `namespace/name` is the known templated-ACL slash class if operators template on it. |
| Annotation metadata | Requires `use_annotations_as_alias_metadata`; reserved keys rejected. Namespace/name used in the SA GET are TokenReview-reconciled DNS labels. |
| Audience | Empty role audience uses the token’s own audiences for TokenReview (by design). |

### vault-plugin-auth-gcp@v0.18.0

| Area | Result |
| --- | --- |
| Missing `aud` | `validateBaseJWTClaims` only suffix-checks audiences that are present. Empty `aud` returns success (reproduced with go-jose claims). **Near-miss:** IAM login still requires a JWT signed by a bound SA. A holder of that SA key can already set `aud=http://vault/<role>`. Extra impact needs a stolen SA-signed JWT that omitted `aud` **and** overlapping role bindings. GCE identity tokens always carry the requested audience. |
| `aud` suffix | `HasSuffix(..., "vault/<role>")` accepts any prefix (`http://vault/<role>` is the documented client audience). Unbounded prefix is hardening debt; a key-holder or GCE VM can already request the exact documented audience. |
| HS256 confusion | Plugin allows HS256, but go-jose rejects verifying HS256 with an RSA public key (`error in cryptographic primitive`). Not exploitable. |
| GCE metadata | Signature verified with Google OAuth keys; `GetVerifiedInstance` loads the live instance and checks creation timestamp. Compute claims on IAM tokens require `allow_gce_inference`. |
| `authorizeGCEInstance` ComputeClient error | `return nil` fail-open if the second `ComputeClient` call fails. First call in `pathGceLogin` already succeeded and the client is cached. Not attacker-controlled. Near-miss. |

### CF / Kerberos / OCI / Alicloud

| Plugin | Result |
| --- | --- |
| CF `v0.17.0` | PSS signature covers signing time, cert body, and role. Identity cert must match signing cert and chain to configured CAs. CF API re-checks app/org/space. IP match unless disabled. |
| Kerberos `v0.12.0` | SPNEGO against configured keytab; LDAP groups after bind. Empty `UPNDomain` skips realm equality — prior config-dependent near-miss. |
| OCI `v0.16.0` | OCI `AuthenticateClient` + home tenancy + `FilterGroupMembership` against role OCID list. Alias is the role name by design. |
| Alicloud `v0.18.0` | Caller URL must be HTTPS, host must equal regional STS endpoint, Action/Format checked. ARN match is account + role name. |

### vault-plugin-database-elasticsearch@v0.15.0

| Area | Result |
| --- | --- |
| `path.Join(securityPath, "user"/"role", name)` | Skip (already documented). Same join is used for role names derived from the username; no additional creds-time input. |
| Creation statements | JSON `elasticsearch_roles` / `elasticsearch_role_definition` are role-writer config. |
| 404 treated as success | Hides missing-object errors; not an authz bypass. |

### vault-plugin-secrets-openldap@v0.13.0 (beyond DisplayName LDIF)

| Area | Result |
| --- | --- |
| Static creds | Returns stored DN/username/password to anyone who can read `static-cred/<role>`. By design. |
| Schema | Config selects OpenLDAP / AD / RACF password attributes. Admin config. |
| Static/dynamic password update | Username/DN from role storage; filter values unescaped — role-write equivalence. `UpdateEntry` requires exactly one match. |
| Check-in/out | Findings 1 and 2. Checkout locks present. |

### vault-plugin-auth-jwt@v0.20.3 (beyond skipped Azure/OIDC issues)

| Area | Result |
| --- | --- |
| Audience | Empty `bound_audiences` rejects any `aud` (CVE-2024-5798 hardening present in this pin). |
| `bound_claims` | Evaluated after identity/group materialization, before successful auth return. |
| Policies | From role `PopulateTokenAuth`, not raw claims. |
| UserInfo merge | Same configured OP; prior near-miss. |
| `getClaim` float truncation | Prior near-miss; needs trusted issuer fractional numeric authz claims. |

---

## Near-misses (not counted)

1. **GCP auth empty `aud` accepted** — validation hole is real; clean low-priv E2E beyond SA-key equivalence was not shown.
2. **GCP auth unbounded `aud` suffix** — documented clients rely on a prefix; key-holder/GCE VM can set the exact audience.
3. **GCP `authorizeGCEInstance` fail-open on ComputeClient error** — not attacker-triggered after a successful first client fetch.
4. **AD/OpenLDAP unescaped LDAP filters** — privileged role/set writers already choose the target account.
5. **Azure OData quote breakout** — role-write equivalence.
6. **K8s secrets namespace list vs selector documented as both AND (plugin field) and OR (API docs)** — code implements OR, matching the public API contract.
7. **Kerberos empty `UPNDomain`** — prior near-miss.

---

## Summary

| ID | Finding | Severity |
| --- | --- | --- |
| 1 | AD/OpenLDAP library status leaks borrower Vault client tokens | **High** |
| 2 | AD/OpenLDAP library check-in not scoped to the named set | **Medium** |

**New validated medium+:** 2
