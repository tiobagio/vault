# AppSec revalidation — authz / SSRF preferred classes (2026-12-17)

**Tree:** `/agent/repos/vault` @ `99e5bc6205f47e6bb70222c4c98427de834f6c99`  
**Bar:** Medium+ with concrete E2E attack path; independently re-traced in this checkout.  
**NEW hunt:** Auth/ACL/identity/`http/` request handling and SSRF sinks outside the preferred list were re-scanned. No *new* medium+ E2E path was validated that is absent from existing `security-findings/*.md`. Findings below are preferred-class revalidations (fix absent).

---

## Validated findings

### 1. Identity entity/group `ROOT` → root ACL — High (CVE-2025-5999)

| Field | Value |
| --- | --- |
| **Title** | Identity entity/group policy writes reject only exact `"root"`, so case/whitespace variants become root ACL |
| **Severity** | **High** |
| **Attacker** | Identity-admin (not root) in the root namespace with a live entity-bound token |
| **Controlled input** | Entity or group `policies` value such as `ROOT`, `Root`, `RoOt`; for groups also `"root "` (trailing space) |
| **Reach path** | `POST identity/entity` or `identity/group` with hostile policy → next request merges identity policies via `SanitizePolicies` → ACL `a.root = true` |
| **Impact** | Full root privilege on the Vault cluster (root namespace) |
| **Primary location** | `vault/identity_store_entities.go` |
| **Fix in this tree** | **Absent** |

#### Evidence

Entity write: case-preserving dedupe + exact `"root"` reject only:

```355:363:vault/identity_store_entities.go
		entityPoliciesRaw, ok := d.GetOk("policies")
		if ok {
			entity.Policies = strutil.RemoveDuplicates(entityPoliciesRaw.([]string), false)
		}

		if strutil.StrListContains(entity.Policies, "root") {
			return logical.ErrorResponse("policies cannot contain root"), nil
		}
```

Group write: case-insensitive dedupe keeps original casing/whitespace; still exact `"root"` reject:

```249:257:vault/identity_store_groups.go
	policiesRaw, ok := d.GetOk("policies")
	if ok {
		group.Policies = strutil.RemoveDuplicatesStable(policiesRaw.([]string), true)
	}

	if strutil.StrListContains(group.Policies, "root") {
		return logical.ErrorResponse("policies cannot contain root"), nil
	}
```

Request path lowercases/trims and collapses to root:

```51:64:sdk/helper/policyutil/policyutil.go
func SanitizePolicies(policies []string, addDefault bool) []string {
	defaultFound := false
	for i, p := range policies {
		policies[i] = strings.ToLower(strings.TrimSpace(p))
		// ...
		if policies[i] == "root" {
			policies = []string{"root"}
```

```300:302:vault/request_handling.go
	for nsID, nsPolicies := range identityPolicies {
		policyNames[nsID] = policyutil.SanitizePolicies(append(policyNames[nsID], nsPolicies...), false)
	}
```

```104:114:vault/acl.go
		if policy.Name == "root" {
			// ...
			a.root = true
		}
```

Independent proof (this pass): `RemoveDuplicates`/`RemoveDuplicatesStable` + `StrListContains(..., "root")` + `SanitizePolicies` → `ROOT`/`Root`/`RoOt` escalate for both entity and group; group also escalates on `"root "`.

---

### 2. Login MFA TOTP reuse via whitespace — Medium (CVE-2025-6015)

| Field | Value |
| --- | --- |
| **Title** | Login MFA TOTP anti-reuse keys use raw passcodes while `ValidateCustom` trims whitespace |
| **Severity** | **Medium** |
| **Attacker** | Client mid login-MFA who already used a valid TOTP once |
| **Controlled input** | Whitespace-padded passcode (`"123456 "`, `"\t123456"`, …) on `sys/mfa/validate` / MFA header |
| **Reach path** | First-factor login → MFA validate with padded OTP |
| **Impact** | Replay MFA inside validity window; success also deletes the per-entity attempt counter |
| **Primary location** | `vault/login_mfa.go` |
| **Fix in this tree** | **Absent** |

#### Evidence

```2320:2398:vault/login_mfa.go
	passcode := mfaFactors.passcode
	usedName := fmt.Sprintf("%s_%s", configID, passcode)
	_, ok := usedCodes.Get(usedName)
	// ...
	valid, err := totplib.ValidateCustom(passcode, key, time.Now(), validateOpts)
	// ...
	err = usedCodes.Add(usedName, nil, validityPeriod)
	usedCodes.Delete(rateLimitID)
```

Pinned `github.com/pquerna/otp@v1.2.1-0.20191009055518-468c2dd2b58d` `hotp.ValidateCustom` does `passcode = strings.TrimSpace(passcode)`. Local check this pass: `"000463"`, `" 000463"`, `"000463 "`, `"\t000463"`, `"000463\n"` all validate `ok=true`.

Sibling (same mismatch): TOTP secrets engine `builtin/logical/totp/path_code.go` (~105–127) — CVE-2025-6014.

---

### 3. ACME HTTP-01 / TLS-ALPN validation SSRF — Medium (CVE-2026-5052)

| Field | Value |
| --- | --- |
| **Title** | ACME challenge validation dials attacker-chosen hosts with no private-IP block and follows cross-host redirects |
| **Severity** | **Medium** |
| **Attacker** | Anyone who can use ACME once enabled (paths are unauthenticated) |
| **Controlled input** | Order identifier / challenge domain (IP or DNS); redirect target on attacker HTTP server |
| **Reach path** | `new-account` → `new-order` → `challenge/.../http-01` → `ValidateHTTP01Challenge` `http.Get` |
| **Impact** | Blind SSRF from the Vault node (loopback / IMDS / RFC1918); dial errors can oracle reachability |
| **Primary location** | `builtin/logical/pki/acme_challenges.go` |
| **Fix in this tree** | **Absent** |

#### Evidence

```125:168:builtin/logical/pki/acme_challenges.go
func ValidateHTTP01Challenge(domain string, token string, thumbprint string, config *acmeConfigEntry) (bool, error) {
	path := "http://" + domain + "/.well-known/acme-challenge/" + token
	// ...
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DialContext:           dialer.DialContext,
		// ...
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// count/length only — no host allowlist
			return nil
		},
	}
	resp, err := client.Get(path)
```

Unauth ACME registration in `builtin/logical/pki/acme_wrappers.go` (`new-account`, `new-order`, `challenge/+/+`, …).

Independent test **PASS** this pass: `TestIndependent_ACME_HTTP01_SSRF` (loopback dial + cross-host redirect followed).

---

### 4. Cert auth renew SKID/AKID binding uses `&&` — Medium

| Field | Value |
| --- | --- |
| **Title** | Cert auth renewal rejects only when both SubjectKeyId and AuthorityKeyId differ |
| **Severity** | **Medium** |
| **Attacker** | Holder of a stolen renewable cert-auth token who can present any client cert that passes `verifyCredentials` and shares **either** SKID or AKID with the login cert |
| **Controlled input** | Alternate client certificate on renew (same-CA cert → shared AKID is typical) |
| **Reach path** | Token renew against cert auth with alternate client cert |
| **Impact** | Extend stolen session without the original client certificate (survives victim cert rotation/revocation) |
| **Primary location** | `builtin/credential/cert/path_login.go` |
| **Fix in this tree** | **Absent** |

#### Evidence

```210:217:builtin/credential/cert/path_login.go
		skid := base64.StdEncoding.EncodeToString(clientCerts[0].SubjectKeyId)
		akid := base64.StdEncoding.EncodeToString(clientCerts[0].AuthorityKeyId)

		if req.Auth.InternalData["subject_key_id"] != skid && req.Auth.InternalData["authority_key_id"] != akid {
			return nil, fmt.Errorf("client identity during renewal not matching client identity used during login")
		}
```

Independent test **PASS**: `TestIndependent_CertAuth_RenewUsesAndNotOr`.

---

### 5. Azure auth forged VM/RG fields bypass `bound_locations` — Medium/High (CVE-2025-3879)

| Field | Value |
| --- | --- |
| **Title** | Azure auth does not bind login `vm_name`/`vmss_name`/`resource_group_name` to Azure AD token claims |
| **Severity** | **Medium** (practical **High** when geo/resource binds are the only placement control) |
| **Attacker** | Holder of a valid Azure AD JWT for an otherwise-allowed identity (e.g. wrong-region VM) |
| **Controlled input** | Login fields `subscription_id`, `resource_group_name`, `vm_name` / `vmss_name` |
| **Reach path** | `POST …/auth/azure/login` with real JWT + forged placement fields pointing at an in-bound VM |
| **Impact** | Bypass `bound_locations` (and related API-derived resource binds) while authenticating as that identity |
| **Primary location** | External module `github.com/hashicorp/vault-plugin-auth-azure@v0.18.0` (`path_login.go`), pinned in `go.mod` |
| **Fix in this tree** | **Absent** (v0.18.0 lacks `verifyVM` / `verifyVMSS` / `verifyResourceGroup` / `xms_mirid` binds) |

#### Evidence

Login fields taken from request body and passed straight into `verifyResource` (no claim bind):

```133:171:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-auth-azure@v0.18.0/path_login.go
	subscriptionID := data.Get("subscription_id").(string)
	resourceGroupName := data.Get("resource_group_name").(string)
	vmssName := data.Get("vmss_name").(string)
	vmName := data.Get("vm_name").(string)
	// ...
	if err := b.verifyResource(ctx, subscriptionID, resourceGroupName, vmName, vmssName, resourceID, claims, role); err != nil {
```

`bound_locations` checked against Azure API metadata for the **attacker-supplied** VM name:

```466:474:/home/ubuntu/go/pkg/mod/github.com/hashicorp/vault-plugin-auth-azure@v0.18.0/path_login.go
	if len(role.BoundLocations) > 0 {
		if location == nil {
			return errors.New("location is empty")
		}
		if !strListContains(role.BoundLocations, convertPtrToString(location)) {
			return errors.New("location not authorized")
		}
	}
```

Independent test **PASS**: `TestIndependent_AzureAuth_v018_MissingClaimVMBind`.

---

### 6. Unauthenticated raft join `leader_api_addr` SSRF — Medium (CVE-2026-92735)

| Field | Value |
| --- | --- |
| **Title** | Raft join accepts unauthenticated attacker-controlled `leader_api_addr` as Vault HTTP client base URL |
| **Severity** | **Medium** |
| **Attacker** | Network client able to reach a raft node’s join endpoint (typically sealed/uninitialized joiners) |
| **Controlled input** | JSON `leader_api_addr` on `POST /v1/sys/storage/raft/join` |
| **Reach path** | Join handler (no token) → `JoinRaftCluster` → `getRaftChallenge` → `api.Client` Write to attacker URL |
| **Impact** | SSRF from the Vault node (and possible env/credential leakage via Vault client behavior toward the forged leader) |
| **Primary location** | `http/sys_raft.go` |
| **Fix in this tree** | **Absent** |

#### Evidence

```38:99:http/sys_raft.go
func handleSysRaftJoin(core *vault.Core) http.Handler {
	// POST/PUT → handleSysRaftJoinPost — no ACL / token gate
}
```

```200:201:http/handler.go
		mux.Handle("/v1/sys/storage/raft/bootstrap", handleSysRaftBootstrap(core))
		mux.Handle("/v1/sys/storage/raft/join", handleSysRaftJoin(core))
```

```932:946:vault/raft.go
	config.Address = leaderInfo.LeaderAPIAddr
	config.HttpClient = client
	// ...
	secret, err := apiClient.Logical().Write("sys/storage/raft/bootstrap/challenge", map[string]interface{}{
		"server_id": c.getRaftBackend().NodeID(),
	})
```

---

## NEW-hunt summary

Re-scanned for novel medium+ authz/SSRF in `http/`, `vault/request_handling.go`, identity ACL merges, AppRole/cert/AWS/JWT/OIDC, MFA queues, and outbound HTTP clients. Candidates examined (OCSP AIA, AWS STS `iam_request_url` host binding, DR `remove-peer` unauth listing, entity merge root check gap) either require admin/CA trust, are already documented under `security-findings/`, or lack a clean low-priv E2E above the medium bar. **No additional NEW validated finding in this pass.**
