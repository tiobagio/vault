# Focus-area AppSec review — SSRF / secrets / auth / plugin / HTTP

**Tree:** Vault `1.18.0-beta1` lineage (`main`)  
**Scope for this pass:**
1. SSRF / network fetches / webhooks / callbacks outside ACME & raft join
2. Secrets engines: PKI (non-ACME), AWS, Consul, database, rabbitmq, nomad, transit
3. Credential backends: github, aws, okta, ldap, cert, approle, userpass, radius
4. External URL/host config Vault dials on behalf of users
5. File access / symlink / plugin catalog jail escapes
6. CORS / CSRF / open redirects in `http/`

**Bar:** Validated medium+ with concrete E2E attacker path. Prefer false negatives over speculation.  
**Excluded (already documented):** ACME SSRF, raft join SSRF, KVv2 `../` ACL, Identity `ROOT`, TOTP whitespace (login MFA + secrets engine), SSH empty principals, raft bootstrap DoS, known auth CVEs listed in `VALIDATED-MEDIUM-PLUS` (cert renew AND, cert non-CA CN, LDAP `username_as_alias` MFA, lockout case).

---

## Validated findings (medium+)

### 1. AWS Auth IAM/EC2 client cache missing account ID → auth bypass (CVE-2025-11621) — High

| Field | Value |
| --- | --- |
| **Title** | AWS Auth caches IAM/EC2 clients by region+STS role only; cross-account / wildcard binds can authenticate wrong principals |
| **Severity** | **High** (HashiCorp CNA CVSS 8.1) |
| **Attacker** | IAM/EC2 principal in a different AWS account that shares a role/user name (or matches a wildcard bind) with a trusted account |
| **Controlled input** | Valid AWS SigV4 `sts:GetCallerIdentity` (or EC2 identity doc) for the attacker’s own principal; chooses Vault role with `bound_iam_principal_arn` wildcard / colliding name |
| **Path** | Prior successful login (or client use) caches default-account IAM/EC2 client → attacker `POST …/auth/aws/login` |
| **Impact** | Authentication bypass / cross-account privilege to Vault policies on that AWS auth role |
| **Location** | `builtin/credential/aws/client.go` (`clientIAM`, `clientEC2`, `stsRoleForAccount`); login uses cache via `fullArn` / `validateInstance` |
| **Upstream** | HCSEC-2025-30 / CVE-2025-11621; fixed by caching on `{AccountID,Region,STSRole}` and erroring when non-default account lacks STS config. **Absent in this tree.** |

#### Attack path

1. Operator configures AWS auth with a role whose `bound_iam_principal_arn` uses a wildcard (unique-ID resolution skipped for `*` binds) and/or trusts a role name that also exists in another AWS account.
2. A legitimate login (or other API path) for the **default** AWS account creates and caches an IAM client at `IAMClientsMap[region][stsRole]` where `stsRole` is often `""` for the master account — **account ID is not part of the key**.
3. Attacker in account B (no per-account STS stanza, or otherwise resolving to the same empty/`stsRole` cache slot) calls login. `stsRoleForAccount` returns `("", "")` with **no error** when no STS config exists for B.
4. `clientIAM` / `clientEC2` returns the **cached default-account client**.
5. For IAM wildcard binds, `fullArn` calls `GetRole`/`GetUser` on that wrong-account client using the attacker’s **friendly name**. If the name exists in the cached account, Vault receives that account’s ARN and the glob bind succeeds — despite `GetCallerIdentity` proving the caller is from B.
6. EC2 inferencing / instance validation similarly uses `clientEC2` keyed without account ID (`validateInstance`).

#### Evidence

Cache maps omit account ID:

```76:86:builtin/credential/aws/backend.go
	// Map to hold the EC2 client objects indexed by region and STS role.
	EC2ClientsMap map[string]map[string]*ec2.EC2
	// Map to hold the IAM client objects indexed by region and STS role.
	IAMClientsMap map[string]map[string]*iam.IAM
```

Empty STS role for unknown accounts (no account-ID guard — upstream fix adds error when `accountID != defaultAWSAccountID`):

```208:218:builtin/credential/aws/client.go
func (b *backend) stsRoleForAccount(ctx context.Context, s logical.Storage, accountID string) (string, string, error) {
	sts, err := b.lockedAwsStsEntry(ctx, s, accountID)
	// ...
	if sts != nil {
		return sts.StsRole, sts.ExternalID, nil
	}
	return "", "", nil
}
```

Cache lookup by region + stsRole only:

```284:289:builtin/credential/aws/client.go
	b.configMutex.RLock()
	if b.IAMClientsMap[region] != nil && b.IAMClientsMap[region][stsRole] != nil {
		defer b.configMutex.RUnlock()
		b.Logger().Debug(fmt.Sprintf("returning cached client for region %s and stsRole %s", region, stsRole))
		return b.IAMClientsMap[region][stsRole], nil
	}
```

Login wildcard path resolves full ARN via that client:

```1433:1447:builtin/credential/aws/path_login.go
			fullArn := b.getCachedUserId(callerUniqueId)
			if fullArn == "" {
				fullArn, err = b.fullArn(ctx, entity, req.Storage)
				// ...
			}
			for _, principalARN := range roleEntry.BoundIamPrincipalARNs {
				if strings.HasSuffix(principalARN, "*") && strutil.GlobbedStringsMatch(principalARN, fullArn) {
```

```1889:1915:builtin/credential/aws/path_login.go
	client, err := b.clientIAM(ctx, s, region.ID(), e.AccountNumber)
	// ...
		resp, err := client.GetRoleWithContext(ctx, &input)
		return *(resp.Role.Arn), nil
```

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| AWS auth mounted; role with wildcard `bound_iam_principal_arn` and/or colliding principal names across accounts | Yes |
| Cached IAM/EC2 client for default (or colliding STS role) account | Yes (prior traffic) |
| Attacker AWS principal that can sign GetCallerIdentity / present EC2 identity | Yes |
| Upstream `clientKey{AccountID,Region,STSRole}` fix | **No** — absent |

---

### 2. File audit device → plugin directory host RCE (CVE-2025-6000) — Critical

| Field | Value |
| --- | --- |
| **Title** | Root-namespace `sys/audit` writer can place a crafted file under `plugin_directory` and execute it as a Vault plugin |
| **Severity** | **Critical** (HashiCorp CNA CVSS 9.1) |
| **Attacker** | Privileged operator with write on root-namespace `sys/audit` (and ability to register/mount a plugin) when `plugin_directory` is configured |
| **Controlled input** | Audit `type=file` `file_path` pointing into the plugin directory; optional `prefix` to shape file bytes; `sys/audit-hash` to compute expected SHA256 of reproduced content |
| **Path** | Enable file audit into plugin dir → generate predictable audit lines (HMAC via `sys/audit-hash`) → `sys/plugins/catalog` register with matching SHA256 → mount/execute plugin |
| **Impact** | Arbitrary code execution on the Vault host (escape from Vault ACL trust domain to OS) |
| **Location** | `vault/logical_system.go` (`handleEnableAudit`); `audit/backend_file.go`; `vault/plugincatalog/plugin_catalog.go` |
| **Upstream** | HCSEC-2025-14 / CVE-2025-6000; fixed by disabling audit `prefix` unless `allow_audit_log_prefixing`, and blocking audit destinations under the plugin directory. **Both mitigations absent here.** |

#### Attack path

1. Vault started with `plugin_directory` set.
2. Attacker with `sys/audit` write enables a file audit device whose `options.file_path` is inside that directory (no path allow/deny vs plugin dir in this tree).
3. Optionally sets audit `prefix` (accepted unconditionally via `entry_formatter_config.go`) to control leading bytes of each line.
4. Uses `sys/audit-hash` (`handleAuditHash`) plus knowledge of audit encoding to reproduce exact file contents and SHA256.
5. Registers the written file as an external plugin (`PluginCatalog.Set` only blocks `..` in name/command and `EvalSymlinks` jail — a file **already inside** the plugin directory is allowed) and mounts it → Vault execs the binary.

#### Evidence

Audit enable passes attacker `options` through with no plugin-dir check:

```3898:3915:vault/logical_system.go
	options := data.Get("options").(map[string]string)
	me := &MountEntry{
		// ...
		Options:     options,
	}
	if err := b.Core.enableAudit(ctx, me, true); err != nil {
```

File backend takes `file_path` as-is:

```48:57:audit/backend_file.go
	if p, ok := conf.Config[optionFilePath]; ok {
		filePath = p
	} else if p, ok = conf.Config["path"]; ok {
		filePath = p
	} else {
		return nil, fmt.Errorf("%q is required: %w", optionFilePath, ErrExternalOptions)
	}
```

Prefix still freely configurable (no `AllowAuditLogPrefixing` symbol anywhere in tree):

```95:96:audit/entry_formatter_config.go
	if prefix, ok := config[optionPrefix]; ok {
		opt = append(opt, WithPrefix(prefix))
```

Plugin catalog allows any file inside the configured directory once SHA256 matches:

```948:978:vault/plugincatalog/plugin_catalog.go
	case strings.Contains(plugin.Command, ".."):
		return consts.ErrPathContainsParentReferences
	// ...
		command = filepath.Join(c.directory, plugin.Command)
		sym, err := filepath.EvalSymlinks(command)
		// ...
		if symAbs != c.directory {
			return nil, errors.New("cannot execute files outside of configured plugin directory")
		}
```

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| `plugin_directory` configured on server | Yes |
| Write to root-namespace `sys/audit` | Yes |
| Ability to register/mount plugin (catalog + mount) | Yes for RCE completion |
| HCP administrative-namespace-only deployments | Out of scope per advisory |

---

## Focus areas — no additional new medium+ E2E

| Area | Outcome |
| --- | --- |
| SSRF outside ACME / raft join | Cert CRL URL, Okta/GitHub/LDAP/RADIUS hosts, DB/Consul/RabbitMQ/Nomad connection URLs, AWS IAM `iam_request_url` (admin STS endpoint only), OCSP AIA from CA-signed certs, Keybase PGP — admin- or CA-bound; no new attacker-controlled dial. |
| PKI non-ACME | Issuance/CRL/AIA are mount-admin configuration; no new unauth fetch path beyond excluded ACME. |
| AWS / Consul / DB / RabbitMQ / Nomad / Transit secrets | Connection endpoints and SQL/statements are privileged config. Transit nonce handling has convergent gates (`nonceAllowed`); no new medium+ beyond known CVEs. |
| GitHub / Okta / LDAP / cert / approle / userpass / radius | LDAP filter escaping present (`ldap.EscapeFilter`). Known auth CVEs (cert non-CA, LDAP MFA alias, lockout) not re-reported. **New:** Finding 1 (AWS auth cache). |
| External URL dial-on-behalf-of-user | No generic webhook/callback delivery with user-controlled host found. |
| Plugin catalog jail / symlinks | `..` blocked + `EvalSymlinks` directory equality — blocks escape *out* of plugin dir; **Finding 2** is write-*into* plugin dir via audit. |
| CORS / CSRF / redirects | CORS reflects Origin when allow-listed/`*` but **no** `Access-Control-Allow-Credentials`; Vault uses header tokens. `resp.Redirect` only from trusted backends. Standby `Location` from configured leader. `.well-known` is **internal path rewrite** to `/v1/...`, not an external open redirect. |

---

## Summary

| ID | Finding | Severity | Focus |
| --- | --- | --- |
| 1 | AWS Auth client cache missing account ID (CVE-2025-11621) | High | Credential backends / AWS |
| 2 | File audit → plugin directory RCE (CVE-2025-6000) | Critical | Plugin / file access |

No other new validated medium+ E2E paths were established in SSRF (non-ACME/raft), remaining secrets engines, other listed auth methods, CORS/CSRF, or open redirects under this pass’s bar.
