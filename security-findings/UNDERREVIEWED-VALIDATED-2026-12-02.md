# AppSec review — under-reviewed areas (novel medium+)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage  
**Bar:** NEW medium/high/critical with concrete E2E path, **not** already documented under `security-findings/*.md`, and **not** on the skip list (ACME SSRF, raft join SSRF, raft bootstrap DoS, Postgres schema SQLi, Identity ROOT, MFA/TOTP whitespace, SSH empty principals + comma injection, KVv2 `../`, form-urlencoded RLQ, LIST/mount slash ACL, LDAP case ACL, Azure bound_locations, ACME sign-verbatim SAN, cert renew SKID/AKID, AWS auth cache, audit→plugin RCE, templated ACL slash, cert CN non-CA, userpass/LDAP lockout AliasLookahead, username_as_alias MFA, userpass bcrypt timing, cert CRL SSRF, generate-root/rekey DoS, MFA pending TTL).

**Method:** Grep/Glob/Read tracing of JWT/OIDC (Identity provider only — JWT auth plugin not in this OSS tree), GitHub/Okta/Radius/AppRole/token, DB plugins (MySQL/MSSQL/HANA/Mongo/Cassandra/Redshift/Influx), secrets engines in-tree, wrapping/leases, plugin catalog/RPC, physical backends, UI static serving, Identity OIDC, exec/template, novel SSRF sinks.

---

## Validated findings (medium+)

### 1. Plugin catalog `Get` skips directory jail → host RCE via snapshot / `sys/raw` — High (CVE-2026-105816 / HCSEC-2026-41)

| Field | Value |
| --- | --- |
| **Title** | Stored plugin catalog entries are not re-validated against `plugin_directory` on load/run |
| **Severity** | **High** (upstream CVSS 8.0: `AV:N/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:H`) |
| **Attacker** | Privileged operator who can restore an Integrated Storage (Raft) snapshot **or** write `sys/raw` (root) on a Shamir-sealed cluster with `plugin_directory` configured |
| **Controlled input** | Plugin catalog JSON `command` field (e.g. `../../../tmp/evil-plugin`) + matching `sha256` |
| **Reach** | Malicious catalog entry written without `PluginCatalog.Set` → mount/unseal calls `Get` → `filepath.Join` → `exec.Command` as Vault user |
| **Impact** | Arbitrary code execution as the Vault process user (host compromise / secret exfiltration) |
| **Primary location** | `vault/plugincatalog/plugin_catalog.go` (`Set` vs `get`) |
| **Upstream** | Fixed CE **2.1.2** / Ent **2.1.2, 1.21.12, 1.20.17, 1.19.23**. **Absent in this tree.** |

#### Attack path

1. Operator configures Vault with Shamir seal + `plugin_directory` (e.g. `/opt/vault/plugins`).
2. Attacker with snapshot-restore (or `sys/raw`) privilege introduces a catalog entry under barrier key `core/plugin-catalog/secret/<name>` whose `command` escapes the directory (`../…` relative path, or a name that is a symlink to an outside binary). `sys/raw` does **not** protect `core/plugin-catalog/` (`protectedPaths` only covers keyring + cluster info).
3. `PluginCatalog.Set` would have refused this (`..` reject + `EvalSymlinks` jail). `get()`/`Get()` only does `filepath.Join(c.directory, entry.Command)` and returns — **no jail re-check**.
4. On unseal / mount using that plugin, `PluginRunner.Run` → `exec.Command` with SecureConfig SHA-256 of the attacker-chosen binary → code runs as Vault.

#### Evidence

Registration jail (Set only):

```943:979:vault/plugincatalog/plugin_catalog.go
func (c *PluginCatalog) Set(ctx context.Context, plugin pluginutil.SetPluginInput) error {
	// ...
	case strings.Contains(plugin.Command, ".."):
		return consts.ErrPathContainsParentReferences
	// ...
	command = filepath.Join(c.directory, plugin.Command)
	sym, err := filepath.EvalSymlinks(command)
	// ...
	if symAbs != c.directory {
		return errors.New("cannot execute files outside of configured plugin directory")
	}
}
```

Load path skips jail:

```908:912:vault/plugincatalog/plugin_catalog.go
		case c.directory != "":
			// Only allow returning non-container external plugins if we have a plugin directory.
			// Make the command path fully rooted.
			entry.Command = filepath.Join(c.directory, entry.Command)
			return entry, nil
```

Barrier prefix + raw API does not block plugin catalog:

```97:97:vault/core.go
	pluginCatalogPath = "core/plugin-catalog/"
```

```20:26:vault/logical_raw.go
var protectedPaths = []string{
	keyringPath,
	coreLocalClusterInfoPath,
}
```

Execution sink:

```67:67:sdk/helper/pluginutil/run_config.go
	cmd = exec.Command(rc.command, rc.args...)
```

#### Independent test (PASS)

```
go test ./vault/plugincatalog/ -run TestIndependent_PluginCatalog_GetSkipsDirectoryJail -count=1
```

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Shamir seal (per upstream advisory) | Yes (advisory scope) |
| `plugin_directory` configured | Yes |
| Privilege to restore raft snapshot and/or `sys/raw` write | Yes |
| Ability to place/choose a binary Vault can execute + correct sha256 in catalog entry | Yes |

---

### 2. Audit device `prefix` accepts control characters → audit log injection — Medium (CVE-2026-93333 / HCSEC-2026-57)

| Field | Value |
| --- | --- |
| **Title** | Audit `prefix` is accepted without rejecting newlines/control characters (and this tree has no `allow_audit_log_prefixing` gate) |
| **Severity** | **Medium** |
| **Attacker** | Authenticated operator with privilege to enable/configure audit devices (`sys/audit`) |
| **Controlled input** | Audit device option `prefix` containing `\n` / forged JSON lines |
| **Reach** | `sys/audit/<path>` enable → `newFormatterConfig` stores prefix → each audit event prepends raw prefix bytes |
| **Impact** | Forge/split audit records for log consumers (misleading forensics / SIEM evasion) |
| **Primary location** | `audit/entry_formatter_config.go`, `audit/entry_formatter.go` |
| **Upstream** | Fixed CE **2.2.2** / Ent **2.2.2, 1.21.14, 1.19.25**. **Absent in this tree.** Distinct from skipped audit→plugin RCE (CVE-2025-6000), which abuses `file_path` under the plugin dir. |

#### Attack path

1. Attacker with audit-enable ACL configures e.g. a file/socket/syslog audit device with  
   `prefix = "x\n{\"type\":\"request\",\"path\":\"sys/audit\",\"fake\":true}\n"`.
2. `newFormatterConfig` accepts the value with **no** control-character validation; this tree has **no** `allow_audit_log_prefixing` symbol at all.
3. Every subsequent audit line is emitted as `prefix || json`, so newline-oriented consumers see fabricated records interleaved with real ones.

#### Evidence

```95:97:audit/entry_formatter_config.go
	if prefix, ok := config[optionPrefix]; ok {
		opt = append(opt, WithPrefix(prefix))
	}
```

```185:187:audit/entry_formatter.go
	if f.config.prefix != "" {
		result = append([]byte(f.config.prefix), result...)
	}
```

#### Independent test (PASS)

```
go test ./audit/ -run TestIndependent_AuditPrefix_AcceptsControlCharacters -count=1
```

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| ACL to enable/update audit devices | Yes |
| Log consumer that splits on newlines / trusts prefix-adjacent JSON | Yes (for practical impact) |

---

## Near-misses (failed medium+ E2E bar)

| # | Candidate | Why it failed the bar |
| --- | --- | --- |
| 1 | **MSSQL `dropUserSQL` `N'%s'` / HANA unquoted `ALTER\|DROP USER` / Redshift `terminateloop('%s')`** | Real string-built SQL sinks; default username templates embed truncated **DisplayName**. Apostrophe-bearing LDAP/Okta usernames can break statements; reliable multi-statement weaponization still needs IdP username control + driver behavior. Same near-miss class already recorded in prior DB reviews. |
| 2 | **LDAP `GetUserDN` uses `EscapeLDAPValue` inside a filter** (`sdk/helper/ldaputil/client.go` ~303) | Filter metacharacters (`*`, `(`, `)`) are not escaped. Needs a directory account whose UPN local-part contains those chars **and** a successful bind — not a clean default AD E2E. |
| 3 | **JWT/OIDC auth (bound claims / JWKS / role selection)** | External `vault-plugin-auth-jwt` **not present** in this OSS tree; only Identity OIDC *provider* is in-tree (already covered: JSON group claim injection). |
| 4 | **Redis / Snowflake / KMIP / Azure+GCP secrets / Cubes** | Not shipped as in-tree builtins here (external/Ent plugins). |
| 5 | **`X-Vault-Wrap-Format: jwt` on arbitrary wrap** | Any client can request JWT wrap format on non-`sys/wrapping/wrap` responses; JWT wraps land in root NS. `sys/wrapping/wrap` already forces `uuid`. No privilege escalation beyond wrapping one’s own readable response; intended plugin/replication use. |

Additional areas reviewed without a new medium+ E2E beyond the two findings: GitHub org-ID TOFU + team name/slug maps; Okta `verify/:nonce` (nonce entropy / still needs Okta factor); Radius; AppRole (beyond skipped CIDR use-burn / case ACL); token store; Transit batch (single key from path); RabbitMQ/Consul/Nomad (admin connection/role ACL); wrapping unwrap JWT signature path; CE namespaces (stub); physical S3/GCS/etc. (config-time only); UI `FileServer`/`index.html` fallback; plugin gRPC `SystemView` denials for `LookupPlugin`/`NewPluginClient`; Identity OIDC authorize/token/PKCE/redirect allow-list; agent/exec (local config trust).

---

## Summary

| ID | Finding | Severity |
| --- | --- | --- |
| 1 | Plugin catalog `Get` skips `plugin_directory` jail (CVE-2026-105816) | **High** |
| 2 | Audit `prefix` control-character log injection (CVE-2026-93333) | **Medium** |
