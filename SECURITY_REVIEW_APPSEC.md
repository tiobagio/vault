# Application Security Review — HashiCorp Vault

Scope: command/shell execution, SQL injection, path traversal, template injection, SSRF, unsafe deserialization, secrets in logs.  
Codebase: `/agent/repos/vault` (Go). Excluded: `website/`, `ui/node_modules`, `changelog`.  
Method: broad ripgrep sweeps + concrete reachability tracing from attacker-controlled input to impact.  
Date: 2026-11-30

---

## Finding 1: ACME HTTP-01 challenge SSRF (private/link-local/loopback)

### Severity
**High**

### Attacker
Unauthenticated ACME client (when ACME is enabled and EAB is not required — the default EAB policy).

### Controlled input
ACME order identifiers: IP addresses (e.g. `127.0.0.1`, `169.254.169.254`, `192.168.0.1`) and DNS names that resolve to internal addresses.

### Reachability
1. Operator enables ACME (`config/acme` `enabled=true`). Defaults include `eab_policy` not required and `default_directory_policy=sign-verbatim`.
2. Attacker creates an ACME account (no Vault token needed when EAB is not required).
3. Attacker creates an order for a private/loopback IP or an internal hostname.
4. Role checks allow this: default roles allow IP SANs; `sign-verbatim` allows arbitrary identifiers including `127.0.0.1` (covered by unit tests).
5. For IP identifiers, only HTTP-01 is offered. Vault fetches `http://<identifier>/.well-known/acme-challenge/<token>`.
6. `http.Client` uses a dialer with **no private/link-local/loopback blocking**, and `CheckRedirect` only limits redirect count/URL length (not destination host/IP).

### Impact
Server-side request forgery from the Vault process: probe internal HTTP services, hit cloud metadata endpoints (`169.254.169.254`), access loopback admin interfaces, and follow redirects to additional internal targets. Blind/semi-blind SSRF with response-size limits, but connection success/timing and challenge validation errors still leak reachability.

### Primary location
`builtin/logical/pki/acme_challenges.go`

### Evidence

HTTP-01 fetch of attacker-chosen host, no IP allow/deny list:

```125:168:builtin/logical/pki/acme_challenges.go
func ValidateHTTP01Challenge(domain string, token string, thumbprint string, config *acmeConfigEntry) (bool, error) {
	path := "http://" + domain + "/.well-known/acme-challenge/" + token
	// ...
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via)+1 >= maxRedirects {
				return fmt.Errorf("http-01: too many redirects: %v", len(via)+1)
			}
			reqUrlLen := len(req.URL.String())
			if reqUrlLen > urlLength {
				return fmt.Errorf("http-01: redirect url length too long: %v", reqUrlLen)
			}
			return nil
		},
	}

	resp, err := client.Get(path)
```

IP identifiers only get HTTP-01:

```857:859:builtin/logical/pki/path_acme_order.go
	if identifier.Type == ACMEIPIdentifier {
		allowedChallenges = []ACMEChallengeType{ACMEHTTPChallenge}
```

Defaults when ACME is turned on:

```41:50:builtin/logical/pki/path_config_acme.go
var defaultAcmeConfig = acmeConfigEntry{
	Enabled:                false,
	AllowedIssuers:         []string{"*"},
	AllowedRoles:           []string{"*"},
	AllowRoleExtKeyUsage:   false,
	DefaultDirectoryPolicy: "sign-verbatim",
	DNSResolver:            "",
	EabPolicyName:          eabPolicyNotRequired,
	MaxTTL:                 defaultAcmeMaxTTL,
}
```

Tests explicitly allow loopback/private IPs:

```28:45:builtin/logical/pki/path_acme_order_test.go
		{
			name:        "verbatim-role-allows-dns-ip",
			role:        issuing.SignVerbatimRole(),
			identifiers: _buildACMEIdentifiers("test.com", "127.0.0.1"),
			expectErr:   false,
		},
		// ...
		{
			name:        "default-role-allows-ip",
			role:        buildTestRole(t, nil),
			identifiers: _buildACMEIdentifiers("192.168.0.1"),
			expectErr:   false,
		},
```

### Remediation hint
- Block link-local, loopback, and private (RFC1918/ULA) destinations after DNS resolution (and again on redirects).
- Restrict redirect targets the same way; consider disabling redirects for HTTP-01.
- Prefer requiring EAB on any internet-exposed ACME directory; tighten `default_directory_policy` / allowed roles so IP identifiers are not broadly permitted.

---

## Finding 2: Database secrets SQL injection via unescaped `{{name}}` / DisplayName

### Severity
**High**

### Attacker
Authenticated Vault client who can (a) log in via LDAP or Okta with a username containing SQL metacharacters, and (b) generate dynamic DB credentials on a role whose creation/revocation statements interpolate `{{name}}`/`{{username}}` (including common defaults).

### Controlled input
Login username on LDAP (`login/(?P<username>.+)`) or Okta (`login/(?P<username>.+)`), which becomes `Auth.DisplayName` without the sanitization applied to `auth/token/create` display names.

### Reachability
1. LDAP/Okta accept arbitrary username path segments (`.+`), unlike userpass (`GenericNameRegex`).
2. On login, `DisplayName: username` is set and used for subsequent requests (`req.DisplayName`).
3. `database/creds/:name` passes `req.DisplayName` into the plugin as `UsernameMetadata.DisplayName`.
4. Default username templates embed truncated DisplayName (e.g. Postgres: first 8 chars).
5. Plugin executes role SQL via `dbtxn.parseQuery` / `dbutil.QueryHelper`, which do **raw string replacement** with **no SQL escaping**.
6. Typical statements quote identifiers as `"{{name}}"` / `'{{password}}'`. A DisplayName containing `"` breaks out of the quoted identifier (8 characters is enough with the default Postgres template).

### Impact
SQL injection against the configured database using the database plugin’s privileged connection: create/alter/drop objects, escalate DB privileges, or otherwise manipulate the target DB as the Vault DB user.

### Primary location
`sdk/helper/dbtxn/dbtxn.go`

### Evidence

Unescaped substitution:

```77:85:sdk/helper/dbtxn/dbtxn.go
func parseQuery(m map[string]string, tpl string) string {
	if m == nil || len(m) <= 0 {
		return tpl
	}

	for k, v := range m {
		tpl = strings.ReplaceAll(tpl, fmt.Sprintf("{{%s}}", k), v)
	}
	return tpl
}
```

DisplayName flows into credential creation:

```125:128:builtin/logical/database/path_creds_create.go
		newUserReq := v5.NewUserRequest{
			UsernameConfig: v5.UsernameMetadata{
				DisplayName: req.DisplayName,
				RoleName:    name,
```

LDAP username is unconstrained and becomes DisplayName:

```16:18:builtin/credential/ldap/path_login.go
func pathLogin(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: `login/(?P<username>.+)`,
```

```90:98:builtin/credential/ldap/path_login.go
	auth := &logical.Auth{
		Metadata: map[string]string{
			"username": username,
		},
		InternalData: map[string]interface{}{
			"password": password,
		},
		DisplayName: username,
```

Default Postgres username template includes DisplayName:

```36:36:plugins/database/postgresql/postgresql.go
	defaultUserNameTemplate = `{{ printf "v-%s-%s-%s-%s" (.DisplayName | truncate 8) (.RoleName | truncate 8) (random 20) (unix_time) | truncate 63 }}`
```

Token-create display names are sanitized to `[a-zA-Z0-9-]`, but login DisplayNames are not:

```100:101:vault/token_store.go
	// displayNameSanitize is used to sanitize a display name given to a token.
	displayNameSanitize = regexp.MustCompile("[^a-zA-Z0-9-]")
```

### Remediation hint
- Sanitize/restrict characters allowed in auth `DisplayName` (align with `displayNameSanitize`) before using it in username templates.
- Escape SQL identifiers/literals when substituting into statements (e.g. `QuoteIdentifier` / proper string literal escaping per engine), or bind parameters where the DB driver allows.
- Document that custom `username_template` values must not pass raw DisplayName into SQL without encoding; prefer `sha256` / restrictive charset filters by default.

---

## Finding 3: HANA plugin default revoke builds SQL with unquoted username

### Severity
**Medium** (High if HANA dynamic creds + LDAP/Okta are in use)

### Attacker
Same as Finding 2, against a HANA database connection using default revoke behavior (empty revocation statements).

### Controlled input
Generated username derived from DisplayName (up to 32 characters of attacker-influenced content; only `-` is normalized to `_`).

### Reachability
1. Same DisplayName → username template path as Finding 2.
2. HANA default username template: `truncate 32` on DisplayName, `replace "-" "_"`, uppercase — **does not strip `;`, spaces, or quotes**.
3. On lease revoke with no custom revocation statements, `revokeUserDefault` interpolates `req.Username` via `fmt.Sprintf` into `ALTER USER %s` / `DROP USER %s` with **no quoting**.

### Impact
SQL injection on revoke (and similar risk on default update statements that use `{{username}}` unquoted), enabling destructive or privileged SQL on the HANA instance.

### Primary location
`plugins/database/hana/hana.go`

### Evidence

```333:360:plugins/database/hana/hana.go
func (h *HANA) revokeUserDefault(ctx context.Context, req dbplugin.DeleteUserRequest) (dbplugin.DeleteUserResponse, error) {
	// ...
	disableStmt, err := tx.PrepareContext(ctx, fmt.Sprintf("ALTER USER %s DEACTIVATE USER NOW", req.Username))
	// ...
	dropStmt, err := tx.PrepareContext(ctx, fmt.Sprintf("DROP USER %s RESTRICT", req.Username))
```

Default username template preserves most special characters from DisplayName:

```24:24:plugins/database/hana/hana.go
	defaultUserNameTemplate = `{{ printf "v_%s_%s_%s_%s" (.DisplayName | truncate 32) (.RoleName | truncate 20) (random 20) (unix_time) | truncate 127 | replace "-" "_" | uppercase }}`
```

### Remediation hint
- Validate usernames against a strict HANA identifier grammar before use.
- Always quote/escape identifiers (or use parameterized APIs if available).
- Apply the same escaping to `ALTER USER {{username}}` default update paths.

---

## Out of scope / not reported (examples)

- `os/exec` in Vault Agent exec, CLI `vault ssh`, external token helper, and plugin runner: operator/local config or already-trusted plugin catalog paths; no remote unauthenticated RCE path found.
- Physical storage SQL (`cassandra`/`mysql` table name from server config): requires host/config compromise (similar class to historical HCSEC-2023-12); no further escalation beyond existing root-on-host.
- File physical backend `..` checks present in `validatePath` / `StorageView.SanityCheck`.
- LDAP `text/template` filters: username values are LDAP-escaped; template body is admin-controlled.
- Audit pipeline strips/selectively copies auth fields; `InternalData` (e.g. LDAP password for renew) is not emitted in audit entries reviewed.
- Deserialization: predominant use is `json.Unmarshal` / `mapstructure` into expected structs; no `yaml.Unmarshal` gadget chain with attacker-controlled privileged types identified in production paths.

---

## Summary

| # | Title | Severity | Primary location |
|---|--------|----------|------------------|
| 1 | ACME HTTP-01 SSRF to private/loopback/link-local | High | `builtin/logical/pki/acme_challenges.go` |
| 2 | DB secrets SQLi via DisplayName → unescaped `{{name}}` | High | `sdk/helper/dbtxn/dbtxn.go` |
| 3 | HANA default revoke unquoted username SQLi | Medium | `plugins/database/hana/hana.go` |
