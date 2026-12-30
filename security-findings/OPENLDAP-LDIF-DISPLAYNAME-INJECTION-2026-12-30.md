# AppSec review — OpenLDAP dynamic creds LDIF injection via DisplayName (2026-12-30)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage  
**Thoroughness:** very thorough  
**Bar:** NEW medium+ with concrete E2E path **not** already under `security-findings/*.md`.

**Skip list honored:** ACME SSRF, raft join SSRF, generate-root DoS, plugin catalog jail, audit→plugin RCE, ES `path.Join`, cert CRL SSRF, known DB SQLi, Identity ROOT, MFA TOTP whitespace / pending TTL, SSH empty principals / allowed_users comma, JWT Azure `_claim_sources`, form RLQ, KVv2 `../`, etc.

---

## Validated finding

### OpenLDAP dynamic credentials: unsanitized `DisplayName` → LDIF injection — Medium/High

| Field | Value |
| --- | --- |
| **Title** | Default OpenLDAP username template embeds token `DisplayName` into `creation_ldif` without escaping; newlines/commas break out of `cn={{.Username}}` and make Vault’s LDAP bind execute attacker-chosen ADD operations |
| **Severity** | **Medium** with typical OU-scoped bind ACLs (create users outside intended OU / attacker-controlled attributes); **High** when the Vault bind DN can write privileged DNs or group memberships |
| **Attacker** | Principal who can read `openldap/creds/<dynamic-role>` **and** influence token `DisplayName` (JWT/OIDC `user_claim`, or other auth that copies unsanitized identity into `Auth.DisplayName`). Token-create `display_name` is sanitized (`[^a-zA-Z0-9-]`) and is **not** a vector. |
| **Controlled input** | Auth-derived `req.DisplayName` → default username template → `{{.Username}}` (and optionally `{{.DisplayName}}`) inside admin `creation_ldif` |
| **Path** | Auth login (DisplayName contains `\n` + forged LDIF) → `openldap/creds/<role>` → `generateUsername` → `applyTemplate` → `ldif.Parse` → `client.Execute` (`conn.Add` / `Modify` / `Del`) |
| **Impact** | Vault’s privileged LDAP bind creates (and may modify/delete, when parseable) directory objects at attacker-chosen DNs: users outside the intended OU, attacker-chosen passwords/attributes, and any writable group/membership updates the bind DN is allowed to perform |
| **Location** | `github.com/hashicorp/vault-plugin-secrets-openldap@v0.13.0` `path_dynamic_creds.go` (`defaultUsernameTemplate`, `generateUsername`, `executeLDIF`); docs example LDIF uses `CN={{.Username}}` |
| **Novelty** | OpenLDAP / LDIF never mentioned in `security-findings/*.md`. Distinct from ES `path.Join` and SQL username sinks. |
| **Confidence** | **High** on sink + parse→Execute chain (PoC `ldif.Parse` yields multiple ADD entries). **Medium–High** on E2E when JWT/OIDC (or similar) can place `\n` in the claim used as DisplayName. |

#### Attack path

1. Operator mounts the LDAP secrets engine and configures a dynamic role. Documented / test `creation_ldif` looks like:

```text
dn: CN={{.Username}},OU=HashiVault,DC=adtesting,DC=lab
objectClass: ...
sAMAccountName: {{.Username}}
userPassword: {{.Password}}
```

2. Role uses the **default** username template (no custom `username_template`):

```text
v_{{.DisplayName}}_{{.RoleName}}_{{random 10}}_{{unix_time}}
```

   Unlike DB plugins (truncate / replace / lowercase), this template does **not** strip newlines, commas, or other LDIF metacharacters.

3. Attacker authenticates so Vault token `DisplayName` is attacker-controlled and may contain `\n` (e.g. JWT/OIDC `user_claim` / alias name). Login path only prefixes the mount (`jwt-` + claim); it does **not** run `displayNameSanitize`.

4. Attacker calls `openldap/creds/<role>` (capability: read on that path).

5. Plugin builds `username` from DisplayName, substitutes into `creation_ldif`, parses with `ldif.Parse`, and executes **every** resulting entry via the configured bind DN.

Example DisplayName payload (newline = `\n`):

```text
x,dc=attacker,dc=com
objectClass: person
cn: x
sn: x
userPassword: attackerpass

dn: cn=pad
```

With the default template and documented LDIF shape, `ldif.Parse` yields (verified):

| # | Operation | DN |
| --- | --- | --- |
| 0 | ADD | `cn=v_x,dc=attacker,dc=com` |
| 1 | ADD | `cn=pad_<role>_<rand>_<ts>,ou=users,...` (leftover intended entry) |

So Vault creates an entry at an **attacker-chosen DN** under the service account’s LDAP ACLs, with attacker-chosen attributes/password on that object, plus a collateral entry under the intended OU.

#### Evidence

Default username template — DisplayName passthrough, no sanitizers:

```247:264: (module) vault-plugin-secrets-openldap@v0.13.0/path_dynamic_creds.go
const defaultUsernameTemplate = "v_{{.DisplayName}}_{{.RoleName}}_{{random 10}}_{{unix_time}}"

func generateUsername(req *logical.Request, role *dynamicRole) (string, error) {
	usernameTemplate := role.UsernameTemplate
	if role.UsernameTemplate == "" {
		usernameTemplate = defaultUsernameTemplate
	}
	// ...
	usernameData := usernameTemplateData{
		DisplayName: req.DisplayName,
		RoleName:    role.Name,
	}
	return tmpl.Generate(usernameData)
}
```

LDIF render → parse → execute (no escaping of substituted values):

```134:151: (module) vault-plugin-secrets-openldap@v0.13.0/path_dynamic_creds.go
func (b *backend) executeLDIF(...) (dns []string, err error) {
	rawLDIF, err := applyTemplate(ldifTemplate, templateData)
	// ...
	entries, err := ldif.Parse(rawLDIF)
	// ...
	err = b.client.Execute(config, entries.Entries, continueOnError)
```

```231:239: (module) vault-plugin-secrets-openldap@v0.13.0/client/client.go
		case entry.Entry != nil:
			addReq := coerceToAddRequest(entry.Entry)
			err = errorf("failed to run AddRequest: %w", conn.Add(addReq))
		case entry.Add != nil:
			err = errorf("failed to run AddRequest: %w", conn.Add(entry.Add))
		case entry.Modify != nil:
			err = errorf("failed to run ModifyRequest: %w", conn.Modify(entry.Modify))
		case entry.Del != nil:
			err = errorf("failed to run DelRequest: %w", conn.Del(entry.Del))
```

Role-write validation only templates with safe literals (`testuser` / `testdisplayname`) — it does **not** constrain runtime DisplayName:

```237:252: (module) vault-plugin-secrets-openldap@v0.13.0/path_dynamic_roles.go
func assertValidLDIFTemplate(rawTemplate string) error {
	testTemplateData := dynamicTemplateData{
		Username:    "testuser",
		Password:    "testpass",
		DisplayName: "testdisplayname",
		// ...
	}
	testLDIF, err := applyTemplate(rawTemplate, testTemplateData)
```

JWT sets DisplayName from alias/claim with no character filter:

```191:191: (module) vault-plugin-auth-jwt@v0.20.3/path_login.go
		DisplayName:  alias.Name,
```

Documented creation LDIF (in-tree docs) interpolates Username into the DN:

```243:250:website/content/docs/secrets/ldap.mdx
dn: CN={{.Username}},OU=HashiVault,DC=adtesting,DC=lab
...
sAMAccountName: {{.Username}}
```

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| LDAP secrets engine + dynamic role with `{{.Username}}` (or `{{.DisplayName}}`) in LDIF | Yes (documented pattern) |
| Default username template, or any template that preserves `\n` / `,` from DisplayName | Yes |
| Attacker can set DisplayName special chars via auth (JWT claim, etc.) | Yes |
| Vault LDAP bind DN permitted to create/modify the forged DN | Yes for impact |
| Token-create `display_name` API | **No** — sanitized |

#### Fix direction

- Reject or strip LDIF-significant characters (`\n`, `\r`, `,`, `+`, `"`, `\`, `#`, leading/trailing spaces) from generated usernames / template values before LDIF substitution; or LDIF-escape all interpolated fields.
- Harden `defaultUsernameTemplate` like other DB plugins (`truncate` / `replace` / charset allow-list).
- Prefer structured LDAP Add APIs over string LDIF for username/DN construction.

---

## Near-misses (failed medium+ E2E bar this pass)

| Candidate | Why not medium+ here |
| --- | --- |
| Cassandra / Influx `QueryHelper` quote breakout via DisplayName | Default templates truncate; clean SUPERUSER/batch inject needs custom `username_template` (admin trust) — same class as prior HANA/MSSQL bar fail |
| K8s auth SA annotations URL `fmt.Sprintf` with ns/name | Host is admin `kubernetes_host`; names come from TokenReview-validated SA (DNS labels); relative path inject only against that API |
| CouchDB physical `rev`/`PUT` without PathEscape on some paths | Keys PathEscaped at `PutInternal`; endpoint is process config |
| JWT JWKS / OIDC discovery / Terraform Cloud `address` / Consul SR | Admin / host-config SSRF only |
| CORS `*` / reflected Origin | Still no `Access-Control-Allow-Credentials`; header tokens → no concrete browser secret-theft without prior XSS/token leak |
| Identity `entity-alias` upsert | Requires identity write ACL; no new low-priv escalate beyond known ROOT |
| MFA validate factor binding | Creds checked against cached request’s entity; pending TTL already documented |
| Well-known `Destination` + `../` | Still no in-tree registrant |
| RabbitMQ / Consul / Nomad / Redis ACL / Mongo structured cmds | Reconfirmed admin role/config or RESP-safe |
| Seal / auto-unseal / agent proxy upstream | Config-time dial targets |

---

## Hunt coverage summary

| Focus | Outcome |
| --- | --- |
| Other SSRF (JWKS, OIDC discovery, webhooks, seal, OCSP, consul SR, agent) | No new attacker-controlled host beyond skip list / admin config |
| Cmd injection via low-priv API → `os/exec` | No new sink (agent templates remain host-config trust) |
| Deser / unsafe yaml→privileged objects | No untrusted gob/yaml RCE path |
| Path traversal beyond KVv2 | sys/raw / audit / snapshot / plugin — no new low-priv E2E |
| CORS/CSRF secret theft | No concrete browser path |
| Secrets engines (rabbitmq/consul/nomad/ssh/mongo/cassandra/redis/influx) | **New:** OpenLDAP LDIF; others near-miss / already covered |
| Identity beyond ROOT | No new medium+ |
| MFA beyond TOTP whitespace / pending TTL | No new factor-binding hole |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **OpenLDAP dynamic creds LDIF injection via unsanitized DisplayName** |
| Skip / already-documented honored | ACME/raft SSRF, ES path.Join, JWT Azure claim sources, known DB SQLi, MFA TTL/whitespace, etc. |
