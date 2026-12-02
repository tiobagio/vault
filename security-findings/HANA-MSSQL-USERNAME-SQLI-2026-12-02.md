# HANA / MSSQL / Redshift username → SQL sinks — medium+ bar check

**Tree:** `/agent/repos/vault` (`main`)  
**Question:** Does username interpolation into HANA/MSSQL (and related Redshift) revoke sinks yield a **real medium+ SQL injection with end-to-end attacker control** for an authenticated Vault user **without** Vault DB-admin privileges?  
**Verdict:** **No — fails the medium+ E2E bar.** Real unsafe sinks exist (hardening debt / near-miss class). Weaponization requires IdP-controlled auth usernames or privileged DB config writers — not a clean low-priv Vault-only path.

---

## Sinks (real)

### MSSQL `dropUserSQL` — string-built, multi-statement capable

Default revoke (non-`contained_db`) builds:

```412:421:plugins/database/mssql/mssql.go
const dropUserSQL = `
USE [%s]
IF EXISTS
  (SELECT name
   FROM sys.database_principals
   WHERE name = N'%s')
BEGIN
  DROP USER [%s]
END
`
```

Executed via `dbtxn.ExecuteDBQueryDirect` → `db.ExecContext` with **no** bound parameters. `denisenkom/go-mssqldb` **does** run multi-statement batches in one `ExecContext`.

Contrast (safe paths in the same function):

- Contained-DB revoke, `ALTER LOGIN … DISABLE`, and `dropLoginSQL` all use `QuoteName(@username)` / named parameters.
- Session kill uses `login_name = @p1`.

So only the per-database `dropUserSQL` branch is the classic breakout sink (`'` in `N'%s'`, or `]` in `DROP USER [%s]`).

### HANA default revoke — unquoted identifier via `fmt.Sprintf` + `PrepareContext`

```347:359:plugins/database/hana/hana.go
	disableStmt, err := tx.PrepareContext(ctx, fmt.Sprintf("ALTER USER %s DEACTIVATE USER NOW", req.Username))
	// ...
	dropStmt, err := tx.PrepareContext(ctx, fmt.Sprintf("DROP USER %s RESTRICT", req.Username))
```

Username is not quoted/parameterized. Custom revoke statements use `{{name}}` via `dbtxn` string replace (admin-authored). Creation path also templates `{{name}}` into admin SQL (typical: `CREATE USER {{name}} PASSWORD "{{password}}"…`).

`PrepareContext` may reject or not execute stacked statements depending on `go-hdb`; even then, identifier breakout / statement failure is real. Reliable multi-statement RCE-style impact is weaker than MSSQL’s batch `ExecContext` path.

### Redshift `terminateloop('%s')`

```451:451:plugins/database/redshift/redshift.go
		revocationStmts = append(revocationStmts, fmt.Sprintf(`call terminateloop('%s');`, username))
```

Apostrophe breakout in a string literal. `DROP USER` beside it uses `dbutil.QuoteIdentifier(username)` (safe). Default username template truncates **DisplayName to 8** characters — impractical for a crafted DisplayName payload under the default template.

---

## How usernames reach those sinks

### Dynamic roles (DisplayName path)

```125:128:builtin/logical/database/path_creds_create.go
		newUserReq := v5.NewUserRequest{
			UsernameConfig: v5.UsernameMetadata{
				DisplayName: req.DisplayName,
				RoleName:    name,
```

Lease revoke passes the stored generated username into `DeleteUser` (`secret_creds.go`).

**Default templates embed truncated DisplayName** (no metacharacter stripping):

| Plugin | Default template highlight |
| --- | --- |
| MSSQL | `(.DisplayName \| truncate 20)` — keeps `'`, `;`, `]` |
| HANA | `(.DisplayName \| truncate 32)` then `-`→`_` and uppercase — keeps `'` / `;` |
| Redshift | `(.DisplayName \| truncate 8)` — keeps `'` but tiny budget |

Template `truncate` / `replace "-"` / `uppercase` are **not** SQL identifier sanitizers.

### Auth → `req.DisplayName` (unsanitized on login)

Login tokens take auth `DisplayName` **as-is** (mount prefix only):

```2015:2016:vault/request_handling.go
	// Prepend the source to the display name
	auth.DisplayName = strings.TrimSuffix(source+auth.DisplayName, "-")
```

```2391:2392:vault/request_handling.go
		DisplayName:    auth.DisplayName,
```

`displayNameSanitize` (`[^a-zA-Z0-9-]` → `-`) applies only to **token create** API paths in `token_store.go`, **not** to LDAP/Okta/userpass/GitHub/AWS login → `RegisterAuth`.

Auth sources of DisplayName:

| Method | DisplayName | Username charset gate |
| --- | --- | --- |
| LDAP | login username | Path `login/(?P<username>.+)` — metacharacters allowed if IdP authenticates them |
| Okta | login username | Same `.+` pattern |
| userpass | username | `GenericNameRegex` → `\w([\w-.]+)?\w` — **blocks** `'`, `;`, `]` |
| GitHub | GitHub login | Platform alphanumeric/hyphen |
| AWS | IAM FriendlyName [/ SessionInfo] | IAM/STS name charset (no SQL quotes) |
| cert | cert role `display_name` | Set by cert auth config writer (privileged) |

### Static roles (privileged trust boundary)

- `static-roles` `username` is set by writers of `database/static-roles/*` (DB secrets config privilege — **admin-equivalent** for this engine).
- Static rotation calls **`UpdateUser`**, not `DeleteUser` / `dropUserSQL`.
- MSSQL default rotate: `ALTER LOGIN [{{username}}] WITH PASSWORD = '{{password}}'` — `]` breakout possible if that privileged writer sets a hostile username.
- HANA default rotate: `ALTER USER {{username}} PASSWORD "{{password}}"` — unquoted username, same privileged writer.

**Static-role username SQLi is out of medium+ scope** under the stated attacker (no Vault DB admin): configuring the static username is the trust boundary.

### `username_template` override

Read from connection `config` at plugin `Initialize` — requires `database/config/:name` write. Privileged; not usable by a creds-only client.

---

## Attacker-control analysis (why it fails medium+)

### What a creds-only Vault user can do

1. Authenticate (LDAP/Okta/…).
2. `READ database/creds/<role>` (if ACL allows).
3. Trigger lease revoke/expiry → default DeleteUser sinks.

They **cannot** set connection `username_template`, role creation/revocation SQL, or static-role `username` without DB config ACL.

### Can they force SQL metacharacters into the generated dynamic username?

Only if **their auth DisplayName** already contains those characters after mount prefix + truncate.

- **Passive apostrophe** (e.g. LDAP user `O'Brien`): breaks `N'%s'` / `terminateloop('%s')` / HANA unquoted `ALTER USER` → revoke errors / integrity issue. The bytes after the breakout are `-<RoleName>-<random>-<unix_time>…`, which is **not** an attacker-chosen SQL payload.
- **Weaponized payload** (e.g. DisplayName `x-';1;DROP LOGIN z--` within MSSQL’s 20-char truncate): theoretically forms a multi-statement batch on revoke **if** creation with bracketed `CREATE LOGIN [{{name}}]` succeeded. Achieving that DisplayName requires an IdP account whose username is the payload (and a short mount prefix so the mount + username fit in 20 chars). Creating/controlling such IdP users is **IdP admin / self-service IdP control**, not “Vault user without DB admin.”

userpass cannot carry the payload (`GenericNameRegex`). GitHub/AWS names do not carry `'`;`;`]`.

### E2E checklist vs Postgres medium+ precedent

| Requirement | Postgres schema SQLi (validated High) | HANA/MSSQL DisplayName path |
| --- | --- | --- |
| Vault priv beyond `creds` read | No | No for read/revoke |
| Attacker-controlled string in sink | Yes (schema rename as leased DB user) | Only via auth username / IdP |
| Works with default role SQL | Yes (empty revocation) | Yes (empty revocation) |
| Driver executes stacked SQL | Yes (pgx simple protocol) | MSSQL yes; HANA Prepare weaker |
| Clean low-priv E2E | Yes | **No** — needs IdP username control |

---

## Simulated MSSQL breakout shape (evidence, not a live exploit)

Default template + 20-char DisplayName `x-';1;DROP LOGIN z--`:

```text
Username: v-x-';1;DROP LOGIN z---<role>-<rand>-<ts>
WHERE name = N'v-x-';1;DROP LOGIN z---<role>-<rand>-<ts>')
            └ string ┘└ injected; -- comments rest of line incl. ')
```

Bracket form `x-a];DROP LOGIN[sa]--` similarly breaks `DROP USER [%s]` on the third interpolation. Both require the attacker to **choose** that DisplayName string via auth identity.

---

## Conclusion

| Claim | Result |
| --- | --- |
| Unsafe sinks in HANA/MSSQL/Redshift revoke paths? | **Yes** (MSSQL `N'%s'`/`[%s]` strongest; HANA unquoted `Prepare`; Redshift `terminateloop('%s')`) |
| DisplayName flows into default dynamic usernames unsanitized? | **Yes** (login path skips `displayNameSanitize`) |
| Static-role / custom `username_template` → sink? | **Yes**, but **privileged DB config writers** (admin-equivalent trust boundary) |
| Authenticated Vault user **without** DB admin gets **attacker-controlled** SQL metacharacters into those sinks? | **No clean E2E** — needs IdP-controlled username (or accidental apostrophe without payload control) |
| **Medium+ validated finding?** | **Fails the bar** — retain as known near-miss / quoting hardening debt; do not file as standalone medium+ |

**Recommendation (hardening only, not a new CVE-class finding here):** Quote/parameterize MSSQL `dropUserSQL` like the contained-DB / `dropLoginSQL` paths; quote HANA default revoke identifiers; parameterize or quote Redshift `terminateloop` argument; optionally apply identifier-safe filtering to DisplayName segments in default DB username templates.
