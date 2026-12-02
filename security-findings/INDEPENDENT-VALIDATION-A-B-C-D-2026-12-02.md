# Independent validation — SSH empty principals, raft bootstrap DoS, SSH comma injection, Postgres schema SQLi

**Tree:** `/agent/repos/vault` @ `1.18.0-beta1` (`d624ee45f…`)  
**Method:** Code-path review + CVE cross-check. Skeptical bar: reject if no real E2E path or attacker already needs admin-equivalent power for the impact.  
**Not a rubber-stamp of prior `security-findings/` notes.**

---

## Summary

| ID | Title | validated | severity | confidence |
| --- | --- | --- | --- | --- |
| A | SSH CA empty `ValidPrincipals` (CVE-2024-7594) | **true** | High | 0.95 |
| B | Unauth raft bootstrap challenge DoS (CVE-2024-8185) | **true** | High | 0.95 |
| C | SSH `allowed_users_template` comma injection | **true** | Medium | 0.80 |
| D | Postgres default-revoke unquoted schema SQLi | **true** | High | 0.75 |

---

## A) SSH CA empty ValidPrincipals (CVE-2024-7594)

| Field | Value |
| --- | --- |
| **validated** | **true** |
| **severity** | High (matches HashiCorp HCSEC-2024-20 / NVD ~7.5–8.8) |
| **title** | SSH CA signs certificates with empty `ValidPrincipals` when principals + default user are empty |
| **location** | `builtin/logical/ssh/path_issue_sign.go` |
| **attacker** | Authenticated client with `create`/`update` on `ssh/sign/<role>` or `ssh/issue/<role>` (not unauthenticated) |
| **input** | Omitted or empty `valid_principals` when role `default_user` is empty (or explicit `valid_principals=""` via `GetOk`) |
| **attack_path** | 1) Operator enables SSH CA role with `allow_user_certificates=true` and empty `default_user`. 2) Attacker with sign ACL omits `valid_principals`. 3) `calculateValidPrincipals` hits `len(parsedPrincipals)==0` → `return nil, nil`. 4) `creationBundle.sign()` embeds empty `ValidPrincipals`. 5) OpenSSH treats empty principals as valid for **any** username on hosts trusting the CA. |
| **impact** | Privilege escalation to any local account on CA-trusting SSH hosts (including `root` if permitted by `sshd`/`AuthorizedPrincipals`). |
| **confidence** | 0.95 |

### Evidence

```192:196:builtin/logical/ssh/path_issue_sign.go
	case len(parsedPrincipals) == 0:
		// There is nothing to process
		return nil, nil
```

```506:513:builtin/logical/ssh/path_issue_sign.go
	certificate := &ssh.Certificate{
		Serial:          serialNumber.Uint64(),
		Key:             b.PublicKey,
		KeyId:           b.KeyID,
		ValidPrincipals: b.ValidPrincipals,
		ValidAfter:      uint64(now.Add(-b.Role.NotBeforeDuration).In(time.UTC).Unix()),
		ValidBefore:     uint64(now.Add(b.TTL).In(time.UTC).Unix()),
		CertType:        b.CertificateType,
```

`allow_empty_principals` gate: **absent** in this tree (`rg` over repo = no matches). Fix shipped in CE 1.17.6; this `1.18.0-beta1` checkout still has the vulnerable early return.

### Skeptical notes (not rejected)

- Needs sign ACL (PR:L) — same as published CVE; still E2E against any-user login.
- Early return runs **before** `allowed_users` checks, so a role with `allowed_users=ubuntu` and empty `default_user` still issues an empty-principals cert if the client omits principals — stronger than “both fields unset” wording alone.
- Explicit `valid_principals=""` uses `GetOk` (key present) and bypasses falling back to a non-empty `default_user`.

---

## B) Unauthenticated raft bootstrap challenge DoS (CVE-2024-8185)

| Field | Value |
| --- | --- |
| **validated** | **true** |
| **severity** | High (HCSEC-2024-26 / CVSS 7.5 A:H, unauthenticated) |
| **title** | Unauthenticated `sys/storage/raft/bootstrap/challenge` unbounded `pendingRaftPeers` + seal work |
| **location** | `vault/logical_system_raft.go` (handler; unauth registration in `vault/logical_system.go`) |
| **attacker** | Unauthenticated network client able to reach the Vault API on a raft-backed active node |
| **input** | Many `POST /v1/sys/storage/raft/bootstrap/challenge` with unique `server_id` values |
| **attack_path** | 1) Path listed in `PathsSpecial.Unauthenticated`. 2) Handler generates 16 random bytes and `pendingRaftPeers.Store(server_id, answer)` with **no max size, TTL, or rate limit** in this tree. 3) Each miss also runs `sealer.Seal` (CPU/memory). 4) Map grows without bound until OOM / process death. |
| **impact** | Cluster denial of service (memory exhaustion; seal amplification). |
| **confidence** | 0.95 |

### Evidence

```143:166:vault/logical_system.go
			Unauthenticated: []string{
				// ...
				"storage/raft/bootstrap/challenge",
				"storage/raft/bootstrap/answer",
```

```269:284:vault/logical_system_raft.go
func (b *SystemBackend) handleRaftBootstrapChallengeWrite(makeSealer func() snapshot.Sealer) framework.OperationFunc {
	return func(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
		serverID := d.Get("server_id").(string)
		// ...
		answerRaw, ok := b.Core.pendingRaftPeers.Load(serverID)
		if !ok {
			answer, err = uuid.GenerateRandomBytes(16)
			// ...
			b.Core.pendingRaftPeers.Store(serverID, answer)
```

No `raftChallengeLimiter` / LRU in this checkout (those appear in the 1.18.1+ fix). Fixed upstream in CE 1.18.1; this beta is in the affected range (≤1.18.0).

### Skeptical notes (not rejected)

- Precondition: Integrated Storage / raft active node (`pendingRaftPeers` is allocated in `setupRaftActiveNode`; nil would panic). Matches CVE scope.
- `bootstrap/answer` is also unauth but requires solving the seal challenge — join takeover not claimed; DoS is the challenge Store path.
- Not “admin-equivalent”: no token required.

---

## C) SSH `allowed_users_template` comma injection

| Field | Value |
| --- | --- |
| **validated** | **true** |
| **severity** | Medium |
| **title** | Templated `allowed_users` splits on commas after identity render, expanding principals |
| **location** | `builtin/logical/ssh/path_issue_sign.go` |
| **attacker** | Client with `ssh/sign\|issue/<role>` where role has `allowed_users_template=true` and template references attacker-influenced identity data |
| **input** | Identity alias name / metadata containing `,` (e.g. `alice,root`) |
| **attack_path** | 1) Role: `allowed_users_template=true`, `allowed_users="{{identity.entity.aliases.<accessor>.name}}"` (or metadata). 2) Alias/metadata becomes `alice,root` (cert CN, LDAP username path `login/(?P<username>.+)`, OIDC claim, self-writable entity metadata, etc.). 3) `renderPrincipal` → `ParseStringSlice(..., ",")` → allowed=`[alice,root]`. 4) Request `valid_principals=root` → membership check passes → cert signed for `root`. |
| **impact** | SSH user cert valid for principals beyond the operator’s intended single identity value on CA-trusting hosts. |
| **confidence** | 0.80 |

### Evidence

```182:187:builtin/logical/ssh/path_issue_sign.go
	if enableTemplating {
		rendered, err := b.renderPrincipal(principalsAllowedByRole, req)
		if err != nil {
			return nil, err
		}
		allowedPrincipals = strutil.RemoveDuplicates(strutil.ParseStringSlice(rendered, ","), false)
```

No sanitization/escaping of `,` in rendered identity values before the comma split. Distinct from CVE-2024-7594 (empty principals).

### Skeptical notes (still validated)

- Requires operator to enable templating with an identity-sourced template — feature intended for one principal per identity, not admin-equivalent to “issue for root.”
- userpass usernames cannot contain `,` (`GenericNameRegex`); realistic carriers include **cert CN** (`Alias.Name = Subject.CommonName`), **LDAP** login username (`.+`), JWT/OIDC claims, or entity metadata the principal can write.
- Not rejected: concrete E2E when that config + comma-capable identity source exist; impact is real principal expansion, not just a parse quirk.

---

## D) Postgres default revoke schema SQLi

| Field | Value |
| --- | --- |
| **validated** | **true** (conditional E2E) |
| **severity** | High |
| **title** | `defaultDeleteUser` interpolates `information_schema` schema names into `REVOKE` without quoting |
| **location** | `plugins/database/postgresql/postgresql.go` |
| **attacker** | Client who can read `database/creds/<role>` for a Postgres role using **default** revocation (empty `revocation_statements`) **and** whose creation grants allow creating/owning a schema they can rename |
| **input** | Hostile schema name (e.g. via `CREATE SCHEMA` / `ALTER SCHEMA … RENAME TO 'public; DROP ROLE "vaultadmin";--'`) that later appears in `role_column_grants` for the leased user |
| **attack_path** | 1) Obtain dynamic creds. 2) Plant hostile schema name + table grants visible to `role_column_grants`. 3) Lease revoke/expiry → `DeleteUser` → `defaultDeleteUser`. 4) Unquoted `REVOKE ALL … IN SCHEMA %s` built with raw `schema`. 5) Sink `dbtxn.ExecuteDBQueryDirect` → `db.ExecContext(query)` with **zero args**. 6) pgx/v4 uses **simple protocol** when `len(arguments)==0`, which executes multi-statement batches. |
| **impact** | Arbitrary SQL as the Vault DB plugin connection user (often highly privileged) on lease revocation. |
| **confidence** | 0.75 |

### Evidence

```445:453:plugins/database/postgresql/postgresql.go
		revocationStmts = append(revocationStmts, fmt.Sprintf(
			`REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA %s FROM %s;`,
			(schema),
			dbutil.QuoteIdentifier(username)))

		revocationStmts = append(revocationStmts, fmt.Sprintf(
			`REVOKE USAGE ON SCHEMA %s FROM %s;`,
			dbutil.QuoteIdentifier(schema),
			dbutil.QuoteIdentifier(username)))
```

Sibling `REVOKE USAGE` correctly quotes `schema`; first revoke does not. Upstream later quoted both (GH-28519, framed as dash-in-name fix); absent here.

pgx/v4 `exec` (dependency of this plugin):

```428:430: (jackc/pgx/v4 conn.go)
	if len(arguments) == 0 {
		return c.execSimpleProtocol(ctx, sql, arguments)
	}
```

### Skeptical notes (validated with precondition — not rejected)

- **Rejected would be:** claiming SQLi on the stock docs example that only `GRANT … ON ALL TABLES IN SCHEMA public` with no `CREATE` on the database / no owned schema — then `table_schema` stays `public` and the attacker cannot plant the payload.
- **Accepted because:** empty `revocation_statements` (default path) is common; many real roles grant per-user schemas or `CREATE` on the DB; once the leased user can own/rename a schema, they escalate from app DB role → Vault connection role without being Vault admin.
- Not admin-equivalent: Vault admin configures DB grants; attacker holds only dynamic creds + waits for revoke.

---

## Rejects / non-claims

- No claim that B’s `bootstrap/answer` alone joins a node without seal material.
- No claim that C works via userpass usernames (comma blocked by `GenericNameRegex`).
- No claim that D is exploitable on every Postgres role — only where schema create/own+rename (or equivalent) is available to the leased user.
