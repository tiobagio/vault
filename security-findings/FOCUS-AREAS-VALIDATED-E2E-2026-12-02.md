# Validated medium+ findings — focus areas (source-traced)

**Commit:** `84ad297173d8e3777c0e72cc2156cf6eda69ffe6`  
**Method:** Independent Go source E2E tracing; prior `security-findings/*.md` used only as leads and re-verified in tree.  
**Bar:** Concrete attacker → controlled input → vulnerable sink → impact. Speculative issues omitted.

Independent tests exercised:
- `go test ./builtin/logical/pki/ -run TestIndependent_ACME_HTTP01_SSRF -count=1` → PASS
- `go test ./plugins/database/postgresql/ -run TestIndependent_DefaultRevoke -count=1` → PASS
- `go test ./vault/ -run TestIndependent_KVv2_ACL_DotDot -count=1` → PASS

---

## 1. ACME HTTP-01 (and TLS-ALPN) validation SSRF — Medium

| Field | Value |
| --- | --- |
| **Title** | PKI ACME challenge validation dials attacker-chosen hosts/IPs with no private-IP block and follows cross-host redirects |
| **Severity** | **Medium** (network SSRF from Vault node; response body not returned to client) |
| **Attacker** | Unauthenticated ACME client once ACME is enabled |
| **Controlled input** | Order identifier (`type=ip` literal or `type=dns` → attacker A/AAAA); HTTP-01 `Location` redirect URL |
| **Reach** | Unauthenticated ACME paths → challenge engine → `ValidateHTTP01Challenge` / `ValidateTLSALPN01Challenge` |
| **Impact** | Vault process initiates TCP/HTTP(S) to internal addresses (loopback, link-local/IMDS, RFC1918) for port/service probing and request forcing |
| **Primary location** | `builtin/logical/pki/acme_challenges.go` |

### Attack path

1. Operator enables ACME (`pki/config/acme` `enabled=true`). Default directory policy is `sign-verbatim` (`AllowIPSANs: true`). Default/stored EAB policy is `not-required` unless operator sets `eab_policy` (`GetOk` — omitting the field leaves `not-required`).
2. Attacker hits unauthenticated ACME routes registered in `acme_wrappers.go` (`new-account`, `new-order`, `challenge/+/+`, …).
3. `new-order` with `identifiers: [{type:"ip", value:"169.254.169.254"}]` (or DNS that resolves to an internal A record) is accepted under sign-verbatim.
4. Attacker triggers `http-01` (IP or DNS) or `tls-alpn-01` (DNS). Challenge engine calls `ValidateHTTP01Challenge` / `ValidateTLSALPN01Challenge`.
5. Validator builds `http://{domain}/.well-known/acme-challenge/{token}` and dials via unrestricted `net.Dialer` (`DialContext` only). `CheckRedirect` only limits redirect count/URL length — **no** host/IP allowlist — so redirects reach other hosts (incl. loopback/IMDS).

### Evidence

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
			// ... length check only ...
			return nil
		},
	}
	resp, err := client.Get(path)
```

```41:48:builtin/logical/pki/path_config_acme.go
var defaultAcmeConfig = acmeConfigEntry{
	Enabled:                false,
	// ...
	DefaultDirectoryPolicy: "sign-verbatim",
	EabPolicyName:          eabPolicyNotRequired,
```

```65:76:builtin/logical/pki/acme_wrappers.go
	b.PathsSpecial.Unauthenticated = append(b.PathsSpecial.Unauthenticated, unauthPrefix+"/new-account")
	b.PathsSpecial.Unauthenticated = append(b.PathsSpecial.Unauthenticated, unauthPrefix+"/new-order")
	// ...
	b.PathsSpecial.Unauthenticated = append(b.PathsSpecial.Unauthenticated, unauthPrefix+"/challenge/+/+")
```

```370:373:builtin/logical/pki/issuing/roles.go
	entry := &RoleEntry{
		AllowLocalhost:            true,
		AllowAnyName:              true,
		AllowIPSANs:               true,
```

**Why exploitable:** Unauthenticated client chooses the dial target; no `isValidChallengeIP` / blocked ranges exist in this tree; redirects amplify to arbitrary hosts. Body content is not echoed, but the Vault host still performs the requests (SSRF).

---

## 2. Raft join `leader_api_addr` SSRF — Medium

| Field | Value |
| --- | --- |
| **Title** | Unauthenticated `/sys/storage/raft/join` causes Vault to HTTP-call attacker-supplied `leader_api_addr` |
| **Severity** | **Medium** |
| **Attacker** | Network client who can reach an uninitialized / sealed raft node’s API |
| **Controlled input** | JSON `leader_api_addr` (and optional TLS material) on `POST /v1/sys/storage/raft/join` |
| **Reach** | Top-level mux handler (no token) → `JoinRaftCluster` → `getRaftChallenge` → `api.Client` Write |
| **Impact** | Outbound HTTP(S) from the joining node to arbitrary URLs (internal admin APIs, cloud metadata if reachable, service discovery) during join/bootstrap |
| **Primary location** | `vault/raft.go` |

### Attack path

1. Target is a raft-storage Vault node that is sealed and not yet initialized (join is rejected if already initialized for storage raft).
2. Attacker `POST /v1/sys/storage/raft/join` with `{"leader_api_addr":"http://169.254.169.254/"}` (or any internal URL). Handler is registered outside `handleLogical` — **no auth**.
3. `JoinRaftCluster` accepts the address and calls `getRaftChallenge`.
4. `getRaftChallenge` builds an `http.Client` with pooled transport (no destination allowlist) and sets `config.Address = leaderInfo.LeaderAPIAddr`, then `Write("sys/storage/raft/bootstrap/challenge", ...)`.

### Evidence

```200:201:http/handler.go
		mux.Handle("/v1/sys/storage/raft/bootstrap", handleSysRaftBootstrap(core))
		mux.Handle("/v1/sys/storage/raft/join", handleSysRaftJoin(core))
```

```49:89:http/sys_raft.go
func handleSysRaftJoinPost(core *vault.Core, w http.ResponseWriter, r *http.Request) {
	var req JoinRequest
	// ... parse JSON; no token / ACL check ...
	leaderInfos := []*raft.LeaderJoinInfo{
		{ LeaderAPIAddr: req.LeaderAPIAddr, /* ... */ },
	}
	joined, err := core.JoinRaftCluster(context.Background(), leaderInfos, req.NonVoter)
```

```923:946:vault/raft.go
	client := &http.Client{
		Transport: transport,
	}
	// ...
	config.Address = leaderInfo.LeaderAPIAddr
	config.HttpClient = client
	// ...
	secret, err := apiClient.Logical().Write("sys/storage/raft/bootstrap/challenge", map[string]interface{}{
		"server_id": c.getRaftBackend().NodeID(),
	})
```

**Why exploitable:** Join is intentionally unauthenticated for bootstrap, but `leader_api_addr` is fully attacker-controlled with no URL/IP restriction, so any reachable sealed node becomes an SSRF pivot.

---

## 3. PostgreSQL `defaultDeleteUser` unquoted schema → SQL injection — High

| Field | Value |
| --- | --- |
| **Title** | Postgres database plugin interpolates `information_schema` schema names into revoke SQL without quoting |
| **Severity** | **High** |
| **Attacker** | Authenticated client who can read `database/creds/<role>` for a Postgres dynamic role using **default** revocation |
| **Controlled input** | Schema name (via `ALTER SCHEMA … RENAME TO` / `CREATE SCHEMA` when permitted) that appears in `role_column_grants` |
| **Reach** | Lease revoke/expiry → `DeleteUser` → `defaultDeleteUser` → `ExecuteDBQueryDirect` / pgx simple protocol |
| **Impact** | Arbitrary SQL as the Vault DB connection user (often elevated / superuser) — e.g. `DROP ROLE`, privilege grants, data access |
| **Primary location** | `plugins/database/postgresql/postgresql.go` |

### Attack path

1. Operator configures a Postgres dynamic role **without** custom `revocation_statements`, with creation SQL that yields an attacker-owned schema (in-tree test pattern: `CREATE SCHEMA … AUTHORIZATION "…"`).
2. Attacker reads `database/creds/<role>`, connects, renames/creates schema to a payload such as `public; DROP ROLE "vaultadmin";--`, creates a table, and ensures a column grant so `information_schema.role_column_grants` returns that schema for the leased role.
3. On lease revoke, `defaultDeleteUser` builds  
   `REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA <schema> FROM "<username>";`  
   with **`(schema)` unquoted** (username is quoted; the following `REVOKE USAGE ON SCHEMA` correctly uses `QuoteIdentifier(schema)`).
4. `dbtxn.ExecuteDBQueryDirect` → `db.ExecContext` with **zero** arguments. `jackc/pgx/v4` uses **simple protocol** when `len(arguments)==0`, which executes multi-statement batches — injected `;` runs as the Vault DB user.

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

```36:39:sdk/helper/dbtxn/dbtxn.go
func ExecuteDBQueryDirect(ctx context.Context, db *sql.DB, params map[string]string, query string) error {
	parsedQuery := parseQuery(params, query)
	_, err := db.ExecContext(ctx, parsedQuery)
```

```428:429: (module) github.com/jackc/pgx/v4@v4.18.3/conn.go
	if len(arguments) == 0 {
		return c.execSimpleProtocol(ctx, sql, arguments)
```

**Why exploitable:** Schema identifier is attacker-influenced DB metadata, concatenated raw into SQL, and executed via a multi-statement-capable protocol as the privileged Vault connection.

---

## 4. KVv2 metadata ACL bypass via uncleaned `../` — Medium

| Field | Value |
| --- | --- |
| **Title** | KVv2 metadata ACL matches raw `../` paths while storage encrypts `path.Clean`’d keys |
| **Severity** | **Medium** |
| **Attacker** | Authenticated client with prefix-scoped KVv2 metadata ACL (e.g. `secret/metadata/team/public/*`) |
| **Controlled input** | Request path segments containing `../` |
| **Reach** | HTTP builds logical path from raw URL → ACL prefix match → KVv2 metadata handler → `encryptPath` / `path.Clean` |
| **Impact** | Read/update/delete metadata (and associated versions on delete) outside the ACL prefix, e.g. sibling `team/private/…` |
| **Primary location** | `sdk/helper/keysutil/encrypted_key_storage.go` |

### Attack path

1. Shared KVv2 mount; victim secrets under `team/private/…`; attacker policy only allows `secret/metadata/team/public/*`.
2. Attacker sends e.g. `DELETE /v1/secret/metadata/team/public/../private/secret`.
3. `http/logical.go` builds the path from `r.URL.Path` with **no** `path.Clean`.
4. ACL uses `ns.Path + req.Path` and radix **string prefix** match: `…/public/../private` still matches prefix `…/public/` (`vault/acl.go`).
5. Metadata routes use `MatchAllRegex("path")` (accepts `..`). `getKeyMetadata` / `es.Delete` go through `EncryptedKeyStorageWrapper`; `encryptPath` calls `paths.Clean` **before** encrypting segments → storage key becomes `team/private/secret`.
6. `StorageView.SanityCheck` would reject raw `..`, but never sees it after Clean.

### Evidence

```235:235:http/logical.go
	path := ns.TrimmedPath(strings.TrimPrefix(r.URL.Path, "/v1/"))
```

```383:383:vault/acl.go
	path := ns.Path + req.Path
```

```27:27: (module) vault-plugin-secrets-kv@v0.19.0/path_metadata.go
		Pattern: "metadata/" + framework.MatchAllRegex("path"),
```

```256:263:sdk/helper/keysutil/encrypted_key_storage.go
func (s *encryptedKeyStorage) encryptPath(path string) (string, error) {
	// ...
	path = paths.Clean(path)
```

```98:101:sdk/logical/storage_view.go
func (s *StorageView) SanityCheck(key string) error {
	if strings.Contains(key, "..") {
		return ErrRelativePath
```

**Why exploitable:** Authorization and storage canonicalize differently; ACL allows a path that storage resolves to a denied key. Independent ACL test `TestIndependent_KVv2_ACL_DotDot_PrefixBypass` confirms prefix allow vs direct sibling deny.

---

## Reviewed without additional medium+ E2E in this pass

| Area | Result |
| --- | --- |
| Secrets engines outbound HTTP / webhooks | Admin-configured connection URLs dominate; no new low-priv SSRF beyond ACME/raft above |
| DB static-role username SQLi | Operator-controlled username + custom statements — privileged config boundary |
| Audit file → plugin dir RCE | Present (no plugin-dir block on `file_path`); requires `sys/audit` write + plugin catalog — separate Critical class, not re-expanded here |
| SSH `allowed_users_template` comma split | Validated shape (`ParseStringSlice` after render); needs identity metadata containing `,` — strong when metadata is attacker-influenced |
| SSH empty `ValidPrincipals` | `calculateValidPrincipals` returns `nil` when principals empty before allow-list check — classic “any user” cert when `default_user` empty |
| Secrets leakage via ACME errors | Response bodies not returned; dial error strings may include target address only — below medium bar alone |
