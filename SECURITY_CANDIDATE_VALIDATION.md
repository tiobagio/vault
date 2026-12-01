# Independent Validation — Two Vulnerability Candidates

Validated at commit `a591b22d1f293e9ce7f49fdec8860c33d1bf6118` (HEAD/`main`).
KVv2 plugin examined: `github.com/hashicorp/vault-plugin-secrets-kv@v0.19.0` (via `go.mod`).

---

## CANDIDATE A — KVv2 path traversal via ACL glob + `paths.Clean`

### Verdict: **VALID** (Medium; not below medium under Vault trust model)

Real ACL bypass within a KVv2 mount for metadata-backed operations. Secret *value* reads via `data/` are largely blocked by an inconsistent unsalted key path, but unauthorized metadata read/update/delete (and soft-delete/destroy via metadata mutation when those paths are also granted) is achievable.

### Validation answers

1. **Is request path cleaned before ACL check?** **No.**
   - HTTP builds the logical path from raw `r.URL.Path` with only `/v1/` and namespace trim — no `path.Clean` (`http/logical.go:235`).
   - ACL uses `ns.Path + req.Path` and only strips leading `/` (`vault/acl.go:383-393`, then `422`).
   - Empirical: `httptest` keeps `URL.Path` as `/v1/.../public/../private` (and `%2e%2e` decodes to `..`).

2. **Does ACL prefix/glob matching allow `../` to still match?** **Yes.**
   - Trailing `*` policies become prefix rules (`vault/policy.go:419-425`).
   - `prefixRules.LongestPrefix` is lexical: `secret/metadata/team/public/../private` still has prefix `secret/metadata/team/public/`.
   - Confirmed with `ParseACLPolicy` + `ACL.AllowOperation`: delete allowed on `.../public/../private` and `.../public/../../top` under policy `secret/metadata/team/public/*`; denied for `.../team/private` (no glob match) and `secret/data/...` (wrong API prefix).

3. **Does KVv2 use `encryptedKeyStorage.encryptPath` with `paths.Clean`?** **Yes.**
   - Plugin wraps storage via `keysutil.NewEncryptedKeyStorageWrapper` (`vault-plugin-secrets-kv` `backend.go:314-316`).
   - `getKeyMetadata` / metadata delete go through `wrapper.Wrap(s)` then `Get`/`Delete` (`backend.go:385-394`, `path_metadata.go:567-575`).
   - `encryptPath` calls `paths.Clean(path)` before segment encryption (`sdk/helper/keysutil/encrypted_key_storage.go:263`).
   - Live check: put `team/private`, then `Get("team/public/../private")` returns the same entry; `Delete` via traversal removes it.

4. **Does `StorageView.SanityCheck` get bypassed?** **Yes (for metadata keys).**
   - `SanityCheck` rejects any key containing `..` (`sdk/logical/storage_view.go:98-101`).
   - Encrypted wrapper cleans *then* encrypts; underlying `StorageView` sees only ciphertext path segments (no `..`).
   - Live check: direct `view.Put(..., "team/public/../private")` → `ErrRelativePath`; same path via encrypted wrapper succeeds.

5. **What operations work / real impact?**
   | Operation | Works via `../`? | Why |
   |---|---|---|
   | `READ metadata/.../public/../victim` | **Yes** | `getKeyMetadata` → cleaned encryptPath |
   | `DELETE metadata/.../public/../victim` | **Yes (metadata)** | `es.Delete` cleans; version blob deletes use unclean `getVersionKey` so version ciphertext may be orphaned |
   | `UPDATE metadata/...` (max_versions, etc.) | **Yes** | metadata read/write via encryptPath |
   | `UPDATE delete/` / `destroy/` / `undelete/` (if ACL grants those prefixes) | **Yes (metadata flags)** | mutate metadata via cleaned path; version key hashing still uses raw request key |
   | `READ/WRITE data/.../public/../victim` | **Mostly no for values** | metadata resolves, but `getVersionKey` salts the *unclean* key (`backend.go:378`), so version blobs miss → error / inconsistent writes |

   Impact: on a shared KVv2 mount with prefix-scoped policies, an authenticated principal can read/alter/delete **other prefixes’ metadata**, including making secrets unreadable (metadata delete) or marking versions deleted/destroyed when those endpoints are also allowed. Does **not** by itself yield plaintext of versioned secret data through the `data/` path.

6. **Mount-path or namespace guards?**
   - Mount `StorageView` still scopes storage; encrypted `..` segments are ciphertext so this does not escape the mount into another backend.
   - Namespace is part of ACL path construction; this is not a cross-namespace break.
   - Guard gap is **intra-mount, cross-ACL-prefix** for KVv2 metadata keyspace.
   - KVv2 captures paths with `MatchAllRegex` = `(?P<path>.*)` (`sdk/framework/path.go:37-39`) — `../` is accepted by the framework.

### Attack path (one paragraph)

An attacker with a token allowed only on `kv/metadata/team/public/*` (delete/update/read) sends e.g. `DELETE /v1/kv/metadata/team/public/../private/secret`. The HTTP layer and ACL leave `../` intact, so the trailing-glob prefix rule still matches. The request reaches KVv2; metadata storage runs through `encryptPath`, which `paths.Clean`s the key to `team/private/secret` and operates on that entry, while `StorageView.SanityCheck` never sees literal `..`. Result: unauthorized metadata read/modification/deletion outside `team/public/`, within the same mount.

---

## CANDIDATE B — PostgreSQL/MySQL static-role username → default rotation SQL injection

### Verdict: **PARTIAL** (**below medium** under the normal Vault trust model; theoretically Medium only as an `allowed_parameters` / `denied_parameters` bypass)

The interpolation bug is real: static-role `username` is attacker-controlled at write time, empty `rotation_statements` falls back to defaults that embed `{{username}}`, and `dbtxn.parseQuery` / `dbutil.QueryHelper` do unescaped string replace. Practical severity is limited because write access to `database/static-roles` already implies DB-admin-equivalent control of that connection, including the ability to supply arbitrary `rotation_statements` unless those parameters are explicitly locked down—and that lockdown pattern is not evidenced as common in Vault docs.

### Validation answers

1. **Can static-role writer set arbitrary username?** **Yes.**
   - `pathStaticRoleCreateUpdate` assigns `data.Get("username")` with no character allowlist (`builtin/logical/database/path_roles.go:555-563`).
   - Username is required on create; cannot be changed later, but create accepts arbitrary strings.

2. **Are `rotation_statements` commonly denied while `username` allowed?** **Not evidenced.**
   - Policies *can* use `allowed_parameters` / `denied_parameters` on database paths (documented generally).
   - Official static-role examples present `username` and `rotation_statements` together; no documented hardening pattern that denies statements but allows username.
   - Without that split, the writer already can put arbitrary SQL in `rotation_statements`.

3. **Does empty statements fall back to default with `{{username}}`?** **Yes.**
   - PostgreSQL: empty → `defaultChangePasswordStatement` = `ALTER ROLE "{{username}}" WITH PASSWORD '{{password}}';` (`plugins/database/postgresql/postgresql.go:30-32`, `166-167`).
   - MySQL: empty → `ALTER USER '{{username}}'@'%' IDENTIFIED BY '{{password}}';` (`plugins/database/mysql/mysql.go:26-28`, `216-218`).
   - Static role create calls `setStaticAccount` → `UpdateUser` with `Statements.Rotation` (`builtin/logical/database/rotation.go:409-414`, `525`), so defaults apply on first rotation at create when statements are empty.

4. **Is there any escaping/quoting of username?** **No (effective).**
   - `dbtxn.parseQuery` is plain `strings.ReplaceAll` of `{{key}}` (`sdk/helper/dbtxn/dbtxn.go:77-85`).
   - MySQL path uses `dbutil.QueryHelper`, same unescaped replace (`sdk/database/helper/dbutil/dbutil.go:22-24`).
   - `dbutil.QuoteIdentifier` exists and properly doubles `"` (`sdk/database/helper/dbutil/quoteidentifier.go:39-44`) but is **not** used by these default templates (they hardcode quotes around the placeholder).

5. **Real impact beyond intended DB admin of that connection?** **Limited.**
   - Injection runs as the configured database plugin connection user (root/rotation user for that connection)—not Vault storage, not other mounts, not other DB connections.
   - Static-role writers can already name any DB user and rotate its password if the plugin user may `ALTER` it; that is by design.
   - Extra impact appears only if policy blocks `rotation_statements` (and similar statement fields) but still allows `username`, turning a “password rotate only” grant into arbitrary SQL via quote breakout (e.g. PG `"` or MySQL `'` in username). That is a real policy-bypass footgun, but contingent and not the default trust boundary.

### Attack path (one paragraph)

A principal who can write `database/static-roles/:name` creates a role with empty `rotation_statements` and a username containing SQL metacharacters (e.g. breaking out of PostgreSQL’s `"{{username}}"` or MySQL’s `'{{username}}'`). On create, Vault rotates via `UpdateUser`; with no custom statements the plugin substitutes the raw username into the default `ALTER ... PASSWORD` template through unescaped `parseQuery`/`QueryHelper`, so the plugin connection executes attacker-controlled SQL. Absent parameter restrictions on `rotation_statements`, the same principal could already have supplied that SQL directly—so under the usual Vault trust model this stays below medium.

---

## Summary

| Candidate | Verdict | Severity vs Vault trust model |
|---|---|---|
| A — KVv2 ACL/`../` + `paths.Clean` | **VALID** | **Medium** (intra-mount ACL bypass; destructive metadata impact; limited secret-value read) |
| B — static-role username → default rotation SQLi | **PARTIAL** | **Below medium** normally; Medium only if statements are parameter-denied while username remains writable |
