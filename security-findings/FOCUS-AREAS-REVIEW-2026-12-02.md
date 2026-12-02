# AppSec focus-area review — HashiCorp Vault

**Tree:** `main` @ `33669f02c` (1.18.0-beta1 lineage)  
**Scope:** (1) secrets leakage, (2) plugins, (3) CORS/CSRF/headers/redirects in `http/`, (4) token/auth, (5) OIDC/JWT/AWS IAM, (6) physical storage path/symlink  
**Bar:** Only validated medium+ with concrete external or low-privilege E2E path.

---

## Validated findings (medium+)

### Finding A — KVv2 metadata ACL bypass via uncleaned `../` (Medium)

| Field | Value |
| --- | --- |
| **Title** | KVv2 metadata ACL bypass via `../` (ACL leaves dots; `encryptPath` cleans) |
| **Severity** | **Medium** |
| **Attacker** | Authenticated low-privilege client with prefix-scoped KVv2 metadata ACL (e.g. `kv/metadata/team/public/*`) |
| **Controlled input** | Request path segments containing `../` (e.g. `DELETE /v1/kv/metadata/team/public/../private/secret`) |
| **Primary location** | `sdk/helper/keysutil/encrypted_key_storage.go` (`encryptPath`) |
| **Related** | `http/logical.go` (`buildLogicalPath`), `vault/acl.go` (`AllowOperation` / prefixRules) |

#### Attack path

1. Shared KVv2 mount; victim secrets under `team/private/…`; attacker policy only allows `secret/metadata/team/public/*` (read/update/delete).
2. Attacker sends metadata op with traversal, e.g. `DELETE /v1/kv/metadata/team/public/../private/secret`.
3. HTTP builds logical path from raw `r.URL.Path` with **no** `path.Clean` (`http/logical.go`).
4. ACL concatenates `ns.Path + req.Path` and uses radix **prefix** match; `…/public/../private` still matches prefix `…/public/` (`vault/acl.go`).
5. KVv2 metadata storage uses `EncryptedKeyStorageWrapper`; `encryptPath` calls `paths.Clean` **before** encrypting segments, so the key becomes `team/private/secret`.
6. `StorageView.SanityCheck` never sees literal `..` (only ciphertext path segments) — its `..` reject is bypassed.
7. Attacker reads/updates/deletes **victim metadata** (and can soft-delete/destroy version flags when those API prefixes are also granted). Version ciphertext via `data/` mostly fails because `getVersionKey` salts the *unclean* key.

#### Impact

Intra-mount **authorization bypass**: unauthorized metadata disclosure and destructive metadata mutation outside the ACL prefix. Does **not** by itself yield plaintext of versioned secret values through `data/`. Does **not** escape the mount into other backends.

#### Evidence

Independent tests (PASS):

- `go test ./vault/ -run TestIndependent_KVv2_ACL_DotDot_PrefixBypass -count=1`
- `go test ./vault/ -run TestIndependent_StorageView_RejectsDotDot -count=1`

```229:235:http/logical.go
func buildLogicalPath(r *http.Request) (string, int, error) {
	ns, err := namespace.FromContext(r.Context())
	// ...
	path := ns.TrimmedPath(strings.TrimPrefix(r.URL.Path, "/v1/"))
```

```383:393:vault/acl.go
	path := ns.Path + req.Path
	// only strips leading '/' — no Clean
```

```256:263:sdk/helper/keysutil/encrypted_key_storage.go
func (s *encryptedKeyStorage) encryptPath(path string) (string, error) {
	// ...
	path = paths.Clean(path)
```

```97:101:sdk/logical/storage_view.go
func (s *StorageView) SanityCheck(key string) error {
	if strings.Contains(key, "..") {
		return ErrRelativePath
	}
```

KVv2 metadata routes use `MatchAllRegex("path")` (accepts `..`); metadata Get/Delete go through encryptPath (`vault-plugin-secrets-kv@v0.19.0` `path_metadata.go` / `backend.go`).

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| KVv2 mount with prefix-scoped policies | Yes |
| Attacker token with metadata caps on a sibling prefix | Yes |
| Cross-mount / cross-namespace escape | No |

---

### Finding B — Identity `ROOT` policy case bypass → root ACL (High)

| Field | Value |
| --- | --- |
| **Title** | Identity entity/group accepts `ROOT`; request path lowercases to built-in root |
| **Severity** | **High** |
| **Attacker** | Non-root principal with write on root-namespace `identity/entity` or `identity/group` |
| **Controlled input** | `policies: ["ROOT"]` (any casing except exact `"root"`) |
| **Primary location** | `vault/identity_store_entities.go` |
| **CVE** | CVE-2025-5999 / HCSEC-2025-13 (present unfixed in this tree) |

#### Attack path

1. Attacker can write identity entity/group policies in the **root** namespace and has a live entity-bound token.
2. Sets `"policies":["ROOT"]`. Write-time check is exact `StrListContains(..., "root")` → allows `ROOT`.
3. On the next request, `fetchACLTokenEntryAndEntity` merges identity policies via `policyutil.SanitizePolicies` (lowercases) → `["root"]`.
4. ACL treats token as root for remaining TTL.

#### Evidence

```355:363:vault/identity_store_entities.go
		entity.Policies = strutil.RemoveDuplicates(entityPoliciesRaw.([]string), false)
		if strutil.StrListContains(entity.Policies, "root") {
			return logical.ErrorResponse("policies cannot contain root"), nil
		}
```

```51:64:sdk/helper/policyutil/policyutil.go
		policies[i] = strings.ToLower(strings.TrimSpace(p))
		if policies[i] == "root" {
			policies = []string{"root"}
```

#### Prerequisites

Root-namespace identity write; live entity-bound token; child namespaces cannot receive root (`NewACL` rejects).

*(Also documented in `security-findings/VALIDATED-MEDIUM-PLUS-2026-12-02.md`.)*

---

### Finding C — ACME HTTP-01 / TLS-ALPN SSRF via unrestricted dial + redirects (Medium)

| Field | Value |
| --- | --- |
| **Title** | Unauthenticated ACME challenge validation dials attacker hosts (blind SSRF + redirect pivot) |
| **Severity** | **Medium** |
| **Attacker** | Unauthenticated ACME client |
| **Controlled input** | Order identifiers; HTTP-01 redirect `Location` |
| **Primary location** | `builtin/logical/pki/acme_challenges.go` |
| **CVE** | CVE-2026-5052 / HCSEC-2026-06 (fix absent in this tree) |

Fits focus **open redirects** (challenge `CheckRedirect` does not constrain target) and error-detail reachability oracle.

**PoC:** `go test ./builtin/logical/pki/ -run TestIndependent_ACME_HTTP01_SSRF -count=1` → PASS.  
Detail: `security-findings/CVE-2026-5052-ACME-SSRF-VALIDATION.md`.

---

## Focus areas with no additional medium+ E2E (near-misses)

### 1. Secrets leakage (logs / audit / errors / HTTP)

| Near-miss | Why dismissed |
| --- | --- |
| Agent `sanitizeAutoAuthTokenResponse` skips redaction when `token` key missing/`null` on `POST …/lookup` (`command/agentproxyshared/cache/handler.go`) | Real bug, but needs `use_auto_auth_token` **and** non-default `auth/token/lookup` on the auto-auth token (`default` only grants `lookup-self`, which *is* redacted). Not a clean low-priv path. |
| Debug log `"token mac is incorrect"` with inner SSC blob (`vault/request_handling.go`) | Debug-only; not a usable client token string to a remote attacker. |
| Audit `log_raw` / non-HMAC keys | Operator-config footgun, not attacker-triggered. |

### 2. Plugin trust boundaries

| Near-miss | Why dismissed |
| --- | --- |
| Plugin registration / `Env` / OCI image | Requires privileged `sys/plugins/catalog` write — admin trust boundary by design. |
| Catalog `EvalSymlinks` jail + `SecureConfig` checksum | Blocks `..` escape for registered commands; empty-checksum / TOCTOU not shown as low-priv E2E. |
| Plugin response `Headers` | Filtered by mount `allowed_response_headers`; default strips all. |
| gRPC `SystemView` | Blocks `LookupPlugin` / `NewPluginClient` from plugins. |

### 3. CORS / CSRF / header injection / open redirects (`http/`)

| Near-miss | Why dismissed |
| --- | --- |
| CORS `allowed_origins=["*"]` reflects Origin | No `Access-Control-Allow-Credentials`; Vault uses header tokens, not cookies — not classic CSRF. Admin misconfig. |
| `X-Vault-Namespace` reflected on responses | Go `Header.Set` rejects CR/LF; no practical header injection. |
| Plugin/`resp.Redirect` → `http.Redirect` | Only reachable from already-trusted backends. |
| Standby `Location` redirect | Built from configured leader address + request path/query only. |
| XFF client-cert import | Requires authorized forwarder addrs; spoofing needs misconfigured proxy trust. |

### 4. Token / auth (beyond Finding B)

| Near-miss | Why dismissed |
| --- | --- |
| Orphan tokens (`no_parent` / `create-orphan`) | `no_parent` requires sudo; path-based `create-orphan` is ACL’d. |
| Wrapping unwrap / JWT wrapping | Signature + cubbyhole binding; no bypass found. |
| Batch/root token creation | Root child / batch-root checks present in `token_store.go`. |

### 5. OIDC / JWT / AWS IAM

| Near-miss | Why dismissed |
| --- | --- |
| JWT/OIDC auth | External module (`vault-plugin-auth-jwt`); not fully in-tree for this pass. Identity OIDC **provider** checks `redirect_uri` allow-list (prior review). |
| AWS IAM `iam_request_url` | Vault dials configured STS endpoint only (`submitCallerIdentityRequest` comment + `buildHttpRequest`); not an open proxy. |
| Optional `iam_server_id_header_value` | Documented replay-across-Vaults footgun when unset; not a code bug vs stated design. |

### 6. Physical storage path / symlink

| Near-miss | Why dismissed |
| --- | --- |
| File backend `validatePath` rejects `..` (`sdk/physical/file/file.go`) | `os.Open` follows symlinks, but planting a symlink in the Vault data dir already implies host FS write ≈ Vault process privilege — not external/low-priv. |
| Raft snapshot IDs | Generated names, not attacker path input. |

*(Finding A is logical encrypted storage + ACL, not a physical backend, but is the validated path-traversal medium+ in this tree.)*

---

## Summary

| ID | Finding | Severity | Focus area |
| --- | --- | --- | --- |
| A | KVv2 metadata ACL `../` bypass | Medium | Path / authz |
| B | Identity `ROOT` → root ACL | High | Token/auth |
| C | ACME challenge SSRF + redirect pivot | Medium | Redirects / outbound fetch |

No additional validated medium+ E2E paths were established in plugins, CORS/CSRF, JWT/OIDC (in-tree), AWS IAM request proxying, or physical file/raft symlink escape under the external/low-privilege attacker model.
