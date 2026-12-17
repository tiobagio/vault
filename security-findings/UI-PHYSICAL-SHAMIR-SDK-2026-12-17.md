# AppSec review — ui / physical / shamir / seal / sdk helpers (2026-12-17)

**Tree:** `/agent/repos/vault` @ Vault **1.18.0-beta1** lineage (`main`)  
**Thoroughness:** medium-to-thorough  
**Scope:** `ui/` (XSS, open redirects, token leakage), `physical/` (path traversal, SSRF), `shamir/` + `command/` + seal paths, `sdk/helper` (`identitytpl` beyond known slash, `helper/pgpkeys`, `certutil`), path.Clean vs ACL mismatches beyond known KVv2 `../`.  
**Bar:** NEW medium/high/critical with concrete E2E path, not already in `security-findings/*.md`.  
**Skip / already-documented honored:** ACME SSRF, raft join SSRF, KVv2 `../` ACL, identitytpl ACL slash + OIDC JSON group injection, Identity ROOT, MFA/TOTP whitespace, MFA pending TTL, generate-root/rekey DoS, plugin-catalog jail, CORS-without-credentials, UI static FS escape, Keybase admin-bound dial, file-backend `..` / symlink dismissals in prior reviews.

---

## Validated finding

### 1. Identity OIDC Provider UI open redirect via `prompt=none` — Medium

| Field | Value |
| --- | --- |
| **Title** | Unauthenticated Identity OIDC authorize UI redirects to attacker `redirect_uri` when `prompt=none`, without server allow-list validation |
| **Severity** | **Medium** |
| **Attacker** | Anyone who can induce a victim browser to open a Vault UI URL (phishing email/chat); no Vault authentication required |
| **Controlled input** | Query params on the UI authorize route: `redirect_uri` (absolute URL), `prompt=none`, optional `state` |
| **Reach** | `GET /ui/vault/<cluster>/identity/oidc/provider/<any>/authorize?redirect_uri=https://evil.example&prompt=none&state=…` → Ember `beforeModel` → `location.replace` |
| **Impact** | Open redirect off the trusted Vault UI origin to an arbitrary absolute URL (phishing / trust abuse). Response adds `error=login_required` (+ `state`); does **not** by itself leak Vault tokens or OIDC auth codes |
| **Primary location** | `ui/app/routes/vault/cluster/oidc-provider.js` (`beforeModel` + `_redirect`); same via `oidc-provider-ns.js` subclass |

#### Attack path

1. Vault serves the embedded UI (default). No Identity OIDC client/provider need exist — `beforeModel` runs before any authorize API call and does not check provider/client configuration.
2. Attacker sends the victim a link that looks like Vault, e.g.  
   `/ui/vault/vault/identity/oidc/provider/default/authorize?client_id=x&redirect_uri=https%3A%2F%2Fevil.example%2Fphish&prompt=none&state=csrf`.
3. Victim is not logged into the UI (`currentToken` empty).
4. `beforeModel` hits the `prompt=none` branch and calls `_redirect(qp.redirect_uri, { state, error: 'login_required' })` **without** consulting the server-side `validRedirect` allow-list used by `pathOIDCAuthorize`.
5. `_buildUrl` accepts any absolute URL parseable by `new URL(...)` (e.g. `https://evil.example/...`); `window.location.replace` navigates the browser there with `error=login_required` and attacker-controlled `state`.

Server-side authorize correctly rejects non-allow-listed `redirect_uri` (`vault/identity_store_oidc_provider.go`), and the UI special-cases `invalid_redirect_uri` / `invalid_client_id` in `model()`. That protection is skipped entirely on this unauthenticated `prompt=none` client path.

#### Evidence

```31:40:ui/app/routes/vault/cluster/oidc-provider.js
  beforeModel(transition) {
    const currentToken = this.auth.currentTokenName;
    const qp = transition.to.queryParams;
    // remove redirect_to if carried over from auth
    qp.redirect_to = null;
    if (!currentToken && 'none' === qp.prompt?.toLowerCase()) {
      this._redirect(qp.redirect_uri, {
        state: qp.state,
        error: 'login_required',
      });
```

```22:28:ui/app/routes/vault/cluster/oidc-provider.js
  _redirect(url, params) {
    if (!url) return;
    const redir = this._buildUrl(url, params);
    // ...
    this.win.location.replace(redir);
  }
```

Contrast — server validates only when authorize is actually invoked:

```1711:1718:vault/identity_store_oidc_provider.go
	// Validate the redirect URI
	redirectURI := d.Get("redirect_uri").(string)
	// ...
	if !validRedirect(redirectURI, client.RedirectURIs) {
		return authResponse("", state, ErrAuthInvalidRedirectURI, "redirect_uri is not allowed for the client")
	}
```

#### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| Vault UI enabled / reachable | Yes |
| Victim not logged into UI (or no current token) | Yes |
| Victim clicks attacker-crafted link | Yes |
| Identity OIDC provider/client configured | **No** |

#### Notes

- Default UI CSP (`script-src 'self'`, `vault/ui.go`) likely blocks `javascript:` / `data:` navigation XSS via the same helper; impact assessed as **open redirect**, not script execution.
- Namespace variant `oidc-provider-ns` inherits the same `beforeModel`.

---

## Areas reviewed — no additional new medium+

| Area | Outcome |
| --- | --- |
| **UI XSS** | Custom messages (Ent) use Ember text escaping for title/body; `sanitized-html` uses DOMPurify + `htmlSafe` (fallback-to-raw on throw is theoretical). No new stored/reflected XSS E2E in CE UI paths. |
| **UI `redirect_to`** | Ember `router.transitionTo` / `replaceWith` — in-app routes only; not an external open redirect. |
| **OIDC callback `postMessage`** | Targets `window.origin` only; parent checks `event.origin`, `isTrusted`, `source === 'oidc-callback'`. |
| **Service worker token handoff** | Raft snapshot SW asks page for token over MessageChannel; same-origin SW only. No cross-origin leak without prior XSS/SW takeover. |
| **Swagger / OpenAPI explorer** | `requestInterceptor` always attaches `X-Vault-Token`, including `loadSpec` fetches; DownloadUrl plugin can load alternate URLs. Requires victim to paste/load attacker URL in explorer → **near-miss** (social-engineering / self-target), not counted as unsolicited E2E. |
| **physical/** | File `validatePath` rejects `..`; Go 1.22 `filepath.Join` does not drop the data-dir prefix on absolute second segments the way older folklore suggests. CouchDB `PathEscape` inconsistency is internal-key only (barrier keys), not low-priv remote. Consul/etcd/S3/GCS endpoints are admin config (prior SSRF dismissals). Raft join SSRF skipped. |
| **shamir/** | `Split` uses `crypto/rand` for polynomial coefficients; `math/rand` only for share x-coordinates. Predictable x tags alone do not recover the secret → below medium. |
| **command / seal / PGP** | HTTP init/rekey/generate-root take base64 PGP material; Keybase fetch + `os.Open` of key files are **CLI-local** (`helper/pgpkeys`). No new remote seal/unseal authz bypass beyond skipped generate-root/rekey DoS. |
| **identitytpl beyond slash** | ACL slash + JSON per-group unquoted injection already documented; nested `{{` rejected; entity/alias metadata go through JSON quoting in JSON mode. |
| **certutil** | Parse/compare/helpers only; cert-auth CN / renew-AND issues already documented elsewhere. |
| **path.Clean vs ACL** | `encryptPath`/`paths.Clean` lives in `sdk/helper/keysutil` (KVv2 class — skipped). Mount paths use `validateMountPath` (Clean must match). No second Clean/ACL mismatch E2E found in-tree. |

---

## Best near-misses (failed medium+ E2E bar)

| # | Candidate | Why it fails |
| --- | --- |
| 1 | **Swagger DownloadUrl + token header on `loadSpec`** | Real credential exfil if victim loads attacker OpenAPI URL in API Explorer; needs intentional explorer misuse (UI:R), not a drive-by link alone. |
| 2 | **OIDC UI `_handleError` → `decodedRedirect` for non-special-cased errors** | Most authorize errors occur only after `validRedirect`. `server_error` during `clientByID` is before allow-list, but not attacker-triggerable on a healthy node. |
| 3 | **`sanitized-html` catch returns unsanitized string** | Requires DOMPurify `sanitize` to throw; not demonstrated. |
| 4 | **CouchDB put/rev URL without re-escape** | Callers pass `PathEscape`’d IDs; physical keys are barrier-controlled, not low-priv HTTP path segments. |
| 5 | **Shamir `math/rand` x-coordinates** | Does not yield secret recovery without threshold shares / poly secrecy. |
| 6 | **Custom-message `javascript:` / external `href`** | Enterprise custom messages; author needs message-admin ACL (admin trust / stored XSS class already bounded). |
| 7 | **Service worker `getToken` listener** | Same-origin SW design; collapses into XSS if abused. |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **1** — UI Identity OIDC `prompt=none` open redirect (`ui/app/routes/vault/cluster/oidc-provider.js`) |
| Skip / already-documented items honored | KVv2 `../`, identitytpl slash/JSON groups, ACME/raft SSRF, seal DoS, CORS, Keybase admin dial, etc. |
