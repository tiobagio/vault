# AppSec review — PKI / transit / SSH / AWS / DB plugins / cloud secrets / sys (2026-12-31)

**Tree:** `/agent/repos/vault` @ `f47058dfcad6edc99bb64c4320a81c01a8faaa04`  
**Thoroughness:** very thorough  
**Bar:** NEW medium/high/critical with a concrete E2E attack path, **not** already under `security-findings/*.md`.

**Skip list honored:** ACME SSRF, ACME SAN, Postgres schema SQLi, HANA/MSSQL username SQLi, OpenLDAP LDIF DisplayName, SSH empty/comma principals, KVv2 `../`, Elasticsearch `path.Join` username traversal, OIDC JSON group claim injection, templated ACL slash, audit device RCE, plugin catalog jail, raft join SSRF.

**Attacker model:** unauthenticated OR authenticated low-priv client. Admin-configured URLs and restore/backup ACLs treated as privileged.

---

## Verdict

**One new validated Medium finding:** SSH secrets engine OTP verify is not atomic, so concurrent unauthenticated `ssh/verify` requests can consume the same one-time password more than once.

No additional new medium+ issues were validated in PKI (non-ACME), Transit crypto, AWS STS, database plugins beyond skipped sinks, RabbitMQ/Consul/Nomad, Terraform/GCP/Azure/GCP KMS plugins, `logical_system` config/reload/well-known, or default-on identity-template interpolation.

---

## Finding 1 — SSH OTP verify race allows one-time password reuse (Medium)

| Field | Value |
| --- | --- |
| **Title** | SSH secrets engine `verify` Get-then-Delete race lets the same OTP succeed more than once |
| **Severity** | **Medium** |
| **Attacker** | Unauthenticated caller who possesses a live SSH OTP (the OTP is a bearer secret issued to a Vault client and presented to the SSH host agent) |
| **Controlled input** | OTP value posted to `ssh/verify` |
| **Reach** | `ssh/verify` is `Unauthenticated`; concurrent requests hit `pathVerifyWrite` |
| **Impact** | Breaks the one-time property of SSH OTP credentials. Two (or more) concurrent verifies return the bound username/IP, so two SSH authentications can succeed from a single OTP |
| **Primary location** | `builtin/logical/ssh/path_verify.go` |

### Attack path

1. Operator mounts the SSH secrets engine and creates an OTP role (`key_type=otp`) with a CIDR allow-list.
2. A low-priv client that can read `ssh/creds/<role>` receives OTP `K` bound to username `alice` and IP `127.0.0.1`.
3. The Vault SSH agent on the target host (or any other party that obtained `K`) POSTs `ssh/verify` with `otp=K`. That endpoint is unauthenticated by design.
4. `pathVerifyWrite` loads `otp/<salt(K)>`, then deletes it, then returns username/IP. There is no per-OTP lock around that sequence.
5. Two concurrent verify requests both observe the OTP entry before either delete lands. Both return HTTP 200 with `username=alice`.
6. Sequential verify after the first success still fails (`OTP not found`), so the bug is specifically the missing atomic consume.

Upstream Vault 2.2.3 (2026-12-21) later fixed this by sharing a per-OTP lock across create/verify/revoke. That lock is absent in this tree.

### Evidence

```53:96:builtin/logical/ssh/path_verify.go
func (b *backend) pathVerifyWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	otp := d.Get("otp").(string)
	// ...
	otpEntry, err := b.getOTP(ctx, req.Storage, otpSalted)
	if err != nil {
		return nil, err
	}
	if otpEntry == nil {
		return logical.ErrorResponse("OTP not found"), nil
	}

	// Delete the OTP if found. This is what makes the key an OTP.
	err = req.Storage.Delete(ctx, "otp/"+otpSalted)
	// ...
	return &logical.Response{
		Data: map[string]interface{}{
			"username":  otpEntry.Username,
			"ip":        otpEntry.IP,
			"role_name": otpEntry.RoleName,
		},
	}, nil
}
```

```42:46:builtin/logical/ssh/backend.go
		PathsSpecial: &logical.Paths{
			Unauthenticated: []string{
				"verify",
				"public_key",
			},
```

Independent tests (PASS):

- `go test ./builtin/logical/ssh/ -run TestIndependent_SSH_OTP -count=1`
  - `TestIndependent_SSH_OTP_ConcurrentVerifyReuse` — 8 concurrent backend verifies, with a widened Get window
  - `TestIndependent_SSH_OTP_ConcurrentVerifyReuse_NoArtificialDelay` — natural race, no storage delay
  - `TestIndependent_SSH_OTP_SequentialVerifyIsOneTime` — second sequential verify fails
  - `TestIndependent_SSH_OTP_HTTPUnauthConcurrentVerify` — unauthenticated HTTP `PUT /v1/ssh/verify` on a live test cluster; more than one success for one OTP

### Prerequisites

| Prerequisite | Required? |
| --- | --- |
| SSH secrets engine mounted with an OTP role | Yes |
| Possession of a live OTP | Yes |
| Concurrent `ssh/verify` requests | Yes |
| Vault token | No (`verify` is unauthenticated) |

### Notes

- OTP confidentiality is still required; this is not an unauthenticated OTP mint.
- Impact is reuse of a credential whose security contract is single use, including a race between the legitimate host agent and a second verifier that also holds the OTP.
- Distinct from skipped SSH empty/comma `valid_principals` issues (CA path).

---

## Near-misses (not counted as medium+ under the attacker model)

1. **Transit restore trusts `policy.name` and `policy.storage_prefix` inside the backup blob.**  
   Unnamed `transit/restore` uses the blob name and can `force`-overwrite another key. `Persist` writes `path.Join(storage_prefix, "policy", name)`, so a crafted prefix such as `policy/victim/..` stores the restored policy at `policy/policy/<name>` instead of `policy/<name>`. Independent tests: `TestIndependent_Transit_RestoreBlobNameOverwritesOtherKey`, `TestIndependent_Transit_RestoreStoragePrefixWritesUnexpectedPath`.  
   **Why not filed:** restore/backup are privileged key-management ACLs, outside the low-priv attacker model. Upstream 2.2.3 later added name/prefix validation.

2. **Database `config/:name` read returns unsanitized `connection_details` fields** (`tls_certificate_key`, `pem_bundle`, `pem_json`). Password / private_key / service_account_json are already stripped. Config read is admin, not creds-read.

3. **PKI `allowed_domains_template` / URI SAN templates and SSH identity templates** interpolate entity metadata only when the operator enables the template flag (defaults false). Same design/near-miss class as prior reviews.

4. **PKI `allow_token_displayname`** is not populated by current role create/patch field handling, so new roles do not enable DisplayName SAN matching.

5. **gcpkms `min_version` is documented as encryption/re-encryption only**; restricting decrypt of old versions is done by trim/destroy, not by decrypt-time enforcement when `key_version` is omitted.

6. **Cassandra/Influx/Snowflake/MySQL DisplayName metacharacters** remain quote/identifier near-misses under default truncation and single-statement drivers; skipped HANA/MSSQL/Postgres/ES classes were not re-filed.

7. **Well-known redirect `../` rewrite** remains latent; no in-tree `RequestWellKnownRedirect` registrant.

8. **SSH `lookup` lists roles for an IP without ACL filtering** — role-name disclosure, not credential minting.

---

## Scope covered with no new medium+ E2E

| Area | Result |
| --- | --- |
| PKI issue/sign (non-ACME, non-sign-verbatim) | Role domain/URI/IP/other-SAN checks hold; issuer path vs role issuer is ACL-scoped; templates are opt-in |
| Transit encrypt/decrypt/import/BYOK/export/backup | AES-GCM/ChaCha AEAD; export/backup gated by flags + ACL; batch stays on the named key |
| SSH CA beyond skipped principals | Critical options empty-list is documented; extensions fail closed; OTP race filed above |
| AWS secrets | `role_arn` exact allow-list; DisplayName normalized; STS endpoints admin-only |
| DB plugins cassandra/influx/snowflake/redis/mongodb/redshift/mysql | No new low-priv catalog/SQL E2E beyond skipped classes |
| RabbitMQ / Consul / Nomad | Role entitlements from privileged writers; rabbit-hole path-escapes names |
| Terraform / Azure / GCP / GCP KMS plugins | Creds mint role-configured tokens/SPs/keys; no creds-time URL or policy override |
| `logical_system` | Reload/config not unauthenticated; well-known sys APIs are ACL/list only |
| Identity templates | No default-on interpolation of attacker-writable entity metadata into PKI/SSH/DB privileged sinks |

---

## Summary

| Outcome | Detail |
| --- | --- |
| New validated medium+ | **SSH OTP verify race → OTP reuse (Medium)** |
| Near-misses | Transit restore blob name/prefix; DB config secret fields; opt-in identity templates |
| Tests | `builtin/logical/ssh/otp_verify_race_independent_test.go`, `builtin/logical/ssh/otp_verify_race_http_independent_test.go`, `builtin/logical/transit/restore_blob_independent_test.go` |
