// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package transit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/require"
)

func decodeBackupMap(t *testing.T, backupB64 string) map[string]interface{} {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(backupB64)
	require.NoError(t, err)
	var m map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &m))
	return m
}

func encodeBackupMap(t *testing.T, m map[string]interface{}) string {
	t.Helper()
	raw, err := json.Marshal(m)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(raw)
}

func createExportableBackup(t *testing.T, b *backend, s logical.Storage, name string) string {
	t.Helper()
	ctx := context.Background()
	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "keys/" + name,
		Storage:   s,
		Data: map[string]interface{}{
			"type":                   "aes256-gcm96",
			"exportable":             true,
			"allow_plaintext_backup": true,
		},
	})
	require.NoError(t, err)
	require.True(t, resp == nil || !resp.IsError(), "create key %s: %#v", name, resp)

	bak, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "backup/" + name,
		Storage:   s,
	})
	require.NoError(t, err)
	require.False(t, bak.IsError(), "backup %s: %#v", name, bak)
	return bak.Data["backup"].(string)
}

func TestIndependent_Transit_RestoreBlobNameOverwritesOtherKey(t *testing.T) {
	ctx := context.Background()
	b, s := createBackendWithStorage(t)

	_, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "keys/victim",
		Storage:   s,
		Data:      map[string]interface{}{"type": "aes256-gcm96"},
	})
	require.NoError(t, err)

	encResp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "encrypt/victim",
		Storage:   s,
		Data: map[string]interface{}{
			"plaintext": base64.StdEncoding.EncodeToString([]byte("victim-secret")),
		},
	})
	require.NoError(t, err)
	require.False(t, encResp.IsError())
	victimCT := encResp.Data["ciphertext"].(string)

	backupB64 := createExportableBackup(t, b, s, "attacker")
	blob := decodeBackupMap(t, backupB64)
	policy := blob["policy"].(map[string]interface{})
	policy["name"] = "victim"
	policy["storage_prefix"] = ""

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "restore",
		Storage:   s,
		Data: map[string]interface{}{
			"backup": encodeBackupMap(t, blob),
			"force":  true,
		},
	})
	require.NoError(t, err)
	require.True(t, resp == nil || !resp.IsError(), "restore failed: resp=%#v err=%v", resp, err)

	decResp, decErr := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "decrypt/victim",
		Storage:   s,
		Data:      map[string]interface{}{"ciphertext": victimCT},
	})
	require.True(t, decErr != nil || (decResp != nil && decResp.IsError()),
		"victim ciphertext still decryptable after blob-name restore overwrite: resp=%#v err=%v", decResp, decErr)
}

func TestIndependent_Transit_RestoreStoragePrefixWritesUnexpectedPath(t *testing.T) {
	ctx := context.Background()
	b, s := createBackendWithStorage(t)

	backupB64 := createExportableBackup(t, b, s, "attacker")
	blob := decodeBackupMap(t, backupB64)
	policy := blob["policy"].(map[string]interface{})
	policy["storage_prefix"] = "policy/victim/.."

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "restore/decoy",
		Storage:   s,
		Data: map[string]interface{}{
			"backup": encodeBackupMap(t, blob),
			"force":  true,
		},
	})
	require.NoError(t, err)
	require.True(t, resp == nil || !resp.IsError(), "restore failed: resp=%#v err=%v", resp, err)

	decoy, err := s.Get(ctx, "policy/decoy")
	require.NoError(t, err)
	require.Nil(t, decoy, "named restore should have written policy/decoy if prefix were ignored")

	redirected, err := s.Get(ctx, "policy/policy/decoy")
	require.NoError(t, err)
	require.NotNil(t, redirected, "storage_prefix from backup blob redirected Persist away from policy/decoy")
}
