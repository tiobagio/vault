// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package ssh

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/require"
)

// delayOTPStorage widens the Get-then-Delete window in OTP verify so the
// missing per-OTP lock is observable without relying on scheduler luck.
type delayOTPStorage struct {
	logical.Storage
	delay time.Duration
}

func (d *delayOTPStorage) Get(ctx context.Context, key string) (*logical.StorageEntry, error) {
	entry, err := d.Storage.Get(ctx, key)
	if err == nil && entry != nil && len(key) >= 4 && key[:4] == "otp/" {
		time.Sleep(d.delay)
	}
	return entry, err
}

func setupOTPBackend(t *testing.T, storage logical.Storage) logical.Backend {
	t.Helper()
	config := logical.TestBackendConfig()
	config.StorageView = storage
	b, err := Factory(context.Background(), config)
	require.NoError(t, err)
	return b
}

func TestIndependent_SSH_OTP_ConcurrentVerifyReuse(t *testing.T) {
	runConcurrentOTPVerify(t, 50*time.Millisecond)
}

func TestIndependent_SSH_OTP_ConcurrentVerifyReuse_NoArtificialDelay(t *testing.T) {
	// Repeat to catch the natural Get/Delete race without widening the window.
	for i := 0; i < 40; i++ {
		if runConcurrentOTPVerify(t, 0) {
			return
		}
	}
	t.Fatal("no concurrent OTP reuse observed in 40 attempts without artificial delay")
}

func runConcurrentOTPVerify(t *testing.T, delay time.Duration) bool {
	t.Helper()
	ctx := context.Background()
	inner := &logical.InmemStorage{}
	var storage logical.Storage = inner
	if delay > 0 {
		storage = &delayOTPStorage{Storage: inner, delay: delay}
	}
	b := setupOTPBackend(t, storage)

	_, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "roles/otp-role",
		Storage:   storage,
		Data: map[string]interface{}{
			"key_type":     "otp",
			"default_user": "alice",
			"cidr_list":    "127.0.0.1/32",
		},
	})
	require.NoError(t, err)

	credResp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "creds/otp-role",
		Storage:   storage,
		Data: map[string]interface{}{
			"username": "alice",
			"ip":       "127.0.0.1",
		},
	})
	require.NoError(t, err)
	require.NotNil(t, credResp)
	require.False(t, credResp.IsError(), "creds error: %v", credResp)
	otp, ok := credResp.Data["key"].(string)
	require.True(t, ok)
	require.NotEmpty(t, otp)

	const workers = 8
	var success atomic.Int64
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.UpdateOperation,
				Path:      "verify",
				Storage:   storage,
				Data: map[string]interface{}{
					"otp": otp,
				},
			})
			if err == nil && resp != nil && !resp.IsError() {
				if user, _ := resp.Data["username"].(string); user == "alice" {
					success.Add(1)
				}
			}
		}()
	}
	wg.Wait()

	if delay > 0 {
		require.Greater(t, success.Load(), int64(1),
			"OTP verify is not one-time: %d concurrent verify requests succeeded for the same OTP", success.Load())
	}
	return success.Load() > 1
}

func TestIndependent_SSH_OTP_SequentialVerifyIsOneTime(t *testing.T) {
	ctx := context.Background()
	storage := &logical.InmemStorage{}
	b := setupOTPBackend(t, storage)

	_, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "roles/otp-role",
		Storage:   storage,
		Data: map[string]interface{}{
			"key_type":     "otp",
			"default_user": "alice",
			"cidr_list":    "127.0.0.1/32",
		},
	})
	require.NoError(t, err)

	credResp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "creds/otp-role",
		Storage:   storage,
		Data: map[string]interface{}{
			"username": "alice",
			"ip":       "127.0.0.1",
		},
	})
	require.NoError(t, err)
	otp := credResp.Data["key"].(string)

	first, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "verify",
		Storage:   storage,
		Data:      map[string]interface{}{"otp": otp},
	})
	require.NoError(t, err)
	require.False(t, first.IsError())

	second, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "verify",
		Storage:   storage,
		Data:      map[string]interface{}{"otp": otp},
	})
	require.NoError(t, err)
	require.True(t, second.IsError(), "second sequential verify must fail")
}
