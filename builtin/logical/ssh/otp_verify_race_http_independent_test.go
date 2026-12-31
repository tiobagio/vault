// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package ssh

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/vault/api"
	vaulthttp "github.com/hashicorp/vault/http"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/hashicorp/vault/vault"
	"github.com/stretchr/testify/require"
)

func TestIndependent_SSH_OTP_HTTPUnauthConcurrentVerify(t *testing.T) {
	coreConfig := &vault.CoreConfig{
		LogicalBackends: map[string]logical.Factory{
			"ssh": Factory,
		},
	}
	cluster := vault.NewTestCluster(t, coreConfig, &vault.TestClusterOptions{
		HandlerFunc: vaulthttp.Handler,
	})
	cluster.Start()
	defer cluster.Cleanup()

	client := cluster.Cores[0].Client
	require.NoError(t, client.Sys().Mount("ssh", &api.MountInput{Type: "ssh"}))

	_, err := client.Logical().Write("ssh/roles/otp-role", map[string]interface{}{
		"key_type":     "otp",
		"default_user": "alice",
		"cidr_list":    "127.0.0.1/32",
	})
	require.NoError(t, err)

	cred, err := client.Logical().Write("ssh/creds/otp-role", map[string]interface{}{
		"username": "alice",
		"ip":       "127.0.0.1",
	})
	require.NoError(t, err)
	otp := cred.Data["key"].(string)
	require.NotEmpty(t, otp)

	var success atomic.Int64
	for attempt := 0; attempt < 25 && success.Load() < 2; attempt++ {
		if attempt > 0 {
			cred, err = client.Logical().Write("ssh/creds/otp-role", map[string]interface{}{
				"username": "alice",
				"ip":       "127.0.0.1",
			})
			require.NoError(t, err)
			otp = cred.Data["key"].(string)
		}

		success.Store(0)
		var wg sync.WaitGroup
		const workers = 32
		wg.Add(workers)
		for i := 0; i < workers; i++ {
			go func() {
				defer wg.Done()
				unauth, err := client.Clone()
				if err != nil {
					return
				}
				unauth.ClearToken()
				resp, err := unauth.Logical().Write("ssh/verify", map[string]interface{}{
					"otp": otp,
				})
				if err == nil && resp != nil {
					if user, _ := resp.Data["username"].(string); user == "alice" {
						success.Add(1)
					}
				}
			}()
		}
		wg.Wait()
	}

	require.Greater(t, success.Load(), int64(1),
		fmt.Sprintf("unauthenticated concurrent OTP verify succeeded %d times for one OTP", success.Load()))
}
