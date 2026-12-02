// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package quotas

import (
	"context"
	"testing"
	"time"

	log "github.com/hashicorp/go-hclog"
	"github.com/hashicorp/vault/helper/metricsutil"
	"github.com/hashicorp/vault/sdk/helper/logging"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/require"
)

// TestIndependent_FormURLEncodedBypassesRoleBasedRLQ documents that when the HTTP
// rate-limit wrapper fails to resolve a login role (empty Role — as happens when
// DetermineRoleFromLoginRequestFromReader JSON-decodes an application/x-www-form-
// urlencoded body), QueryQuota does not select a role-scoped rate-limit quota.
// A subsequent successful form parse + login therefore proceeds unthrottled by that
// role quota. See http/util.go rateLimitQuotaWrapping + vault/core.go
// DetermineRoleFromLoginRequestFromReader.
func TestIndependent_FormURLEncodedBypassesRoleBasedRLQ(t *testing.T) {
	leaseWalkFunc := func(context.Context, func(request *Request) bool) error {
		return nil
	}
	qm, err := NewManager(logging.NewVaultLogger(log.Trace), leaseWalkFunc, metricsutil.BlackholeSink(), true)
	require.NoError(t, err)

	view := &logical.InmemStorage{}
	require.NoError(t, qm.Setup(context.Background(), view, nil))

	const (
		nsPath    = ""
		mountPath = "auth/approle/"
		roleName  = "deploy"
	)

	// Only a role-scoped RLQ exists (common hardening for a hot AppRole).
	rlq := NewRateLimitQuota("approle-deploy", nsPath, mountPath, "", roleName, false, time.Second, 0, 1)
	require.NoError(t, qm.SetQuota(context.Background(), TypeRateLimit.String(), rlq, false))

	base := &Request{
		Type:          TypeRateLimit,
		Path:          "auth/approle/login",
		MountPath:     mountPath,
		NamespacePath: nsPath,
		ClientAddress: "203.0.113.10",
	}

	// Correct role resolution → quota matches.
	withRole := *base
	withRole.Role = roleName
	matched, err := qm.QueryQuota(&withRole)
	require.NoError(t, err)
	require.NotNil(t, matched, "expected role-based RLQ to match when Role is resolved")
	require.Equal(t, "approle-deploy", matched.QuotaName())

	// Empty Role simulates form-urlencoded body: JSON decode in
	// DetermineRoleFromLoginRequestFromReader fails → Role stays "".
	withoutRole := *base
	withoutRole.Role = ""
	matched, err = qm.QueryQuota(&withoutRole)
	require.NoError(t, err)
	require.Nil(t, matched, "role-based RLQ must NOT match when Role resolution failed (form-urlencoded bypass)")
}
