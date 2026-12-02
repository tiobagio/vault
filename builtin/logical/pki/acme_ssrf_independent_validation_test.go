// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package pki

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Independent validation of ACME HTTP-01 SSRF characteristics for CVE-2026-5052.
func TestIndependent_ACME_HTTP01_SSRF(t *testing.T) {
	t.Parallel()

	t.Run("direct_loopback_ip_literal_is_dialed", func(t *testing.T) {
		t.Parallel()

		var hits atomic.Int64
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				_, _ = w.Write([]byte("not-authz"))
			}),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go srv.Serve(ln)
		t.Cleanup(func() { _ = srv.Close() })

		addr := ln.Addr().String()
		ok, err := ValidateHTTP01Challenge(addr, "tok", "thumb", &acmeConfigEntry{})
		require.False(t, ok)
		require.Error(t, err)
		require.GreaterOrEqual(t, hits.Load(), int64(1), "loopback IP literal must be dialed")
	})

	t.Run("redirect_to_other_host_including_loopback_is_followed", func(t *testing.T) {
		t.Parallel()

		var internalHits atomic.Int64
		internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			internalHits.Add(1)
			_, _ = w.Write([]byte("internal-body-should-not-leak"))
		}))
		t.Cleanup(internal.Close)

		external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, internal.URL+"/.well-known/acme-challenge/tok", http.StatusFound)
		}))
		t.Cleanup(external.Close)

		host := strings.TrimPrefix(external.URL, "http://")
		ok, err := ValidateHTTP01Challenge(host, "tok", "thumb", &acmeConfigEntry{})
		require.False(t, ok)
		require.Error(t, err)
		require.GreaterOrEqual(t, internalHits.Load(), int64(1), "redirect to different host must be followed")
		require.NotContains(t, err.Error(), "internal-body-should-not-leak")
	})

	t.Run("body_not_in_error_but_dial_failure_detail_leaks", func(t *testing.T) {
		t.Parallel()

		secret := "CLOUD_METADATA_SECRET_SHOULD_NOT_APPEAR"
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, secret)
		}))
		t.Cleanup(ts.Close)

		host := strings.TrimPrefix(ts.URL, "http://")
		ok, err := ValidateHTTP01Challenge(host, "tok", "thumb", &acmeConfigEntry{})
		require.False(t, ok)
		require.Error(t, err)
		require.NotContains(t, err.Error(), secret)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := ln.Addr().String()
		require.NoError(t, ln.Close())

		_, fetchErr := ValidateHTTP01Challenge(addr, "tok", "thumb", &acmeConfigEntry{})
		require.Error(t, fetchErr)
		wrapped := fmt.Errorf("%w: error validating http-01 challenge id: %v; attempt failed", ErrIncorrectResponse, fetchErr)
		detail := TranslateErrorToErrorResponse(wrapped).Detail
		require.Contains(t, detail, addr)
		require.Contains(t, detail, "failed to fetch path")
	})

	t.Run("no_isValidChallengeIP_or_dialACMEValidationTarget_in_this_tree", func(t *testing.T) {
		// Presence check via compile-time absence: helpers from the CVE fix
		// are not defined here. Validate that dialer uses unrestricted DialContext.
		dialer, err := buildDialerConfig(&acmeConfigEntry{})
		require.NoError(t, err)
		require.NotNil(t, dialer.DialContext)
	})
}
