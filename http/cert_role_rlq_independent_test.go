// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package http

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hashicorp/vault/api"
	"github.com/hashicorp/vault/builtin/credential/cert"
	"github.com/hashicorp/vault/helper/namespace"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/hashicorp/vault/vault"
	"github.com/stretchr/testify/require"
)

// TestIndependent_CertAuthRoleRLQBypassedBecauseRoleResolveLacksTLSConn
// documents that HTTP rate-limit role resolution never attaches the TLS
// client certificate. Cert auth ResolveRole requires req.Connection, so
// the resolved role is always empty and a role-scoped RLQ never matches.
func TestIndependent_CertAuthRoleRLQBypassedBecauseRoleResolveLacksTLSConn(t *testing.T) {
	coreConfig := &vault.CoreConfig{
		CredentialBackends: map[string]logical.Factory{
			"cert": cert.Factory,
		},
	}
	cluster := vault.NewTestCluster(t, coreConfig, &vault.TestClusterOptions{
		HandlerFunc:     Handler,
		NoDefaultQuotas: true,
	})
	cluster.Start()
	defer cluster.Cleanup()

	core := cluster.Cores[0].Core
	root := cluster.Cores[0].Client
	vault.TestWaitActive(t, core)

	clientCertPEM, clientKeyPEM := mustMakeClientCertFromClusterCA(t, cluster)

	require.NoError(t, root.Sys().EnableAuthWithOptions("cert", &api.EnableAuthOptions{Type: "cert"}))
	_, err := root.Logical().Write("auth/cert/certs/web", map[string]interface{}{
		"certificate":          string(cluster.CACertPEM),
		"allowed_common_names": "client.example.com",
		"token_policies":       "default",
	})
	require.NoError(t, err)

	_, err = root.Logical().Write("sys/quotas/rate-limit/cert-web", map[string]interface{}{
		"path":     "auth/cert/",
		"role":     "web",
		"rate":     1,
		"interval": 3600,
	})
	require.NoError(t, err)

	loginClient := mustCertLoginClient(t, cluster, clientCertPEM, clientKeyPEM)

	// Role resolution during the HTTP quota check has no TLS connection, so
	// cert ResolveRole cannot identify role "web".
	role := core.DetermineRoleFromLoginRequestFromReader(
		namespace.RootContext(nil),
		"auth/cert/",
		http.NoBody,
	)
	require.Equal(t, "", role, "cert role resolution without Connection must fail closed to empty role")

	first, err := loginClient.Logical().Write("auth/cert/login", map[string]interface{}{})
	require.NoError(t, err)
	require.NotNil(t, first)
	require.NotNil(t, first.Auth)
	require.NotEmpty(t, first.Auth.ClientToken)

	second, err := loginClient.Logical().Write("auth/cert/login", map[string]interface{}{})
	require.NoError(t, err, "second cert login should succeed if the role-scoped RLQ never matched")
	require.NotNil(t, second)
	require.NotNil(t, second.Auth)
	require.NotEmpty(t, second.Auth.ClientToken)

	// Control: a mount-scoped RLQ on the same path does not need a role and
	// must still throttle the next login.
	_, err = root.Logical().Write("sys/quotas/rate-limit/cert-mount", map[string]interface{}{
		"path":     "auth/cert/",
		"rate":     1,
		"interval": 3600,
	})
	require.NoError(t, err)

	third, err := loginClient.Logical().Write("auth/cert/login", map[string]interface{}{})
	require.NoError(t, err, "first login after installing the mount RLQ consumes the new quota")
	require.NotNil(t, third)
	require.NotNil(t, third.Auth)

	_, err = loginClient.Logical().Write("auth/cert/login", map[string]interface{}{})
	require.Error(t, err, "mount-scoped RLQ should reject the subsequent cert login")
}

func mustMakeClientCertFromClusterCA(t *testing.T, cluster *vault.TestCluster) (certPEM, keyPEM []byte) {
	t.Helper()

	caBlock, _ := pem.Decode(cluster.CACertPEM)
	require.NotNil(t, caBlock)
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	require.NoError(t, err)

	keyBlock, _ := pem.Decode(cluster.CAKeyPEM)
	require.NotNil(t, keyBlock)
	caKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		parsed, err2 := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		require.NoError(t, err2)
		var ok bool
		caKey, ok = parsed.(*ecdsa.PrivateKey)
		require.True(t, ok, "cluster CA key is not ECDSA")
	}

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	clientTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "client.example.com"},
		DNSNames:     []string{"client.example.com"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTmpl, caCert, clientKey.Public(), caKey)
	require.NoError(t, err)
	clientKeyDER, err := x509.MarshalECPrivateKey(clientKey)
	require.NoError(t, err)

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: clientKeyDER})
	return certPEM, keyPEM
}

func mustCertLoginClient(t *testing.T, cluster *vault.TestCluster, certPEM, keyPEM []byte) *api.Client {
	t.Helper()

	dir := t.TempDir()
	certFile := filepath.Join(dir, "client.pem")
	keyFile := filepath.Join(dir, "client.key")
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))

	cfg := api.DefaultConfig()
	require.NoError(t, cfg.Error)
	cfg.Address = cluster.Cores[0].Client.Address()
	cfg.MaxRetries = 0
	require.NoError(t, cfg.ConfigureTLS(&api.TLSConfig{
		CACert:     cluster.GetCACertPEMFile(),
		ClientCert: certFile,
		ClientKey:  keyFile,
	}))

	client, err := api.NewClient(cfg)
	require.NoError(t, err)
	return client
}
