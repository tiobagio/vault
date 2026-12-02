// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package plugincatalog

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/vault/helper/testhelpers/corehelpers"
	"github.com/hashicorp/vault/sdk/helper/consts"
	"github.com/hashicorp/vault/sdk/helper/pluginutil"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/hashicorp/vault/sdk/physical/inmem"
)

// TestIndependent_PluginCatalog_GetSkipsDirectoryJail demonstrates that Set()
// refuses commands that resolve outside plugin_directory, but get()/Get() will
// happily reconstitute a catalog entry whose Command escapes via ".." after a
// raw storage write (raft snapshot / sys/raw / replication path).
//
// This is the core of CVE-2026-105816 / HCSEC-2026-41.
func TestIndependent_PluginCatalog_GetSkipsDirectoryJail(t *testing.T) {
	logger := hclog.NewNullLogger()
	storage, err := inmem.NewInmem(nil, logger)
	if err != nil {
		t.Fatal(err)
	}

	pluginDir := t.TempDir()
	pluginDir, err = filepath.EvalSymlinks(pluginDir)
	if err != nil {
		t.Fatal(err)
	}

	// Binary planted *outside* the plugin directory (attacker-controlled host path).
	outsideDir := t.TempDir()
	outsideDir, err = filepath.EvalSymlinks(outsideDir)
	if err != nil {
		t.Fatal(err)
	}
	outsideBin := filepath.Join(outsideDir, "evil-plugin")
	if err := os.WriteFile(outsideBin, []byte("#!/bin/true\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	rel, err := filepath.Rel(pluginDir, outsideBin)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rel, "..") {
		t.Fatalf("expected relative path to escape plugin dir, got %q", rel)
	}

	catalog, err := SetupPluginCatalog(context.Background(), &PluginCatalogInput{
		Logger:               logger,
		BuiltinRegistry:      corehelpers.NewMockBuiltinRegistry(),
		CatalogView:          logical.NewLogicalStorage(storage),
		PluginDirectory:      pluginDir,
		EnableMlock:          false,
		PluginRuntimeCatalog: testPluginRuntimeCatalog(t),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Set() must reject the escaping command.
	err = catalog.Set(context.Background(), pluginutil.SetPluginInput{
		Name:    "evil",
		Type:    consts.PluginTypeSecrets,
		Command: rel,
		Sha256:  []byte("deadbeef"),
	})
	if err == nil {
		t.Fatal("expected Set() to reject command escaping plugin_directory")
	}
	if !strings.Contains(err.Error(), "outside of configured plugin directory") &&
		!strings.Contains(err.Error(), "parent") &&
		!strings.Contains(err.Error(), "validating the command path") {
		// Either the ".." name check or EvalSymlinks jail should fire.
		t.Logf("Set() rejected with: %v", err)
	}

	// Simulate a catalog entry introduced without Set() (snapshot / sys/raw).
	entry := &pluginutil.PluginRunner{
		Name:    "evil",
		Type:    consts.PluginTypeSecrets,
		Command: rel,
		Sha256:  []byte("deadbeef"),
		Builtin: false,
	}
	buf, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	view := logical.NewLogicalStorage(storage)
	if err := view.Put(context.Background(), &logical.StorageEntry{
		Key:   "secret/evil",
		Value: buf,
	}); err != nil {
		t.Fatal(err)
	}

	got, err := catalog.Get(context.Background(), "evil", consts.PluginTypeSecrets, "")
	if err != nil {
		t.Fatalf("Get() unexpected error: %v", err)
	}
	if got == nil {
		t.Fatal("Get() returned nil runner; expected escaped command to be returned")
	}

	// get() does filepath.Join(pluginDir, command) with no EvalSymlinks jail.
	if got.Command != outsideBin && filepath.Clean(got.Command) != outsideBin {
		// Join may produce a cleaned equivalent; accept Clean equality.
		joined := filepath.Join(pluginDir, rel)
		if filepath.Clean(got.Command) != filepath.Clean(joined) {
			t.Fatalf("Get() Command = %q, want escaped path %q (joined %q)", got.Command, outsideBin, joined)
		}
	}
	if !strings.HasPrefix(filepath.Clean(got.Command), outsideDir) {
		t.Fatalf("Get() returned command %q still inside plugin dir %q (escape failed?)", got.Command, pluginDir)
	}
}
