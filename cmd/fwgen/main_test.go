package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mintedlabs/fwgen/firewall"
)

const hostTOML = "icmp = \"all\"\n[[input]]\nproto = \"udp\"\nports = [51820]\n"

func writeHost(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "firewall.toml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	return path
}

func render(t *testing.T) string {
	t.Helper()
	h, err := firewall.Parse([]byte(hostTOML))
	require.NoError(t, err)
	want, err := firewall.Render(h)
	require.NoError(t, err)
	return want
}

func TestFwgenPrintsRuleset(t *testing.T) {
	var stdout, stderr bytes.Buffer
	require.NoError(t, run([]string{writeHost(t, hostTOML)}, &stdout, &stderr))
	assert.Equal(t, render(t), stdout.String())
	assert.Empty(t, stderr.String())
}

// TestFwgenWritesOwnerOnlyFile checks -o writes the ruleset with mode 0600, including over
// an existing file with a wider mode.
func TestFwgenWritesOwnerOnlyFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "host.nft")
	require.NoError(t, os.WriteFile(out, []byte("old"), 0o644))
	var stdout, stderr bytes.Buffer
	require.NoError(t, run([]string{"-o", out, writeHost(t, hostTOML)}, &stdout, &stderr))
	got, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Equal(t, render(t), string(got))
	info, err := os.Stat(out)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	assert.Empty(t, stdout.String())
}

func TestFwgenVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	require.NoError(t, run([]string{"-version"}, &stdout, &stderr))
	assert.Equal(t, version+"\n", stdout.String())
	assert.Empty(t, stderr.String())
}

func TestFwgenRejects(t *testing.T) {
	bad := writeHost(t, "icmp = \"some\"\n")
	for _, tc := range []struct {
		name string
		args []string
		err  string
	}{
		{"no file", nil, "usage"},
		{"two files", []string{"a", "b"}, "usage"},
		{"missing file", []string{"/nonexistent/firewall.toml"}, "no such file"},
		{"invalid data names the file", []string{bad}, bad + `: icmp "some"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			require.ErrorContains(t, run(tc.args, &stdout, &stderr), tc.err)
			assert.Empty(t, stdout.String())
		})
	}
}
