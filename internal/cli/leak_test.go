package cli

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
	"github.com/cymon1997/authenticator-cli/internal/vault"
)

// TestFailurePathsLeakNoSecret closes N1.4 for the paths the per-command leak tests don't reach
// with an account in the vault: every command that opens the vault, run against a wrong keychain
// key and against a modified vault, and doctor with warnings. h.run fails the test if any seed,
// passphrase or the URI fed on stdin reaches stdout or stderr, the AUTHCLI_DEBUG chain included.
func TestFailurePathsLeakNoSecret(t *testing.T) {
	setup := func(t *testing.T) (*harness, string) {
		h := seeded(t, fixtures)
		h.env["AUTHCLI_DEBUG"] = "1"
		extra := newSeed(t)
		extra.watch(h)
		h.secrets = append(h.secrets, backupPass)
		backup := filepath.Join(t.TempDir(), "backup.authcli")
		h.answers = []string{backupPass, backupPass}
		if code, _, stderr := h.run("export", "-o", backup); code != ExitOK {
			t.Fatalf("export: exit %d: %s", code, stderr)
		}
		h.stdin = extra.uri("Extra", "extra@example.com")
		return h, backup
	}
	// Every command that opens the vault, with what it asks for if it gets that far.
	commands := func(backup string) []struct {
		args    []string
		answers []string
	} {
		return []struct {
			args    []string
			answers []string
		}{
			{[]string{"ls"}, nil},
			{[]string{"ls", "--json"}, nil},
			{[]string{"code", "alice"}, nil},
			{[]string{"code", "--copy", "alice"}, nil},
			{[]string{"watch"}, nil},
			{[]string{"rename", "alice", "--issuer", "Renamed"}, nil},
			{[]string{"tag", "alice", "--add", "x"}, nil},
			{[]string{"rm", "alice", "--yes"}, nil},
			{[]string{"add", "--uri-file", "-"}, nil},
			{[]string{"import", "-"}, nil},
			{[]string{"export", "-o", filepath.Join(filepath.Dir(backup), "again.authcli")}, []string{backupPass, backupPass}},
			{[]string{"import-backup", backup}, []string{backupPass}},
		}
	}

	t.Run("wrong keychain key", func(t *testing.T) {
		h, backup := setup(t)
		other := make([]byte, 32)
		if _, err := rand.Read(other); err != nil {
			t.Fatal(err)
		}
		if err := keyring.Set("authcli", "vault-key", base64.StdEncoding.EncodeToString(other)); err != nil {
			t.Fatal(err)
		}
		for _, c := range commands(backup) {
			h.answers = c.answers
			if code, _, stderr := h.run(c.args...); code != ExitLocked {
				t.Errorf("%v: exit %d, want %d: %s", c.args, code, ExitLocked, stderr)
			}
		}
		if code, _, _ := h.run("doctor"); code != ExitError {
			t.Errorf("doctor: exit %d, want %d", code, ExitError)
		}
		if code, stdout, stderr := h.run("__complete", "accounts"); code != ExitError || stdout+stderr != "" {
			t.Errorf("__complete: exit %d, output %q %q, want a silent %d", code, stdout, stderr, ExitError)
		}
	})

	t.Run("modified vault", func(t *testing.T) {
		h, backup := setup(t)
		path := filepath.Join(h.dir, vault.VaultFile)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		data[len(data)/2] ^= 0x01
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, c := range commands(backup) {
			h.answers = c.answers
			if code, _, stderr := h.run(c.args...); code != ExitLocked {
				t.Errorf("%v: exit %d, want %d: %s", c.args, code, ExitLocked, stderr)
			}
		}
		if code, _, _ := h.run("doctor"); code != ExitError {
			t.Errorf("doctor: exit %d, want %d", code, ExitError)
		}
		if code, stdout, stderr := h.run("__complete", "accounts"); code != ExitError || stdout+stderr != "" {
			t.Errorf("__complete: exit %d, output %q %q, want a silent %d", code, stdout, stderr, ExitError)
		}
	})

	t.Run("doctor with warnings", func(t *testing.T) {
		h := seeded(t, fixtures)
		h.env["AUTHCLI_DEBUG"] = "1"
		h.disk = keyprov.DiskPlain
		if err := os.Chmod(h.dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(h.dir, vault.VaultFile), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, stdout, _ := h.run("doctor"); code != ExitError {
			t.Errorf("doctor: exit %d, want %d: %s", code, ExitError, stdout)
		}
	})
}
