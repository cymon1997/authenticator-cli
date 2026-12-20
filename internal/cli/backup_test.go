package cli

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
	"github.com/cymon1997/authenticator-cli/internal/otp"
	"github.com/cymon1997/authenticator-cli/internal/vault"
)

// These tests seal real backups at the production Argon2id cost (1 GiB, 4 passes; ADR 0001 D6):
// the test-only floor hook lives inside internal/vault, out of this package's reach on purpose.
// Each export or import costs about a second.

// Backup passphrases: made up for the suite, never anyone's real one.
const (
	backupPass      = "backup passphrase one"
	wrongBackupPass = "backup passphrase two"
)

// passphraseMachine is a second machine: its own data dir, a passphrase vault (so it shares
// nothing with the first machine's keychain), and no accounts. Create it before any keychain
// harness: newHarness resets go-keyring's mock.
func passphraseMachine(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.answers = []string{testPass, testPass}
	if code, _, stderr := h.run("init", "--backend", "passphrase"); code != ExitOK {
		t.Fatalf("init: %s", stderr)
	}
	return h
}

// openWith opens h's vault with its own backend, answering a passphrase prompt with testPass.
func (h *harness) openWith() *vault.Vault {
	h.t.Helper()
	var p keyprov.Provider = keyprov.NewKeychain()
	if h.backend() == keyprov.BackendPassphrase {
		p = keyprov.NewPassphrase(h.keyFile, func(context.Context, bool) ([]byte, error) { return []byte(testPass), nil })
	}
	v, err := vault.Open(context.Background(), h.dir, p)
	if err != nil {
		h.t.Fatalf("open vault: %v", err)
	}
	return v
}

// lsJSON runs `ls --json` on h.
func (h *harness) lsJSON() string {
	h.t.Helper()
	if h.backend() == keyprov.BackendPassphrase {
		h.answers = []string{testPass}
	}
	code, stdout, stderr := h.run("ls", "--json")
	if code != ExitOK {
		h.t.Fatalf("ls --json: exit %d: %s", code, stderr)
	}
	return stdout
}

// codesAt returns every account's code at a fixed time, keyed by issuer:account.
func (h *harness) codesAt(at time.Time) map[string]string {
	h.t.Helper()
	v := h.openWith()
	defer v.Close()
	out := map[string]string{}
	for _, a := range v.Accounts() {
		c, err := a.Code(at)
		if err != nil {
			h.t.Fatal(err)
		}
		out[a.ID()] = c
	}
	return out
}

func noPrompts(t *testing.T, h *harness) {
	t.Helper()
	if len(h.prompts) != 0 {
		t.Fatalf("prompted %q", h.prompts)
	}
}

// TestBackupMovesTheVault is F5's acceptance line: export on one machine, import on another,
// identical `ls --json` and identical codes at a fixed time.
func TestBackupMovesTheVault(t *testing.T) {
	dst := passphraseMachine(t)
	src := seeded(t, fixtures)
	dst.secrets = append(dst.secrets, src.secrets...)
	for _, h := range []*harness{src, dst} {
		// Every run checks no seed or passphrase reaches stdout or stderr, debug chain included.
		h.env["AUTHCLI_DEBUG"] = "1"
		h.secrets = append(h.secrets, backupPass, wrongBackupPass)
	}
	path := filepath.Join(t.TempDir(), "backup.authcli")

	src.answers = []string{backupPass, backupPass}
	code, stdout, stderr := src.run("export", "-o", path)
	if code != ExitOK {
		t.Fatalf("export: exit %d: %s", code, stderr)
	}
	if stdout != "" {
		t.Errorf("export wrote to stdout: %q", stdout)
	}
	mustContain(t, "stderr", stderr, "backed up 5 accounts to "+path+".")
	if !slices.Equal(src.prompts, []string{labelBackupPassphrase, labelRepeatBackupPassphrase}) {
		t.Errorf("prompts = %q", src.prompts)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup: %v, mode %v", err, fi.Mode().Perm())
	}
	cfg, err := vault.ReadConfig(src.dir)
	if err != nil || cfg.LastExportAt == nil {
		t.Fatalf("last_export_at not recorded: %v", err)
	}
	_, doctorOut, _ := src.run("doctor")
	mustContain(t, "doctor", doctorOut, "last backup: ")

	dst.answers = []string{backupPass, testPass}
	code, stdout, stderr = dst.run("import-backup", path)
	if code != ExitOK {
		t.Fatalf("import-backup: exit %d: %s", code, stderr)
	}
	if stdout != "" {
		t.Errorf("import-backup wrote to stdout: %q", stdout)
	}
	mustContain(t, "stderr", stderr, "added 5, skipped 0 (duplicate)")
	if !slices.Equal(dst.prompts, []string{labelBackupPassphrase, labelPassphrase}) {
		t.Errorf("prompts = %q", dst.prompts)
	}

	if a, b := src.lsJSON(), dst.lsJSON(); a != b {
		t.Fatalf("ls --json differs:\nsource %s\nrestored %s", a, b)
	}
	at := time.Date(2026, 12, 20, 3, 0, 13, 0, time.UTC)
	want, got := src.codesAt(at), dst.codesAt(at)
	if len(want) != len(fixtures) {
		t.Fatalf("source has %d codes", len(want))
	}
	for id, c := range want {
		if got[id] != c {
			t.Errorf("%s: restored code %q, want %q", id, got[id], c)
		}
	}

	// Again: everything is already there, so a merge skips it all and names what it skipped.
	before := dst.lsJSON()
	dst.answers = []string{backupPass, testPass}
	code, _, stderr = dst.run("import-backup", "--merge", path)
	if code != ExitOK {
		t.Fatalf("second import: exit %d: %s", code, stderr)
	}
	mustContain(t, "stderr", stderr, "added 0, skipped 5 (duplicate)", "skipped GitHub:alice@example.com: already in the vault", "--replace")
	if dst.lsJSON() != before {
		t.Fatal("a merge of duplicates changed the vault")
	}
}

func TestImportBackupFailsClosed(t *testing.T) {
	dst := passphraseMachine(t)
	src := seeded(t, fixtures[:2])
	for _, h := range []*harness{src, dst} {
		// Every run checks no seed or passphrase reaches stdout or stderr, debug chain included.
		h.env["AUTHCLI_DEBUG"] = "1"
		h.secrets = append(h.secrets, backupPass, wrongBackupPass)
	}
	path := filepath.Join(t.TempDir(), "backup.authcli")
	src.answers = []string{backupPass, backupPass}
	if code, _, stderr := src.run("export", "-o", path); code != ExitOK {
		t.Fatalf("export: %s", stderr)
	}
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	before := dst.lsJSON()

	t.Run("wrong passphrase", func(t *testing.T) {
		dst.answers = []string{wrongBackupPass}
		code, stdout, stderr := dst.run("import-backup", path)
		if code != ExitLocked || stdout != "" {
			t.Fatalf("exit %d, stdout %q", code, stdout)
		}
		mustContain(t, "stderr", stderr, "authcli: wrong passphrase.")
		if !slices.Equal(dst.prompts, []string{labelBackupPassphrase}) {
			t.Errorf("prompts = %q: the vault shouldn't be opened", dst.prompts)
		}
	})

	t.Run("tampered", func(t *testing.T) {
		for _, off := range []int{0, 8, 12, 30, 60, len(orig) / 2, len(orig) - 40, len(orig) - 1} {
			bad := slices.Clone(orig)
			bad[off] ^= 0x01
			if err := os.WriteFile(path, bad, 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, stderr := dst.run("import-backup", path)
			if code != ExitLocked {
				t.Fatalf("byte %d flipped: exit %d: %s", off, code, stderr)
			}
			mustContain(t, "stderr", stderr, "the backup is damaged or was modified. Nothing was imported.")
			noPrompts(t, dst) // refused before a passphrase is typed
		}
		if err := os.WriteFile(path, orig, 0o600); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("not a backup", func(t *testing.T) {
		code, _, stderr := dst.run("import-backup", filepath.Join(src.dir, vault.VaultFile))
		if code != ExitLocked {
			t.Fatalf("vault as backup: exit %d", code)
		}
		mustContain(t, "stderr", stderr, "the backup is damaged")
		code, _, stderr = dst.run("import-backup", filepath.Join(t.TempDir(), "missing.authcli"))
		if code != ExitError {
			t.Fatalf("missing: exit %d", code)
		}
		mustContain(t, "stderr", stderr, "there is no backup at ")
		noPrompts(t, dst)
	})

	t.Run("unsafe file", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "link.authcli")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := dst.run("import-backup", link)
		if code != ExitError {
			t.Fatalf("symlink: exit %d", code)
		}
		mustContain(t, "stderr", stderr, "the backup is a symlink")
		noPrompts(t, dst)
	})

	t.Run("no terminal", func(t *testing.T) {
		dst.noTTY = true
		defer func() { dst.noTTY = false }()
		code, _, stderr := dst.run("import-backup", path)
		if code != ExitLocked {
			t.Fatalf("exit %d", code)
		}
		mustContain(t, "stderr", stderr, "no terminal to ask for the backup passphrase")
	})

	if after := dst.lsJSON(); after != before {
		t.Fatal("a failed import changed the vault")
	}
	if got, _ := os.ReadFile(path); !slices.Equal(got, orig) {
		t.Fatal("a failed import changed the backup")
	}
}

func TestImportBackupReplace(t *testing.T) {
	src := passphraseMachine(t)
	dst := seeded(t, fixtures[:1]) // GitHub:alice, with its own secret
	path := filepath.Join(t.TempDir(), "backup.authcli")
	{
		// The backup holds GitHub:alice with another secret, and Mail:carol.
		v := src.openWith()
		for _, f := range []fixture{fixtures[0], fixtures[3]} {
			s := randomSecret(t)
			dst.secrets = append(dst.secrets, s.Base32(), string(s.Bytes()))
			if err := v.Add(otp.Account{Issuer: f.issuer, Name: f.name, Secret: s, Params: otp.DefaultParams()}, false); err != nil {
				t.Fatal(err)
			}
		}
		if err := v.Save(); err != nil {
			t.Fatal(err)
		}
		v.Close()
		// Same backup passphrase as the vault's: allowed, with a warning (C9).
		src.answers = []string{testPass, testPass, testPass}
		code, _, stderr := src.run("export", "-o", path)
		if code != ExitOK {
			t.Fatalf("export: %s", stderr)
		}
		mustContain(t, "stderr", stderr, "warning: the backup passphrase is the vault passphrase.")
	}
	at := time.Date(2026, 12, 20, 3, 0, 13, 0, time.UTC)
	localCode := dst.codesAt(at)["GitHub:alice@example.com"]

	dst.answers = []string{testPass, "n"}
	code, _, stderr := dst.run("import-backup", path, "--replace")
	if code != ExitError {
		t.Fatalf("declined: exit %d: %s", code, stderr)
	}
	mustContain(t, "stderr", stderr, "Nothing was imported.")
	if dst.prompts[1] != "Replace 1 account with the backup's? [y/N] " {
		t.Errorf("confirmation = %q", dst.prompts[1])
	}
	if ids := dst.ids(); len(ids) != 1 {
		t.Fatalf("declined replace changed the vault: %v", ids)
	}

	dst.answers = []string{testPass, "y"}
	code, _, stderr = dst.run("import-backup", "--replace", path)
	if code != ExitOK {
		t.Fatalf("replace: exit %d: %s", code, stderr)
	}
	mustContain(t, "stderr", stderr, "added 1, replaced 1")
	if ids := dst.ids(); !slices.Equal(ids, []string{"GitHub:alice@example.com[]", "Mail:carol@example.com[]"}) {
		t.Fatalf("after replace: %v", ids)
	}
	if dst.codesAt(at)["GitHub:alice@example.com"] == localCode {
		t.Error("replace kept the vault's secret")
	}
}

func TestExportRefusals(t *testing.T) {
	h := seeded(t, fixtures[:1])
	h.secrets = append(h.secrets, backupPass)
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.authcli")
	if err := os.WriteFile(existing, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		args    []string
		answers []string
		noTTY   bool
		code    int
		stderr  string
	}{
		{"no -o", []string{"export"}, nil, false, ExitError, "export needs -o FILE"},
		{"argument", []string{"export", "x"}, nil, false, ExitError, "export takes no arguments"},
		{"existing file", []string{"export", "-o", existing}, nil, false, ExitError, "already exists. Use --force"},
		{"directory", []string{"export", "-o", dir}, nil, false, ExitError, "is a directory"},
		{"no such directory", []string{"export", "-o", filepath.Join(dir, "nope", "b.authcli")}, nil, false, ExitError, "there is no directory"},
		{"short passphrase", []string{"export", "-o", filepath.Join(dir, "a.authcli")}, []string{"short"}, false, ExitError, "at least 12 characters"},
		{"mismatch", []string{"export", "-o", filepath.Join(dir, "a.authcli")}, []string{backupPass, backupPass + "x"}, false, ExitError, "don't match"},
		{"interrupted", []string{"export", "-o", filepath.Join(dir, "a.authcli")}, []string{"^C"}, false, ExitInterrupted, ""},
		{"no terminal", []string{"export", "-o", filepath.Join(dir, "a.authcli")}, nil, true, ExitLocked, "no terminal to ask for the backup passphrase"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h.answers, h.noTTY = tt.answers, tt.noTTY
			code, stdout, stderr := h.run(tt.args...)
			if code != tt.code || stdout != "" {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
			if tt.stderr != "" {
				mustContain(t, "stderr", stderr, tt.stderr)
			}
		})
	}
	h.noTTY = false
	if _, err := os.Stat(filepath.Join(dir, "a.authcli")); !os.IsNotExist(err) {
		t.Error("a refused export left a file")
	}
	if got, _ := os.ReadFile(existing); string(got) != "keep" {
		t.Error("a refused export changed the existing file")
	}
	if cfg, _ := vault.ReadConfig(h.dir); cfg.LastExportAt != nil {
		t.Error("a refused export recorded last_export_at")
	}

	// Before init, nothing is asked.
	empty := newHarness(t)
	code, _, stderr := empty.run("export", "-o", filepath.Join(dir, "a.authcli"))
	if code != ExitError || !strings.Contains(stderr, "Run \"authcli init\" first.") {
		t.Fatalf("before init: exit %d: %s", code, stderr)
	}
	noPrompts(t, empty)
	code, _, stderr = empty.run("import-backup", existing)
	if code != ExitError || !strings.Contains(stderr, "Run \"authcli init\" first.") {
		t.Fatalf("import before init: exit %d: %s", code, stderr)
	}

	for _, args := range [][]string{{"import-backup"}, {"import-backup", "a", "b"}, {"import-backup", "--merge", "--replace", existing}} {
		if code, _, _ := h.run(args...); code != ExitError {
			t.Errorf("%v: exit %d, want %d", args, code, ExitError)
		}
	}
	for _, cmd := range []string{"export", "import-backup"} {
		code, stdout, _ := h.run(cmd, "--help")
		if code != ExitOK || !strings.HasPrefix(stdout, "Usage: authcli "+cmd) {
			t.Errorf("%s --help: exit %d, %q", cmd, code, stdout)
		}
	}
}
