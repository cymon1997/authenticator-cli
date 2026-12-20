package vault

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/cymon1997/authenticator-cli/internal/keyprov/keyprovtest"
	"github.com/cymon1997/authenticator-cli/internal/otp"
)

// Test passphrases: made up for the suite, never anyone's real one.
var (
	backupPass = []byte("backup passphrase one")
	otherPass  = []byte("backup passphrase two")
)

// initVault is newVault plus the config.json init writes, which export updates.
func initVault(t *testing.T) (string, *keyprovtest.Memory) {
	t.Helper()
	dir, kp := newVault(t)
	if err := writeConfig(dir, Config{Backend: kp.Name(), CreatedAt: normalise(now())}); err != nil {
		t.Fatal(err)
	}
	return dir, kp
}

// exportTo writes a backup of the vault in dir to a fresh path and returns the path.
func exportTo(t *testing.T, dir string, v *Vault) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "backup.authcli")
	if _, err := v.Export(path, backupPass, false); err != nil {
		t.Fatalf("export: %v", err)
	}
	return path
}

func openBackup(t *testing.T, path string, pass []byte) Backup {
	t.Helper()
	f, err := LoadBackup(path)
	if err != nil {
		t.Fatalf("load backup: %v", err)
	}
	b, err := f.Open(pass)
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	return b
}

// sameAccounts compares every field a restore must keep, the secret's bytes included.
func sameAccounts(t *testing.T, got, want []otp.Account) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d accounts, want %d", len(got), len(want))
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.Issuer != w.Issuer || g.Name != w.Name || g.Params != w.Params || !slices.Equal(g.Tags, w.Tags) ||
			!g.CreatedAt.Equal(w.CreatedAt) || !g.UpdatedAt.Equal(w.UpdatedAt) {
			t.Errorf("account %d differs: got %s %+v, want %s %+v", i, g.ID(), g.Params, w.ID(), w.Params)
		}
		if !bytes.Equal(g.Secret.Bytes(), w.Secret.Bytes()) {
			t.Errorf("account %d: secret differs", i)
		}
	}
}

func TestExportImportOnAnotherMachine(t *testing.T) {
	defer useFloorKDF()()
	created := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	fixedClock(t, created)
	src, srcKP := initVault(t)
	addAndSave(t, src, srcKP,
		totpAccount(t, "Example", "someone@example.com", "work"),
		hotpAccount(t, "", "hotp-only", 41),
		totpAccount(t, "Other", "x"),
	)

	exported := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	fixedClock(t, exported)
	v := mustOpen(t, src, srcKP)
	path := exportTo(t, src, v)
	want := v.Accounts()
	v.Close()

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %o, want 600", fi.Mode().Perm())
	}
	cfg, err := ReadConfig(src)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LastExportAt == nil || !cfg.LastExportAt.Equal(exported) {
		t.Errorf("last_export_at = %v, want %v", cfg.LastExportAt, exported)
	}

	// A different machine: its own data dir and its own data key.
	fixedClock(t, exported.Add(48*time.Hour))
	dst, dstKP := initVault(t)
	b := openBackup(t, path, backupPass)
	if !b.ExportedAt.Equal(exported) {
		t.Errorf("exported_at = %v, want %v", b.ExportedAt, exported)
	}
	v2 := mustOpen(t, dst, dstKP)
	r, err := v2.Merge(b.Accounts, false)
	b.Wipe()
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Added) != 3 || len(r.Skipped)+len(r.Replaced) != 0 {
		t.Fatalf("merge = %+v", r)
	}
	if err := v2.Save(); err != nil {
		t.Fatal(err)
	}
	v2.Close()

	got := mustOpen(t, dst, dstKP)
	defer got.Close()
	sameAccounts(t, got.Accounts(), want)
	at := time.Date(2026, 12, 20, 3, 0, 13, 0, time.UTC)
	for i, a := range got.Accounts() {
		c1, err1 := a.Code(at)
		c2, err2 := want[i].Code(at)
		if err1 != nil || err2 != nil || c1 != c2 {
			t.Errorf("%s: code %q vs %q (%v, %v)", a.ID(), c1, c2, err1, err2)
		}
	}
}

func TestExportRefusesExistingFileUnlessForced(t *testing.T) {
	defer useFloorKDF()()
	dir, kp := initVault(t)
	addAndSave(t, dir, kp, totpAccount(t, "Example", "a"))
	v := mustOpen(t, dir, kp)
	defer v.Close()

	path := filepath.Join(t.TempDir(), "backup.authcli")
	if err := os.WriteFile(path, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Export(path, backupPass, false); !errors.Is(err, ErrBackupExists) {
		t.Fatalf("export over a file = %v, want ErrBackupExists", err)
	}
	if data, _ := os.ReadFile(path); string(data) != "keep me" {
		t.Fatal("the existing file was changed")
	}
	if cfg, _ := ReadConfig(dir); cfg.LastExportAt != nil {
		t.Error("a refused export recorded last_export_at")
	}
	if _, err := v.Export(path, backupPass, true); err != nil {
		t.Fatalf("export --force: %v", err)
	}
	if b := openBackup(t, path, backupPass); len(b.Accounts) != 1 {
		t.Fatalf("forced export holds %d accounts", len(b.Accounts))
	}
	// Two exports of the same vault never share a salt or nonce.
	second := filepath.Join(t.TempDir(), "again.authcli")
	if _, err := v.Export(second, backupPass, false); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(path)
	b, _ := os.ReadFile(second)
	if bytes.Equal(a[19:35], b[19:35]) || bytes.Equal(a[51:75], b[51:75]) {
		t.Error("two exports reused a salt or a nonce")
	}
}

func TestBackupWrongPassphraseFailsClosed(t *testing.T) {
	defer useFloorKDF()()
	dir, kp := initVault(t)
	addAndSave(t, dir, kp, totpAccount(t, "Example", "a"))
	v := mustOpen(t, dir, kp)
	path := exportTo(t, dir, v)
	v.Close()
	before, _ := os.ReadFile(path)

	f, err := LoadBackup(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.Open(otherPass)
	if !errors.Is(err, ErrWrongKey) || !errors.Is(err, ErrInBackup) {
		t.Fatalf("wrong passphrase = %v, want ErrWrongKey in the backup", err)
	}
	if len(b.Accounts) != 0 {
		t.Fatal("a wrong passphrase returned accounts")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("the backup was changed")
	}
}

// TestBackupTamperedFailsClosed flips every byte of a real backup file (N1.13): each one is
// refused as damaged before the passphrase is needed, and the file is left as it was.
func TestBackupTamperedFailsClosed(t *testing.T) {
	defer useFloorKDF()()
	dir, kp := initVault(t)
	addAndSave(t, dir, kp, totpAccount(t, "Example", "a"))
	v := mustOpen(t, dir, kp)
	path := exportTo(t, dir, v)
	v.Close()
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	for i := range orig {
		bad := bytes.Clone(orig)
		bad[i] ^= 0x01
		if err := os.WriteFile(path, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadBackup(path)
		if !errors.Is(err, ErrTampered) || !errors.Is(err, ErrInBackup) {
			t.Fatalf("byte %d flipped: %v, want ErrTampered", i, err)
		}
		if got, _ := os.ReadFile(path); !bytes.Equal(got, bad) {
			t.Fatalf("byte %d: the file was changed", i)
		}
	}

	// A forger who also fixes the unkeyed trailer is stopped by the AEAD.
	bad := bytes.Clone(orig)
	bad[len(bad)-trailerSize-1] ^= 0x80 // last byte of the Poly1305 tag
	fixTrailer(bad)
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := LoadBackup(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Open(backupPass); !errors.Is(err, ErrTampered) {
		t.Fatalf("forged tag: %v, want ErrTampered", err)
	}

	// A vault file passed off as a backup is refused, not decrypted.
	if err := os.WriteFile(path, mustRead(t, filepath.Join(dir, VaultFile)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBackup(path); !errors.Is(err, ErrTampered) {
		t.Fatalf("vault as backup: %v, want ErrTampered", err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLoadBackupFileChecks(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.authcli")
	if _, err := LoadBackup(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}

	defer useFloorKDF()()
	dir, kp := initVault(t)
	v := mustOpen(t, dir, kp)
	path := exportTo(t, dir, v)
	v.Close()

	link := filepath.Join(t.TempDir(), "link.authcli")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBackup(link); !errors.Is(err, ErrUnsafeFile) {
		t.Errorf("symlink: %v, want ErrUnsafeFile", err)
	}
	if err := os.Chmod(path, 0o620); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBackup(path); !errors.Is(err, ErrUnsafeFile) {
		t.Errorf("group-writable: %v, want ErrUnsafeFile", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := LoadBackup(path)
	if err != nil || !f.Tightened() {
		t.Fatalf("readable by others: %v, tightened %v", err, f != nil && f.Tightened())
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode after load %o, want 600", fi.Mode().Perm())
	}
}

func TestMergeAndReplace(t *testing.T) {
	defer useFloorKDF()()
	fixedClock(t, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	src, srcKP := initVault(t)
	shared := totpAccount(t, "Shared", "me")
	addAndSave(t, src, srcKP, shared, totpAccount(t, "OnlyInBackup", "me"))
	v := mustOpen(t, src, srcKP)
	backup := v.Accounts()
	v.Close()

	fixedClock(t, time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC))
	dst, dstKP := initVault(t)
	local := totpAccount(t, "shared", "ME") // same pair, other case, other secret
	addAndSave(t, dst, dstKP, local, totpAccount(t, "OnlyLocal", "me"))

	v2 := mustOpen(t, dst, dstKP)
	if c := v2.Conflicts(backup); !slices.Equal(c, []string{"Shared:me"}) {
		t.Fatalf("conflicts = %v", c)
	}
	r, err := v2.Merge(backup, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Added, []string{"OnlyInBackup:me"}) || !slices.Equal(r.Skipped, []string{"Shared:me"}) || r.Replaced != nil {
		t.Fatalf("merge = %+v", r)
	}
	got := v2.Accounts()
	if len(got) != 3 || !bytes.Equal(got[0].Secret.Bytes(), local.Secret.Bytes()) {
		t.Fatal("merge changed the local account")
	}
	v2.Close() // unsaved

	v3 := mustOpen(t, dst, dstKP)
	defer v3.Close()
	r, err = v3.Merge(backup, true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Replaced, []string{"Shared:me"}) || len(r.Added) != 1 || r.Skipped != nil {
		t.Fatalf("replace = %+v", r)
	}
	got = v3.Accounts()
	if len(got) != 3 || got[0].ID() != "Shared:me" || !bytes.Equal(got[0].Secret.Bytes(), shared.Secret.Bytes()) ||
		!got[0].CreatedAt.Equal(backup[0].CreatedAt) {
		t.Fatalf("replace didn't take the backup's account: %+v", got[0])
	}
	if got[1].ID() != "OnlyLocal:me" {
		t.Error("replace touched an account that isn't in the backup")
	}
}
