package vault

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
	"github.com/cymon1997/authenticator-cli/internal/keyprov/keyprovtest"
)

// countingProvider wraps a Provider and counts calls, optionally failing Create.
type countingProvider struct {
	keyprov.Provider
	creates, deletes int
	createErr        error
}

func (c *countingProvider) Create(ctx context.Context, key []byte) error {
	c.creates++
	if c.createErr != nil {
		return c.createErr
	}
	return c.Provider.Create(ctx, key)
}

func (c *countingProvider) Delete(ctx context.Context) error {
	c.deletes++
	return c.Provider.Delete(ctx)
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestInitCreatesVaultAndConfig(t *testing.T) {
	at := time.Date(2026, 12, 20, 3, 4, 5, 0, time.UTC)
	fixedClock(t, at)
	dir := filepath.Join(t.TempDir(), "nested", "authcli")
	kp := &keyprovtest.Memory{}
	v, err := Init(ctx, dir, kp)
	if err != nil {
		t.Fatal(err)
	}
	if v.Count() != 0 {
		t.Fatalf("new vault has %d accounts", v.Count())
	}
	v.Close()

	if m := mode(t, dir); m != 0o700 {
		t.Errorf("data dir mode %04o, want 0700", m)
	}
	for _, f := range []string{VaultFile, ConfigFile, LockFile} {
		if m := mode(t, filepath.Join(dir, f)); m != 0o600 {
			t.Errorf("%s mode %04o, want 0600", f, m)
		}
	}
	cfg, err := ReadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Backend != "memory" || !cfg.CreatedAt.Equal(at) || cfg.LastExportAt != nil {
		t.Fatalf("config = %+v", cfg)
	}
	// The key Init generated and stored opens the vault.
	v = mustOpen(t, dir, kp)
	v.Close()
}

func TestInitRefusesExistingVault(t *testing.T) {
	dir, _ := newVault(t)
	before, _ := os.ReadFile(filepath.Join(dir, VaultFile))
	cp := &countingProvider{Provider: keyprovtest.NewMemory()}
	if _, err := Init(ctx, dir, cp); !errors.Is(err, ErrExists) {
		t.Fatalf("Init over a vault = %v, want ErrExists", err)
	}
	if cp.creates != 0 {
		t.Fatal("Init asked the key provider for a key before refusing")
	}
	after, _ := os.ReadFile(filepath.Join(dir, VaultFile))
	if string(before) != string(after) {
		t.Fatal("the existing vault changed")
	}
}

func TestInitProviderFailureLeavesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "authcli")
	cp := &countingProvider{Provider: keyprovtest.NewMemory(), createErr: keyprov.ErrLocked}
	if _, err := Init(ctx, dir, cp); !errors.Is(err, keyprov.ErrLocked) {
		t.Fatalf("Init = %v, want ErrLocked", err)
	}
	for _, f := range []string{VaultFile, ConfigFile} {
		if _, err := os.Lstat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Errorf("%s exists after a failed init", f)
		}
	}
	if _, err := ReadConfig(dir); !errors.Is(err, ErrNotInitialised) {
		t.Fatalf("ReadConfig after a failed init = %v", err)
	}
}

func TestInitRollsBackTheKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "authcli")
	if err := os.MkdirAll(filepath.Join(dir, ConfigFile), 0o700); err != nil { // config can't be written
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	mem := keyprovtest.NewMemory()
	cp := &countingProvider{Provider: mem}
	if _, err := Init(ctx, dir, cp); err == nil {
		t.Fatal("Init succeeded with an unwritable config")
	}
	if cp.creates != 1 || cp.deletes != 1 {
		t.Fatalf("creates %d, deletes %d; want the stored key rolled back", cp.creates, cp.deletes)
	}
	if _, err := mem.Load(ctx); !errors.Is(err, keyprov.ErrNoKey) {
		t.Fatal("the key is still stored after the rollback")
	}
	if _, err := os.Lstat(filepath.Join(dir, VaultFile)); !os.IsNotExist(err) {
		t.Fatal("a vault was written by a failed init")
	}
}

// The keychain backend end to end, on go-keyring's in-memory mock: init, open, missing item.
func TestKeychainInitOpenMissingItem(t *testing.T) {
	keyring.MockInit()
	t.Cleanup(keyring.MockRestore)
	dir := filepath.Join(t.TempDir(), "authcli")
	kc := keyprov.NewKeychain()
	v, err := Init(ctx, dir, kc)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Add(totpAccount(t, "Example", "someone@example.com"), false); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	if cfg, _ := ReadConfig(dir); cfg.Backend != "keychain" {
		t.Fatalf("backend = %q", cfg.Backend)
	}

	v, err = Open(ctx, dir, kc)
	if err != nil {
		t.Fatal(err)
	}
	if v.Count() != 1 {
		t.Fatalf("count = %d", v.Count())
	}
	v.Close()

	// Another key in the keychain: the key check tells it apart from tampering.
	if err := kc.Delete(ctx); err != nil {
		t.Fatal(err)
	}
	other := keyprovtest.NewMemory()
	k, _ := other.Load(ctx)
	if err := kc.Create(ctx, k); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, dir, kc); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("Open with another key = %v, want ErrWrongKey", err)
	}

	if err := kc.Delete(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, dir, kc); !errors.Is(err, keyprov.ErrNoKey) {
		t.Fatalf("Open with the item missing = %v, want ErrNoKey", err)
	}
}

// LUNA-47: the keychain item is one per OS user. A keychain init in a second data directory is
// refused before anything is written, never deletes the item it found, and the first vault still
// opens. go-keyring's mock is the fake holding the one global item.
func TestKeychainSecondDirKeepsFirstVault(t *testing.T) {
	keyring.MockInit()
	t.Cleanup(keyring.MockRestore)
	first := filepath.Join(t.TempDir(), "a")
	second := filepath.Join(t.TempDir(), "b")
	v, err := Init(ctx, first, keyprov.NewKeychain())
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Add(totpAccount(t, "Example", "someone@example.com"), false); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	item, _ := keyring.Get("authcli", "vault-key")

	cp := &countingProvider{Provider: keyprov.NewKeychain()}
	if _, err := Init(ctx, second, cp); !errors.Is(err, keyprov.ErrKeyExists) {
		t.Fatalf("second keychain Init = %v, want ErrKeyExists", err)
	}
	if cp.deletes != 0 {
		t.Fatalf("the failed init called Delete %d times on an item it didn't create", cp.deletes)
	}
	if got, _ := keyring.Get("authcli", "vault-key"); got != item {
		t.Fatal("the second init changed the keychain item")
	}
	for _, f := range []string{VaultFile, ConfigFile} {
		if _, err := os.Lstat(filepath.Join(second, f)); !os.IsNotExist(err) {
			t.Errorf("%s written by the refused init", f)
		}
	}

	v, err = Open(ctx, first, keyprov.NewKeychain())
	if err != nil {
		t.Fatalf("the first vault no longer opens: %v", err)
	}
	if v.Count() != 1 {
		t.Fatalf("count = %d", v.Count())
	}
	v.Close()
}

// A keychain init that fails after storing its own key deletes that key, and only that one.
func TestKeychainRollbackDeletesOwnItem(t *testing.T) {
	keyring.MockInit()
	t.Cleanup(keyring.MockRestore)
	dir := filepath.Join(t.TempDir(), "authcli")
	if err := os.MkdirAll(filepath.Join(dir, ConfigFile), 0o700); err != nil { // config can't be written
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(ctx, dir, keyprov.NewKeychain()); err == nil {
		t.Fatal("Init succeeded with an unwritable config")
	}
	if _, err := keyring.Get("authcli", "vault-key"); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("the failed init left its keychain item: %v", err)
	}
}

// The passphrase backend end to end with the real key file, at the floor KDF cost.
func TestPassphraseInitOpenWrongPassphrase(t *testing.T) {
	defer useFloorKDF()()
	dir := filepath.Join(t.TempDir(), "authcli")
	pass := "a long enough passphrase"
	ask := func(_ context.Context, _ bool) ([]byte, error) { return []byte(pass), nil }
	p := keyprov.NewPassphrase(NewKeyFileStore(dir), ask)

	v, err := Init(ctx, dir, p)
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	if m := mode(t, filepath.Join(dir, KeyFile)); m != 0o600 {
		t.Errorf("key file mode %04o, want 0600", m)
	}
	if fi, _ := os.Stat(filepath.Join(dir, KeyFile)); fi.Size() != keyFileSize {
		t.Errorf("key file is %d bytes, want %d", fi.Size(), keyFileSize)
	}
	if cfg, _ := ReadConfig(dir); cfg.Backend != "passphrase" {
		t.Fatalf("backend = %q", cfg.Backend)
	}

	v, err = Open(ctx, dir, p)
	if err != nil {
		t.Fatalf("open with the right passphrase: %v", err)
	}
	v.Close()

	pass = "not the passphrase at all"
	_, err = Open(ctx, dir, p)
	if !errors.Is(err, ErrWrongKey) || !errors.Is(err, ErrInKeyFile) {
		t.Fatalf("open with a wrong passphrase = %v, want ErrWrongKey from the key file", err)
	}
	if strings.Contains(err.Error(), pass) {
		t.Fatal("the passphrase is in the error text")
	}
	pass = "a long enough passphrase"

	// A flipped byte in the key file is tampering, not a wrong passphrase.
	kf := filepath.Join(dir, KeyFile)
	data, _ := os.ReadFile(kf)
	data[60] ^= 1
	if err := os.WriteFile(kf, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, dir, p); !errors.Is(err, ErrTampered) || !errors.Is(err, ErrInKeyFile) {
		t.Fatalf("open with a modified key file = %v, want ErrTampered", err)
	}

	if err := os.Remove(kf); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, dir, p); !errors.Is(err, keyprov.ErrNoKey) {
		t.Fatalf("open with no key file = %v, want ErrNoKey", err)
	}
	if err := NewKeyFileStore(dir).Remove(); err != nil {
		t.Fatalf("Remove of a missing key file = %v", err)
	}
}

func TestReadConfig(t *testing.T) {
	dir, _ := newVault(t)
	path := filepath.Join(dir, ConfigFile)

	exported := time.Date(2026, 12, 21, 1, 2, 3, 0, time.UTC)
	if err := writeConfig(dir, Config{Backend: "keychain", CreatedAt: exported.Add(-time.Hour), LastExportAt: &exported}); err != nil {
		t.Fatal(err)
	}
	cfg, err := ReadConfig(dir)
	if err != nil || cfg.LastExportAt == nil || !cfg.LastExportAt.Equal(exported) {
		t.Fatalf("round trip: %+v, %v", cfg, err)
	}

	bad := []string{
		``,
		`{}`,
		`{"schema":2,"backend":"keychain","created_at":"2026-12-20T00:00:00Z","last_export_at":null}`,
		`{"schema":1,"backend":"","created_at":"2026-12-20T00:00:00Z","last_export_at":null}`,
		`{"schema":1,"backend":"keychain","created_at":"yesterday","last_export_at":null}`,
		`{"schema":1,"backend":"keychain","created_at":"2026-12-20T00:00:00Z","last_export_at":"soon"}`,
		`{"schema":1,"backend":"keychain","created_at":"2026-12-20T00:00:00Z","last_export_at":null,"extra":1}`,
		`{"schema":1,"backend":"keychain","created_at":"2026-12-20T00:00:00Z","last_export_at":null} {}`,
	}
	for _, b := range bad {
		if err := os.WriteFile(path, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadConfig(dir); !errors.Is(err, ErrBadConfig) {
			t.Errorf("ReadConfig(%q) = %v, want ErrBadConfig", b, err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadConfig(dir); !errors.Is(err, ErrNotInitialised) {
		t.Fatalf("no config = %v, want ErrNotInitialised", err)
	}
	if _, err := ReadConfig(filepath.Join(dir, "nope")); !errors.Is(err, ErrNotInitialised) {
		t.Fatalf("no dir = %v, want ErrNotInitialised", err)
	}
}

func TestInspect(t *testing.T) {
	dir, _ := newVault(t)
	if err := writeConfig(dir, Config{Backend: "memory", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, VaultFile), 0o644); err != nil {
		t.Fatal(err)
	}
	got := map[string]FileStatus{}
	for _, s := range Inspect(dir) {
		got[s.Name] = s
	}
	if s := got["data directory"]; !s.OK() || !s.IsDir {
		t.Errorf("data directory: %+v", s)
	}
	if s := got["config"]; !s.OK() {
		t.Errorf("config: %+v", s)
	}
	if s := got["vault"]; s.OK() || s.Mode != 0o644 || !s.Owned {
		t.Errorf("vault at 0644 should be reported, not OK: %+v", s)
	}
	if s := got["key file"]; s.Exists {
		t.Errorf("key file reported for a vault without one: %+v", s)
	}
	// Inspect reads only metadata: the 0644 vault wasn't tightened.
	if m := mode(t, filepath.Join(dir, VaultFile)); m != 0o644 {
		t.Fatalf("Inspect changed the vault's mode to %04o", m)
	}
}
