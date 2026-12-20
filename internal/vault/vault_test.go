package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cymon1997/authenticator-cli/internal/keyprov/keyprovtest"
	"github.com/cymon1997/authenticator-cli/internal/otp"
)

var ctx = context.Background()

// newVault creates an empty vault in a fresh data dir and returns the dir and its key provider.
func newVault(t *testing.T) (string, *keyprovtest.Memory) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "authcli")
	kp := keyprovtest.NewMemory()
	key, _ := kp.Load(ctx)
	v, err := Create(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	return dir, kp
}

func mustOpen(t *testing.T, dir string, kp *keyprovtest.Memory) *Vault {
	t.Helper()
	v, err := Open(ctx, dir, kp)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return v
}

func addAndSave(t *testing.T, dir string, kp *keyprovtest.Memory, accounts ...otp.Account) {
	t.Helper()
	v := mustOpen(t, dir, kp)
	defer v.Close()
	for _, a := range accounts {
		if err := v.Add(a, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
}

func sameAccount(t *testing.T, got, want otp.Account) {
	t.Helper()
	if got.Issuer != want.Issuer || got.Name != want.Name || got.Params != want.Params ||
		!got.Secret.Equal(want.Secret) || fmt.Sprint(got.Tags) != fmt.Sprint(want.Tags) ||
		!got.CreatedAt.Equal(want.CreatedAt) || !got.UpdatedAt.Equal(want.UpdatedAt) {
		t.Fatalf("account %s differs after the round trip", want.ID())
	}
}

func TestRoundTripKeepsEveryField(t *testing.T) {
	at := time.Date(2026, 12, 20, 3, 4, 5, 0, time.UTC)
	fixedClock(t, at)
	dir, kp := newVault(t)

	created := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	a := totpAccount(t, "Example", "someone@example.com", "work", "dev_ops")
	a.CreatedAt = created
	b := hotpAccount(t, "", "Ünïcode user: with colon", 41)
	c := totpAccount(t, "Other Site", "")
	addAndSave(t, dir, kp, a, b, c)

	v := mustOpen(t, dir, kp)
	defer v.Close()
	got := v.Accounts()
	if len(got) != 3 {
		t.Fatalf("%d accounts, want 3", len(got))
	}
	a.UpdatedAt = at
	b.CreatedAt, b.UpdatedAt = at, at
	c.CreatedAt, c.UpdatedAt = at, at
	sameAccount(t, got[0], a)
	sameAccount(t, got[1], b)
	sameAccount(t, got[2], c)
}

func TestFileModes(t *testing.T) {
	dir, kp := newVault(t)
	addAndSave(t, dir, kp, totpAccount(t, "Example", "a"))
	for name, want := range map[string]fs.FileMode{".": 0o700, VaultFile: 0o600, LockFile: 0o600} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s is %o, want %o", name, fi.Mode().Perm(), want)
		}
	}
}

func TestTwoSavesDiffer(t *testing.T) {
	dir, kp := newVault(t)
	v := mustOpen(t, dir, kp)
	defer v.Close()
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(v.Path())
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	second, _ := os.ReadFile(v.Path())
	if bytes.Equal(first, second) {
		t.Fatal("two saves wrote identical bytes")
	}
}

// N1.12 through Open: every flipped byte of a real vault is ErrTampered and the file is unchanged.
func TestOpenFlippedByteIsTampered(t *testing.T) {
	dir, kp := newVault(t)
	sec := randomSecret(t, 16)
	a := totpAccount(t, "Example", "a")
	a.Secret = sec
	addAndSave(t, dir, kp, a)
	path := filepath.Join(dir, VaultFile)
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := range orig {
		mod := bytes.Clone(orig)
		mod[i] ^= 0x01
		if err := os.WriteFile(path, mod, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Open(ctx, dir, kp)
		if !errors.Is(err, ErrTampered) {
			t.Fatalf("byte %d: got %v, want ErrTampered", i, err)
		}
		if strings.Contains(err.Error(), sec.Base32()) {
			t.Fatal("error text contains the secret")
		}
		after, _ := os.ReadFile(path)
		if !bytes.Equal(after, mod) {
			t.Fatalf("byte %d: open changed the file", i)
		}
	}
}

func TestWrongKey(t *testing.T) {
	dir, kp := newVault(t)
	addAndSave(t, dir, kp, totpAccount(t, "Example", "a"))
	_, err := Open(ctx, dir, keyprovtest.NewMemory())
	if !errors.Is(err, ErrWrongKey) {
		t.Fatalf("got %v, want ErrWrongKey", err)
	}
	if errors.Is(err, ErrTampered) {
		t.Fatal("wrong key reported as tampering")
	}
}

func TestMissingKeyFromProvider(t *testing.T) {
	dir, _ := newVault(t)
	if _, err := Open(ctx, dir, &keyprovtest.Memory{}); err == nil {
		t.Fatal("opened without a key")
	}
}

// A crash between writing the temp file and renaming it leaves the old vault intact, and the
// next open cleans the temp file up.
func TestCrashBeforeRenameKeepsOldVault(t *testing.T) {
	dir, kp := newVault(t)
	first := totpAccount(t, "Example", "first")
	addAndSave(t, dir, kp, first)
	before, _ := os.ReadFile(filepath.Join(dir, VaultFile))

	type crash struct{}
	afterTempWrite = func(string) { panic(crash{}) }
	t.Cleanup(func() { afterTempWrite = nil })
	func() {
		v := mustOpen(t, dir, kp)
		defer v.Close()
		if err := v.Add(totpAccount(t, "Example", "second"), false); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("no simulated crash")
			}
		}()
		_ = v.Save()
	}()
	afterTempWrite = nil

	temps, _ := filepath.Glob(filepath.Join(dir, tmpPattern))
	if len(temps) != 1 {
		t.Fatalf("%d temp files after the crash, want 1", len(temps))
	}
	after, _ := os.ReadFile(filepath.Join(dir, VaultFile))
	if !bytes.Equal(before, after) {
		t.Fatal("the vault changed although the rename never happened")
	}
	v := mustOpen(t, dir, kp)
	defer v.Close()
	got := v.Accounts()
	if len(got) != 1 || got[0].Name != "first" {
		t.Fatalf("got %d accounts after the crash, want only the first", len(got))
	}
	if temps, _ := filepath.Glob(filepath.Join(dir, tmpPattern)); len(temps) != 0 {
		t.Fatal("stale temp file not removed by the next open")
	}
}

// Under -race: many concurrent open-add-save-close cycles lose no account.
func TestConcurrentSavesLoseNothing(t *testing.T) {
	defer setLockWait(60 * time.Second)()
	dir, kp := newVault(t)
	const n = 24
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Go(func() {
			v, err := Open(ctx, dir, kp)
			if err != nil {
				errs <- err
				return
			}
			defer v.Close()
			if err := v.Add(totpAccount(t, "Concurrent", fmt.Sprintf("user%02d", i)), false); err != nil {
				errs <- err
				return
			}
			errs <- v.Save()
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	v := mustOpen(t, dir, kp)
	defer v.Close()
	if got := len(v.Accounts()); got != n {
		t.Fatalf("%d accounts, want %d", got, n)
	}
}

func TestBusy(t *testing.T) {
	defer setLockWait(100 * time.Millisecond)()
	dir, kp := newVault(t)
	held := mustOpen(t, dir, kp)
	defer held.Close()
	if _, err := Open(ctx, dir, kp); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v, want ErrBusy", err)
	}
}

func TestNotInitialised(t *testing.T) {
	kp := keyprovtest.NewMemory()
	if _, err := Open(ctx, filepath.Join(t.TempDir(), "missing"), kp); !errors.Is(err, ErrNotInitialised) {
		t.Fatalf("missing dir: got %v", err)
	}
	empty := t.TempDir()
	if err := os.Chmod(empty, 0o700); err != nil { // t.TempDir follows the umask
		t.Fatal(err)
	}
	if _, err := Open(ctx, empty, kp); !errors.Is(err, ErrNotInitialised) {
		t.Fatalf("empty dir: got %v", err)
	}
}

func TestCreateRefusesExistingVault(t *testing.T) {
	dir, kp := newVault(t)
	key, _ := kp.Load(ctx)
	if _, err := Create(ctx, dir, key); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("got %v, want fs.ErrExist", err)
	}
}

func TestUnsafeFiles(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		dir, kp := newVault(t)
		path := filepath.Join(dir, VaultFile)
		real := filepath.Join(t.TempDir(), "elsewhere")
		if err := os.Rename(path, real); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, path); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, dir, kp); !errors.Is(err, ErrUnsafeFile) {
			t.Fatalf("got %v, want ErrUnsafeFile", err)
		}
	})
	t.Run("group writable", func(t *testing.T) {
		dir, kp := newVault(t)
		if err := os.Chmod(filepath.Join(dir, VaultFile), 0o620); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, dir, kp); !errors.Is(err, ErrUnsafeFile) {
			t.Fatalf("got %v, want ErrUnsafeFile", err)
		}
	})
	t.Run("group readable is tightened", func(t *testing.T) {
		dir, kp := newVault(t)
		path := filepath.Join(dir, VaultFile)
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		v := mustOpen(t, dir, kp)
		defer v.Close()
		if !v.Tightened() {
			t.Fatal("Tightened() is false")
		}
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %o, want 600", fi.Mode().Perm())
		}
	})
	t.Run("data dir writable by others", func(t *testing.T) {
		dir, kp := newVault(t)
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, dir, kp); !errors.Is(err, ErrUnsafeFile) {
			t.Fatalf("got %v, want ErrUnsafeFile", err)
		}
	})
}

func TestUniquenessIsCaseInsensitive(t *testing.T) {
	dir, kp := newVault(t)
	v := mustOpen(t, dir, kp)
	defer v.Close()
	first := totpAccount(t, "GitHub", "Someone")
	first.CreatedAt = time.Date(2025, 5, 5, 0, 0, 0, 0, time.UTC)
	if err := v.Add(first, false); err != nil {
		t.Fatal(err)
	}
	dup := totpAccount(t, " github ", "someone ")
	if err := v.Add(dup, false); !errors.Is(err, otp.ErrDuplicate) {
		t.Fatalf("got %v, want otp.ErrDuplicate", err)
	}
	if err := v.Add(dup, true); err != nil {
		t.Fatalf("replace: %v", err)
	}
	got := v.Accounts()
	if len(got) != 1 || !got[0].Secret.Equal(dup.Secret) || !got[0].CreatedAt.Equal(first.CreatedAt) {
		t.Fatal("replace didn't swap the account in place keeping created_at")
	}
}

func TestUpdateAndRemove(t *testing.T) {
	dir, kp := newVault(t)
	v := mustOpen(t, dir, kp)
	defer v.Close()
	a, b := totpAccount(t, "A", "x"), totpAccount(t, "B", "y")
	for _, acc := range []otp.Account{a, b} {
		if err := v.Add(acc, false); err != nil {
			t.Fatal(err)
		}
	}
	renamed := v.Accounts()[0]
	renamed.Issuer = "b"
	renamed.Name = "Y"
	if err := v.Update(a.Key(), renamed); !errors.Is(err, otp.ErrDuplicate) {
		t.Fatalf("rename onto an existing pair: got %v", err)
	}
	renamed.Name = "z"
	if err := v.Update(a.Key(), renamed); err != nil {
		t.Fatal(err)
	}
	if err := v.Remove(b.Key()); err != nil {
		t.Fatal(err)
	}
	if err := v.Remove(b.Key()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("second remove: got %v", err)
	}
	got := v.Accounts()
	if len(got) != 1 || got[0].ID() != "b:z" {
		t.Fatalf("got %v", got)
	}
}

func TestAddRejectsInvalidAccount(t *testing.T) {
	dir, kp := newVault(t)
	v := mustOpen(t, dir, kp)
	defer v.Close()
	bad := totpAccount(t, "Example", "a")
	bad.Digits = 9
	if err := v.Add(bad, false); !errors.Is(err, otp.ErrInvalidDigits) {
		t.Fatalf("got %v", err)
	}
}

func TestAccountsCopiesSurviveClose(t *testing.T) {
	dir, kp := newVault(t)
	a := totpAccount(t, "Example", "a")
	addAndSave(t, dir, kp, a)
	v := mustOpen(t, dir, kp)
	got := v.Accounts()
	v.Close()
	if !got[0].Secret.Equal(a.Secret) {
		t.Fatal("Close wiped the caller's copy of the secret")
	}
}

// sealRaw writes a vault whose payload is arbitrary JSON, sealed with the right key.
func sealRaw(t *testing.T, dir string, kp *keyprovtest.Memory, payload string) {
	t.Helper()
	key, _ := kp.Load(ctx)
	data, err := sealWithKey(KindVault, key, []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, VaultFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestStrictPayload(t *testing.T) {
	sec := randomSecret(t, 20).Base32()
	acct := func(extra string) string {
		return `{"issuer":"E","account":"a","secret":"` + sec + `","type":"totp","algorithm":"SHA1","digits":6,"period":30,"counter":0,"tags":[],"created_at":"2026-12-20T00:00:00Z","updated_at":"2026-12-20T00:00:00Z"` + extra + `}`
	}
	for name, p := range map[string]string{
		"unknown top-level field": `{"schema":1,"accounts":[],"x":1}`,
		"unknown account field":   `{"schema":1,"accounts":[` + acct(`,"note":"x"`) + `]}`,
		"schema 2":                `{"schema":2,"accounts":[]}`,
		"no schema":               `{"accounts":[]}`,
		"exported_at in a vault":  `{"schema":1,"exported_at":"2026-12-20T00:00:00Z","accounts":[]}`,
		"trailing data":           `{"schema":1,"accounts":[]} {}`,
		"duplicate pair":          `{"schema":1,"accounts":[` + acct("") + `,` + strings.Replace(acct(""), `"E"`, `"e"`, 1) + `]}`,
		"invalid digits":          `{"schema":1,"accounts":[` + strings.Replace(acct(""), `"digits":6`, `"digits":9`, 1) + `]}`,
		"bad time":                `{"schema":1,"accounts":[` + strings.Replace(acct(""), `"created_at":"2026-12-20T00:00:00Z"`, `"created_at":"yesterday"`, 1) + `]}`,
		"not json":                `schema`,
	} {
		t.Run(name, func(t *testing.T) {
			dir, kp := newVault(t)
			sealRaw(t, dir, kp, p)
			_, err := Open(ctx, dir, kp)
			if !errors.Is(err, ErrTampered) {
				t.Fatalf("got %v, want ErrTampered", err)
			}
			if strings.Contains(err.Error(), sec) {
				t.Fatal("error text contains the secret")
			}
		})
	}
	t.Run("valid", func(t *testing.T) {
		dir, kp := newVault(t)
		sealRaw(t, dir, kp, `{"schema":1,"accounts":[`+acct("")+`]}`)
		v := mustOpen(t, dir, kp)
		v.Close()
	})
}

func TestDir(t *testing.T) {
	t.Setenv("HOME", "/home/someone")
	t.Setenv(envDir, "")
	t.Setenv(envXDGData, "")
	cases := []struct {
		flag, env, xdg, want string
	}{
		{"/flag/dir", "/env/dir", "/xdg", "/flag/dir"},
		{"", "/env/dir", "/xdg", "/env/dir"},
		{"", "", "/xdg", "/xdg/authcli"},
		{"", "", "relative/xdg", "/home/someone/.local/share/authcli"},
		{"", "", "", "/home/someone/.local/share/authcli"},
	}
	for _, c := range cases {
		t.Setenv(envDir, c.env)
		t.Setenv(envXDGData, c.xdg)
		got, err := Dir(c.flag)
		if err != nil || got != c.want {
			t.Errorf("Dir(%q) env=%q xdg=%q = %q, %v; want %q", c.flag, c.env, c.xdg, got, err, c.want)
		}
	}
}
