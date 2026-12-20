package keyprov

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

var ctx = context.Background()

func randomKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

// mockKeyring swaps go-keyring's backend for its in-memory mock for one test. Tests that use it
// can't run in parallel: the mock is package-global in go-keyring.
func mockKeyring(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		keyring.MockInitWithError(err)
	} else {
		keyring.MockInit()
	}
	t.Cleanup(keyring.MockRestore)
}

func TestKeychainRoundTrip(t *testing.T) {
	mockKeyring(t, nil)
	kc := NewKeychain()
	key := randomKey(t)
	if err := kc.Create(ctx, key); err != nil {
		t.Fatal(err)
	}
	got, err := kc.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, key) {
		t.Fatal("Load returned a different key")
	}
	// Stored as standard base64 under service authcli, account vault-key (ADR 0001 D1).
	raw, err := keyring.Get("authcli", "vault-key")
	if err != nil || len(raw) != 44 {
		t.Fatalf("keychain item = %d chars, %v; want 44 base64 chars", len(raw), err)
	}
	// Create never replaces an existing item: it belongs to another vault (LUNA-47).
	if err := kc.Create(ctx, randomKey(t)); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("second Create = %v, want ErrKeyExists", err)
	}
	if got, _ := kc.Load(ctx); !bytes.Equal(got, key) {
		t.Fatal("a refused Create replaced the earlier key")
	}
}

// An item Create didn't write, even one that isn't a valid key, is never replaced.
func TestKeychainCreateKeepsForeignItem(t *testing.T) {
	mockKeyring(t, nil)
	if err := keyring.Set("authcli", "vault-key", "not base64!"); err != nil {
		t.Fatal(err)
	}
	if err := NewKeychain().Create(ctx, randomKey(t)); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("Create over a foreign item = %v, want ErrKeyExists", err)
	}
	if v, _ := keyring.Get("authcli", "vault-key"); v != "not base64!" {
		t.Fatal("Create replaced a foreign item")
	}
}

func TestKeychainMissingItem(t *testing.T) {
	mockKeyring(t, nil)
	kc := NewKeychain()
	if _, err := kc.Load(ctx); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Load with no item = %v, want ErrNoKey", err)
	}
	if err := kc.Create(ctx, randomKey(t)); err != nil {
		t.Fatal(err)
	}
	if err := kc.Delete(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := kc.Load(ctx); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Load after Delete = %v, want ErrNoKey", err)
	}
	if err := kc.Delete(ctx); err != nil {
		t.Fatalf("Delete of a missing item = %v, want nil", err)
	}
}

func TestKeychainLocked(t *testing.T) {
	cause := errors.New("org.freedesktop.Secret.Error.IsLocked")
	mockKeyring(t, cause)
	kc := NewKeychain()
	if err := kc.Create(ctx, randomKey(t)); !errors.Is(err, ErrLocked) || !errors.Is(err, cause) {
		t.Fatalf("Create on a locked keychain = %v, want ErrLocked wrapping the cause", err)
	}
	if _, err := kc.Load(ctx); !errors.Is(err, ErrLocked) {
		t.Fatalf("Load on a locked keychain = %v, want ErrLocked", err)
	}
	if err := kc.Delete(ctx); !errors.Is(err, ErrLocked) {
		t.Fatalf("Delete on a locked keychain = %v, want ErrLocked", err)
	}
}

func TestKeychainBadItem(t *testing.T) {
	mockKeyring(t, nil)
	for _, v := range []string{"not base64!", "c2hvcnQ="} {
		if err := keyring.Set("authcli", "vault-key", v); err != nil {
			t.Fatal(err)
		}
		if _, err := NewKeychain().Load(ctx); !errors.Is(err, ErrBadItem) {
			t.Fatalf("Load of %q = %v, want ErrBadItem", v, err)
		}
	}
}

func TestKeychainRejectsWrongKeySize(t *testing.T) {
	mockKeyring(t, nil)
	if err := NewKeychain().Create(ctx, make([]byte, 16)); err == nil {
		t.Fatal("Create accepted a 16-byte key")
	}
}

func TestWithTimeout(t *testing.T) {
	old := keychainTimeout
	keychainTimeout = 20 * time.Millisecond
	t.Cleanup(func() { keychainTimeout = old })

	block := make(chan struct{})
	defer close(block)
	err := withTimeout(ctx, func() error { <-block; return nil })
	if !errors.Is(err, errTimeout) {
		t.Fatalf("withTimeout = %v, want errTimeout", err)
	}
	if !errors.Is(classify(err), ErrLocked) {
		t.Fatal("a keychain that doesn't answer should read as locked")
	}

	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := withTimeout(cctx, func() error { <-block; return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("withTimeout on a cancelled context = %v", err)
	}
}

// fakeKeyFile is an in-memory KeyFile.
type fakeKeyFile struct {
	pass, key []byte
	removed   bool
	sealErr   error
}

var errFakeWrong = errors.New("fake: wrong passphrase")

func (f *fakeKeyFile) Seal(pass, key []byte) error {
	if f.sealErr != nil {
		return f.sealErr
	}
	f.pass, f.key = bytes.Clone(pass), bytes.Clone(key)
	return nil
}

func (f *fakeKeyFile) Open(pass []byte) ([]byte, error) {
	if f.key == nil {
		return nil, ErrNoKey
	}
	if !bytes.Equal(pass, f.pass) {
		return nil, errFakeWrong
	}
	return bytes.Clone(f.key), nil
}

func (f *fakeKeyFile) Remove() error { f.removed = true; f.key = nil; return nil }

func asker(answers ...string) (Asker, *[]bool) {
	var confirms []bool
	return func(_ context.Context, confirm bool) ([]byte, error) {
		confirms = append(confirms, confirm)
		if len(answers) == 0 {
			return nil, ErrLocked
		}
		a := answers[0]
		answers = answers[1:]
		return []byte(a), nil
	}, &confirms
}

func TestPassphrase(t *testing.T) {
	const pass = "correct horse battery"
	kf := &fakeKeyFile{}
	ask, confirms := asker(pass, pass, "wrong passphrase!!")
	p := NewPassphrase(kf, ask)
	if p.Name() != "passphrase" {
		t.Fatalf("Name = %q", p.Name())
	}
	key := randomKey(t)
	if err := p.Create(ctx, key); err != nil {
		t.Fatal(err)
	}
	got, err := p.Load(ctx)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("Load = %v; key equal %v", err, bytes.Equal(got, key))
	}
	if _, err := p.Load(ctx); !errors.Is(err, errFakeWrong) {
		t.Fatalf("Load with a wrong passphrase = %v, want the key file's error", err)
	}
	if want := []bool{true, false, false}; len(*confirms) != 3 || (*confirms)[0] != want[0] || (*confirms)[1] != want[1] {
		t.Fatalf("confirm flags = %v, want %v (init asks to confirm, open doesn't)", *confirms, want)
	}
	// No source for the passphrase: ErrLocked passes through.
	if _, err := p.Load(ctx); !errors.Is(err, ErrLocked) {
		t.Fatalf("Load with no passphrase source = %v, want ErrLocked", err)
	}
	if err := p.Delete(ctx); err != nil || !kf.removed {
		t.Fatalf("Delete = %v, removed = %v", err, kf.removed)
	}
}

func TestPassphraseTooShort(t *testing.T) {
	kf := &fakeKeyFile{}
	for _, short := range []string{"", "elevenchars", "ééééééééééé"} { // 11 characters, 22 bytes
		ask, _ := asker(short)
		if err := NewPassphrase(kf, ask).Create(ctx, randomKey(t)); !errors.Is(err, ErrShortPassphrase) {
			t.Fatalf("Create with %d-character passphrase = %v, want ErrShortPassphrase", len([]rune(short)), err)
		}
	}
	if kf.key != nil {
		t.Fatal("a short passphrase still sealed the key")
	}
	ask, _ := asker("ééééééééééé1") // 12 characters
	if err := NewPassphrase(kf, ask).Create(ctx, randomKey(t)); err != nil {
		t.Fatalf("12 characters refused: %v", err)
	}
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestReadPassphraseFile(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name, content string
		mode          os.FileMode
		want          string
		wantErr       error
	}{
		{"0600 with LF", "a passphrase here\n", 0o600, "a passphrase here", nil},
		{"0400 with CRLF", "a passphrase here\r\n", 0o400, "a passphrase here", nil},
		{"only one newline stripped", "pass\n\n", 0o600, "pass\n", nil},
		{"no newline", "pass", 0o600, "pass", nil},
		{"group readable", "pass\n", 0o640, "", ErrUnsafePassphraseFile},
		{"world readable", "pass\n", 0o604, "", ErrUnsafePassphraseFile},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, fmt.Sprintf("case-%d", i))
			writeFile(t, path, tc.content, tc.mode)
			got, err := ReadPassphraseFile(path)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil || string(got) != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}

	t.Run("symlink", func(t *testing.T) {
		target := filepath.Join(dir, "target")
		writeFile(t, target, "pass\n", 0o600)
		link := filepath.Join(dir, "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPassphraseFile(link); !errors.Is(err, ErrUnsafePassphraseFile) {
			t.Fatalf("symlink: err = %v, want ErrUnsafePassphraseFile", err)
		}
	})
	t.Run("directory", func(t *testing.T) {
		d := filepath.Join(dir, "d")
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPassphraseFile(d); !errors.Is(err, ErrUnsafePassphraseFile) {
			t.Fatalf("directory: err = %v, want ErrUnsafePassphraseFile", err)
		}
	})
	t.Run("too long", func(t *testing.T) {
		path := filepath.Join(dir, "long")
		writeFile(t, path, string(bytes.Repeat([]byte("x"), maxPassphraseFile+1)), 0o600)
		if _, err := ReadPassphraseFile(path); err == nil {
			t.Fatal("an oversized passphrase file was accepted")
		}
	})
	t.Run("missing", func(t *testing.T) {
		if _, err := ReadPassphraseFile(filepath.Join(dir, "nope")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing file: err = %v", err)
		}
	})
}

func TestAutoBackend(t *testing.T) {
	env := func(bus string) func(string) string {
		return func(k string) string {
			if k == "DBUS_SESSION_BUS_ADDRESS" {
				return bus
			}
			return ""
		}
	}
	cases := []struct {
		goos, bus  string
		want       string
		wantReason error
	}{
		{"darwin", "", BackendKeychain, nil},
		{"linux", "unix:path=/run/user/1000/bus", BackendKeychain, nil},
		{"linux", "", BackendPassphrase, ErrNoSessionBus},
		{"windows", "", BackendPassphrase, errNoKeychainOS},
	}
	for _, tc := range cases {
		got, reason := AutoBackend(tc.goos, env(tc.bus))
		if got != tc.want || !errors.Is(reason, tc.wantReason) || (tc.wantReason == nil && reason != nil) {
			t.Errorf("AutoBackend(%s, bus=%q) = %s, %v; want %s, %v", tc.goos, tc.bus, got, reason, tc.want, tc.wantReason)
		}
	}
}

// stubProvider is a Provider whose Create fails with err.
type stubProvider struct {
	name    string
	err     error
	created bool
}

func (s *stubProvider) Name() string { return s.name }
func (s *stubProvider) Create(context.Context, []byte) error {
	if s.err != nil {
		return s.err
	}
	s.created = true
	return nil
}
func (s *stubProvider) Load(context.Context) ([]byte, error) { return []byte(s.name), nil }
func (s *stubProvider) Delete(context.Context) error         { return nil }

func TestWithFallback(t *testing.T) {
	t.Run("primary works", func(t *testing.T) {
		pri, sec := &stubProvider{name: "keychain"}, &stubProvider{name: "passphrase"}
		called := false
		p := WithFallback(pri, sec, func(error) { called = true })
		if err := p.Create(ctx, nil); err != nil || called || !pri.created || sec.created || p.Name() != "keychain" {
			t.Fatalf("err %v, fallback %v, primary %v, secondary %v, name %s", err, called, pri.created, sec.created, p.Name())
		}
	})
	t.Run("primary refuses", func(t *testing.T) {
		cause := errors.New("no secret service")
		pri, sec := &stubProvider{name: "keychain", err: cause}, &stubProvider{name: "passphrase"}
		var got error
		p := WithFallback(pri, sec, func(err error) { got = err })
		if err := p.Create(ctx, nil); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(got, cause) || !sec.created || p.Name() != "passphrase" {
			t.Fatalf("fallback cause %v, secondary %v, name %s", got, sec.created, p.Name())
		}
		if k, _ := p.Load(ctx); string(k) != "passphrase" {
			t.Fatal("Load didn't follow the fallback")
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		pri, sec := &stubProvider{name: "keychain", err: context.Canceled}, &stubProvider{name: "passphrase"}
		if err := WithFallback(pri, sec, nil).Create(cctx, nil); !errors.Is(err, context.Canceled) || sec.created {
			t.Fatalf("a cancelled init fell back: err %v, secondary %v", err, sec.created)
		}
	})
}
