package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
	"github.com/cymon1997/authenticator-cli/internal/vault"
)

// Test passphrases: made up for the suite, never anyone's real one.
const (
	testPass  = "test passphrase one"
	wrongPass = "not the passphrase"
)

// memKeyFile stands in for key.authcli so the suite doesn't pay Argon2id's production cost (the
// real file is covered in internal/vault at the floor cost). It writes a placeholder file so
// doctor sees one, and answers like vault.KeyFileStore.
type memKeyFile struct {
	dir       string
	pass, key []byte
}

func (m *memKeyFile) path() string { return filepath.Join(m.dir, vault.KeyFile) }

func (m *memKeyFile) Seal(pass, key []byte) error {
	m.pass, m.key = bytes.Clone(pass), bytes.Clone(key)
	return os.WriteFile(m.path(), []byte("placeholder"), 0o600)
}

func (m *memKeyFile) Open(pass []byte) ([]byte, error) {
	if _, err := os.Stat(m.path()); err != nil || m.key == nil {
		return nil, fmt.Errorf("open %w: %w", vault.ErrInKeyFile, keyprov.ErrNoKey)
	}
	if !bytes.Equal(pass, m.pass) {
		return nil, fmt.Errorf("open %w: %w", vault.ErrInKeyFile, vault.ErrWrongKey)
	}
	return bytes.Clone(m.key), nil
}

func (m *memKeyFile) Remove() error { m.key = nil; return os.Remove(m.path()) }

// harness runs authcli in-process against a temp data dir, go-keyring's mock keychain, a fake
// terminal that answers prompts from a queue, and a fixed disk-encryption answer.
type harness struct {
	t       *testing.T
	dir     string
	env     map[string]string
	answers []string
	prompts []string
	noTTY   bool
	keyFile *memKeyFile
	disk    keyprov.DiskState
	stdin   string
	now     time.Time
	width   int      // terminal width ls sees; 80 when 0
	secrets []string // values that must never reach stdout or stderr, besides the passphrases
	tty     bool     // stdout is a terminal
	clip    *fakeClipboard
	slept   []time.Duration
	// frames, when set, is how many watch frames to draw before q is pressed.
	frames     int
	afterCalls int
	quit       chan struct{}
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	keyring.MockInit()
	t.Cleanup(keyring.MockRestore)
	dir := filepath.Join(t.TempDir(), "authcli")
	return &harness{
		t:       t,
		dir:     dir,
		env:     map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"},
		keyFile: &memKeyFile{dir: dir},
		clip:    &fakeClipboard{tool: "xclip"},
		disk:    keyprov.DiskEncrypted,
		now:     time.Date(2026, 12, 20, 3, 0, 13, 0, time.UTC),
	}
}

func (h *harness) deps() deps {
	answer := func(label string) (string, error) {
		h.prompts = append(h.prompts, label)
		if h.noTTY {
			return "", errNoTerminal
		}
		if len(h.answers) == 0 {
			h.t.Fatalf("unexpected prompt %q", label)
		}
		a := h.answers[0]
		h.answers = h.answers[1:]
		if a == "^C" {
			return "", errInterrupted
		}
		return a, nil
	}
	return deps{
		goos:     "linux",
		getenv:   func(k string) string { return h.env[k] },
		keychain: func() keyprov.Provider { return keyprov.NewKeychain() },
		keyFile:  func(string) keyprov.KeyFile { return h.keyFile },
		prompt: func(_ context.Context, label string) ([]byte, error) {
			a, err := answer(label)
			if err != nil {
				return nil, err
			}
			return []byte(a), nil
		},
		promptLine: func(_ context.Context, label string) (string, error) { return answer(label) },
		stdin:      strings.NewReader(h.stdin),
		now:        func() time.Time { return h.now },
		diskEnc:    func(string) (keyprov.DiskState, string) { return h.disk, "test" },
		clip:       h.clip,
		sleep: func(_ context.Context, d time.Duration) error {
			h.slept = append(h.slept, d)
			return nil
		},
		after: func(d time.Duration) <-chan time.Time {
			h.afterCalls++
			if h.frames > 0 && h.afterCalls >= h.frames {
				close(h.quit) // q pressed while this frame is up
				return nil
			}
			h.slept = append(h.slept, d)
			h.now = h.now.Add(d)
			c := make(chan time.Time, 1)
			c <- h.now
			return c
		},
		keys: func() (<-chan struct{}, func()) {
			h.quit = make(chan struct{})
			return h.quit, func() {}
		},
		stdoutTTY: h.tty,
		width: func() int {
			if h.width == 0 {
				return 80
			}
			return h.width
		},
	}
}

// run executes one command with --dir set and returns exit code, stdout and stderr. Every run
// also checks that no passphrase the test used reached either stream.
func (h *harness) run(args ...string) (int, string, string) {
	h.t.Helper()
	h.prompts = nil
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), testInfo, append([]string{"--dir", h.dir}, args...), &stdout, &stderr, h.deps())
	for _, secret := range append([]string{testPass, wrongPass}, h.secrets...) {
		if strings.Contains(stdout.String()+stderr.String(), secret) {
			h.t.Fatalf("a secret was printed by %v", args)
		}
	}
	return code, stdout.String(), stderr.String()
}

func (h *harness) backend() string {
	h.t.Helper()
	cfg, err := vault.ReadConfig(h.dir)
	if err != nil {
		h.t.Fatalf("read config: %v", err)
	}
	return cfg.Backend
}

func mustContain(t *testing.T, what, got string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Fatalf("%s = %q, want it to contain %q", what, got, w)
		}
	}
}

func TestInitAutoUsesKeychain(t *testing.T) {
	h := newHarness(t)
	code, stdout, stderr := h.run("init")
	if code != ExitOK {
		t.Fatalf("init exit %d: %s", code, stderr)
	}
	if stdout != "" {
		t.Fatalf("init wrote to stdout: %q", stdout)
	}
	mustContain(t, "stderr", stderr, "vault created in "+h.dir, "in the keychain", `authcli export -o FILE`, "phone authenticator")
	if len(h.prompts) != 0 {
		t.Fatalf("keychain init prompted: %v", h.prompts)
	}
	if b := h.backend(); b != "keychain" {
		t.Fatalf("backend = %q", b)
	}
	if _, err := keyring.Get("authcli", "vault-key"); err != nil {
		t.Fatalf("no keychain item after init: %v", err)
	}

	code, stdout, _ = h.run("doctor")
	mustContain(t, "doctor", stdout, "ok    backend: keychain, unlocks", "ok    vault: 0 accounts",
		"warn  no backup recorded.", "ok    disk encryption: on")
	if code != ExitError {
		t.Fatalf("doctor exit %d with a warning, want 1", code)
	}
}

func TestInitAutoNoSessionBusFallsBackToPassphrase(t *testing.T) {
	h := newHarness(t)
	delete(h.env, "DBUS_SESSION_BUS_ADDRESS")
	h.answers = []string{testPass, testPass}
	code, _, stderr := h.run("init")
	if code != ExitOK {
		t.Fatalf("init exit %d: %s", code, stderr)
	}
	mustContain(t, "stderr", stderr, "warning: no keychain: there is no D-Bus session", "Using a passphrase instead.", "sealed with the passphrase")
	if fmt.Sprint(h.prompts) != fmt.Sprint([]string{labelPassphrase, labelRepeatPassphrase}) {
		t.Fatalf("prompts = %q, want the passphrase asked twice", h.prompts)
	}
	if b := h.backend(); b != "passphrase" {
		t.Fatalf("backend = %q", b)
	}
	if _, err := keyring.Get("authcli", "vault-key"); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatal("the passphrase backend wrote to the keychain")
	}

	h.answers = []string{testPass}
	_, stdout, _ := h.run("doctor")
	mustContain(t, "doctor", stdout, "ok    backend: passphrase, unlocks", "ok    key file: ")
	if len(h.prompts) != 1 {
		t.Fatalf("open asked %d times, want once", len(h.prompts))
	}
}

func TestInitAutoSecretServiceRefusesFallsBack(t *testing.T) {
	h := newHarness(t)
	keyring.MockInitWithError(errors.New("org.freedesktop.DBus.Error.ServiceUnknown"))
	h.answers = []string{testPass, testPass}
	code, _, stderr := h.run("init")
	if code != ExitOK {
		t.Fatalf("init exit %d: %s", code, stderr)
	}
	mustContain(t, "stderr", stderr, "the keychain (Secret Service) didn't accept the key. Using a passphrase instead.")
	if strings.Contains(stderr, "ServiceUnknown") {
		t.Fatal("the raw D-Bus error was shown without AUTHCLI_DEBUG")
	}
	if b := h.backend(); b != "passphrase" {
		t.Fatalf("backend = %q", b)
	}
}

func TestInitForcedKeychainFailsWithoutFallback(t *testing.T) {
	h := newHarness(t)
	keyring.MockInitWithError(errors.New("org.freedesktop.Secret.Error.IsLocked"))
	code, _, stderr := h.run("init", "--backend", "keychain")
	if code != ExitLocked {
		t.Fatalf("exit %d, want 3: %s", code, stderr)
	}
	mustContain(t, "stderr", stderr, "authcli: the keychain is locked")
	if len(h.prompts) != 0 {
		t.Fatal("a forced keychain fell back to a passphrase")
	}
	if _, err := vault.ReadConfig(h.dir); !errors.Is(err, vault.ErrNotInitialised) {
		t.Fatalf("a failed init left a config: %v", err)
	}
}

func TestInitForcedPassphraseOnMac(t *testing.T) {
	h := newHarness(t)
	h.answers = []string{testPass, testPass}
	d := h.deps()
	d.goos = "darwin"
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), testInfo, []string{"--dir", h.dir, "init", "--backend=passphrase"}, &stdout, &stderr, d); code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if b := h.backend(); b != "passphrase" {
		t.Fatalf("backend = %q", b)
	}
}

func TestInitRefusesExistingVault(t *testing.T) {
	h := newHarness(t)
	if code, _, stderr := h.run("init"); code != ExitOK {
		t.Fatal(stderr)
	}
	before, _ := keyring.Get("authcli", "vault-key")
	code, _, stderr := h.run("init")
	if code != ExitError {
		t.Fatalf("second init exit %d, want 1", code)
	}
	mustContain(t, "stderr", stderr, "a vault already exists in "+h.dir)
	if after, _ := keyring.Get("authcli", "vault-key"); after != before {
		t.Fatal("a refused init replaced the keychain key")
	}
}

func TestInitPassphraseErrors(t *testing.T) {
	cases := []struct {
		name     string
		answers  []string
		noTTY    bool
		wantCode int
		wantMsg  string
	}{
		{"mismatch", []string{testPass, testPass + "x"}, false, ExitError, "the passphrases don't match"},
		{"too short", []string{"short", "short"}, false, ExitError, "at least 12 characters"},
		{"no terminal", nil, true, ExitLocked, "no terminal to ask for the passphrase"},
		{"ctrl-c", []string{"^C"}, false, ExitInterrupted, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.answers, h.noTTY = tc.answers, tc.noTTY
			code, _, stderr := h.run("init", "--backend", "passphrase")
			if code != tc.wantCode {
				t.Fatalf("exit %d, want %d: %s", code, tc.wantCode, stderr)
			}
			if tc.wantMsg != "" {
				mustContain(t, "stderr", stderr, tc.wantMsg)
			} else if stderr != "" {
				t.Fatalf("stderr = %q, want nothing after Ctrl-C", stderr)
			}
			if _, err := vault.ReadConfig(h.dir); !errors.Is(err, vault.ErrNotInitialised) {
				t.Fatal("a failed init left a vault behind")
			}
		})
	}
}

func TestInitPassphraseFile(t *testing.T) {
	h := newHarness(t)
	pw := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pw, []byte(testPass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.env["AUTHCLI_PASSPHRASE_FILE"] = pw
	if code, _, stderr := h.run("init", "--backend", "passphrase"); code != ExitOK {
		t.Fatalf("init from a passphrase file: %s", stderr)
	}
	if len(h.prompts) != 0 {
		t.Fatal("prompted although AUTHCLI_PASSPHRASE_FILE was set")
	}
	if !bytes.Equal(h.keyFile.pass, []byte(testPass)) {
		t.Fatal("the trailing newline wasn't stripped")
	}
	if err := os.Chmod(pw, 0o644); err != nil {
		t.Fatal(err)
	}
	_, stdout, _ := h.run("doctor")
	mustContain(t, "doctor", stdout, "fail  backend: passphrase, doesn't unlock: AUTHCLI_PASSPHRASE_FILE must be a regular file")
}

func TestInitFlagErrors(t *testing.T) {
	h := newHarness(t)
	if code, _, stderr := h.run("init", "--backend", "vault"); code != ExitError || !strings.Contains(stderr, "--backend must be") {
		t.Fatalf("bad backend: %d %q", code, stderr)
	}
	if code, _, stderr := h.run("init", "--nope"); code != ExitError || !strings.Contains(stderr, "authcli init --help") {
		t.Fatalf("bad flag: %d %q", code, stderr)
	}
	if code, _, _ := h.run("init", "extra"); code != ExitError {
		t.Fatalf("extra argument: exit %d", code)
	}
	if code, stdout, _ := h.run("init", "--help"); code != ExitOK || !strings.Contains(stdout, "Usage: authcli init") {
		t.Fatalf("help: %d %q", code, stdout)
	}
}

// Done-when: open with the keychain item missing, and with a wrong passphrase, each give a clear
// message and exit 3. doctor is the command that opens the vault in this ticket.
func TestOpenMissingItemAndWrongPassphrase(t *testing.T) {
	t.Run("missing keychain item", func(t *testing.T) {
		h := newHarness(t)
		if code, _, stderr := h.run("init"); code != ExitOK {
			t.Fatal(stderr)
		}
		if err := keyring.Delete("authcli", "vault-key"); err != nil {
			t.Fatal(err)
		}
		code, stdout, _ := h.run("doctor")
		mustContain(t, "doctor", stdout, `fail  backend: keychain, doesn't unlock: the vault key isn't in the keychain. Restore from your backup with "authcli import-backup".`)
		if code != ExitError {
			t.Fatalf("doctor exit %d", code)
		}
	})
	t.Run("wrong keychain key", func(t *testing.T) {
		h := newHarness(t)
		if code, _, stderr := h.run("init"); code != ExitOK {
			t.Fatal(stderr)
		}
		if err := keyring.Set("authcli", "vault-key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="); err != nil {
			t.Fatal(err)
		}
		_, stdout, _ := h.run("doctor")
		mustContain(t, "doctor", stdout, "the keychain key doesn't open this vault.")
	})
	t.Run("wrong passphrase", func(t *testing.T) {
		h := newHarness(t)
		h.answers = []string{testPass, testPass}
		if code, _, stderr := h.run("init", "--backend", "passphrase"); code != ExitOK {
			t.Fatal(stderr)
		}
		h.answers = []string{wrongPass}
		_, stdout, _ := h.run("doctor")
		mustContain(t, "doctor", stdout, "fail  backend: passphrase, doesn't unlock: wrong passphrase.")
	})
	t.Run("missing key file", func(t *testing.T) {
		h := newHarness(t)
		h.answers = []string{testPass, testPass}
		if code, _, stderr := h.run("init", "--backend", "passphrase"); code != ExitOK {
			t.Fatal(stderr)
		}
		if err := os.Remove(filepath.Join(h.dir, vault.KeyFile)); err != nil {
			t.Fatal(err)
		}
		h.answers = []string{testPass}
		_, stdout, _ := h.run("doctor")
		mustContain(t, "doctor", stdout, "fail  key file: ", "is missing", "the key file is missing from")
	})
	t.Run("ctrl-c at the passphrase", func(t *testing.T) {
		h := newHarness(t)
		h.answers = []string{testPass, testPass}
		if code, _, stderr := h.run("init", "--backend", "passphrase"); code != ExitOK {
			t.Fatal(stderr)
		}
		h.answers = []string{"^C"}
		if code, _, _ := h.run("doctor"); code != ExitInterrupted {
			t.Fatalf("doctor exit %d, want 130", code)
		}
	})
}

func TestDoctor(t *testing.T) {
	t.Run("not initialised", func(t *testing.T) {
		h := newHarness(t)
		code, stdout, _ := h.run("doctor")
		if code != ExitError {
			t.Fatalf("exit %d", code)
		}
		mustContain(t, "doctor", stdout, `fail  no vault in `+h.dir+`. Run "authcli init" first.`)
	})
	t.Run("loose mode and plain disk", func(t *testing.T) {
		h := newHarness(t)
		h.disk = keyprov.DiskPlain
		if code, _, stderr := h.run("init"); code != ExitOK {
			t.Fatal(stderr)
		}
		vf := filepath.Join(h.dir, vault.VaultFile)
		if err := os.Chmod(vf, 0o640); err != nil {
			t.Fatal(err)
		}
		_, stdout, _ := h.run("doctor")
		mustContain(t, "doctor", stdout, "warn  vault: "+vf+" is 0640, want 0600.", "warn  disk encryption: off")
		if err := os.Chmod(vf, 0o666); err != nil {
			t.Fatal(err)
		}
		_, stdout, _ = h.run("doctor")
		mustContain(t, "doctor", stdout, "fail  vault: "+vf+" is 0666, others can write to it.")
	})
	t.Run("clean", func(t *testing.T) {
		h := newHarness(t)
		if code, _, stderr := h.run("init"); code != ExitOK {
			t.Fatal(stderr)
		}
		// Nothing else records an export yet (LUNA-14); write one the way export will.
		cfg := filepath.Join(h.dir, vault.ConfigFile)
		data, _ := os.ReadFile(cfg)
		data = bytes.Replace(data, []byte(`"last_export_at": null`), []byte(`"last_export_at": "2026-12-20T03:00:00Z"`), 1)
		if err := os.WriteFile(cfg, data, 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, _ := h.run("doctor")
		if code != ExitOK {
			t.Fatalf("doctor exit %d:\n%s", code, stdout)
		}
		mustContain(t, "doctor", stdout, "ok    last backup: ")
		if strings.Contains(stdout, "\x1b[") {
			t.Fatal("colour off a TTY")
		}
	})
	t.Run("unknown backend", func(t *testing.T) {
		h := newHarness(t)
		if code, _, stderr := h.run("init"); code != ExitOK {
			t.Fatal(stderr)
		}
		cfg := filepath.Join(h.dir, vault.ConfigFile)
		data, _ := os.ReadFile(cfg)
		if err := os.WriteFile(cfg, bytes.Replace(data, []byte(`"keychain"`), []byte(`"hsm"`), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		_, stdout, _ := h.run("doctor")
		mustContain(t, "doctor", stdout, "fail  backend: hsm.", "doesn't know")
	})
}

// LUNA-47 (BUG-K4): a keychain init in a second data directory must not touch the first vault's
// key. Forced, it is refused with exit 1; auto on Linux falls back to a passphrase. Either way the
// first vault still opens.
func TestInitKeychainSecondDir(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		answers []string
	}{
		{"forced", []string{"init", "--backend", "keychain"}, nil},
		{"auto", []string{"init"}, []string{testPass, testPass}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			first := h.dir
			if code, _, stderr := h.run("init", "--backend", "keychain"); code != ExitOK {
				t.Fatal(stderr)
			}
			item, _ := keyring.Get("authcli", "vault-key")

			h.dir = filepath.Join(t.TempDir(), "second")
			h.answers = tc.answers
			code, _, stderr := h.run(tc.args...)
			if tc.name == "forced" {
				if code != ExitError {
					t.Fatalf("second forced keychain init exit %d, want 1: %s", code, stderr)
				}
				mustContain(t, "stderr", stderr, "a keychain vault already exists", "--backend passphrase")
				if _, err := vault.ReadConfig(h.dir); !errors.Is(err, vault.ErrNotInitialised) {
					t.Fatalf("the refused init left a config: %v", err)
				}
			} else {
				if code != ExitOK {
					t.Fatalf("second auto init exit %d: %s", code, stderr)
				}
				mustContain(t, "stderr", stderr, "a keychain vault already exists. Using a passphrase for this one instead.")
				if b := h.backend(); b != "passphrase" {
					t.Fatalf("second vault backend = %q, want passphrase", b)
				}
			}
			if got, _ := keyring.Get("authcli", "vault-key"); got != item {
				t.Fatal("the second init changed the first vault's keychain item")
			}

			h.dir = first
			_, stdout, _ := h.run("doctor")
			mustContain(t, "doctor", stdout, "ok    backend: keychain, unlocks")
		})
	}
}

func TestDescribeExitCodes(t *testing.T) {
	cases := []struct {
		err     error
		backend string
		code    int
		msg     string
	}{
		{vault.ErrNotInitialised, "", ExitError, "no vault in /d."},
		{vault.ErrExists, "", ExitError, "already exists"},
		{keyprov.ErrKeyExists, "keychain", ExitError, "Use --backend passphrase for a second vault."},
		{vault.ErrUnsafeFile, "", ExitError, "symlink"},
		{vault.ErrBusy, "", ExitError, "another authcli"},
		{vault.ErrBadConfig, "", ExitError, "config.json"},
		{keyprov.ErrShortPassphrase, "", ExitError, "12 characters"},
		{keyprov.ErrPassphraseMismatch, "", ExitError, "don't match"},
		{keyprov.ErrUnsafePassphraseFile, "", ExitError, "AUTHCLI_PASSPHRASE_FILE"},
		{vault.ErrTampered, "", ExitLocked, "the vault is damaged"},
		{fmt.Errorf("%w: %w", vault.ErrInKeyFile, vault.ErrTampered), "passphrase", ExitLocked, "the key file is damaged"},
		{vault.ErrUnsupportedVersion, "", ExitLocked, "newer authcli"},
		{vault.ErrUnsafeParams, "", ExitLocked, "unsafe key-derivation"},
		{vault.ErrWrongKey, "passphrase", ExitLocked, "wrong passphrase."},
		{vault.ErrWrongKey, "keychain", ExitLocked, "the keychain key doesn't open this vault."},
		{keyprov.ErrBadItem, "keychain", ExitLocked, "the keychain key doesn't open this vault."},
		{keyprov.ErrNoKey, "keychain", ExitLocked, "isn't in the keychain"},
		{keyprov.ErrNoKey, "passphrase", ExitLocked, "key file is missing"},
		{keyprov.ErrLocked, "keychain", ExitLocked, "keychain is locked"},
		{errInterrupted, "", ExitInterrupted, ""},
		{context.Canceled, "", ExitInterrupted, ""},
		{errors.New("disk on fire"), "", ExitError, "AUTHCLI_DEBUG=1"},
	}
	for _, tc := range cases {
		code, msg := describe(fmt.Errorf("wrapped: %w", tc.err), "/d", tc.backend)
		if code != tc.code || !strings.Contains(msg, tc.msg) || (tc.msg == "" && msg != "") {
			t.Errorf("describe(%v, %q) = %d %q; want %d containing %q", tc.err, tc.backend, code, msg, tc.code, tc.msg)
		}
	}
}

func TestGlobalFlags(t *testing.T) {
	h := newHarness(t)
	var stdout, stderr bytes.Buffer
	// --dir after the command and --no-color are global (ENGINEERING.md §5.1).
	code := run(context.Background(), testInfo, []string{"init", "--no-color", "--dir=" + h.dir}, &stdout, &stderr, h.deps())
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if _, err := vault.ReadConfig(h.dir); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := run(context.Background(), testInfo, []string{"--dir"}, &stdout, &stderr, h.deps()); code != ExitError || !strings.Contains(stderr.String(), "--dir needs a path") {
		t.Fatalf("--dir with no path: %d %q", code, stderr.String())
	}
}

func TestColour(t *testing.T) {
	h := newHarness(t)
	a := &app{d: h.deps()}
	a.d.getenv = func(k string) string { return map[string]string{"TERM": "xterm"}[k] }
	if !a.colourOn(true) || a.colourOn(false) {
		t.Fatal("colour should follow the TTY")
	}
	a.noColor = true
	if a.colourOn(true) {
		t.Fatal("--no-color ignored")
	}
	a.noColor = false
	a.d.getenv = func(k string) string { return map[string]string{"NO_COLOR": "1"}[k] }
	if a.colourOn(true) {
		t.Fatal("NO_COLOR ignored")
	}
	a.d.getenv = func(k string) string { return map[string]string{"TERM": "dumb"}[k] }
	if a.colourOn(true) {
		t.Fatal("TERM=dumb ignored")
	}
}
