package cli

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
	"github.com/cymon1997/authenticator-cli/internal/otp"
	"github.com/cymon1997/authenticator-cli/internal/vault"
)

// testSeed is a freshly generated random secret (never a real account's) in the forms a leak
// could take: raw bytes, base32 as stored, lower case and spaced as typed.
type testSeed struct {
	raw    []byte
	b32    string
	typed  string // lower case, in groups of four, as people paste it
	secret otp.Secret
}

func newSeed(t *testing.T) testSeed {
	t.Helper()
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	b32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	var groups []string
	for i := 0; i < len(b32); i += 4 {
		groups = append(groups, strings.ToLower(b32[i:min(i+4, len(b32))]))
	}
	sec, err := otp.NewSecret(raw)
	if err != nil {
		t.Fatal(err)
	}
	return testSeed{raw: raw, b32: b32, typed: strings.Join(groups, " "), secret: sec}
}

// watch makes every later run of h fail if any form of the seed reaches stdout or stderr.
func (s testSeed) watch(h *harness, extra ...string) {
	h.secrets = append(h.secrets, s.b32, strings.ToLower(s.b32), s.typed, string(s.raw), s.b32[:16])
	h.secrets = append(h.secrets, extra...)
}

func (s testSeed) uri(issuer, account string) string {
	return "otpauth://totp/" + issuer + ":" + account + "?secret=" + s.b32 + "&issuer=" + issuer
}

func initHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	if code, _, stderr := h.run("init"); code != ExitOK {
		t.Fatalf("init: %s", stderr)
	}
	return h
}

// accounts opens h's vault (keychain backend, go-keyring's mock) and returns its accounts.
func (h *harness) accounts() []otp.Account {
	h.t.Helper()
	v, err := vault.Open(context.Background(), h.dir, keyprov.NewKeychain())
	if err != nil {
		h.t.Fatalf("open vault: %v", err)
	}
	defer v.Close()
	return v.Accounts()
}

func wantTOTP(t *testing.T, s testSeed, h *harness) string {
	t.Helper()
	c, err := otp.TOTP(s.secret, otp.SHA1, 6, 30, h.now)
	if err != nil {
		t.Fatal(err)
	}
	return c[:3] + " " + c[3:]
}

func TestAddByPrompt(t *testing.T) {
	h := initHarness(t)
	s := newSeed(t)
	s.watch(h)

	h.answers = []string{"GitHub", " someone@example.com ", s.typed}
	code, stdout, stderr := h.run("add")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if want := []string{labelIssuer, labelAccount, labelSecret}; !slices.Equal(h.prompts, want) {
		t.Fatalf("prompts = %q, want %q", h.prompts, want)
	}
	mustContain(t, "stderr", stderr, "added GitHub:someone@example.com.")
	// 03:00:13 with a 30 s period leaves 17 s.
	if want := "GitHub  someone@example.com  " + wantTOTP(t, s, h) + "  17s\n"; stdout != want {
		t.Fatalf("stdout = %q, want %q", stdout, want)
	}

	accts := h.accounts()
	if len(accts) != 1 {
		t.Fatalf("%d accounts", len(accts))
	}
	a := accts[0]
	if a.Issuer != "GitHub" || a.Name != "someone@example.com" || !a.Secret.Equal(s.secret) || a.Params != otp.DefaultParams() {
		t.Fatalf("stored %+v", a)
	}
}

func TestAddWithFlags(t *testing.T) {
	h := initHarness(t)
	s := newSeed(t)
	s.watch(h)

	h.answers = []string{s.b32}
	code, stdout, stderr := h.run("add", "--issuer", "Example", "--account", "ops", "--type", "hotp",
		"--algorithm", "sha256", "--digits", "8", "--counter", "5", "--tag", "work", "--tag", "work", "--tag", "infra")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !slices.Equal(h.prompts, []string{labelSecret}) {
		t.Fatalf("prompts = %q, want only the secret", h.prompts)
	}
	want, _ := otp.HOTP(s.secret, otp.SHA256, 8, 5)
	if stdout != "Example  ops  "+want[:4]+" "+want[4:]+"\n" {
		t.Fatalf("stdout = %q (HOTP has no countdown)", stdout)
	}
	a := h.accounts()[0]
	wantParams := otp.Params{Type: otp.TypeHOTP, Algorithm: otp.SHA256, Digits: 8, Counter: 5}
	if a.Params != wantParams || !slices.Equal(a.Tags, []string{"work", "infra"}) {
		t.Fatalf("stored %+v", a)
	}
}

func TestAddRefusesBadInput(t *testing.T) {
	h := initHarness(t)
	s := newSeed(t)
	bad := s.b32[:20] + "1890" + s.b32[24:] // 0, 1, 8 and 9 aren't base32
	s.watch(h, bad)

	cases := []struct {
		name    string
		args    []string
		answers []string
		prompts int
		msg     string
	}{
		{"bad base32", nil, []string{"GitHub", "a", bad}, 3, "invalid secret: is not valid base32."},
		{"short secret", nil, []string{"GitHub", "a", "JBSWY3DP"}, 3, "invalid secret: must decode to 10 to 64 bytes."},
		{"empty secret", nil, []string{"GitHub", "a", ""}, 3, "invalid secret: is empty."},
		{"issuer and account empty", nil, []string{"", ""}, 2, "can't both be empty."},
		{"control character", []string{"--issuer", "Git\x1bHub", "--account", "a"}, []string{s.b32}, 1, "invalid issuer: must not contain control characters."},
		{"bad tag", []string{"--tag", "Work!"}, []string{"GitHub", "a", s.b32}, 3, "invalid tag"},
		{"digits out of range, before any prompt", []string{"--digits", "9"}, nil, 0, "invalid digits: must be 6 to 8."},
		{"period out of range", []string{"--period", "5"}, nil, 0, "invalid period"},
		{"unknown algorithm", []string{"--algorithm", "MD5"}, nil, 0, "invalid algorithm"},
		{"unknown type", []string{"--type", "steam"}, nil, 0, "invalid type"},
		{"period with hotp", []string{"--type", "hotp", "--period", "60"}, nil, 0, "--period is only for --type totp."},
		{"counter with totp", []string{"--counter", "3"}, nil, 0, "--counter is only for --type hotp."},
		{"unknown flag", []string{"--secret", s.b32}, nil, 0, "unknown flag --secret."},
		{"bad flag value", []string{"--digits", "six"}, nil, 0, "invalid value for --digits."},
		{"missing flag value", []string{"--issuer"}, nil, 0, "--issuer needs a value."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.answers = tc.answers
			code, stdout, stderr := h.run(append([]string{"add"}, tc.args...)...)
			if code != ExitError {
				t.Fatalf("exit %d, want 1: %s", code, stderr)
			}
			if stdout != "" {
				t.Fatalf("stdout = %q", stdout)
			}
			mustContain(t, "stderr", stderr, tc.msg)
			if len(h.prompts) != tc.prompts {
				t.Fatalf("prompts = %q, want %d", h.prompts, tc.prompts)
			}
		})
	}
	if n := len(h.accounts()); n != 0 {
		t.Fatalf("refused adds stored %d accounts", n)
	}
}

func TestAddDuplicateAndForce(t *testing.T) {
	h := initHarness(t)
	first, second := newSeed(t), newSeed(t)
	first.watch(h)
	second.watch(h)

	h.answers = []string{first.b32}
	if code, _, stderr := h.run("add", "--issuer", "GitHub", "--account", "someone@example.com", "--tag", "work"); code != ExitOK {
		t.Fatal(stderr)
	}
	created := h.accounts()[0].CreatedAt

	// Same pair in another case and with spaces: a duplicate.
	h.answers = []string{second.b32}
	code, stdout, stderr := h.run("add", "--issuer", "github ", "--account", "SomeOne@example.com")
	if code != ExitError || stdout != "" {
		t.Fatalf("duplicate: exit %d, stdout %q", code, stdout)
	}
	mustContain(t, "stderr", stderr, "github:SomeOne@example.com already exists. Use --force to replace it.")
	if a := h.accounts(); len(a) != 1 || !a[0].Secret.Equal(first.secret) {
		t.Fatal("a refused duplicate changed the vault")
	}

	h.answers = []string{second.b32}
	code, stdout, stderr = h.run("add", "--issuer", "GitHub", "--account", "someone@example.com", "--force")
	if code != ExitOK {
		t.Fatalf("--force: exit %d: %s", code, stderr)
	}
	mustContain(t, "stderr", stderr, "replaced GitHub:someone@example.com.")
	mustContain(t, "stdout", stdout, wantTOTP(t, second, h))
	a := h.accounts()
	if len(a) != 1 || !a[0].Secret.Equal(second.secret) || !a[0].CreatedAt.Equal(created) || len(a[0].Tags) != 0 {
		t.Fatalf("after --force: %+v", a)
	}
}

func TestAddFromURI(t *testing.T) {
	h := initHarness(t)
	s := newSeed(t)
	uri := s.uri("Example", "dev@example.com")
	s.watch(h, uri)

	t.Run("stdin", func(t *testing.T) {
		h.stdin = "\n" + uri + "\n\n"
		code, stdout, stderr := h.run("add", "--uri-file", "-", "--tag", "work")
		if code != ExitOK {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		if len(h.prompts) != 0 {
			t.Fatalf("prompted %q", h.prompts)
		}
		mustContain(t, "stderr", stderr, "added Example:dev@example.com.")
		if want := "Example  dev@example.com  " + wantTOTP(t, s, h) + "  17s\n"; stdout != want {
			t.Fatalf("stdout = %q, want %q", stdout, want)
		}
		if a := h.accounts()[0]; !a.Secret.Equal(s.secret) || !slices.Equal(a.Tags, []string{"work"}) {
			t.Fatalf("stored %+v", a)
		}
	})

	t.Run("file, duplicate, then force", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "one.txt")
		if err := os.WriteFile(f, []byte(uri), 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := h.run("add", "--uri-file", f)
		if code != ExitError {
			t.Fatalf("duplicate from file: exit %d", code)
		}
		mustContain(t, "stderr", stderr, "Example:dev@example.com already exists.")
		if code, _, stderr := h.run("add", "--uri-file="+f, "--force"); code != ExitOK {
			t.Fatalf("--force from file: %s", stderr)
		}
	})

	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	other := newSeed(t)
	other.watch(h)
	badURI := strings.Replace(uri, "secret="+s.b32, "secret="+s.b32[:10]+"1"+s.b32[11:], 1)
	h.secrets = append(h.secrets, badURI)

	cases := []struct {
		name  string
		args  []string
		stdin string
		msg   string
	}{
		{"two URIs", []string{"--uri-file", write("two", uri+"\n"+other.uri("B", "b")+"\n")}, "", `holds 2 lines; add takes one URI. Use "authcli import" for several.`},
		{"empty stdin", []string{"--uri-file", "-"}, " \n", "stdin holds no otpauth:// URI."},
		{"bad secret in URI", []string{"--uri-file", "-"}, badURI, "invalid secret: is not valid base32."},
		{"not otpauth", []string{"--uri-file", "-"}, "https://example.com/?secret=" + s.b32, "invalid otpauth URI: must use the otpauth scheme."},
		{"missing file", []string{"--uri-file", filepath.Join(dir, "nope")}, "", "can't read "},
		{"directory", []string{"--uri-file", dir}, "", "isn't a regular file."},
		{"too large", []string{"--uri-file", "-"}, uri + strings.Repeat(" ", maxURIFile), "stdin is larger than 1 MB."},
		{"issuer with uri", []string{"--uri-file", "-", "--issuer", "X"}, uri, "--issuer can't be used with --uri-file: the URI sets it."},
		{"digits with uri", []string{"--uri-file", "-", "--digits", "8"}, uri, "--digits can't be used with --uri-file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.stdin = tc.stdin
			code, stdout, stderr := h.run(append([]string{"add"}, tc.args...)...)
			if code != ExitError || stdout != "" {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
			mustContain(t, "stderr", stderr, tc.msg)
		})
	}
	if n := len(h.accounts()); n != 1 {
		t.Fatalf("%d accounts, want 1", n)
	}
}

func TestAddNoTerminalAndInterrupt(t *testing.T) {
	h := initHarness(t)
	h.noTTY = true
	code, _, stderr := h.run("add", "--issuer", "GitHub", "--account", "a")
	if code != ExitError {
		t.Fatalf("no TTY: exit %d", code)
	}
	mustContain(t, "stderr", stderr, "there's no terminal to ask for the secret. Read it from a file or stdin with --uri-file.")
	if code, _, _ := h.run("add"); code != ExitError {
		t.Fatalf("no TTY for the issuer: exit %d", code)
	}

	h.noTTY = false
	h.answers = []string{"GitHub", "a", "^C"}
	if code, _, stderr := h.run("add"); code != ExitInterrupted || stderr != "" {
		t.Fatalf("Ctrl-C: exit %d, stderr %q", code, stderr)
	}
	if n := len(h.accounts()); n != 0 {
		t.Fatalf("%d accounts", n)
	}
}

func TestAddBeforeInitAndArguments(t *testing.T) {
	h := newHarness(t)
	s := newSeed(t)
	s.watch(h)

	code, _, stderr := h.run("add")
	if code != ExitError || len(h.prompts) != 0 {
		t.Fatalf("no vault: exit %d, prompts %q", code, h.prompts)
	}
	mustContain(t, "stderr", stderr, `no vault in `+h.dir+`. Run "authcli init" first.`)

	// A secret pasted as an argument is refused without being echoed (the harness checks).
	code, _, stderr = h.run("add", s.b32)
	if code != ExitError {
		t.Fatalf("argument: exit %d", code)
	}
	mustContain(t, "stderr", stderr, "add takes no arguments.")

	code, stdout, _ := h.run("add", "--help")
	if code != ExitOK {
		t.Fatalf("--help: exit %d", code)
	}
	mustContain(t, "help", stdout, "Usage: authcli add", "--uri-file PATH")
}

// TestAddLeaksNoSecret is add's part of the leak test (N1.4, C5): every path, with the error
// chain on (AUTHCLI_DEBUG=1), and the seed in no stdout, stderr or error text. The harness checks
// each run's streams; this test also checks the errors add's helpers return.
func TestAddLeaksNoSecret(t *testing.T) {
	h := initHarness(t)
	h.env["AUTHCLI_DEBUG"] = "1"
	s := newSeed(t)
	uri := s.uri("Example", "leak@example.com")
	bad := s.b32 + "1"
	s.watch(h, uri, bad)

	run := func(stdin string, answers []string, args ...string) {
		t.Helper()
		h.stdin, h.answers = stdin, answers
		h.run(append([]string{"add"}, args...)...)
	}
	run("", []string{"Example", "leak@example.com", s.typed})                      // added
	run("", []string{"Example", "leak@example.com", s.typed})                      // duplicate
	run("", []string{"Example", "leak@example.com", s.typed}, "--force")           // replaced
	run("", []string{"Example", "x", bad})                                         // bad base32
	run("", []string{"Example", "x", s.typed + s.typed + s.typed + s.typed})       // too long
	run(uri, nil, "--uri-file", "-")                                               // duplicate from a URI
	run(uri+"\n"+uri, nil, "--uri-file", "-")                                      // two URIs
	run(strings.Replace(uri, "otpauth", "http", 1), nil, "--uri-file", "-")        // wrong scheme
	run(strings.Replace(uri, "totp", "xotp", 1), nil, "--uri-file", "-")           // wrong type
	run(uri+"&digits=12", nil, "--uri-file", "-")                                  // bad digits
	run(uri+"&secret="+s.b32, nil, "--uri-file", "-")                              // repeated parameter
	run(strings.Replace(uri, "%", "%zz", 1)+"&issuer=%zz", nil, "--uri-file", "-") // malformed query
	run("", nil, s.b32)                                                            // secret as an argument
	run("", nil, "--issuer", "Example", "--account", "x", "--"+s.b32)              // as a flag name
	run("", []string{"Example", "x", "^C"})                                        // interrupted
	h.noTTY = true
	run("", nil, "--issuer", "Example", "--account", "x") // no terminal

	// The errors themselves, as AUTHCLI_DEBUG prints them.
	a := &app{d: h.deps()}
	for _, in := range []string{uri + "\n" + uri, bad, "otpauth://totp/x?secret=" + bad} {
		a.d.stdin = strings.NewReader(in)
		_, err := a.readURIAccount("-")
		if err == nil {
			t.Fatalf("no error for a bad input")
		}
		for _, secret := range h.secrets {
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error text holds the secret: %q", err.Error())
			}
		}
	}
}
