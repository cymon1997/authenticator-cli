package cli

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cymon1997/authenticator-cli/internal/clip"
	"github.com/cymon1997/authenticator-cli/internal/keyprov"
	"github.com/cymon1997/authenticator-cli/internal/otp"
	"github.com/cymon1997/authenticator-cli/internal/vault"
)

// rfcSecret is the published RFC 4226 / RFC 6238 SHA1 test key: a public test value, not a
// secret (ENGINEERING.md §8).
const rfcSecret = "12345678901234567890"

// fakeClipboard records what --copy and the clearer do.
type fakeClipboard struct {
	tool       string // "" means no tool installed
	content    string
	copyErr    error
	startErr   error
	started    []string // codes handed to the clearer
	clearCalls int
}

func (f *fakeClipboard) Tool() (string, error) {
	if f.tool == "" {
		return "", clip.ErrNoTool
	}
	return f.tool, nil
}

func (f *fakeClipboard) Copy(_ context.Context, code string) error {
	if f.copyErr != nil {
		return f.copyErr
	}
	f.content = code
	return nil
}

func (f *fakeClipboard) StartClear(code string) error {
	if f.startErr != nil {
		return f.startErr
	}
	f.started = append(f.started, code)
	return nil
}

func (f *fakeClipboard) ClearIfHolds(_ context.Context, code string) (bool, error) {
	f.clearCalls++
	if f.content != code {
		return false, nil
	}
	f.content = ""
	return true, nil
}

// addRaw puts an account with a given raw key straight into the harness vault.
func (h *harness) addRaw(issuer, name string, raw []byte, p otp.Params) {
	h.t.Helper()
	s, err := otp.NewSecret(raw)
	if err != nil {
		h.t.Fatal(err)
	}
	h.secrets = append(h.secrets, s.Base32(), strings.TrimRight(s.Base32(), "="), string(raw))
	v, err := vault.Open(context.Background(), h.dir, keyprov.NewKeychain())
	if err != nil {
		h.t.Fatalf("open: %v", err)
	}
	defer v.Close()
	if err := v.Add(otp.Account{Issuer: issuer, Name: name, Secret: s, Params: p}, false); err != nil {
		h.t.Fatalf("add: %v", err)
	}
	if err := v.Save(); err != nil {
		h.t.Fatalf("save: %v", err)
	}
}

// counter reads an account's stored HOTP counter.
func (h *harness) counter(query string) uint64 {
	h.t.Helper()
	v, err := vault.Open(context.Background(), h.dir, keyprov.NewKeychain())
	if err != nil {
		h.t.Fatalf("open: %v", err)
	}
	defer v.Close()
	acc, err := matchOne(v.Accounts(), query)
	if err != nil {
		h.t.Fatal(err)
	}
	return acc.Counter
}

// TestCodeRFCVectors: with a fixed clock, `code` prints what the engine computes (LUNA-15 done
// when), checked against RFC 6238's published SHA1 values.
func TestCodeRFCVectors(t *testing.T) {
	h := seeded(t, nil)
	p := otp.DefaultParams()
	p.Digits = 8
	h.addRaw("RFC", "sha1@example.com", []byte(rfcSecret), p)

	for _, tt := range []struct {
		unix int64
		want string
		secs string
	}{
		{59, "94287082", "1s"},
		{1111111109, "07081804", "1s"},
		{1111111111, "14050471", "29s"},
		{1234567890, "89005924", "0s"},
		{2000000000, "69279037", "10s"},
	} {
		h.now = time.Unix(tt.unix, 0)
		h.tty = false
		code, stdout, stderr := h.run("code", "rfc")
		if code != ExitOK || stdout != tt.want+"\n" || stderr != "" {
			t.Fatalf("t=%d: exit %d stdout %q stderr %q, want %q", tt.unix, code, stdout, stderr, tt.want)
		}
		// Same as the engine.
		s, _ := otp.NewSecret([]byte(rfcSecret))
		eng, err := otp.TOTP(s, otp.SHA1, 8, 30, h.now)
		if err != nil || eng != tt.want {
			t.Fatalf("engine at %d = %q, %v", tt.unix, eng, err)
		}
	}

	// On a TTY: the Code line, grouped, with the seconds left (DESIGN.md §5).
	h.tty = true
	h.env["NO_COLOR"] = "1"
	h.now = time.Unix(1111111111, 0)
	code, stdout, _ := h.run("code", "rfc")
	if want := "RFC  sha1@example.com  1405 0471  29s\n"; code != ExitOK || stdout != want {
		t.Fatalf("tty code = %q, want %q", stdout, want)
	}
	// Colour on: code strong, 29s muted.
	delete(h.env, "NO_COLOR")
	_, stdout, _ = h.run("code", "rfc")
	mustContain(t, "coloured", stdout, "\x1b[1m1405 0471\x1b[0m", "\x1b[2m29s\x1b[0m")
	h.now = time.Unix(1111111111+26, 0) // 3s left
	_, stdout, _ = h.run("code", "rfc")
	mustContain(t, "danger countdown", stdout, "\x1b[31m3s\x1b[0m")
}

func TestCodeRandomSeedsMatchEngine(t *testing.T) {
	h := seeded(t, fixtures)
	v, err := vault.Open(context.Background(), h.dir, keyprov.NewKeychain())
	if err != nil {
		t.Fatal(err)
	}
	accounts := v.Accounts()
	v.Close()
	defer wipeAll(accounts)
	for _, acc := range accounts {
		if acc.Type != otp.TypeTOTP {
			continue
		}
		want, err := acc.Code(h.now)
		if err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := h.run("code", acc.ID())
		if code != ExitOK || stdout != want+"\n" {
			t.Fatalf("code %s = %d %q %q, want %q", acc.ID(), code, stdout, stderr, want)
		}
	}
}

func TestCodeHOTPIncrementsAndSaves(t *testing.T) {
	h := seeded(t, nil)
	p := otp.Params{Type: otp.TypeHOTP, Algorithm: otp.SHA1, Digits: 6}
	h.addRaw("Counter", "hotp@example.com", []byte(rfcSecret), p)

	// RFC 4226 appendix D: counters 0, 1, 2.
	for i, want := range []string{"755224", "287082", "359152"} {
		code, stdout, stderr := h.run("code", "counter")
		if code != ExitOK || stdout != want+"\n" {
			t.Fatalf("run %d: exit %d %q %q, want %q", i, code, stdout, stderr, want)
		}
		if got := h.counter("counter"); got != uint64(i+1) {
			t.Fatalf("after run %d the counter is %d, want %d", i, got, i+1)
		}
	}
	// On a TTY, no countdown for HOTP.
	h.tty, h.env["NO_COLOR"] = true, "1"
	_, stdout, _ := h.run("code", "counter")
	if want := "Counter  hotp@example.com  969 429\n"; stdout != want {
		t.Fatalf("tty hotp = %q, want %q", stdout, want)
	}
}

func TestCodeMatching(t *testing.T) {
	h := seeded(t, fixtures)
	code, stdout, stderr := h.run("code", "git")
	if code != ExitAmbiguous || stdout != "" {
		t.Fatalf("ambiguous: exit %d stdout %q", code, stdout)
	}
	want := "authcli: \"git\" matches 3 accounts. Use one of:\nGitHub:alice@example.com\nGitHub:bob@example.com\nGitLab:alice@example.com\n"
	if stderr != want {
		t.Fatalf("ambiguous stderr = %q, want %q", stderr, want)
	}
	code, _, stderr = h.run("code", "nobody")
	if code != ExitError {
		t.Fatalf("no match exit %d", code)
	}
	mustContain(t, "stderr", stderr, `no account matches "nobody".`)
	// "mail" picks Mail exactly over Mailchimp.
	if code, _, _ := h.run("code", "mail"); code != ExitOK {
		t.Fatalf("mail exit %d", code)
	}
	for _, args := range [][]string{{"code"}, {"code", "a", "b"}, {"code", "--nope", "x"}} {
		if code, _, _ := h.run(args...); code != ExitError {
			t.Fatalf("%v exit %d", args, code)
		}
	}
	code, stdout, _ = h.run("code", "--help")
	if code != ExitOK || !strings.HasPrefix(stdout, "Usage: authcli code") {
		t.Fatalf("code --help: %d %q", code, stdout)
	}
	// Not initialised.
	if code, _, _ := newHarness(t).run("code", "x"); code != ExitError {
		t.Fatalf("no vault exit %d", code)
	}
}

func TestCodeCopy(t *testing.T) {
	h := seeded(t, nil)
	h.addRaw("RFC", "sha1@example.com", []byte(rfcSecret), otp.DefaultParams())
	h.now = time.Unix(59, 0)

	// The flag may come before or after the query.
	for _, args := range [][]string{{"code", "rfc", "--copy"}, {"code", "--copy", "rfc"}} {
		h.clip.content, h.clip.started = "", nil
		code, stdout, stderr := h.run(args...)
		if code != ExitOK || stdout != "287082\n" || stderr != "copied, clears in 20s\n" {
			t.Fatalf("%v: exit %d stdout %q stderr %q", args, code, stdout, stderr)
		}
		if h.clip.content != "287082" || len(h.clip.started) != 1 || h.clip.started[0] != "287082" {
			t.Fatalf("%v: clipboard %q, clearer %q", args, h.clip.content, h.clip.started)
		}
	}

	// No tool: the code still prints, a warning says why, exit 1.
	h.clip = &fakeClipboard{}
	code, stdout, stderr := h.run("code", "rfc", "--copy")
	if code != ExitError || stdout != "287082\n" {
		t.Fatalf("no tool: exit %d stdout %q", code, stdout)
	}
	mustContain(t, "no tool", stderr, "warning: no clipboard tool found", "xclip")

	// The clearer can't start: nothing is copied.
	h.clip = &fakeClipboard{tool: "xclip", startErr: errors.New("boom")}
	code, _, stderr = h.run("code", "rfc", "--copy")
	if code != ExitError || h.clip.content != "" {
		t.Fatalf("clearer failed: exit %d, clipboard %q", code, h.clip.content)
	}
	mustContain(t, "clearer failed", stderr, "the code wasn't copied")

	// The copy fails.
	h.clip = &fakeClipboard{tool: "xclip", copyErr: errors.New("no display")}
	code, _, stderr = h.run("code", "rfc", "--copy")
	if code != ExitError {
		t.Fatalf("copy failed: exit %d", code)
	}
	mustContain(t, "copy failed", stderr, "xclip couldn't copy the code")
}

func TestClipClear(t *testing.T) {
	h := newHarness(t)
	h.clip.content = "123456"
	h.stdin = "123456"
	code, stdout, stderr := h.run(clip.ClearCommand)
	if code != ExitOK || stdout != "" || stderr != "" || h.clip.content != "" {
		t.Fatalf("clear: exit %d %q %q, clipboard %q", code, stdout, stderr, h.clip.content)
	}
	if len(h.slept) != 1 || h.slept[0] != 20*time.Second {
		t.Fatalf("slept %v, want 20s", h.slept)
	}

	// Something else was copied since: left alone.
	h.clip.content = "my note"
	h.stdin = "123456"
	if code, _, _ := h.run(clip.ClearCommand); code != ExitOK || h.clip.content != "my note" {
		t.Fatalf("clobbered the clipboard: %d %q", code, h.clip.content)
	}

	// Only codes are accepted on stdin, and nothing is printed either way.
	for _, in := range []string{"", "12345", "123456789", "abcdef", "12 3456"} {
		h.stdin = in
		h.clip.clearCalls = 0
		code, stdout, stderr := h.run(clip.ClearCommand)
		if code != ExitError || stdout != "" || stderr != "" || h.clip.clearCalls != 0 {
			t.Fatalf("stdin %q: exit %d %q %q, clear calls %d", in, code, stdout, stderr, h.clip.clearCalls)
		}
	}
	// Hidden from help.
	_, stdout, _ = h.run("help")
	if strings.Contains(stdout, clip.ClearCommand) {
		t.Fatal("help lists the hidden command")
	}
}

func TestWatch(t *testing.T) {
	h := seeded(t, fixtures)
	h.addRaw("RFC", "sha1@example.com", []byte(rfcSecret), otp.DefaultParams())
	h.now = time.Unix(55, 0) // 5s left, then the step changes at 60

	// Piped: the table once, bare digits, no colour, no header line.
	code, stdout, stderr := h.run("watch", "rfc")
	want := "ISSUER  ACCOUNT           CODE    LEFT\nRFC     sha1@example.com  287082  5s\n"
	if code != ExitOK || stdout != want || stderr != "" {
		t.Fatalf("piped watch = %d %q %q, want %q", code, stdout, stderr, want)
	}

	// On a TTY: three frames, redrawn in place, then q.
	h.tty, h.env["NO_COLOR"] = true, "1"
	h.frames = 3
	code, stdout, _ = h.run("watch", "rfc")
	if code != ExitOK {
		t.Fatalf("watch exit %d", code)
	}
	frame1 := "authcli watch  rfc  (Ctrl-C to quit)\nISSUER  ACCOUNT           CODE     LEFT\nRFC     sha1@example.com  287 082  5s\n"
	frame2 := "authcli watch  rfc  (Ctrl-C to quit)\nISSUER  ACCOUNT           CODE     LEFT\nRFC     sha1@example.com  287 082  4s\n"
	redraw := "\x1b[3A\r\x1b[J"
	wantTTY := ansiHideCursor + frame1 + redraw + frame2 + redraw
	if !strings.HasPrefix(stdout, wantTTY) || !strings.HasSuffix(stdout, ansiShowCursor) {
		t.Fatalf("tty watch =\n%q\nwant prefix\n%q", stdout, wantTTY)
	}
	if strings.Count(stdout, "(Ctrl-C to quit)") != 3 {
		t.Fatalf("want 3 frames: %q", stdout)
	}

	// Every account, HOTP without a code, the code agrees with `code`.
	h.frames = 1
	h.now = time.Unix(1111111111, 0)
	_, stdout, _ = h.run("watch")
	mustContain(t, "all", stdout,
		"Mailchimp  dave@example.com   "+hotpHint,
		"RFC        sha1@example.com   050 471  29s",
		"GitHub     alice@example.com")
	if n := strings.Count(stdout, "\n"); n != 8 {
		t.Fatalf("want 8 lines (title, header, 6 accounts): %q", stdout)
	}
	if h.counter("mailchimp") != 7 {
		t.Fatal("watch used up a HOTP counter")
	}

	// Ctrl-C exits 0, the cursor shown again.
	h.frames = 0
	ctx, cancel := context.WithCancel(context.Background())
	d := h.deps()
	d.after = func(time.Duration) <-chan time.Time { cancel(); return nil } // Ctrl-C during frame 1
	var out, errOut strings.Builder
	if code := run(ctx, testInfo, []string{"--dir", h.dir, "watch", "rfc"}, &out, &errOut, d); code != ExitOK {
		t.Fatalf("ctrl-c exit %d", code)
	}
	if !strings.HasSuffix(out.String(), ansiShowCursor) {
		t.Fatalf("cursor not restored: %q", out.String())
	}

	// No match, too many args.
	h.frames = 1
	code, _, stderr = h.run("watch", "nobody")
	if code != ExitError {
		t.Fatalf("no match exit %d", code)
	}
	mustContain(t, "stderr", stderr, `no account matches "nobody".`)
	if code, _, _ := h.run("watch", "a", "b"); code != ExitError {
		t.Fatalf("two queries exit %d", code)
	}
}

func TestWatchNarrowTerminal(t *testing.T) {
	h := seeded(t, fixtures)
	h.tty, h.env["NO_COLOR"] = true, "1"
	h.frames, h.width = 1, 34
	_, stdout, _ := h.run("watch", "github")
	for _, l := range strings.Split(strings.TrimSuffix(stdout, "\n"+ansiShowCursor), "\n") {
		l = strings.TrimPrefix(l, ansiHideCursor)
		if len([]rune(l)) > 34 {
			t.Fatalf("line wider than the terminal: %q", l)
		}
	}
	mustContain(t, "cut", stdout, "...")
}

func TestWatchEmptyVault(t *testing.T) {
	h := seeded(t, nil)
	code, stdout, stderr := h.run("watch")
	if code != ExitOK || stdout != "" {
		t.Fatalf("empty: exit %d %q", code, stdout)
	}
	mustContain(t, "stderr", stderr, "no accounts yet")
}

func TestDoctorClipboardLine(t *testing.T) {
	h := seeded(t, nil)
	_, stdout, _ := h.run("doctor")
	mustContain(t, "doctor", stdout, "ok    clipboard: xclip")
	h.clip = &fakeClipboard{}
	_, stdout, _ = h.run("doctor")
	mustContain(t, "doctor", stdout, "ok    clipboard: none found. --copy needs")
}
