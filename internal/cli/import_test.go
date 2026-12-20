package cli

import (
	"bytes"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cymon1997/authenticator-cli/internal/importer/importertest"
	"github.com/cymon1997/authenticator-cli/internal/otp"
)

// writeFixture writes a generated import fixture into a temp dir and returns its path.
func writeFixture(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func qrFixture(t *testing.T, name, text string) string {
	t.Helper()
	img, err := importertest.QRPNG(text, 400)
	if err != nil {
		t.Fatal(err)
	}
	return writeFixture(t, name, img)
}

// byID indexes h's vault by issuer:account.
func byID(h *harness) map[string]otp.Account {
	m := map[string]otp.Account{}
	for _, a := range h.accounts() {
		m[a.ID()] = a
	}
	return m
}

func mustHaveSecret(t *testing.T, accts map[string]otp.Account, id string, s testSeed) {
	t.Helper()
	a, ok := accts[id]
	if !ok {
		t.Fatalf("%s not in the vault", id)
	}
	if !bytes.Equal(a.Secret.Bytes(), s.raw) {
		t.Fatalf("%s has the wrong secret", id)
	}
}

func TestImportQRImage(t *testing.T) {
	h := initHarness(t)
	s := newSeed(t)
	s.watch(h)
	path := qrFixture(t, "github-setup.png", s.uri("Example", "qr@example.com"))

	code, stdout, stderr := h.run("import", path)
	if code != ExitOK || stdout != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	mustContain(t, "stderr", stderr, "added 1, skipped 0 (duplicate), failed 0", "delete "+path+": it holds secrets in clear.")
	mustHaveSecret(t, byID(h), "Example:qr@example.com", s)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("import removed the source: %v", err)
	}
}

func TestImportURIFile(t *testing.T) {
	h := initHarness(t)
	s1, s2, s3 := newSeed(t), newSeed(t), newSeed(t)
	for _, s := range []testSeed{s1, s2, s3} {
		s.watch(h)
	}
	// One account is already in the vault.
	h.stdin = s1.uri("Example", "one@example.com")
	if code, _, stderr := h.run("add", "--uri-file", "-"); code != ExitOK {
		t.Fatal(stderr)
	}
	file := "# my accounts\n" +
		s1.uri("Example", "one@example.com") + "\n" + // line 2: duplicate
		s2.uri("Example", "two@example.com") + "\n" + // line 3: added
		"\n" +
		s3.uri("Other", "three") + "&digits=12\n" + // line 5: bad digits
		"otpauth://hotp/Counter:four?secret=" + s3.b32 + "&counter=3\n" + // line 6: added
		"not a uri at all\n" // line 7
	path := writeFixture(t, "uris.txt", []byte(file))

	code, stdout, stderr := h.run("import", path)
	if code != ExitError || stdout != "" {
		t.Fatalf("exit %d, stdout %q", code, stdout)
	}
	mustContain(t, "stderr", stderr,
		"added 2, skipped 1 (duplicate), failed 2\n",
		"line 5: invalid digits: must be 6 to 8\n",
		"line 7: isn't an otpauth:// or otpauth-migration:// URI\n",
		"run again with --force",
		"delete "+path)
	accts := byID(h)
	if len(accts) != 3 {
		t.Fatalf("vault has %d accounts", len(accts))
	}
	mustHaveSecret(t, accts, "Example:two@example.com", s2)
	if a := accts["Counter:four"]; a.Type != otp.TypeHOTP || a.Counter != 3 {
		t.Fatalf("hotp account: %+v", a.Params)
	}

	// --force replaces the duplicate; --dry-run saves nothing.
	h.run("rm", "--yes", "Example:two@example.com")
	code, _, stderr = h.run("import", "--dry-run", path)
	mustContain(t, "stderr", stderr, "dry run, nothing saved: would have added 1, skipped 2 (duplicate), failed 2")
	if code != ExitError || len(h.accounts()) != 2 {
		t.Fatalf("dry run saved: %d accounts", len(h.accounts()))
	}
	_, _, stderr = h.run("import", path, "--force")
	mustContain(t, "stderr", stderr, "added 1, replaced 2, failed 2")
	if strings.Contains(stderr, "--force to replace") {
		t.Fatalf("--force hint after --force: %s", stderr)
	}
	if len(h.accounts()) != 3 {
		t.Fatalf("vault has %d accounts", len(h.accounts()))
	}
}

// TestImportMigrationBatch is a 2-part Google Authenticator export, as text lines and as the
// two QR codes the phone shows.
func TestImportMigrationBatch(t *testing.T) {
	s1, s2, s3 := newSeed(t), newSeed(t), newSeed(t)
	part1 := importertest.MigrationURI(importertest.Payload([]importertest.Param{
		{Secret: s1.raw, Name: "Example:one@example.com", Issuer: "Example", Algorithm: 1, Digits: 1, Type: 2},
		{Secret: s2.raw, Name: "Second:two", Algorithm: 2, Digits: 2, Type: 2},
	}, importertest.Batch{Size: 2, Index: 0, ID: 42}))
	part2 := importertest.MigrationURI(importertest.Payload([]importertest.Param{
		{Secret: s3.raw, Name: "three", Issuer: "Third", Type: 1, Counter: 7},
		{Secret: s3.raw, Name: "md5", Issuer: "Old", Algorithm: 4, Type: 2},
	}, importertest.Batch{Size: 2, Index: 1, ID: 42}))

	check := func(t *testing.T, h *harness) {
		t.Helper()
		accts := byID(h)
		if len(accts) != 3 {
			t.Fatalf("vault has %d accounts", len(accts))
		}
		mustHaveSecret(t, accts, "Example:one@example.com", s1)
		mustHaveSecret(t, accts, "Second:two", s2)
		mustHaveSecret(t, accts, "Third:three", s3)
		if a := accts["Second:two"]; a.Algorithm != otp.SHA256 || a.Digits != 8 || a.Period != 30 {
			t.Fatalf("Second:two params %+v", a.Params)
		}
		if a := accts["Third:three"]; a.Type != otp.TypeHOTP || a.Counter != 7 {
			t.Fatalf("Third:three params %+v", a.Params)
		}
	}

	t.Run("text", func(t *testing.T) {
		h := initHarness(t)
		for _, s := range []testSeed{s1, s2, s3} {
			s.watch(h, part1, part2)
		}
		h.stdin = part1 + "\n" + part2 + "\n"
		code, _, stderr := h.run("import", "-")
		mustContain(t, "stderr", stderr, "added 3, skipped 0 (duplicate), failed 1\nline 2, account 2: invalid algorithm")
		if code != ExitError || strings.Contains(stderr, "delete") || strings.Contains(stderr, "split into") {
			t.Fatalf("exit %d, stderr %s", code, stderr)
		}
		check(t, h)
	})

	t.Run("two QR images", func(t *testing.T) {
		h := initHarness(t)
		for _, s := range []testSeed{s1, s2, s3} {
			s.watch(h, part1, part2)
		}
		p1, p2 := qrFixture(t, "part1.png", part1), qrFixture(t, "part2.png", part2)

		// One part alone: its accounts import, and the owner is told to bring the other.
		_, _, stderr := h.run("import", p1)
		mustContain(t, "stderr", stderr, "added 2, skipped 0 (duplicate), failed 0", "split into 2 QR codes and 1 were imported")

		code, _, stderr := h.run("import", p1, p2)
		mustContain(t, "stderr", stderr, "added 1, skipped 2 (duplicate), failed 1\n", p2+" account 2: invalid algorithm", "delete "+p1, "delete "+p2)
		if code != ExitError || strings.Contains(stderr, "split into") {
			t.Fatalf("exit %d, stderr %s", code, stderr)
		}
		check(t, h)
	})
}

func TestImportRefusals(t *testing.T) {
	s := newSeed(t)
	h := newHarness(t)
	s.watch(h)
	good := writeFixture(t, "one.txt", []byte(s.uri("Example", "x")+"\n"))

	if code, _, stderr := h.run("import", good); code != ExitError || !strings.Contains(stderr, "Run \"authcli init\" first") {
		t.Fatalf("before init: %d %s", code, stderr)
	}
	if code, _, stderr := h.run("init"); code != ExitOK {
		t.Fatal(stderr)
	}

	tests := []struct {
		name  string
		args  []string
		stdin string
		want  string
	}{
		{"no file", nil, "", "import needs at least one file"},
		{"stdin twice", []string{"-", "-"}, "", "stdin (-) can be read only once"},
		{"unknown flag", []string{"--nope", good}, "", "unknown flag --nope"},
		{"missing file", []string{filepath.Join(t.TempDir(), "gone.png")}, "", "gone.png: can't be read"},
		{"a directory", []string{t.TempDir()}, "", "isn't a regular file"},
		{"empty stdin", []string{"-"}, "", "stdin: holds no otpauth"},
		{"binary", []string{"-"}, "\x00\x01GIF", "stdin: isn't a PNG or JPEG image"},
		{"image without a QR", []string{writeFixture(t, "blank.png", blankPNG(t))}, "", "blank.png: no QR code was found"},
		{"too large", []string{writeFixture(t, "big.txt", bytes.Repeat([]byte("#"), 10<<20+10))}, "", "big.txt: is larger than 10 MB"},
		{"too many lines", []string{"-"}, strings.Repeat("\n", 1001), "the file has more than 1000 lines"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h.stdin = tt.stdin
			code, stdout, stderr := h.run(append([]string{"import"}, tt.args...)...)
			if code != ExitError || stdout != "" || !strings.Contains(stderr, tt.want) {
				t.Fatalf("exit %d, stdout %q, stderr %q, want %q", code, stdout, stderr, tt.want)
			}
		})
	}
	if n := len(h.accounts()); n != 0 {
		t.Fatalf("refusals added %d accounts", n)
	}

	code, stdout, _ := h.run("import", "--help")
	if code != ExitOK {
		t.Fatalf("help exit %d", code)
	}
	mustContain(t, "help", stdout, "Usage: authcli import FILE...", "--dry-run", "--force")
}

// blankPNG is an all-white image: a PNG with no QR code in it.
func blankPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewGray(image.Rect(0, 0, 64, 64))
	for i := range img.Pix {
		img.Pix[i] = 0xff
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestImportLeaksNoSecret is import's part of the leak test (N1.4, C5): every path, with the
// error chain on, and no form of a secret in stdout or stderr. The harness checks each run.
func TestImportLeaksNoSecret(t *testing.T) {
	h := initHarness(t)
	h.env["AUTHCLI_DEBUG"] = "1"
	s := newSeed(t)
	uri := s.uri("Example", "leak@example.com")
	mig := importertest.MigrationURI(importertest.Payload([]importertest.Param{
		{Secret: s.raw, Name: "leak2", Issuer: "Example"},
		{Secret: s.raw[:4], Name: "short", Issuer: "Example"},
		{Secret: s.raw, Name: "md5", Issuer: "Example", Algorithm: 4},
	}, importertest.Batch{Size: 3, Index: 1, ID: 9}))
	s.watch(h, uri, mig, s.b32[:10])

	run := func(stdin string, args ...string) {
		t.Helper()
		h.stdin = stdin
		h.run(append([]string{"import"}, args...)...)
	}
	qr := qrFixture(t, "leak.png", uri)
	run("", qr)                                               // added
	run("", qr)                                               // duplicate
	run("", qr, "--force")                                    // replaced
	run(uri+"\n"+mig+"\n", "-")                               // mixed, partial batch, failures
	run(uri+"&digits=12\n", "-", "--dry-run")                 // bad field
	run(strings.Replace(uri, "otpauth", "http", 1)+"\n", "-") // not a URI
	run(strings.Replace(mig, "data=", "data=%zz", 1), "-")    // broken migration
	run(mig[:len(mig)-20], "-")                               // truncated payload
	run(uri+"\x00", "-")                                      // binary
	run("", qrFixture(t, "bad.png", uri+"&algorithm=MD5"))    // bad field inside a QR
	h.noTTY = true
	run(uri, "-")
}
