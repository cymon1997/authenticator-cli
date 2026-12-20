package cli

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
	"github.com/cymon1997/authenticator-cli/internal/otp"
	"github.com/cymon1997/authenticator-cli/internal/vault"
)

// Made-up accounts for the suite. Every secret is fresh crypto/rand bytes (ENGINEERING.md §8).
type fixture struct {
	issuer, name string
	tags         []string
	hotp         bool
}

var fixtures = []fixture{
	{"GitHub", "alice@example.com", []string{"work"}, false},
	{"GitHub", "bob@example.com", nil, false},
	{"GitLab", "alice@example.com", []string{"work", "old"}, false},
	{"Mail", "carol@example.com", nil, false},
	{"Mailchimp", "dave@example.com", []string{"newsletter"}, true},
}

func randomSecret(t *testing.T) otp.Secret {
	t.Helper()
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	s, err := otp.NewSecret(raw)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// seeded returns a harness with a keychain vault holding fs, and every seed registered as a
// value no command may print.
func seeded(t *testing.T, fs []fixture) *harness {
	t.Helper()
	h := newHarness(t)
	if code, _, stderr := h.run("init"); code != ExitOK {
		t.Fatalf("init exit %d: %s", code, stderr)
	}
	v, err := vault.Open(context.Background(), h.dir, keyprov.NewKeychain())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer v.Close()
	for _, f := range fs {
		s := randomSecret(t)
		h.secrets = append(h.secrets, s.Base32(), strings.TrimRight(s.Base32(), "="), string(s.Bytes()))
		p := otp.DefaultParams()
		if f.hotp {
			p.Type, p.Period, p.Counter = otp.TypeHOTP, 0, 7
		}
		if err := v.Add(otp.Account{Issuer: f.issuer, Name: f.name, Secret: s, Params: p, Tags: f.tags}, false); err != nil {
			t.Fatalf("add %s: %v", f.issuer, err)
		}
	}
	if err := v.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	return h
}

// ids lists the vault's accounts as issuer:account, in vault order, with their tags.
func (h *harness) ids() []string {
	h.t.Helper()
	v, err := vault.Open(context.Background(), h.dir, keyprov.NewKeychain())
	if err != nil {
		h.t.Fatalf("open: %v", err)
	}
	defer v.Close()
	var out []string
	for _, a := range v.Accounts() {
		out = append(out, a.ID()+"["+strings.Join(a.Tags, ",")+"]")
	}
	return out
}

func TestMatch(t *testing.T) {
	var accounts []otp.Account
	for _, f := range fixtures {
		accounts = append(accounts, otp.Account{Issuer: f.issuer, Name: f.name, Tags: f.tags})
	}
	tests := []struct {
		query   string
		all     []string // matchAll, sorted
		one     string   // matchOne's pick, "" if it fails
		wantErr error
	}{
		{"", []string{"GitHub:alice@example.com", "GitHub:bob@example.com", "GitLab:alice@example.com", "Mail:carol@example.com", "Mailchimp:dave@example.com"}, "", ErrAmbiguous},
		{"bob", []string{"GitHub:bob@example.com"}, "GitHub:bob@example.com", nil},
		{"BOB", []string{"GitHub:bob@example.com"}, "GitHub:bob@example.com", nil},
		{"github:ALICE@example.com", []string{"GitHub:alice@example.com"}, "GitHub:alice@example.com", nil},
		{"  gitlab:alice@example.com ", []string{"GitLab:alice@example.com"}, "GitLab:alice@example.com", nil},
		{"git", []string{"GitHub:alice@example.com", "GitHub:bob@example.com", "GitLab:alice@example.com"}, "", ErrAmbiguous},
		{"github", []string{"GitHub:alice@example.com", "GitHub:bob@example.com"}, "", ErrAmbiguous},
		{"alice", []string{"GitHub:alice@example.com", "GitLab:alice@example.com"}, "", ErrAmbiguous},
		{"work", []string{"GitHub:alice@example.com", "GitLab:alice@example.com"}, "", ErrAmbiguous},
		{"OLD", []string{"GitLab:alice@example.com"}, "GitLab:alice@example.com", nil},
		{"news", []string{"Mailchimp:dave@example.com"}, "Mailchimp:dave@example.com", nil},
		// Several match, exactly one issuer equals the query: that one.
		{"mail", []string{"Mail:carol@example.com", "Mailchimp:dave@example.com"}, "Mail:carol@example.com", nil},
		{"carol@example.com", []string{"Mail:carol@example.com"}, "Mail:carol@example.com", nil},
		{"nobody", nil, "", ErrNoMatch},
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			got := matchAll(accounts, tt.query)
			sortAccounts(got)
			var gotIDs []string
			for _, a := range got {
				gotIDs = append(gotIDs, a.ID())
			}
			if !slices.Equal(gotIDs, tt.all) {
				t.Errorf("matchAll = %q, want %q", gotIDs, tt.all)
			}
			one, err := matchOne(accounts, tt.query)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("matchOne err = %v, want %v", err, tt.wantErr)
			}
			if err == nil && one.ID() != tt.one {
				t.Errorf("matchOne = %q, want %q", one.ID(), tt.one)
			}
			var me *matchError
			if errors.Is(err, ErrAmbiguous) && (!errors.As(err, &me) || !slices.Equal(me.matches, tt.all)) {
				t.Errorf("ambiguous matches = %v, want %q", me, tt.all)
			}
		})
	}
}

func TestLS(t *testing.T) {
	h := seeded(t, fixtures)

	code, stdout, stderr := h.run("ls")
	if code != ExitOK || stderr != "" {
		t.Fatalf("ls exit %d, stderr %q", code, stderr)
	}
	want := `ISSUER     ACCOUNT            TYPE  TAGS
GitHub     alice@example.com  totp  work
GitHub     bob@example.com    totp
GitLab     alice@example.com  totp  work,old
Mail       carol@example.com  totp
Mailchimp  dave@example.com   hotp  newsletter
`
	if stdout != want {
		t.Fatalf("ls =\n%s\nwant\n%s", stdout, want)
	}

	// A query, flags after the query, and --tag.
	_, stdout, _ = h.run("ls", "ALICE")
	if n := strings.Count(stdout, "\n"); n != 3 {
		t.Fatalf("ls alice printed %d lines: %q", n, stdout)
	}
	_, stdout, _ = h.run("ls", "alice", "--tag", "old")
	mustContain(t, "ls alice --tag old", stdout, "GitLab")
	if strings.Contains(stdout, "GitHub") {
		t.Fatalf("--tag didn't filter: %q", stdout)
	}
	_, stdout, _ = h.run("ls", "--tag", "work")
	if n := strings.Count(stdout, "\n"); n != 3 {
		t.Fatalf("ls --tag work printed %d lines: %q", n, stdout)
	}

	code, stdout, stderr = h.run("ls", "nobody")
	if code != ExitError || stdout != "" {
		t.Fatalf("ls nobody exit %d stdout %q", code, stdout)
	}
	mustContain(t, "stderr", stderr, `authcli: no account matches "nobody".`)

	code, _, stderr = h.run("ls", "--tag", "none-such")
	if code != ExitError {
		t.Fatalf("ls --tag none-such exit %d", code)
	}
	mustContain(t, "stderr", stderr, `no account has the tag "none-such".`)

	code, _, stderr = h.run("ls", "a", "b")
	if code != ExitError {
		t.Fatalf("two queries exit %d", code)
	}
	mustContain(t, "stderr", stderr, "at most one query")

	code, stdout, _ = h.run("ls", "--help")
	if code != ExitOK || !strings.HasPrefix(stdout, "Usage: authcli ls") {
		t.Fatalf("ls --help exit %d: %q", code, stdout)
	}
}

func TestLSNarrowTerminalCutsAccount(t *testing.T) {
	h := seeded(t, fixtures)
	h.width = 40
	_, stdout, _ := h.run("ls")
	for _, line := range strings.Split(strings.TrimSuffix(stdout, "\n"), "\n") {
		if len(line) > 40 {
			t.Errorf("line wider than 40: %q", line)
		}
	}
	mustContain(t, "ls", stdout, "Mailchimp  dave@exa...  hotp  newsletter", "GitHub     alice@ex...  totp  work")
}

func TestLSEmpty(t *testing.T) {
	h := seeded(t, nil)
	code, stdout, stderr := h.run("ls")
	if code != ExitOK || stdout != "" {
		t.Fatalf("empty ls exit %d stdout %q", code, stdout)
	}
	mustContain(t, "stderr", stderr, `no accounts yet. Add one with "authcli add".`)
	code, stdout, _ = h.run("ls", "--json")
	if code != ExitOK || stdout != "[]\n" {
		t.Fatalf("empty ls --json exit %d stdout %q", code, stdout)
	}
}

func TestLSNotInitialised(t *testing.T) {
	h := newHarness(t)
	code, _, stderr := h.run("ls")
	if code != ExitError {
		t.Fatalf("exit %d", code)
	}
	mustContain(t, "stderr", stderr, `Run "authcli init" first.`)
}

// TestLSJSONHasNoSecret is the done-when check: `ls --json` has exactly the contract's fields,
// none of them a secret, and no seed appears anywhere in the output (h.run checks that).
func TestLSJSONHasNoSecret(t *testing.T) {
	h := seeded(t, fixtures)
	code, stdout, stderr := h.run("ls", "--json")
	if code != ExitOK || stderr != "" {
		t.Fatalf("ls --json exit %d stderr %q", code, stderr)
	}
	if !strings.HasSuffix(stdout, "]\n") || strings.Count(stdout, "\n") != 1 {
		t.Fatalf("want one JSON value and a newline: %q", stdout)
	}
	if strings.Contains(stdout, "\x1b[") {
		t.Fatal("--json has colour")
	}
	var got []map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if len(got) != len(fixtures) {
		t.Fatalf("%d entries, want %d", len(got), len(fixtures))
	}
	wantKeys := []string{"account", "algorithm", "counter", "created_at", "digits", "issuer", "period", "tags", "type", "updated_at"}
	for _, e := range got {
		var keys []string
		for k := range e {
			keys = append(keys, k)
			if strings.Contains(strings.ToLower(k), "secret") || strings.Contains(strings.ToLower(k), "seed") {
				t.Errorf("secret-like field %q", k)
			}
		}
		slices.Sort(keys)
		if !slices.Equal(keys, wantKeys) {
			t.Errorf("fields = %v, want %v", keys, wantKeys)
		}
	}
	// Stable field order, sorted entries, tags always an array.
	if !strings.HasPrefix(stdout, `[{"issuer":"GitHub","account":"alice@example.com","type":"totp","algorithm":"SHA1","digits":6,"period":30,"counter":0,"tags":["work"],"created_at":"`) {
		t.Fatalf("unexpected order: %s", stdout)
	}
	mustContain(t, "json", stdout, `"issuer":"GitHub","account":"bob@example.com","type":"totp","algorithm":"SHA1","digits":6,"period":30,"counter":0,"tags":[]`,
		`"issuer":"Mailchimp","account":"dave@example.com","type":"hotp","algorithm":"SHA1","digits":6,"period":0,"counter":7`)
}

func TestRename(t *testing.T) {
	h := seeded(t, fixtures)

	code, _, stderr := h.run("rename", "bob", "--account", "robert@example.com")
	if code != ExitOK {
		t.Fatalf("rename exit %d: %s", code, stderr)
	}
	mustContain(t, "stderr", stderr, "renamed GitHub:bob@example.com to GitHub:robert@example.com.")
	if ids := h.ids(); !slices.Contains(ids, "GitHub:robert@example.com[]") || slices.Contains(ids, "GitHub:bob@example.com[]") {
		t.Fatalf("after rename: %v", ids)
	}

	code, _, stderr = h.run("rename", "--issuer", "Codeberg", "gitlab")
	if code != ExitOK {
		t.Fatalf("rename issuer exit %d: %s", code, stderr)
	}
	if ids := h.ids(); !slices.Contains(ids, "Codeberg:alice@example.com[work,old]") {
		t.Fatalf("after issuer rename (tags kept): %v", ids)
	}

	// The new pair belongs to another account: refused, vault unchanged.
	before := h.ids()
	code, _, stderr = h.run("rename", "robert", "--account", "ALICE@example.com")
	if code != ExitError {
		t.Fatalf("rename onto existing exit %d", code)
	}
	mustContain(t, "stderr", stderr, "GitHub:ALICE@example.com already exists. Choose another issuer or account.")
	if !slices.Equal(h.ids(), before) {
		t.Fatal("refused rename changed the vault")
	}

	code, _, stderr = h.run("rename", "work", "--issuer", "X")
	if code != ExitAmbiguous {
		t.Fatalf("ambiguous rename exit %d", code)
	}
	mustContain(t, "stderr", stderr, `"work" matches 2 accounts. Use one of:`, "\nCodeberg:alice@example.com\nGitHub:alice@example.com\n")

	for _, args := range [][]string{
		{"rename", "bob"},
		{"rename", "--issuer", "X"},
		{"rename", "a", "b", "--issuer", "X"},
		{"rename", "robert", "--issuer", "", "--account", ""},
		{"rename", "nobody", "--issuer", "X"},
	} {
		if code, _, _ := h.run(args...); code != ExitError {
			t.Errorf("%v exit %d, want 1", args, code)
		}
	}
	_, _, stderr = h.run("rename", "robert", "--issuer", strings.Repeat("x", 129))
	mustContain(t, "stderr", stderr, "authcli: invalid issuer: must be at most 128 characters.")
}

func TestTag(t *testing.T) {
	h := seeded(t, fixtures)

	code, _, stderr := h.run("tag", "gitlab", "--add", "Personal", "--rm", "old", "--add", "work")
	if code != ExitOK {
		t.Fatalf("tag exit %d: %s", code, stderr)
	}
	mustContain(t, "stderr", stderr, "GitLab:alice@example.com: tags work, personal.")
	if ids := h.ids(); !slices.Contains(ids, "GitLab:alice@example.com[work,personal]") {
		t.Fatalf("after tag: %v", ids)
	}

	code, _, stderr = h.run("tag", "gitlab", "--rm", "nope")
	if code != ExitOK {
		t.Fatalf("no-op tag exit %d", code)
	}
	mustContain(t, "stderr", stderr, "tags unchanged (work, personal).")

	_, _, _ = h.run("tag", "bob", "--add", "x")
	code, _, stderr = h.run("tag", "bob", "--rm", "x")
	if code != ExitOK || !strings.Contains(stderr, "tags none.") {
		t.Fatalf("remove last tag exit %d: %q", code, stderr)
	}

	before := h.ids()
	code, _, stderr = h.run("tag", "bob", "--add", "bad tag!")
	if code != ExitError {
		t.Fatalf("bad tag exit %d", code)
	}
	mustContain(t, "stderr", stderr, "invalid tag: may only use a-z, 0-9, _ and -.")
	if code, _, _ = h.run("tag", "bob"); code != ExitError {
		t.Fatalf("tag with no change exit %d", code)
	}
	if code, _, _ = h.run("tag", "github", "--add", "x"); code != ExitAmbiguous {
		t.Fatalf("ambiguous tag exit %d", code)
	}
	if !slices.Equal(h.ids(), before) {
		t.Fatal("failed tag commands changed the vault")
	}
}

func TestRm(t *testing.T) {
	h := seeded(t, fixtures)
	count := func() int { return len(h.ids()) }

	// Declined (the default answer): nothing removed, exit 1.
	for _, answer := range []string{"", "n", "no", "nah"} {
		h.answers = []string{answer}
		code, stdout, stderr := h.run("rm", "bob")
		if code != ExitError || stdout != "" {
			t.Fatalf("declined %q: exit %d stdout %q", answer, code, stdout)
		}
		mustContain(t, "stderr", stderr, "kept GitHub:bob@example.com. Nothing was removed.")
		if p := h.prompts; len(p) != 1 || p[0] != "Remove GitHub:bob@example.com? [y/N] " {
			t.Fatalf("prompts = %q", h.prompts)
		}
	}
	if count() != len(fixtures) {
		t.Fatal("a declined rm removed an account")
	}

	// Ctrl-C at the question.
	h.answers = []string{"^C"}
	if code, _, _ := h.run("rm", "bob"); code != ExitInterrupted {
		t.Fatalf("^C exit %d, want 130", code)
	}

	// No terminal and no --yes: refused without asking twice.
	h.noTTY = true
	code, _, stderr := h.run("rm", "bob")
	if code != ExitError {
		t.Fatalf("no tty exit %d", code)
	}
	mustContain(t, "stderr", stderr, "there is no terminal to confirm on. Use --yes to remove without asking.")
	if count() != len(fixtures) {
		t.Fatal("rm without a terminal removed an account")
	}

	// --yes and -y skip the question, before or after the query.
	code, _, stderr = h.run("rm", "bob", "--yes")
	if code != ExitOK || len(h.prompts) != 0 {
		t.Fatalf("rm --yes exit %d prompts %q: %s", code, h.prompts, stderr)
	}
	mustContain(t, "stderr", stderr, "removed GitHub:bob@example.com.")
	if code, _, _ = h.run("rm", "-y", "carol"); code != ExitOK {
		t.Fatalf("rm -y exit %d", code)
	}
	h.noTTY = false

	// Confirmed with y.
	h.answers = []string{"Y"}
	if code, _, stderr = h.run("rm", "news"); code != ExitOK {
		t.Fatalf("rm confirmed exit %d: %s", code, stderr)
	}
	if ids := h.ids(); !slices.Equal(ids, []string{"GitHub:alice@example.com[work]", "GitLab:alice@example.com[work,old]"}) {
		t.Fatalf("after rm: %v", ids)
	}

	// Ambiguous: exit 2, the matches listed, nothing asked or removed.
	code, stdout, stderr := h.run("rm", "alice")
	if code != ExitAmbiguous || stdout != "" || len(h.prompts) != 0 {
		t.Fatalf("ambiguous rm exit %d stdout %q prompts %q", code, stdout, h.prompts)
	}
	mustContain(t, "stderr", stderr, `authcli: "alice" matches 2 accounts. Use one of:`+"\nGitHub:alice@example.com\nGitLab:alice@example.com\n")
	if count() != 2 {
		t.Fatal("ambiguous rm removed an account")
	}

	if code, _, _ = h.run("rm", "nobody", "--yes"); code != ExitError {
		t.Fatalf("rm no match exit %d", code)
	}
	if code, _, _ = h.run("rm"); code != ExitError {
		t.Fatalf("rm without query exit %d", code)
	}
}
