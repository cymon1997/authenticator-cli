package cli

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
	"github.com/cymon1997/authenticator-cli/internal/vault"
)

func TestComplete(t *testing.T) {
	h := seeded(t, append([]fixture{{"", "solo", nil, false}, {"-dash", "x", nil, false}}, fixtures...))
	tests := []struct {
		kind, want string
	}{
		{"accounts", "solo\nGitHub:alice@example.com\nGitHub:bob@example.com\nGitLab:alice@example.com\n" +
			"Mail:carol@example.com\nMailchimp:dave@example.com\n"},
		{"issuers", "GitHub\nGitLab\nMail\nMailchimp\n"},
		{"names", "solo\nx\nalice@example.com\nbob@example.com\ncarol@example.com\ndave@example.com\n"},
		{"tags", "work\nold\nnewsletter\n"},
	}
	for _, tt := range tests {
		code, stdout, stderr := h.run("__complete", tt.kind)
		if code != ExitOK || stdout != tt.want || stderr != "" {
			t.Errorf("%s: exit %d, stderr %q, got %q, want %q", tt.kind, code, stderr, stdout, tt.want)
		}
	}
}

// Whatever stops it, a Tab press never prompts and never prints.
func TestCompleteIsSilentWhenItCannotAnswer(t *testing.T) {
	silent := func(t *testing.T, h *harness, args ...string) {
		t.Helper()
		h.prompts = nil
		code, stdout, stderr := h.run(append([]string{"__complete"}, args...)...)
		if code != ExitError || stdout+stderr != "" || len(h.prompts) > 0 {
			t.Errorf("exit %d, stdout %q, stderr %q, prompts %q", code, stdout, stderr, h.prompts)
		}
	}
	t.Run("no vault", func(t *testing.T) { silent(t, newHarness(t), "accounts") })
	t.Run("bad arguments", func(t *testing.T) {
		h := seeded(t, fixtures)
		silent(t, h)
		silent(t, h, "secrets")
		silent(t, h, "accounts", "tags")
	})
	t.Run("passphrase vault", func(t *testing.T) {
		h := newHarness(t)
		h.answers = []string{testPass, testPass}
		if code, _, stderr := h.run("init", "--backend", "passphrase"); code != ExitOK {
			t.Fatalf("init: %s", stderr)
		}
		silent(t, h, "accounts")
	})
	t.Run("vault readable by others is left for a real command to report", func(t *testing.T) {
		h := seeded(t, fixtures)
		path := filepath.Join(h.dir, vault.VaultFile)
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		silent(t, h, "accounts")
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("mode changed: %v %v", fi.Mode(), err)
		}
	})
	t.Run("vault in use", func(t *testing.T) {
		h := seeded(t, fixtures)
		v, err := vault.Open(context.Background(), h.dir, keyprov.NewKeychain())
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close()
		old := completeTimeout
		completeTimeout = 50 * time.Millisecond
		defer func() { completeTimeout = old }()
		silent(t, h, "accounts")
	})
}

// TestBashCompletionValues runs the bash script against a stand-in authcli. The last account holds
// shell syntax, as a hostile QR code could: completing must neither run it nor insert it unescaped.
func TestBashCompletionValues(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash isn't installed")
	}
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("authcli", `#!/bin/sh
[ "$1" = --dir ] && { echo "DirVault:$2"; exit; }
[ "$2" = tags ] && { echo work; exit; }
cat <<'EOF'
GitHub:alice@example.com
GitHub:bob@example.com
Epic Games:carol
Evil:$(touch pwned)
EOF
`)
	script := write("completion.bash", completionBash)
	driver := write("driver.bash", `source "$1"
COMP_LINE="$2" COMP_POINT=${#2} COMP_WORDBREAKS=$' \t\n"\'@><=;|&(:'
read -ra COMP_WORDS <<<"$2"
[[ "$2" == *" " ]] && COMP_WORDS+=("")
COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
_authcli
((${#COMPREPLY[@]})) && printf '%s\n' "${COMPREPLY[@]}"
shopt -q nocasematch && echo "nocasematch left on"
exit 0
`)
	tests := []struct{ line, want string }{
		{"authcli code git", "GitHub:alice@example.com\nGitHub:bob@example.com\n"},
		{"authcli code github:a", "alice@example.com\n"},
		{"authcli code GitHub:alice@", "example.com\n"},
		{"authcli code epic", "Epic\\ Games:carol\n"},
		{`authcli code "epic`, "Epic Games:carol\n"},
		{"authcli code carol", "Epic\\ Games:carol\n"},
		{"authcli code example", ""}, // several contain it, none starts with it
		{"authcli code evil", `Evil:\$\(touch\ pwned\)` + "\n"},
		{`authcli code "evil`, ""},
		{"authcli ls --tag ", "work\n"},
		{"authcli --dir /x rm dir", "DirVault:/x\n"},
		{"authcli code --c", "--copy\n"},
	}
	for _, tt := range tests {
		cmd := exec.Command(bash, "--norc", "--noprofile", driver, script, tt.line)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		if err != nil || string(out) != tt.want {
			t.Errorf("%q: %v, got %q, want %q", tt.line, err, out, tt.want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
		t.Error("completing ran a command held in an account name")
	}
	if strings.Contains(completionBash, "eval") {
		t.Error("the bash script uses eval")
	}
}

// TestZshCompletionValues presses Tab in a real zsh, in a pseudo-terminal, against a stand-in
// authcli, and reads the command line that results.
func TestZshCompletionValues(t *testing.T) {
	zsh, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh isn't installed")
	}
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("authcli", `#!/bin/sh
[ "$1" = --dir ] && { echo "DirVault:$2"; exit; }
case "$2" in
  accounts) echo 'GitHub:alice@example.com'; echo 'Epic Games:carol'; echo 'Evil:$(touch pwned)' ;;
  issuers) echo OnlyIssuer ;;
  names) echo onlyname ;;
  tags) echo work ;;
esac
`)
	script := write("completion.zsh", completionZsh)
	driver := write("driver.zsh", `zmodload zsh/zpty || exit 77
zpty z "PS1= TERM=dumb zsh -f -i"
zpty -w z "autoload -Uz compinit; compinit -D -u; source ${(q)1}
show() { print -r -- \"<<\$BUFFER>>\"; BUFFER=; }; zle -N show; bindkey '^X' show; bindkey '^I' complete-word
print REA''DY"
zpty -r z out '*READY*' || exit 1
for line in "${(@)argv[2,-1]}"; do
  zpty -w -n z "$line"$'\t\C-x'
  zpty -r z out '*<<*>>*' || exit 1
  out=${out##*<<}; print -r -- "${out%%>>*}"
done
zpty -d z
`)
	tests := []struct{ line, want string }{
		{"authcli code git", "authcli code GitHub:alice@example.com"},
		{"authcli code alice", "authcli code GitHub:alice@example.com"},
		{"authcli code epic", `authcli code Epic\ Games:carol`},
		{"authcli code evil", `authcli code Evil:\$\(touch\ pwned\)`},
		{"authcli rename x --issuer ", "authcli rename x --issuer OnlyIssuer"},
		{"authcli rename x --account ", "authcli rename x --account onlyname"},
		{"authcli tag x --add ", "authcli tag x --add work"},
		{"authcli --dir /x rm ", "authcli --dir /x rm DirVault:/x"},
	}
	args := []string{"-f", driver, script}
	for _, tt := range tests {
		args = append(args, tt.line)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, zsh, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 77 {
		t.Skip("zsh has no zpty module")
	}
	if err != nil {
		t.Fatalf("driver: %v: %q", err, out)
	}
	got := strings.Split(strings.TrimRight(strings.ReplaceAll(string(out), "\r", ""), "\n"), "\n")
	if len(got) != len(tests) {
		t.Fatalf("got %d lines, want %d: %q", len(got), len(tests), out)
	}
	for i, tt := range tests {
		if strings.TrimRight(got[i], " ") != tt.want {
			t.Errorf("%q: got %q, want %q", tt.line, got[i], tt.want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
		t.Error("completing ran a command held in an account name")
	}
}
