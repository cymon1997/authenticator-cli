package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestCompletion(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{"bash", []string{"completion", "bash"}, ExitOK, "complete -F _authcli authcli", ""},
		{"zsh", []string{"completion", "zsh"}, ExitOK, "#compdef authcli", ""},
		{"fish", []string{"completion", "fish"}, ExitOK, "complete -c authcli", ""},
		{"help", []string{"completion", "--help"}, ExitOK, "Usage: authcli completion", ""},
		{"no shell", []string{"completion"}, ExitError, "", "needs one shell"},
		{"two shells", []string{"completion", "bash", "zsh"}, ExitError, "", "needs one shell"},
		{"unknown shell", []string{"completion", "pwsh"}, ExitError, "", `no completion for "pwsh"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(testInfo, tt.args, &stdout, &stderr)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			checkOutput(t, "stdout", stdout.String(), tt.wantStdout)
			checkOutput(t, "stderr", stderr.String(), tt.wantStderr)
		})
	}
}

// Every script offers every command, so a new command can't be forgotten in one shell.
func TestCompletionScriptsListEveryCommand(t *testing.T) {
	scripts := map[string]string{"bash": completionBash, "zsh": completionZsh, "fish": completionFish}
	for shell, script := range scripts {
		for _, c := range commands {
			if !containsWord(script, c) {
				t.Errorf("%s completion doesn't offer %q", shell, c)
			}
		}
		if !strings.Contains(script, completeCommand) {
			t.Errorf("%s completion doesn't call %s", shell, completeCommand)
		}
		if strings.Contains(script, "__clip-clear") {
			t.Errorf("%s completion offers the hidden __clip-clear command", shell)
		}
	}
}

func containsWord(s, w string) bool {
	for _, f := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\n' || r == '\'' || r == '"' || r == ':' || r == '(' || r == ')' || r == '\t'
	}) {
		if f == w {
			return true
		}
	}
	return false
}

// TestCompletionLeaksNoSecret is completion's part of the leak test (N1.4): with an account in
// the vault, no completion script or completion error holds any form of its secret.
func TestCompletionLeaksNoSecret(t *testing.T) {
	h := initHarness(t)
	h.env["AUTHCLI_DEBUG"] = "1"
	s := newSeed(t)
	s.watch(h, s.uri("Example", "leak@example.com"))
	h.answers = []string{"Example", "leak@example.com", s.typed}
	if code, _, stderr := h.run("add"); code != ExitOK {
		t.Fatalf("add: %s", stderr)
	}
	for _, args := range [][]string{{"bash"}, {"zsh"}, {"fish"}, {}, {"pwsh"}, {"--help"}} {
		h.run(append([]string{"completion"}, args...)...)
	}
}
