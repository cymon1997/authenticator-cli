package cli

import (
	"bytes"
	"strings"
	"testing"
)

var testInfo = BuildInfo{Version: "v1.2.3", Commit: "abc1234", GoVersion: "go1.26.12", OS: "linux", Arch: "amd64"}

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{"no args prints help to stderr", nil, ExitError, "", "Usage:"},
		{"version", []string{"version"}, ExitOK, "authcli v1.2.3 (abc1234, go1.26.12, linux/amd64)\n", ""},
		{"version rejects args", []string{"version", "x"}, ExitError, "", "takes no arguments"},
		{"help", []string{"help"}, ExitOK, "Usage:", ""},
		{"--help", []string{"--help"}, ExitOK, "Usage:", ""},
		{"-h", []string{"-h"}, ExitOK, "Usage:", ""},
		{"unknown command", []string{"nope"}, ExitError, "", `unknown command "nope"`},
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

func checkOutput(t *testing.T, name, got, want string) {
	t.Helper()
	if want == "" {
		if got != "" {
			t.Errorf("%s = %q, want empty", name, got)
		}
		return
	}
	if !strings.Contains(got, want) {
		t.Errorf("%s = %q, want it to contain %q", name, got, want)
	}
}

func TestPanicked(t *testing.T) {
	const marker = "panic-marker-value"

	t.Setenv("AUTHCLI_DEBUG", "")
	var stderr bytes.Buffer
	if code := Panicked(&stderr, marker); code != ExitError {
		t.Errorf("exit code = %d, want %d", code, ExitError)
	}
	if strings.Contains(stderr.String(), marker) {
		t.Errorf("panic value printed without AUTHCLI_DEBUG: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "internal error") {
		t.Errorf("stderr = %q, want the internal error message", stderr.String())
	}

	t.Setenv("AUTHCLI_DEBUG", "1")
	stderr.Reset()
	Panicked(&stderr, marker)
	if !strings.Contains(stderr.String(), marker) {
		t.Errorf("AUTHCLI_DEBUG=1 should print the panic: %q", stderr.String())
	}
}
