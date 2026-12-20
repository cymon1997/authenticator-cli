// Package clip copies a code to the system clipboard and clears it again (ENGINEERING.md §5.4,
// C10). It is the only package that spawns clipboard tools, and it only ever handles codes,
// never a secret. Text reaches a tool on stdin, never in argv or the environment (C4).
package clip

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// ClearAfter is how long a copied code stays on the clipboard.
const ClearAfter = 20 // seconds

// ClearCommand is the hidden authcli command the detached clearer runs (ENGINEERING.md §5.2).
const ClearCommand = "__clip-clear"

// ErrNoTool: no supported clipboard tool is installed (or, on Wayland and X11, the matching
// paste tool the clearer needs is missing).
var ErrNoTool = errors.New("no clipboard tool found")

// maxPaste bounds what is read back from the clipboard; a code is at most 8 digits.
const maxPaste = 4096

// Env is what Find looks at. System returns the real one; tests swap parts.
type Env struct {
	GOOS     string
	Getenv   func(string) string
	LookPath func(string) (string, error)
}

// System is the running machine's Env.
func System() Env {
	return Env{GOOS: runtime.GOOS, Getenv: os.Getenv, LookPath: exec.LookPath}
}

// Tool is one clipboard tool: how to set, read and empty the clipboard with it.
type Tool struct {
	Name  string // the copy command's name, e.g. "xclip"
	copy  []string
	paste []string
	clear []string // nil: clear by copying empty input
}

// Find picks the clipboard tool (ENGINEERING.md §5.4): macOS pbcopy; Linux wl-copy if
// WAYLAND_DISPLAY is set (with --sensitive when the installed version has it), else
// xclip -selection clipboard, else xsel --clipboard. Each needs its paste side too, because the
// clearer reads the clipboard before emptying it.
func Find(env Env) (Tool, error) {
	has := func(names ...string) ([]string, bool) {
		paths := make([]string, len(names))
		for i, n := range names {
			p, err := env.LookPath(n)
			if err != nil {
				return nil, false
			}
			paths[i] = p
		}
		return paths, true
	}
	if env.GOOS == "darwin" {
		if p, ok := has("pbcopy", "pbpaste"); ok {
			return Tool{Name: "pbcopy", copy: []string{p[0]}, paste: []string{p[1]}}, nil
		}
		return Tool{}, ErrNoTool
	}
	if env.Getenv("WAYLAND_DISPLAY") != "" {
		if p, ok := has("wl-copy", "wl-paste"); ok {
			cp := []string{p[0]}
			if supportsSensitive(p[0]) {
				cp = append(cp, "--sensitive")
			}
			return Tool{
				Name:  "wl-copy",
				copy:  cp,
				paste: []string{p[1], "--no-newline"},
				clear: []string{p[0], "--clear"},
			}, nil
		}
	}
	if p, ok := has("xclip"); ok {
		return Tool{
			Name:  "xclip",
			copy:  []string{p[0], "-selection", "clipboard", "-in"},
			paste: []string{p[0], "-selection", "clipboard", "-out"},
		}, nil
	}
	if p, ok := has("xsel"); ok {
		return Tool{
			Name:  "xsel",
			copy:  []string{p[0], "--clipboard", "--input"},
			paste: []string{p[0], "--clipboard", "--output"},
			clear: []string{p[0], "--clipboard", "--clear"},
		}, nil
	}
	return Tool{}, ErrNoTool
}

// supportsSensitive reports whether this wl-copy knows --sensitive (it asks clipboard managers
// not to keep the text in their history).
func supportsSensitive(wlCopy string) bool {
	out, _ := exec.Command(wlCopy, "--help").CombinedOutput()
	return bytes.Contains(out, []byte("--sensitive"))
}

// Copy puts text on the clipboard. xclip, xsel and wl-copy fork a child that keeps serving the
// selection; their output goes to /dev/null so Copy doesn't wait for that child.
func (t Tool) Copy(ctx context.Context, text string) error {
	if err := runTool(ctx, t.copy, text); err != nil {
		return fmt.Errorf("copy with %s: %w", t.Name, err)
	}
	return nil
}

// Paste reads the clipboard's text.
func (t Tool) Paste(ctx context.Context) (string, error) {
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, t.paste[0], t.paste[1:]...)
	cmd.Stdout = &limitWriter{w: &out, n: maxPaste}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		// An empty clipboard makes some paste tools exit non-zero: it holds no code.
		return "", nil
	}
	return out.String(), nil
}

// Clear empties the clipboard.
func (t Tool) Clear(ctx context.Context) error {
	var err error
	if t.clear != nil {
		err = runTool(ctx, t.clear, "")
	} else {
		err = runTool(ctx, t.copy, "")
	}
	if err != nil {
		return fmt.Errorf("clear with %s: %w", t.Name, err)
	}
	return nil
}

// ClearIfHolds empties the clipboard only if it still holds code, so something the user copied
// since is left alone. It reports whether it cleared.
func (t Tool) ClearIfHolds(ctx context.Context, code string) (bool, error) {
	got, err := t.Paste(ctx)
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(got) != code {
		return false, nil
	}
	if err := t.Clear(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func runTool(ctx context.Context, argv []string, stdin string) error {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader(stdin)
	return cmd.Run()
}

// StartClearer starts this executable again as `authcli __clip-clear`, detached in its own
// session so it outlives the terminal and Ctrl-C, with code on its stdin (C4). It returns once
// the child has started; the child waits ClearAfter seconds and calls ClearIfHolds.
func StartClearer(code string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find authcli: %w", err)
	}
	return startClearer(exe, []string{ClearCommand}, code)
}

func startClearer(exe string, args []string, code string) error {
	r, w, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	defer r.Close()
	// A code is a few bytes, far below the pipe buffer, so this never blocks.
	if _, err := io.WriteString(w, code); err != nil {
		w.Close()
		return fmt.Errorf("write code: %w", err)
	}
	w.Close()
	cmd := exec.Command(exe, args...)
	cmd.Stdin = r
	cmd.SysProcAttr = detached()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start clearer: %w", err)
	}
	return cmd.Process.Release()
}

// limitWriter keeps the first n bytes and drops the rest.
type limitWriter struct {
	w io.Writer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if l.n <= 0 {
		return len(p), nil
	}
	k := min(len(p), l.n)
	l.n -= k
	if _, err := l.w.Write(p[:k]); err != nil {
		return 0, err
	}
	return len(p), nil
}
