package cli

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"

	"golang.org/x/term"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
)

var (
	// errNoTerminal: a hidden prompt was needed and there is no controlling terminal.
	errNoTerminal = errors.New("no terminal")
	// errInterrupted: Ctrl-C at a prompt (exit 130).
	errInterrupted = errors.New("interrupted")
)

// Prompt labels (DESIGN.md §5).
const (
	labelPassphrase       = "Passphrase (hidden): "
	labelRepeatPassphrase = "Repeat passphrase: "
)

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// promptHidden asks on the controlling terminal (/dev/tty) with echo off (ENGINEERING.md §5.4).
// The label and the newline after the answer go to the terminal, not to stdout. Ctrl-C restores
// the terminal and returns errInterrupted.
func promptHidden(ctx context.Context, label string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errNoTerminal
	}
	defer tty.Close()
	fd := int(tty.Fd())
	if !term.IsTerminal(fd) {
		return nil, errNoTerminal
	}
	state, err := term.GetState(fd)
	if err != nil {
		return nil, errNoTerminal
	}
	fmt.Fprint(tty, label)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)

	type result struct {
		b   []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		b, err := term.ReadPassword(fd)
		done <- result{b, err}
	}()
	select {
	case r := <-done:
		fmt.Fprintln(tty)
		if r.err != nil {
			return nil, fmt.Errorf("read passphrase: %w", r.err)
		}
		return r.b, nil
	case <-sig:
	case <-ctx.Done():
	}
	_ = term.Restore(fd, state)
	fmt.Fprintln(tty)
	return nil, errInterrupted
}

// askPassphrase is the keyprov.Asker for the vault passphrase: AUTHCLI_PASSPHRASE_FILE if set,
// else the hidden prompt (twice when confirm is set), else keyprov.ErrLocked.
func (a *app) askPassphrase(ctx context.Context, confirm bool) ([]byte, error) {
	if path := a.d.getenv("AUTHCLI_PASSPHRASE_FILE"); path != "" {
		return keyprov.ReadPassphraseFile(path)
	}
	first, err := a.d.prompt(ctx, labelPassphrase)
	if err != nil {
		if errors.Is(err, errNoTerminal) {
			return nil, keyprov.ErrLocked
		}
		return nil, err
	}
	if !confirm {
		return first, nil
	}
	second, err := a.d.prompt(ctx, labelRepeatPassphrase)
	if err != nil {
		clear(first)
		if errors.Is(err, errNoTerminal) {
			return nil, keyprov.ErrLocked
		}
		return nil, err
	}
	defer clear(second)
	if subtle.ConstantTimeCompare(first, second) != 1 {
		clear(first)
		return nil, keyprov.ErrPassphraseMismatch
	}
	return first, nil
}

// promptLine asks a visible question on the controlling terminal and returns the line typed
// (the rm confirmation). No terminal is errNoTerminal; Ctrl-C is errInterrupted.
func promptLine(ctx context.Context, label string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errNoTerminal
	}
	defer tty.Close()
	if !term.IsTerminal(int(tty.Fd())) {
		return "", errNoTerminal
	}
	fmt.Fprint(tty, label)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)

	type result struct {
		s   string
		err error
	}
	done := make(chan result, 1)
	go func() {
		s, err := bufio.NewReader(tty).ReadString('\n')
		if errors.Is(err, io.EOF) {
			err = nil // Ctrl-D: an empty answer, the safe default
		}
		done <- result{s, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			return "", fmt.Errorf("read answer: %w", r.err)
		}
		return r.s, nil
	case <-sig:
	case <-ctx.Done():
	}
	fmt.Fprintln(tty)
	return "", errInterrupted
}

// termWidth is w's terminal width, or 80 when w isn't a terminal (DESIGN.md §4).
func termWidth(w io.Writer) int {
	if f, ok := w.(*os.File); ok {
		if cols, _, err := term.GetSize(int(f.Fd())); err == nil && cols > 0 {
			return cols
		}
	}
	return 80
}
