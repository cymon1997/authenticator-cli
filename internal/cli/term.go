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
	"strings"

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

// promptLine asks on the controlling terminal with echo on, for answers that aren't secret
// (issuer, account). It reads one line; Ctrl-C returns errInterrupted.
func promptLine(ctx context.Context, label string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errNoTerminal
	}
	if !term.IsTerminal(int(tty.Fd())) {
		tty.Close()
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
		// The reader owns tty, so closing it never races the read.
		defer tty.Close()
		line, err := bufio.NewReader(io.LimitReader(tty, maxLineInput)).ReadString('\n')
		if errors.Is(err, io.EOF) && line != "" {
			err = nil
		}
		done <- result{strings.TrimRight(line, "\r\n"), err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			return "", errInterrupted // EOF (Ctrl-D) or a dead terminal: stop, as for Ctrl-C
		}
		return r.s, nil
	case <-sig:
	case <-ctx.Done():
	}
	return "", errInterrupted
}

// maxLineInput bounds a visible answer; labels are at most 128 characters anyway.
const maxLineInput = 4096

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

// termWidth is w's terminal width, or 80 when w isn't a terminal (DESIGN.md §4).
func termWidth(w io.Writer) int {
	if f, ok := w.(*os.File); ok {
		if cols, _, err := term.GetSize(int(f.Fd())); err == nil && cols > 0 {
			return cols
		}
	}
	return 80
}
