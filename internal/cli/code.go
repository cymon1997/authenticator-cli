package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/cymon1997/authenticator-cli/internal/clip"
	"github.com/cymon1997/authenticator-cli/internal/otp"
)

const codeUsage = `Usage: authcli code <query> [--copy]

Prints the current code of exactly one account and the seconds it stays valid. Piped, it prints
only the digits, so "authcli code github | pbcopy" works. The query is matched as in "authcli ls";
if it matches several accounts they are listed and the exit code is 2.

--copy also copies the code to the clipboard (pbcopy, wl-copy, xclip or xsel) and clears it
after 20 seconds, if the clipboard still holds that code. Clipboard managers may keep a history.

For a counter-based account, each run uses up the next code.
`

// clipboard is the system clipboard as the commands see it (internal/clip behind it).
type clipboard interface {
	// Tool names the clipboard tool --copy would use, or returns clip.ErrNoTool.
	Tool() (string, error)
	Copy(ctx context.Context, code string) error
	// StartClear starts the detached `authcli __clip-clear` with code on its stdin.
	StartClear(code string) error
	// ClearIfHolds empties the clipboard if it still holds code.
	ClearIfHolds(ctx context.Context, code string) (bool, error)
}

type sysClipboard struct{}

func (sysClipboard) Tool() (string, error) {
	t, err := clip.Find(clip.System())
	return t.Name, err
}

func (sysClipboard) Copy(ctx context.Context, code string) error {
	t, err := clip.Find(clip.System())
	if err != nil {
		return err
	}
	return t.Copy(ctx, code)
}

func (sysClipboard) StartClear(code string) error { return clip.StartClearer(code) }

func (sysClipboard) ClearIfHolds(ctx context.Context, code string) (bool, error) {
	t, err := clip.Find(clip.System())
	if err != nil {
		return false, err
	}
	return t.ClearIfHolds(ctx, code)
}

// cmdCode is `authcli code` (F3; ENGINEERING.md §5.2, §5.4, DESIGN.md §5 Code line).
func (a *app) cmdCode(ctx context.Context, args []string) int {
	fs := newFlagSet("code")
	doCopy := fs.Bool("copy", false, "")
	pos, code, done := a.parseArgs(fs, args, codeUsage)
	if done {
		return code
	}
	query, ok := a.oneQuery("code", pos)
	if !ok {
		return ExitError
	}

	v, code, err := a.openVault(ctx)
	if err != nil {
		return code
	}
	defer v.Close()
	all := v.Accounts()
	defer wipeAll(all)
	acc, err := matchOne(all, query)
	if err != nil {
		return a.fail(err, "", "")
	}

	now := a.d.now()
	otpCode, err := acc.Code(now)
	if err != nil {
		return a.fail(err, "", "")
	}
	secs := 0
	if acc.Type == otp.TypeHOTP {
		// The stored counter is the next one to use: move past it and save before printing, so
		// a crash can never show the same code twice (ADR 0001 D8).
		next := acc
		next.Counter++
		if err := v.Update(acc.Key(), next); err != nil {
			return a.fail(err, "", "")
		}
		if err := v.Save(); err != nil {
			return a.fail(err, v.Dir(), "")
		}
	} else {
		secs = otp.SecondsRemaining(acc.Period, now)
	}
	v.Close()

	if a.d.stdoutTTY {
		fmt.Fprintln(a.stdout, a.codeLine(acc, otpCode, secs))
	} else {
		fmt.Fprintln(a.stdout, otpCode)
	}
	if !*doCopy {
		return ExitOK
	}
	return a.copyCode(ctx, otpCode)
}

// copyCode is --copy (ENGINEERING.md §5.4, C10). The clearer starts before the copy: if it can't
// start, nothing is copied, so a code is never left on the clipboard with nobody to clear it.
func (a *app) copyCode(ctx context.Context, code string) int {
	tool, err := a.d.clip.Tool()
	if err != nil {
		a.warnf("no clipboard tool found, so the code wasn't copied. Install %s.", clipHint(a.d.goos))
		return ExitError
	}
	if err := a.d.clip.StartClear(code); err != nil {
		a.debugf("%v", err)
		a.errorf("couldn't start the clipboard clearer, so the code wasn't copied.")
		return ExitError
	}
	if err := a.d.clip.Copy(ctx, code); err != nil {
		a.debugf("%v", err)
		a.errorf("%s couldn't copy the code. Check that a desktop session is running.", tool)
		return ExitError
	}
	a.infof("copied, clears in %ds", clip.ClearAfter)
	return ExitOK
}

// clipHint names what to install for --copy on this OS.
func clipHint(goos string) string {
	if goos == "darwin" {
		return "pbcopy (part of macOS)"
	}
	return "wl-clipboard (Wayland), xclip or xsel (X11)"
}

// cmdClipClear is the hidden `authcli __clip-clear`: the detached child --copy starts. It reads
// the code from stdin, waits, and clears the clipboard only if it still holds that code. It
// prints nothing: nobody is watching its streams.
func (a *app) cmdClipClear(ctx context.Context, args []string) int {
	if len(args) > 0 {
		return ExitError
	}
	b, err := io.ReadAll(io.LimitReader(a.d.stdin, 16))
	if err != nil {
		return ExitError
	}
	code := strings.TrimSpace(string(b))
	if !isCode(code) {
		return ExitError
	}
	if err := a.d.sleep(ctx, clip.ClearAfter*time.Second); err != nil {
		return ExitError
	}
	if _, err := a.d.clip.ClearIfHolds(ctx, code); err != nil {
		return ExitError
	}
	return ExitOK
}

// isCode: 6 to 8 ASCII digits, the only thing ever copied.
func isCode(s string) bool {
	if len(s) < otp.MinDigits || len(s) > otp.MaxDigits {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// sleepCtx waits d, or until ctx is done.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
