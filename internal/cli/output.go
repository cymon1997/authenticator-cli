package cli

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/cymon1997/authenticator-cli/internal/otp"
)

// Colour roles (DESIGN.md §2): the 16 ANSI colours only, five roles.
const (
	sgrStrong = "1"
	sgrMuted  = "2"
	sgrOK     = "32"
	sgrWarn   = "33"
	sgrDanger = "31"
)

// colourOn decides colour for one stream (DESIGN.md §2): a TTY, NO_COLOR unset or empty, no
// --no-color, and TERM isn't dumb.
func (a *app) colourOn(tty bool) bool {
	return tty && !a.noColor && a.d.getenv("NO_COLOR") == "" && a.d.getenv("TERM") != "dumb"
}

func paint(on bool, sgr, s string) string {
	if !on {
		return s
	}
	return "\x1b[" + sgr + "m" + s + "\x1b[0m"
}

// errorf prints the Error component: `authcli: <message>` on stderr, the prefix in danger.
func (a *app) errorf(format string, args ...any) {
	fmt.Fprintf(a.stderr, "%s %s\n", paint(a.colourOn(a.d.stderrTTY), sgrDanger, "authcli:"), fmt.Sprintf(format, args...))
}

// warnf prints the Warning component: `warning: <message>` on stderr, the prefix in warn.
func (a *app) warnf(format string, args ...any) {
	fmt.Fprintf(a.stderr, "%s %s\n", paint(a.colourOn(a.d.stderrTTY), sgrWarn, "warning:"), fmt.Sprintf(format, args...))
}

// infof prints a plain line on stderr (progress and hints; ENGINEERING.md §5.5).
func (a *app) infof(format string, args ...any) {
	fmt.Fprintf(a.stderr, format+"\n", args...)
}

// debugf prints only with AUTHCLI_DEBUG=1 (ENGINEERING.md §6). Callers never pass a secret.
func (a *app) debugf(format string, args ...any) {
	if a.d.getenv("AUTHCLI_DEBUG") == "1" {
		fmt.Fprintf(a.stderr, "debug: "+format+"\n", args...)
	}
}

// showTime formats a stored time in local time (ENGINEERING.md §5.1).
func showTime(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }

// safeText replaces control characters with '?' (DESIGN.md §3).
func safeText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}

// groupCode splits a code for reading on a TTY (DESIGN.md §3): 123 456, 1234 567, 1234 5678.
func groupCode(code string) string {
	switch len(code) {
	case 6:
		return code[:3] + " " + code[3:]
	case 7, 8:
		return code[:4] + " " + code[4:]
	}
	return code
}

// codeLine is the Code line component (DESIGN.md §5): issuer plain, account muted, the code
// strong and grouped, then the seconds left coloured by how few remain. secs is 0 for HOTP, which
// has no countdown. Colour follows stdout.
func (a *app) codeLine(acct otp.Account, code string, secs int) string {
	on := a.colourOn(a.d.stdoutTTY)
	var parts []string
	if acct.Issuer != "" {
		parts = append(parts, safeText(acct.Issuer))
	}
	if acct.Name != "" {
		parts = append(parts, paint(on, sgrMuted, safeText(acct.Name)))
	}
	parts = append(parts, paint(on, sgrStrong, groupCode(code)))
	if secs > 0 {
		sgr := sgrMuted
		switch {
		case secs <= 5:
			sgr = sgrDanger
		case secs <= 10:
			sgr = sgrWarn
		}
		parts = append(parts, paint(on, sgr, fmt.Sprintf("%ds", secs)))
	}
	return strings.Join(parts, "  ")
}
