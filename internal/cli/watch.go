package cli

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cymon1997/authenticator-cli/internal/otp"
)

const watchUsage = `Usage: authcli watch [query]

Shows the codes of every matching account (all of them without a query) with the seconds each
stays valid, redrawn once a second until you press q or Ctrl-C. The query is matched as in
"authcli ls". Counter-based accounts are listed without a code, because showing one would use it
up: run "authcli code" for those.

Piped, it prints the codes once and exits.
`

// hotpHint is the code cell of a counter-based account in watch (DESIGN.md §5 Live view).
const hotpHint = `run "authcli code" for a code`

// ANSI sequences for the in-place redraw (DESIGN.md §6): no alternate screen, so the last frame
// stays in scrollback.
const (
	ansiHideCursor = "\x1b[?25l"
	ansiShowCursor = "\x1b[?25h"
	ansiClearDown  = "\x1b[J"
)

// cmdWatch is `authcli watch` (F3; ENGINEERING.md §5.2, DESIGN.md §5–§6).
func (a *app) cmdWatch(ctx context.Context, args []string) int {
	fs := newFlagSet("watch")
	pos, code, done := a.parseArgs(fs, args, watchUsage)
	if done {
		return code
	}
	if len(pos) > 1 {
		a.errorf("watch takes at most one query. Quote it if it has spaces.")
		return ExitError
	}
	query := ""
	if len(pos) == 1 {
		query = pos[0]
	}

	// The accounts are read once and the vault closed, so watch never holds the lock.
	v, code, err := a.openVault(ctx)
	if err != nil {
		return code
	}
	all := v.Accounts()
	v.Close()
	defer wipeAll(all)

	matches := matchAll(all, query)
	if len(matches) == 0 {
		if len(all) == 0 {
			a.infof("no accounts yet. Add one with \"authcli add\".")
			return ExitOK
		}
		return a.fail(&matchError{err: ErrNoMatch, query: query}, "", "")
	}
	sortAccounts(matches)

	if !a.d.stdoutTTY {
		for _, l := range a.watchFrame(matches, query, a.d.now(), false) {
			fmt.Fprintln(a.stdout, l)
		}
		return ExitOK
	}

	quit, restore := a.d.keys()
	defer restore()
	fmt.Fprint(a.stdout, ansiHideCursor)
	defer fmt.Fprint(a.stdout, ansiShowCursor)

	drawn := 0
	for {
		now := a.d.now()
		frame := a.watchFrame(matches, query, now, true)
		var b strings.Builder
		if drawn > 0 {
			fmt.Fprintf(&b, "\x1b[%dA\r%s", drawn, ansiClearDown)
		}
		for _, l := range frame {
			b.WriteString(l)
			b.WriteString("\n")
		}
		fmt.Fprint(a.stdout, b.String())
		drawn = len(frame)

		// Wake on the next whole second, so every countdown ticks together with the clock.
		wait := time.Second - time.Duration(now.Nanosecond())
		select {
		case <-a.d.after(wait):
		case <-quit:
			return ExitOK
		case <-ctx.Done():
			// Ctrl-C ends watch normally (ENGINEERING.md §5.3).
			return ExitOK
		}
	}
}

// watchFrame renders one frame: on a TTY a header line, then a table of ISSUER, ACCOUNT, CODE and
// LEFT (DESIGN.md §4–§5), the account cut to fit the width so no line wraps. Off a TTY, just the
// table, uncoloured, with bare digits.
func (a *app) watchFrame(accounts []otp.Account, query string, now time.Time, tty bool) []string {
	header := []string{"ISSUER", "ACCOUNT", "CODE", "LEFT"}
	type row struct {
		cells []string
		secs  int // 0: HOTP, no countdown
	}
	rows := make([]row, len(accounts))
	for i, acc := range accounts {
		r := row{cells: []string{safeText(acc.Issuer), safeText(acc.Name), hotpHint, ""}}
		if acc.Type == otp.TypeTOTP {
			if c, err := acc.Code(now); err == nil {
				if tty {
					c = groupCode(c)
				}
				r.secs = otp.SecondsRemaining(acc.Period, now)
				r.cells[2], r.cells[3] = c, fmt.Sprintf("%ds", r.secs)
			} else {
				r.cells[2] = "invalid account"
			}
		}
		rows[i] = r
	}

	// A HOTP row's hint runs on into the empty LEFT cell, so it doesn't widen the CODE column.
	widths := make([]int, len(header))
	hintRow := 0
	for c, h := range header {
		widths[c] = utf8.RuneCountInString(h)
		for _, r := range rows {
			if c == 2 && r.secs == 0 {
				hintRow = utf8.RuneCountInString(r.cells[2])
				continue
			}
			widths[c] = max(widths[c], utf8.RuneCountInString(r.cells[c]))
		}
	}
	const gap = 2
	width := a.d.width()
	total := widths[0] + widths[1] + widths[2] + widths[3] + gap*3
	total = max(total, widths[0]+widths[1]+gap*2+hintRow)
	if total > width {
		widths[1] = max(widths[1]-(total-width), len(header[1]))
	}

	on := tty && a.colourOn(true)
	render := func(cells []string, style func(col int, s string) string) string {
		var b strings.Builder
		for c, s := range cells {
			if c == 1 {
				s = cut(s, widths[1])
			}
			styled := style(c, s)
			if c < len(cells)-1 {
				styled += strings.Repeat(" ", max(widths[c]-utf8.RuneCountInString(s), 0)+gap)
			}
			b.WriteString(styled)
		}
		return strings.TrimRight(b.String(), " ")
	}

	var lines []string
	if tty {
		title := "authcli watch"
		if q := strings.TrimSpace(query); q != "" {
			title += "  " + safeText(q)
		}
		lines = append(lines, cut(title+"  (Ctrl-C to quit)", width))
	}
	lines = append(lines, render(header, func(_ int, s string) string { return paint(on, sgrStrong, s) }))
	for _, r := range rows {
		lines = append(lines, render(r.cells, func(c int, s string) string {
			switch {
			case c == 1, c == 2 && r.secs == 0:
				return paint(on, sgrMuted, s)
			case c == 2:
				return paint(on, sgrStrong, s)
			case c == 3 && s != "":
				return paint(on, countdownSGR(r.secs), s)
			}
			return s
		}))
	}
	return lines
}

// countdownSGR colours seconds left (DESIGN.md §2): muted above 10, warn at 10 or less, danger
// at 5 or less.
func countdownSGR(secs int) string {
	switch {
	case secs <= 5:
		return sgrDanger
	case secs <= 10:
		return sgrWarn
	}
	return sgrMuted
}
