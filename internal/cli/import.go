package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/cymon1997/authenticator-cli/internal/importer"
	"github.com/cymon1997/authenticator-cli/internal/otp"
	"github.com/cymon1997/authenticator-cli/internal/vault"
)

const importUsage = `Usage: authcli import FILE... [--dry-run] [--force]

Adds every account found in each FILE ("-" reads stdin):
  - a PNG or JPEG image of a QR code, such as a screenshot of a site's setup page
  - a text file with one otpauth:// URI per line (blank lines and lines starting with # are skipped)
  - Google Authenticator's "Transfer accounts" export: an image of each QR code it shows, or its
    otpauth-migration:// lines. Import every QR code of a multi-part export.

Each account is checked like "authcli add". One that already exists is skipped unless --force
is given. The report counts what was added, skipped and failed; a failure names its line and
the field that is wrong, never the value.

The files hold secrets in clear: delete them once the import is done. authcli never deletes
them itself.

Flags:
  --dry-run    Check everything and report, but save nothing
  --force      Replace existing accounts with the same issuer and account
`

// importSource is one FILE argument after it was read and parsed.
type importSource struct {
	name   string // as shown in the report: the path given, or "stdin"
	stdin  bool
	result importer.Result
	err    error // the whole source failed: unreadable, too large, no QR code, …
}

// importTally is the report's counts.
type importTally struct{ added, replaced, skipped, failed int }

// cmdImport is `authcli import` (F4; ENGINEERING.md §5.2, §5.4 import caps, C12).
func (a *app) cmdImport(ctx context.Context, args []string) int {
	flags := newFlagSet("import")
	dryRun := flags.Bool("dry-run", false, "")
	force := flags.Bool("force", false, "")
	pos, code, done := a.parseArgs(flags, args, importUsage)
	if done {
		return code
	}
	if len(pos) == 0 {
		a.errorf("import needs at least one file, or - for stdin. Run \"authcli import --help\".")
		return ExitError
	}
	if n := countStdin(pos); n > 1 {
		a.errorf("stdin (-) can be read only once.")
		return ExitError
	}

	dir, err := a.dataDir()
	if err != nil {
		return a.fail(err, "", "")
	}
	// No vault, nothing to import into: say so before reading any file.
	if _, err := vault.ReadConfig(dir); err != nil {
		return a.fail(err, dir, "")
	}

	sources := make([]importSource, len(pos))
	defer func() {
		for i := range sources {
			sources[i].result.Wipe()
		}
	}()
	for i, path := range pos {
		sources[i] = a.readImportSource(path)
	}

	v, code, err := a.openVault(ctx)
	if err != nil {
		return code
	}
	defer v.Close()

	// The pairs already in the vault, to tell a replacement from an addition under --force.
	existing := map[string]bool{}
	current := v.Accounts()
	for _, acc := range current {
		existing[acc.Key()] = true
	}
	wipeAll(current)

	multi := len(sources) > 1
	var t importTally
	var failures []string
	for _, src := range sources {
		if src.err != nil {
			t.failed++
			failures = append(failures, fmt.Sprintf("%s: %s", src.name, reason(src.err)))
			continue
		}
		for _, e := range src.result.Entries {
			if e.Err == nil {
				existed := existing[e.Account.Key()]
				e.Err = v.Add(e.Account, *force)
				if e.Err == nil {
					existing[e.Account.Key()] = true
				}
				switch {
				case e.Err == nil && existed:
					t.replaced++
					continue
				case e.Err == nil:
					t.added++
					continue
				case errors.Is(e.Err, otp.ErrDuplicate):
					t.skipped++
					continue
				}
			}
			t.failed++
			failures = append(failures, fmt.Sprintf("%s: %s", where(src, e, multi), reason(e.Err)))
		}
	}

	if !*dryRun && t.added+t.replaced > 0 {
		if err := v.Save(); err != nil {
			return a.fail(err, dir, "")
		}
	}

	report := fmt.Sprintf("added %d, skipped %d (duplicate), failed %d", t.added, t.skipped, t.failed)
	if *force {
		report = fmt.Sprintf("added %d, replaced %d, failed %d", t.added, t.replaced, t.failed)
	}
	if *dryRun {
		report = "dry run, nothing saved: would have " + report
	}
	a.infof("%s", report)
	for _, f := range failures {
		a.infof("%s", f)
	}

	var parts []importer.Part
	for _, src := range sources {
		parts = append(parts, src.result.Parts...)
	}
	for _, gap := range importer.Missing(parts) {
		a.warnf("a Google Authenticator export was split into %d QR codes and %d were imported. Import the others too.", gap.Size, gap.Seen)
	}
	if t.skipped > 0 && !*force {
		a.infof("run again with --force to replace the accounts that already exist.")
	}
	for _, src := range sources {
		if !src.stdin && len(src.result.Entries) > 0 {
			a.infof("delete %s: it holds secrets in clear.", safeText(src.name))
		}
	}
	if t.failed > 0 {
		return ExitError
	}
	return ExitOK
}

// readImportSource reads and parses one FILE argument. Reading stops one byte past the larger
// cap, so a huge file is refused without being read whole (C12).
func (a *app) readImportSource(path string) importSource {
	src := importSource{name: safeText(path)}
	var r io.Reader
	if path == "-" {
		src.name, src.stdin, r = "stdin", true, a.d.stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			src.err = usageErrorf("can't be read")
			return src
		}
		defer f.Close()
		if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
			src.err = usageErrorf("isn't a regular file")
			return src
		}
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, importer.MaxSourceBytes))
	defer clear(data)
	if err != nil {
		src.err = usageErrorf("can't be read")
		return src
	}
	if len(data) > importer.MaxImageBytes {
		src.err = usageErrorf("is larger than 10 MB")
		return src
	}
	src.result, src.err = importer.Parse(data)
	return src
}

// where names the place of a failed entry: "line 7", "line 2, account 3", "qr.png account 2",
// or the file itself. The file is named when several were given or there's no line number.
func where(src importSource, e importer.Entry, multi bool) string {
	var parts []string
	if multi || e.Line == 0 {
		parts = append(parts, src.name)
	}
	var pos []string
	if e.Line > 0 {
		pos = append(pos, fmt.Sprintf("line %d", e.Line))
	}
	if e.Index > 0 {
		pos = append(pos, fmt.Sprintf("account %d", e.Index))
	}
	if len(pos) > 0 {
		parts = append(parts, strings.Join(pos, ", "))
	}
	return strings.Join(parts, " ")
}

// reason is the printable cause of a failure. Every error the importer, the otp package and this
// file produce is a fixed phrase that never holds the input; anything else is not trusted to be.
func reason(err error) string {
	var field *otp.FieldError
	var src *importer.Error
	var usage *usageError
	switch {
	case errors.As(err, &field):
		return field.Error()
	case errors.As(err, &src):
		return src.Error()
	case errors.As(err, &usage):
		return usage.msg
	default:
		return "can't be imported"
	}
}

func countStdin(paths []string) int {
	n := 0
	for _, p := range paths {
		if p == "-" {
			n++
		}
	}
	return n
}
