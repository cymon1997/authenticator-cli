package cli

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
	"github.com/cymon1997/authenticator-cli/internal/vault"
)

const exportUsage = `Usage: authcli export -o FILE [--force]

Writes an encrypted backup of every account to FILE, sealed with a backup passphrase of at least
12 characters, asked twice. Use a passphrase that differs from the vault's, and keep the file
and the passphrase apart from this machine. There is no unencrypted export.

Restore it on any machine, even one that never had this keychain, with
"authcli import-backup FILE".

Flags:
  -o FILE    Where to write the backup (mode 0600)
  --force    Replace FILE if it exists
`

const importBackupUsage = `Usage: authcli import-backup FILE [--merge|--replace]

Opens a backup written by "authcli export" (it asks for the backup passphrase) and adds its
accounts to this vault. Run "authcli init" first on a new machine.

--merge (the default) adds the accounts this vault doesn't have and keeps the ones it has; those
are reported as skipped. --replace overwrites them with the backup's, after asking you to
confirm. Accounts that aren't in the backup are never touched.
`

// Prompt labels for the backup passphrase (DESIGN.md §5). They name the backup so it isn't
// mistaken for the vault passphrase asked just before.
const (
	labelBackupPassphrase       = "Backup passphrase (hidden): "
	labelRepeatBackupPassphrase = "Repeat backup passphrase: "
)

var (
	// errNoBackupTerminal: a backup passphrase is needed and there is no terminal (exit 3). It is
	// only ever typed: AUTHCLI_PASSPHRASE_FILE is the vault passphrase.
	errNoBackupTerminal = errors.New("no terminal for the backup passphrase")
	// errReplaceNeedsTerminal: import-backup --replace has no terminal to confirm on (exit 1).
	errReplaceNeedsTerminal = errors.New("replace needs confirmation")
	// errReplaceDeclined: the --replace confirmation was answered no (exit 1).
	errReplaceDeclined = errors.New("replace not confirmed")
)

// cmdExport is `authcli export` (F5; ENGINEERING.md §5.2, ADR 0001 D3 kind B, C8, C9, C15).
func (a *app) cmdExport(ctx context.Context, args []string) int {
	flags := newFlagSet("export")
	out := flags.String("o", "", "")
	force := flags.Bool("force", false, "")
	pos, code, done := a.parseArgs(flags, args, exportUsage)
	if done {
		return code
	}
	if len(pos) > 0 {
		a.errorf("export takes no arguments. Name the file with -o FILE.")
		return ExitError
	}
	if *out == "" {
		a.errorf("export needs -o FILE. Run \"authcli export --help\".")
		return ExitError
	}
	dir, err := a.dataDir()
	if err != nil {
		return a.fail(err, "", "")
	}
	cfg, err := vault.ReadConfig(dir)
	if err != nil {
		return a.fail(err, dir, "")
	}
	// Check the target before any passphrase is typed.
	if err := checkExportTarget(*out, *force); err != nil {
		return a.fail(err, dir, cfg.Backend)
	}

	// Keep the vault passphrase, if there is one, to warn when the backup reuses it (C9).
	var vaultPass []byte
	defer func() { clear(vaultPass) }()
	var p keyprov.Provider
	switch cfg.Backend {
	case keyprov.BackendPassphrase:
		p = keyprov.NewPassphrase(a.d.keyFile(dir), func(ctx context.Context, confirm bool) ([]byte, error) {
			pass, err := a.askPassphrase(ctx, confirm)
			if err == nil {
				vaultPass = append(vaultPass[:0], pass...)
			}
			return pass, err
		})
	default:
		if p, err = a.providerFor(cfg.Backend, dir); err != nil {
			return a.fail(err, dir, cfg.Backend)
		}
	}
	v, err := vault.Open(ctx, dir, p)
	if err != nil {
		return a.fail(err, dir, cfg.Backend)
	}
	defer v.Close()
	if v.Tightened() {
		a.warnf("the vault was readable by others. It is now 0600.")
	}

	pass, err := a.askBackupPassphrase(ctx, true)
	if err != nil {
		return a.fail(err, dir, cfg.Backend)
	}
	defer clear(pass)
	if vaultPass != nil && subtle.ConstantTimeCompare(pass, vaultPass) == 1 {
		a.warnf("the backup passphrase is the vault passphrase. A different one keeps a leak of one from opening both.")
	}
	if _, err := v.Export(*out, pass, *force); err != nil {
		return a.fail(err, dir, cfg.Backend)
	}
	n := v.Count()
	noun := "accounts"
	if n == 1 {
		noun = "account"
	}
	a.infof("backed up %d %s to %s. Keep it and its passphrase apart from this machine.", n, noun, safeText(*out))
	return ExitOK
}

// checkExportTarget refuses an existing path without --force, and a directory that isn't there.
func checkExportTarget(path string, force bool) error {
	fi, err := os.Lstat(path)
	switch {
	case err == nil && fi.IsDir():
		return usageErrorf("%s is a directory. Name a file with -o", safeText(path))
	case err == nil && !force:
		return usageErrorf("%s already exists. Use --force to replace it", safeText(path))
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return usageErrorf("can't check %s", safeText(path))
	}
	parent := filepath.Dir(path)
	if fi, err := os.Stat(parent); err != nil || !fi.IsDir() {
		return usageErrorf("there is no directory %s to write the backup in", safeText(parent))
	}
	return nil
}

// cmdImportBackup is `authcli import-backup` (F5; ENGINEERING.md §5.2, ADR 0001 D4).
func (a *app) cmdImportBackup(ctx context.Context, args []string) int {
	flags := newFlagSet("import-backup")
	replace := flags.Bool("replace", false, "")
	merge := flags.Bool("merge", false, "")
	pos, code, done := a.parseArgs(flags, args, importBackupUsage)
	if done {
		return code
	}
	if len(pos) != 1 {
		a.errorf("import-backup takes one backup file. Run \"authcli import-backup --help\".")
		return ExitError
	}
	if *replace && *merge {
		a.errorf("use --merge or --replace, not both.")
		return ExitError
	}
	path := pos[0]
	dir, err := a.dataDir()
	if err != nil {
		return a.fail(err, "", "")
	}
	// The vault must exist, and the backup be readable and undamaged, before any passphrase.
	cfg, err := vault.ReadConfig(dir)
	if err != nil {
		return a.fail(err, dir, "")
	}
	f, err := vault.LoadBackup(path)
	if errors.Is(err, fs.ErrNotExist) {
		err = usageErrorf("there is no backup at %s", safeText(path))
	}
	if err != nil {
		return a.fail(err, dir, cfg.Backend)
	}
	if f.Tightened() {
		a.warnf("the backup was readable by others. It is now 0600.")
	}
	pass, err := a.askBackupPassphrase(ctx, false)
	if err != nil {
		return a.fail(err, dir, cfg.Backend)
	}
	b, err := f.Open(pass)
	clear(pass)
	if err != nil {
		return a.fail(err, dir, cfg.Backend)
	}
	defer b.Wipe()

	v, code, err := a.openVault(ctx)
	if err != nil {
		return code
	}
	// The lock is held through the question, so the accounts confirmed are the ones replaced.
	defer v.Close()
	if conflicts := v.Conflicts(b.Accounts); *replace && len(conflicts) > 0 {
		noun := "accounts"
		if len(conflicts) == 1 {
			noun = "account"
		}
		answer, err := a.d.promptLine(ctx, fmt.Sprintf("Replace %d %s with the backup's? [y/N] ", len(conflicts), noun))
		switch {
		case errors.Is(err, errNoTerminal):
			return a.fail(errReplaceNeedsTerminal, dir, cfg.Backend)
		case err != nil:
			return a.fail(err, dir, cfg.Backend)
		}
		if ans := strings.ToLower(strings.TrimSpace(answer)); ans != "y" && ans != "yes" {
			return a.fail(errReplaceDeclined, dir, cfg.Backend)
		}
	}
	r, err := v.Merge(b.Accounts, *replace)
	if err != nil {
		return a.fail(err, dir, cfg.Backend)
	}
	if err := v.Save(); err != nil {
		return a.fail(err, dir, cfg.Backend)
	}

	if *replace {
		a.infof("added %d, replaced %d", len(r.Added), len(r.Replaced))
		return ExitOK
	}
	a.infof("added %d, skipped %d (duplicate)", len(r.Added), len(r.Skipped))
	for _, id := range r.Skipped {
		a.infof("skipped %s: already in the vault", safeText(id))
	}
	if len(r.Skipped) > 0 {
		a.infof("run again with --replace to take the backup's version of those.")
	}
	return ExitOK
}

// askBackupPassphrase asks for the backup passphrase on the terminal: twice for a new backup,
// at least keyprov.MinPassphraseLen characters (C9). The caller zeroes the result.
func (a *app) askBackupPassphrase(ctx context.Context, confirm bool) ([]byte, error) {
	ask := func(label string) ([]byte, error) {
		b, err := a.d.prompt(ctx, label)
		if errors.Is(err, errNoTerminal) {
			return nil, errNoBackupTerminal
		}
		return b, err
	}
	first, err := ask(labelBackupPassphrase)
	if err != nil {
		return nil, err
	}
	if !confirm {
		return first, nil
	}
	if utf8.RuneCount(first) < keyprov.MinPassphraseLen {
		clear(first)
		return nil, keyprov.ErrShortPassphrase
	}
	second, err := ask(labelRepeatBackupPassphrase)
	if err != nil {
		clear(first)
		return nil, err
	}
	defer clear(second)
	if subtle.ConstantTimeCompare(first, second) != 1 {
		clear(first)
		return nil, keyprov.ErrPassphraseMismatch
	}
	return first, nil
}
