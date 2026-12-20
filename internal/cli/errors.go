package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
	"github.com/cymon1997/authenticator-cli/internal/otp"
	"github.com/cymon1997/authenticator-cli/internal/vault"
)

// errUnknownBackend: config.json names a backend this authcli doesn't know (exit 1).
var errUnknownBackend = errors.New("unknown backend")

// describe maps an error to its exit code and the one-line message after `authcli: `
// (ENGINEERING.md §6). This is the only place sentinels become messages. backend is the vault's
// backend when known ("" otherwise), because a wrong key and a missing key read differently for
// the keychain and the passphrase. No message ever contains a secret or a raw Go error.
func describe(err error, dir, backend string) (code int, msg string) {
	var usage *usageError
	var field *otp.FieldError
	var dup *duplicateError
	file := "vault"
	switch {
	case errors.Is(err, vault.ErrInKeyFile):
		file = "key file"
	case errors.Is(err, vault.ErrInBackup):
		file = "backup"
	}
	var me *matchError
	switch {
	case errors.Is(err, errInterrupted), errors.Is(err, context.Canceled):
		return ExitInterrupted, ""
	case errors.As(err, &usage):
		return ExitError, usage.msg + "."
	case errors.As(err, &dup):
		return ExitError, fmt.Sprintf("%s already exists. Use --force to replace it.", safeText(dup.id))
	case errors.As(err, &field):
		// A FieldError names the field and a fixed reason, never the value (otp package).
		return ExitError, field.Error() + "."
	case errors.Is(err, errNoSecretTerminal):
		return ExitError, "there's no terminal to ask for the secret. Read it from a file or stdin with --uri-file."
	case errors.As(err, &me) && errors.Is(err, ErrAmbiguous):
		lines := make([]string, len(me.matches))
		for i, id := range me.matches {
			lines[i] = safeText(id)
		}
		return ExitAmbiguous, fmt.Sprintf("%q matches %d accounts. Use one of:\n%s", safeText(me.query), len(me.matches), strings.Join(lines, "\n"))
	case errors.As(err, &me) && errors.Is(err, ErrNoMatch):
		return ExitError, fmt.Sprintf("no account matches %q.", safeText(me.query))
	case errors.Is(err, errNameTaken):
		return ExitError, fmt.Sprintf("%s already exists. Choose another issuer or account.", safeText(accountID(err)))
	case errors.Is(err, errNeedsConfirm):
		return ExitError, "there is no terminal to confirm on. Use --yes to remove without asking."
	case errors.Is(err, errNotConfirmed):
		return ExitError, fmt.Sprintf("kept %s. Nothing was removed.", safeText(accountID(err)))
	case errors.Is(err, errReplaceNeedsTerminal):
		return ExitError, "there is no terminal to confirm on. Nothing was imported."
	case errors.Is(err, errReplaceDeclined):
		return ExitError, "kept the vault's accounts. Nothing was imported."
	case errors.Is(err, errNoBackupTerminal):
		return ExitLocked, "there's no terminal to ask for the backup passphrase."
	case errors.Is(err, vault.ErrBackupExists):
		return ExitError, "the backup file already exists. Use --force to replace it."
	case errors.Is(err, vault.ErrNotInitialised):
		return ExitError, fmt.Sprintf("no vault in %s. Run \"authcli init\" first.", dir)
	case errors.Is(err, keyprov.ErrKeyExists):
		return ExitError, "a keychain vault already exists: the keychain holds one vault key. Use --backend passphrase for a second vault."
	case errors.Is(err, vault.ErrExists):
		return ExitError, fmt.Sprintf("a vault already exists in %s. Use --dir to create another one elsewhere.", dir)
	case errors.Is(err, vault.ErrUnsafeFile) && file == "backup":
		return ExitError, "the backup is a symlink, isn't yours, or others can write to it. Fix it, then try again."
	case errors.Is(err, vault.ErrUnsafeFile):
		return ExitError, fmt.Sprintf("a file in %s is a symlink, isn't yours, or others can write to it. Fix it, then try again.", dir)
	case errors.Is(err, vault.ErrBusy):
		return ExitError, "another authcli is using the vault. Try again in a moment."
	case errors.Is(err, vault.ErrBadConfig):
		return ExitError, fmt.Sprintf("config.json in %s is damaged or from a newer authcli. Upgrade authcli, or restore the file.", dir)
	case errors.Is(err, errUnknownBackend):
		return ExitError, fmt.Sprintf("config.json in %s names a key backend this authcli doesn't know. Upgrade authcli.", dir)
	case errors.Is(err, keyprov.ErrShortPassphrase):
		return ExitError, fmt.Sprintf("the passphrase must be at least %d characters.", keyprov.MinPassphraseLen)
	case errors.Is(err, keyprov.ErrPassphraseMismatch):
		return ExitError, "the passphrases don't match. Run the command again."
	case errors.Is(err, keyprov.ErrUnsafePassphraseFile):
		return ExitError, "AUTHCLI_PASSPHRASE_FILE must be a regular file of yours with mode 0600 or 0400."
	case errors.Is(err, vault.ErrTampered) && file == "backup":
		return ExitLocked, "the backup is damaged or was modified. Nothing was imported. Use another copy of it."
	case errors.Is(err, vault.ErrTampered):
		return ExitLocked, fmt.Sprintf("the %s is damaged or was modified. Restore it from your backup.", file)
	case errors.Is(err, vault.ErrUnsupportedVersion):
		return ExitLocked, fmt.Sprintf("this %s was written by a newer authcli. Upgrade authcli to open it.", file)
	case errors.Is(err, vault.ErrUnsafeParams):
		return ExitLocked, fmt.Sprintf("this %s asks for unsafe key-derivation settings and was refused.", file)
	case errors.Is(err, vault.ErrWrongKey), errors.Is(err, keyprov.ErrBadItem):
		if backend == keyprov.BackendPassphrase || file == "backup" {
			return ExitLocked, "wrong passphrase."
		}
		if backend == keyprov.BackendPassphrase {
			return ExitLocked, "wrong passphrase."
		}
		return ExitLocked, "the keychain key doesn't open this vault."
	case errors.Is(err, keyprov.ErrNoKey):
		if backend == keyprov.BackendPassphrase {
			return ExitLocked, fmt.Sprintf("the key file is missing from %s. Restore from your backup with \"authcli import-backup\".", dir)
		}
		return ExitLocked, "the vault key isn't in the keychain. Restore from your backup with \"authcli import-backup\"."
	case errors.Is(err, keyprov.ErrLocked):
		return ExitLocked, "the keychain is locked, or there's no terminal to ask for the passphrase."
	default:
		return ExitError, "unexpected error. Run with AUTHCLI_DEBUG=1 for details."
	}
}

// fail prints err as one line and returns its exit code. With AUTHCLI_DEBUG=1 the wrapped chain
// follows; it holds paths and causes, never a secret (ENGINEERING.md §6).
func (a *app) fail(err error, dir, backend string) int {
	code, msg := describe(err, dir, backend)
	if msg != "" {
		a.errorf("%s", msg)
	}
	a.debugf("%v", err)
	return code
}

// accountID is the issuer:account an accountError names, or "the account" if none does.
func accountID(err error) string {
	var ae *accountError
	if errors.As(err, &ae) {
		return ae.id
	}
	return "the account"
}
