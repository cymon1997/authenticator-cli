package vault

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"time"

	"github.com/cymon1997/authenticator-cli/internal/otp"
)

// Backups (ADR 0001 D1, D3 kind B, D5, D6): the whole vault, sealed under an Argon2id key derived
// from a backup passphrase, with no data key inside, so a backup opens on a machine that has never
// seen the original keychain. There is no plaintext export (plan.md D8, C6).

var (
	// ErrInBackup marks errors that came from a backup file rather than the vault, so the message
	// can name the right file. Errors from LoadBackup and BackupFile.Open wrap both it and the cause.
	ErrInBackup = errors.New("backup")
	// ErrBackupExists: export's target already exists and --force wasn't given (exit 1).
	ErrBackupExists = errors.New("backup file already exists")
)

// Export seals every account into a backup at path under passphrase, and records the export time
// as last_export_at in config.json. It refuses to replace an existing path unless force is set.
// The file is written like the vault (ADR 0001 D8): a 0600 temp file beside it, fsynced, renamed.
// It returns the export time.
func (v *Vault) Export(path string, passphrase []byte, force bool) (time.Time, error) {
	if v.lock == nil || v.key == nil {
		return time.Time{}, errors.New("export: vault is closed")
	}
	if !force {
		if exists, err := fileExists(path); err != nil {
			return time.Time{}, fmt.Errorf("export: %w", err)
		} else if exists {
			return time.Time{}, fmt.Errorf("export: %s: %w", path, ErrBackupExists)
		}
	}
	at := normalise(now())
	plain, err := encodePayload(v.accounts, &at)
	if err != nil {
		return time.Time{}, fmt.Errorf("export: %w", err)
	}
	sealed, err := sealWithPassphrase(KindBackup, passphrase, plain)
	clear(plain)
	if err != nil {
		return time.Time{}, fmt.Errorf("export: %w", err)
	}
	if err := writeAtomic(path, sealed); err != nil {
		return time.Time{}, fmt.Errorf("export: %w", err)
	}
	if err := v.recordExport(at); err != nil {
		return time.Time{}, fmt.Errorf("export: the backup was written, but %w", err)
	}
	return at, nil
}

// recordExport sets last_export_at in config.json. The caller holds the lock.
func (v *Vault) recordExport(at time.Time) error {
	cfg, err := ReadConfig(v.dir)
	if err != nil {
		return fmt.Errorf("record the export time: %w", err)
	}
	cfg.LastExportAt = &at
	return writeConfig(v.dir, cfg)
}

// BackupFile is a backup read from disk whose header has passed ADR 0001 D4 steps 1 to 6: it is
// the caller's, the right size and kind, undamaged, a version this authcli reads, and its
// key-derivation settings are safe. Only Open needs the passphrase, so a damaged or foreign file
// is refused before anyone types one.
type BackupFile struct {
	data      []byte
	tightened bool
}

// Tightened reports that LoadBackup found the backup readable by others and set it to 0600 (ADR
// 0001 D4 step 1). The caller warns about it.
func (b *BackupFile) Tightened() bool { return b.tightened }

// Backup is an opened backup's contents.
type Backup struct {
	Accounts   []otp.Account
	ExportedAt time.Time
}

// Wipe zeroes the backup's secrets.
func (b *Backup) Wipe() {
	for i := range b.Accounts {
		b.Accounts[i].Secret.Wipe()
	}
}

// LoadBackup reads the backup at path and checks it as far as it can without the passphrase.
// A missing file is fs.ErrNotExist.
func LoadBackup(path string) (*BackupFile, error) {
	data, tightened, err := readSafe(path, maxFileSize)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("open %w: %s: %w", ErrInBackup, filepath.Base(path), fs.ErrNotExist)
		}
		return nil, fmt.Errorf("open %w: %w", ErrInBackup, err)
	}
	if _, err := parseHeader(KindBackup, data); err != nil {
		return nil, fmt.Errorf("open %w: %w", ErrInBackup, err)
	}
	return &BackupFile{data: data, tightened: tightened}, nil
}

// Open derives the key from passphrase and opens the backup (ADR 0001 D4 steps 7 to 9). A wrong
// passphrase is ErrWrongKey, a modified file ErrTampered; nothing is half-read. The caller wipes
// the result.
func (b *BackupFile) Open(passphrase []byte) (Backup, error) {
	plain, err := openWithPassphrase(KindBackup, passphrase, b.data)
	if err != nil {
		return Backup{}, fmt.Errorf("open %w: %w", ErrInBackup, err)
	}
	defer clear(plain)
	accounts, exportedAt, err := decodePayload(plain, true)
	if err != nil {
		return Backup{}, fmt.Errorf("open %w: %w", ErrInBackup, err)
	}
	return Backup{Accounts: accounts, ExportedAt: exportedAt.UTC()}, nil
}

// MergeResult names, as issuer:account, what Merge did with each account of a backup.
type MergeResult struct {
	Added    []string
	Replaced []string
	Skipped  []string // already in the vault, kept as they were
}

// Merge adds a backup's accounts to the vault as they were exported, timestamps and counters
// included, so a restored vault lists exactly what was backed up. An account whose
// issuer:account pair is already in the vault is kept as it is (skipped), or, with replace, takes
// the backup's version. Accounts not in the backup are never touched. Changes are in memory until
// Save.
func (v *Vault) Merge(accounts []otp.Account, replace bool) (MergeResult, error) {
	for _, a := range accounts {
		if err := a.Validate(); err != nil {
			return MergeResult{}, err
		}
	}
	var r MergeResult
	for _, a := range accounts {
		a = cloneAccount(a)
		a.CreatedAt, a.UpdatedAt = normalise(a.CreatedAt), normalise(a.UpdatedAt)
		i := v.indexOf(a.Key())
		switch {
		case i < 0:
			v.accounts = append(v.accounts, a)
			r.Added = append(r.Added, a.ID())
		case replace:
			v.accounts[i].Secret.Wipe()
			v.accounts[i] = a
			r.Replaced = append(r.Replaced, a.ID())
		default:
			a.Secret.Wipe()
			r.Skipped = append(r.Skipped, a.ID())
		}
	}
	return r, nil
}

// Conflicts returns, as issuer:account, the accounts that are both in the vault and in accounts.
func (v *Vault) Conflicts(accounts []otp.Account) []string {
	var out []string
	for _, a := range accounts {
		if slices.ContainsFunc(v.accounts, a.SameIdentity) {
			out = append(out, a.ID())
		}
	}
	return out
}
