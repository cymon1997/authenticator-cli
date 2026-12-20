// Package vault reads and writes authcli's sealed files (ADR 0001 D2–D8): the vault, and the
// sealed-file format the key file and backups share. It is the only package that touches the
// data directory. Every Vault holds the directory's lock from Open or Create until Close, so two
// authcli processes never lose each other's update.
package vault

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
	"github.com/cymon1997/authenticator-cli/internal/otp"
)

// now is the clock for created_at and updated_at; tests replace it.
var now = time.Now

// Vault is an open, locked vault. It isn't safe for concurrent use by several goroutines; each
// command opens its own.
type Vault struct {
	dir       string
	lock      *dirLock
	key       []byte
	accounts  []otp.Account
	tightened bool
}

// Create makes the data directory (0700) and an empty vault sealed under key, and returns it open
// and locked. It refuses if a vault is already there (fs.ErrExist). It is init's last step: the
// key provider has already stored key.
func Create(ctx context.Context, dir string, key []byte) (*Vault, error) {
	if len(key) != keyprov.KeySize {
		return nil, fmt.Errorf("create vault: key must be %d bytes", keyprov.KeySize)
	}
	if err := ensureDir(dir); err != nil {
		return nil, fmt.Errorf("create vault: %w", err)
	}
	lock, err := acquireLock(ctx, dir)
	if err != nil {
		return nil, fmt.Errorf("create vault: %w", err)
	}
	removeStaleTemps(dir)
	v := &Vault{dir: dir, lock: lock, key: slices.Clone(key)}
	if _, err := os.Lstat(v.Path()); err == nil {
		v.Close()
		return nil, fmt.Errorf("create vault: %s: %w", v.Path(), fs.ErrExist)
	} else if !errors.Is(err, fs.ErrNotExist) {
		v.Close()
		return nil, fmt.Errorf("create vault: %w", err)
	}
	if err := v.Save(); err != nil {
		v.Close()
		return nil, fmt.Errorf("create vault: %w", err)
	}
	return v, nil
}

// Open locks the data directory, reads the vault, gets the data key from p and opens the vault,
// in ADR 0001 D4's order. Nothing is written on any failure path.
func Open(ctx context.Context, dir string, p keyprov.Provider) (*Vault, error) {
	if err := checkDir(dir); err != nil {
		return nil, fmt.Errorf("open vault: %w", err)
	}
	lock, err := acquireLock(ctx, dir)
	if err != nil {
		return nil, fmt.Errorf("open vault: %w", err)
	}
	removeStaleTemps(dir)
	v := &Vault{dir: dir, lock: lock}
	if err := v.load(ctx, p); err != nil {
		v.Close()
		return nil, fmt.Errorf("open vault: %w", err)
	}
	return v, nil
}

func (v *Vault) load(ctx context.Context, p keyprov.Provider) error {
	data, tightened, err := readSafe(v.Path(), maxFileSize)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ErrNotInitialised
		}
		return err
	}
	v.tightened = tightened
	// Read the file before asking for the key, so a missing vault never prompts for a passphrase.
	key, err := p.Load(ctx)
	if err != nil {
		return err
	}
	if len(key) != keyprov.KeySize {
		clear(key)
		return ErrWrongKey
	}
	v.key = key
	plain, err := openWithKey(KindVault, key, data)
	if err != nil {
		return err
	}
	defer clear(plain)
	accounts, _, err := decodePayload(plain, false)
	if err != nil {
		return err
	}
	v.accounts = accounts
	return nil
}

// Dir is the data directory.
func (v *Vault) Dir() string { return v.dir }

// Path is the vault file's path.
func (v *Vault) Path() string { return filepath.Join(v.dir, VaultFile) }

// Tightened reports that Open found the vault readable by others and set it to 0600. The caller
// warns about it.
func (v *Vault) Tightened() bool { return v.tightened }

// Accounts returns a deep copy of the accounts, in the order they were added. The copies stay
// valid after Close, which wipes the vault's own secrets.
func (v *Vault) Accounts() []otp.Account {
	out := make([]otp.Account, len(v.accounts))
	for i, a := range v.accounts {
		out[i] = cloneAccount(a)
	}
	return out
}

// cloneAccount copies a, including the secret's bytes, so wiping one never wipes the other.
func cloneAccount(a otp.Account) otp.Account {
	a.Tags = slices.Clone(a.Tags)
	if !a.Secret.IsZero() {
		raw := a.Secret.Bytes()
		if s, err := otp.NewSecret(raw); err == nil {
			a.Secret = s
		}
		clear(raw)
	}
	return a
}

func (v *Vault) indexOf(key string) int {
	return slices.IndexFunc(v.accounts, func(a otp.Account) bool { return a.Key() == key })
}

func normalise(t time.Time) time.Time { return t.UTC().Truncate(time.Second) }

// Add validates a and adds it. A pair that already exists is otp.ErrDuplicate unless replace is
// set, in which case a takes its place (keeping its created_at). Changes are in memory until Save.
func (v *Vault) Add(a otp.Account, replace bool) error {
	if err := a.Validate(); err != nil {
		return err
	}
	t := normalise(now())
	a = cloneAccount(a)
	a.UpdatedAt = t
	if a.CreatedAt.IsZero() {
		a.CreatedAt = t
	}
	a.CreatedAt = normalise(a.CreatedAt)
	if i := v.indexOf(a.Key()); i >= 0 {
		if !replace {
			return fmt.Errorf("%s: %w", a.ID(), otp.ErrDuplicate)
		}
		a.CreatedAt = v.accounts[i].CreatedAt
		v.accounts[i].Secret.Wipe()
		v.accounts[i] = a
		return nil
	}
	v.accounts = append(v.accounts, a)
	return nil
}

// Update replaces the account whose identity is key (otp.Account.Key) with a, which may carry a
// new issuer or account (rename). It refuses a new pair that another account already has.
func (v *Vault) Update(key string, a otp.Account) error {
	i := v.indexOf(key)
	if i < 0 {
		return fmt.Errorf("update: %w", fs.ErrNotExist)
	}
	if err := a.Validate(); err != nil {
		return err
	}
	if j := v.indexOf(a.Key()); j >= 0 && j != i {
		return fmt.Errorf("%s: %w", a.ID(), otp.ErrDuplicate)
	}
	a = cloneAccount(a)
	a.CreatedAt = v.accounts[i].CreatedAt
	a.UpdatedAt = normalise(now())
	v.accounts[i].Secret.Wipe()
	v.accounts[i] = a
	return nil
}

// Remove deletes the account whose identity is key.
func (v *Vault) Remove(key string) error {
	i := v.indexOf(key)
	if i < 0 {
		return fmt.Errorf("remove: %w", fs.ErrNotExist)
	}
	v.accounts[i].Secret.Wipe()
	v.accounts = slices.Delete(v.accounts, i, i+1)
	return nil
}

// Save seals the accounts with a fresh nonce and atomically replaces the vault file.
func (v *Vault) Save() error {
	if v.lock == nil || v.key == nil {
		return errors.New("save vault: vault is closed")
	}
	plain, err := encodePayload(v.accounts, nil)
	if err != nil {
		return fmt.Errorf("save vault: %w", err)
	}
	sealed, err := sealWithKey(KindVault, v.key, plain)
	clear(plain)
	if err != nil {
		return fmt.Errorf("save vault: %w", err)
	}
	if err := writeAtomic(v.Path(), sealed); err != nil {
		return fmt.Errorf("save vault: %w", err)
	}
	return nil
}

// Close zeroes the data key, wipes the secrets and releases the lock. Unsaved changes are lost.
func (v *Vault) Close() error {
	clear(v.key)
	v.key = nil
	for i := range v.accounts {
		v.accounts[i].Secret.Wipe()
	}
	v.accounts = nil
	err := v.lock.release()
	v.lock = nil
	return err
}
