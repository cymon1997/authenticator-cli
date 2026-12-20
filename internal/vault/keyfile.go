package vault

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
)

// KeyFileStore reads and writes key.authcli, the passphrase backend's sealed copy of the data key
// (ADR 0001 D1, D3 kind K). It implements keyprov.KeyFile, so the passphrase backend gets the
// file's contents from this package and never touches the data directory itself
// (ENGINEERING.md §1).
//
// KeyFileStore takes no lock of its own: it is only used inside Init and Open, which hold the data
// directory's lock for as long as the key provider runs.
type KeyFileStore struct{ dir string }

// ErrInKeyFile marks errors that came from key.authcli rather than the vault, so the message can
// name the right file. Errors from Open wrap both it and the cause.
var ErrInKeyFile = errors.New("key file")

var _ keyprov.KeyFile = KeyFileStore{}

// NewKeyFileStore returns the key file of the data directory dir.
func NewKeyFileStore(dir string) KeyFileStore { return KeyFileStore{dir: dir} }

// Path is key.authcli's path.
func (k KeyFileStore) Path() string { return filepath.Join(k.dir, KeyFile) }

// Seal seals key under an Argon2id key derived from passphrase (ADR 0001 D6's write values) and
// atomically writes key.authcli, mode 0600.
func (k KeyFileStore) Seal(passphrase, key []byte) error {
	if len(key) != keyprov.KeySize {
		return fmt.Errorf("seal key file: key must be %d bytes", keyprov.KeySize)
	}
	sealed, err := sealWithPassphrase(KindKeyFile, passphrase, key)
	if err != nil {
		return fmt.Errorf("seal key file: %w", err)
	}
	if err := writeAtomic(k.Path(), sealed); err != nil {
		return fmt.Errorf("seal key file: %w", err)
	}
	return nil
}

// Open reads key.authcli and opens it with passphrase, in ADR 0001 D4's order. A missing file is
// keyprov.ErrNoKey, a wrong passphrase ErrWrongKey, a modified file ErrTampered. The caller
// zeroes the returned key.
func (k KeyFileStore) Open(passphrase []byte) ([]byte, error) {
	data, _, err := readSafe(k.Path(), keyFileSize)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("open %w: %w", ErrInKeyFile, keyprov.ErrNoKey)
		}
		return nil, fmt.Errorf("open %w: %w", ErrInKeyFile, err)
	}
	key, err := openWithPassphrase(KindKeyFile, passphrase, data)
	if err != nil {
		return nil, fmt.Errorf("open %w: %w", ErrInKeyFile, err)
	}
	if len(key) != keyprov.KeySize {
		clear(key)
		return nil, fmt.Errorf("open %w: %w", ErrInKeyFile, ErrTampered)
	}
	return key, nil
}

// Remove deletes key.authcli (a failed init's rollback). A missing file isn't an error.
func (k KeyFileStore) Remove() error {
	if err := os.Remove(k.Path()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove key file: %w", err)
	}
	return nil
}
