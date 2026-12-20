package keyprov

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// MinPassphraseLen is the shortest vault or backup passphrase, in characters (ENGINEERING.md §5.4,
// C9).
const MinPassphraseLen = 12

// maxPassphraseFile caps AUTHCLI_PASSPHRASE_FILE; a passphrase is a line, not a document.
const maxPassphraseFile = 4 << 10

var (
	// ErrShortPassphrase: a new passphrase has fewer than MinPassphraseLen characters (exit 1).
	ErrShortPassphrase = errors.New("passphrase too short")
	// ErrPassphraseMismatch: the two entries of a new passphrase differ (exit 1).
	ErrPassphraseMismatch = errors.New("passphrases don't match")
	// ErrUnsafePassphraseFile: AUTHCLI_PASSPHRASE_FILE isn't a regular file of the user's with
	// mode 0600 or 0400 (exit 1).
	ErrUnsafePassphraseFile = errors.New("unsafe passphrase file")
)

// KeyFile is the passphrase backend's view of key.authcli. internal/vault implements it
// (vault.KeyFileStore): only the vault package touches the data directory, and it owns the sealed
// format (ENGINEERING.md §1).
type KeyFile interface {
	// Seal seals key under passphrase and writes the key file.
	Seal(passphrase, key []byte) error
	// Open reads the key file and opens it with passphrase. Missing file: ErrNoKey.
	Open(passphrase []byte) ([]byte, error)
	// Remove deletes the key file (a failed init's rollback).
	Remove() error
}

// Asker returns the vault passphrase. confirm is set on init, where a prompt asks twice and
// returns ErrPassphraseMismatch if the entries differ. internal/cli supplies it, because only
// internal/cli reads the terminal; it reads AUTHCLI_PASSPHRASE_FILE through ReadPassphraseFile,
// and returns ErrLocked when there is neither a terminal nor a file. The caller zeroes the result.
type Asker func(ctx context.Context, confirm bool) ([]byte, error)

// Passphrase keeps the data key in key.authcli, sealed under an Argon2id key derived from the
// vault passphrase (ADR 0001 D1, D6, D7).
type Passphrase struct {
	file KeyFile
	ask  Asker
}

var _ Provider = (*Passphrase)(nil)

// NewPassphrase returns the passphrase backend over file, asking for the passphrase with ask.
func NewPassphrase(file KeyFile, ask Asker) *Passphrase {
	return &Passphrase{file: file, ask: ask}
}

// Name implements Provider.
func (*Passphrase) Name() string { return "passphrase" }

// Create implements Provider: it asks for a new passphrase (twice on a terminal), checks its
// length and seals key into the key file.
func (p *Passphrase) Create(ctx context.Context, key []byte) error {
	pass, err := p.ask(ctx, true)
	if err != nil {
		return err
	}
	defer clear(pass)
	if utf8.RuneCount(pass) < MinPassphraseLen {
		return ErrShortPassphrase
	}
	return p.file.Seal(pass, key)
}

// Load implements Provider: it asks for the passphrase once and opens the key file. A wrong
// passphrase comes back as the vault package's ErrWrongKey.
func (p *Passphrase) Load(ctx context.Context) ([]byte, error) {
	pass, err := p.ask(ctx, false)
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	return p.file.Open(pass)
}

// Delete implements Provider.
func (p *Passphrase) Delete(context.Context) error { return p.file.Remove() }

// ReadPassphraseFile reads the passphrase from AUTHCLI_PASSPHRASE_FILE's path (ENGINEERING.md §7,
// C3). The file must be a regular file (not a symlink) owned by the user, with no group or other
// permission bits. One trailing newline (LF or CRLF) is stripped. The caller zeroes the result.
func ReadPassphraseFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, ErrUnsafePassphraseFile
		}
		return nil, fmt.Errorf("passphrase file: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("passphrase file: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || int(st.Uid) != os.Getuid() || fi.Mode().Perm()&0o077 != 0 {
		return nil, ErrUnsafePassphraseFile
	}
	buf := make([]byte, maxPassphraseFile+1)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		clear(buf)
		return nil, fmt.Errorf("passphrase file: %w", err)
	}
	if n > maxPassphraseFile {
		clear(buf)
		return nil, fmt.Errorf("passphrase file: longer than %d bytes", maxPassphraseFile)
	}
	pass := buf[:n]
	switch {
	case len(pass) >= 2 && pass[len(pass)-2] == '\r' && pass[len(pass)-1] == '\n':
		pass = pass[:len(pass)-2]
	case len(pass) >= 1 && pass[len(pass)-1] == '\n':
		pass = pass[:len(pass)-1]
	}
	out := append([]byte(nil), pass...)
	clear(buf)
	return out, nil
}
