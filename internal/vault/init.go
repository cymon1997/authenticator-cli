package vault

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
)

// ErrExists: init found a vault already in the data directory (exit 1). init never overwrites one.
var ErrExists = errors.New("vault already exists")

// Init is `authcli init` (ADR 0001 D1, D2, D7): it creates the data directory (0700), generates a
// fresh 32-byte data key, stores it through p, writes config.json naming p's backend, and writes
// an empty vault sealed under the key. It returns the vault open and locked.
//
// The directory's lock is held from before the existence check until the vault is written, so two
// inits can't both store a key. It refuses with ErrExists if a vault is already there, before p is
// asked for anything. If a step after p.Create fails, the stored key and the config are removed
// again, so a failed init leaves nothing that a second init would trip over.
func Init(ctx context.Context, dir string, p keyprov.Provider) (_ *Vault, err error) {
	if err := ensureDir(dir); err != nil {
		return nil, fmt.Errorf("init: %w", err)
	}
	lock, err := acquireLock(ctx, dir)
	if err != nil {
		return nil, fmt.Errorf("init: %w", err)
	}
	removeStaleTemps(dir)
	v := &Vault{dir: dir, lock: lock}
	defer func() {
		if err != nil {
			v.Close()
		}
	}()
	if exists, err := fileExists(v.Path()); err != nil {
		return nil, fmt.Errorf("init: %w", err)
	} else if exists {
		return nil, fmt.Errorf("init: %s: %w", v.Path(), ErrExists)
	}

	key := make([]byte, keyprov.KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("init: data key: %w", err)
	}
	v.key = key
	if err := p.Create(ctx, key); err != nil {
		return nil, fmt.Errorf("init: store the data key: %w", err)
	}
	// From here on a failure rolls the key storage back (ADR 0001 D7: Delete is only for this).
	defer func() {
		if err != nil {
			_ = p.Delete(context.WithoutCancel(ctx))
			_ = os.Remove(filepath.Join(dir, ConfigFile))
		}
	}()
	if err := writeConfig(dir, Config{Backend: p.Name(), CreatedAt: normalise(now())}); err != nil {
		return nil, fmt.Errorf("init: %w", err)
	}
	if err := v.Save(); err != nil {
		return nil, fmt.Errorf("init: %w", err)
	}
	return v, nil
}

func fileExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
}

// FileStatus describes one entry of the data directory for `authcli doctor`. Nothing is read
// from the file.
type FileStatus struct {
	Name    string      // "data directory", "vault", "key file", "config", "lock"
	Path    string      // absolute path
	Exists  bool        // false: the rest is zero
	IsDir   bool        // the entry is a directory
	Symlink bool        // the entry is a symbolic link (refused on open)
	Owned   bool        // owned by the current user
	Mode    fs.FileMode // permission bits
	Want    fs.FileMode // the mode authcli creates it with (0700 or 0600)
}

// OK reports that the entry is what authcli created: not a symlink, the user's, the right type
// and exactly the expected mode.
func (s FileStatus) OK() bool {
	wantDir := s.Name == "data directory"
	return s.Exists && !s.Symlink && s.Owned && s.IsDir == wantDir && s.Mode == s.Want
}

// Inspect reports the data directory and the files in it, without opening or changing any of
// them (doctor runs it before Open, which would tighten a readable file).
func Inspect(dir string) []FileStatus {
	entries := []struct {
		name, path string
		want       fs.FileMode
	}{
		{"data directory", dir, dirMode},
		{"vault", filepath.Join(dir, VaultFile), fileMode},
		{"key file", filepath.Join(dir, KeyFile), fileMode},
		{"config", filepath.Join(dir, ConfigFile), fileMode},
		{"lock", filepath.Join(dir, LockFile), fileMode},
	}
	out := make([]FileStatus, 0, len(entries))
	for _, e := range entries {
		s := FileStatus{Name: e.name, Path: e.path, Want: e.want}
		if fi, err := os.Lstat(e.path); err == nil {
			s.Exists = true
			s.IsDir = fi.IsDir()
			s.Symlink = fi.Mode()&fs.ModeSymlink != 0
			s.Mode = fi.Mode().Perm()
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				s.Owned = int(st.Uid) == os.Getuid()
			}
		}
		out = append(out, s)
	}
	return out
}

// Count is the number of accounts in the open vault.
func (v *Vault) Count() int { return len(v.accounts) }
