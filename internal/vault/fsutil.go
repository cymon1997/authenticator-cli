package vault

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// ensureDir creates the data directory 0700 if it doesn't exist, and refuses one that is a
// symlink, isn't the user's, or that others can write to.
func ensureDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(dir), err)
	}
	if err := os.Mkdir(dir, dirMode); err == nil {
		// Mkdir is subject to umask; set the exact mode on the directory we just made.
		if err := os.Chmod(dir, dirMode); err != nil {
			return fmt.Errorf("chmod %s: %w", dir, err)
		}
	} else if !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	return checkDir(dir)
}

func checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrNotInitialised
		}
		return fmt.Errorf("stat %s: %w", dir, err)
	}
	if !fi.IsDir() || !ownedByUser(fi) || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: %w", dir, ErrUnsafeFile)
	}
	return nil
}

func ownedByUser(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// readSafe is ADR 0001 D4 step 1 plus the read: open without following a symlink, refuse anything
// that isn't a regular file of the user's or that others can write to, tighten a file others can
// only read to 0600. tightened reports that last case so the caller can warn.
func readSafe(path string, limit int64) (data []byte, tightened bool, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, false, fmt.Errorf("%s: %w", path, ErrUnsafeFile)
		}
		return nil, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !fi.Mode().IsRegular() || !ownedByUser(fi) || fi.Mode().Perm()&0o022 != 0 {
		return nil, false, fmt.Errorf("%s: %w", path, ErrUnsafeFile)
	}
	if fi.Mode().Perm()&0o044 != 0 {
		if err := f.Chmod(fileMode); err != nil {
			return nil, false, fmt.Errorf("tighten %s: %w", path, err)
		}
		tightened = true
	}
	// Read one byte past the limit so an oversized file is caught without reading all of it.
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(data)) > limit {
		return nil, false, ErrTampered
	}
	return data, tightened, nil
}

// afterTempWrite runs between writing the temp file and renaming it over the target. Tests set it
// to simulate a crash at that point; it is nil in production.
var afterTempWrite func(tmpPath string)

// writeAtomic replaces path with data (ADR 0001 D8): a new 0600 temp file in the same directory,
// created exclusively and without following symlinks, written, fsynced, renamed over path, then
// the directory fsynced. A crash anywhere leaves the old file or the new one, never a mix.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	var rnd [4]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("temp name: %w", err)
	}
	tmp := path + tmpInfix + hex.EncodeToString(rnd[:])
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, fileMode)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("sync %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("close %s: %w", tmp, err)
	}
	if afterTempWrite != nil {
		afterTempWrite(tmp)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", dir, err)
	}
	return nil
}

// removeStaleTemps deletes temp files a crashed save left behind. Only called under the lock.
func removeStaleTemps(dir string) {
	matches, _ := filepath.Glob(filepath.Join(dir, tmpPattern))
	for _, m := range matches {
		if fi, err := os.Lstat(m); err == nil && fi.Mode().IsRegular() {
			_ = os.Remove(m)
		}
	}
}
