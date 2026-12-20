package vault

import "errors"

// Sentinels, mapped to exit codes and messages in internal/cli/errors.go (ENGINEERING.md §6).
var (
	// ErrNotInitialised: there is no vault in the data directory (exit 1).
	ErrNotInitialised = errors.New("vault not initialised")
	// ErrUnsafeFile: a symlink, not a regular file, not the user's, or writable by others (exit 1).
	ErrUnsafeFile = errors.New("unsafe file")
	// ErrBusy: another authcli holds the lock (exit 1, the only retryable error).
	ErrBusy = errors.New("vault is busy")
	// ErrTampered: the file is damaged or was modified (exit 3).
	ErrTampered = errors.New("file damaged or modified")
	// ErrUnsupportedVersion: the file was written by a newer authcli (exit 3).
	ErrUnsupportedVersion = errors.New("unsupported file version")
	// ErrUnsafeParams: the file asks for key-derivation settings outside the accepted range (exit 3).
	ErrUnsafeParams = errors.New("unsafe key-derivation parameters")
	// ErrWrongKey: the key or passphrase doesn't open the file (exit 3).
	ErrWrongKey = errors.New("wrong key")
)
