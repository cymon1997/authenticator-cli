// Package keyprov holds the data key's backends: the OS keychain and the passphrase-sealed key
// file (ADR 0001 D7). The vault only sees the Provider interface, never which backend is behind it.
package keyprov

import (
	"context"
	"errors"
)

// KeySize is the length of the data key in bytes (ADR 0001 D1).
const KeySize = 32

// Provider stores and returns the 32-byte data key that seals the vault.
type Provider interface {
	// Name is "keychain", "passphrase" or "memory" (tests).
	Name() string
	// Create stores a new data key (init).
	Create(ctx context.Context, key []byte) error
	// Load returns the data key. The caller zeroes it after use.
	Load(ctx context.Context) ([]byte, error)
	// Delete removes the stored key; only used to roll back a failed init.
	Delete(ctx context.Context) error
}

var (
	// ErrNoKey means the keychain item is missing (exit 3).
	ErrNoKey = errors.New("vault key not in the keychain")
	// ErrLocked means the keychain is locked or there is no way to ask for the passphrase (exit 3).
	ErrLocked = errors.New("keychain locked or no passphrase source")
)
