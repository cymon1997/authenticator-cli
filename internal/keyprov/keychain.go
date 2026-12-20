package keyprov

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/zalando/go-keyring"
)

// The keychain item (ENGINEERING.md §4, ADR 0001 D1).
const (
	keychainService = "authcli"
	keychainAccount = "vault-key"
)

// keychainTimeout bounds one keychain call. Unlocking a locked login keyring may show the OS's
// own prompt, so it is generous; a Secret Service that never answers (a session bus with no
// keyring behind it) becomes ErrLocked instead of a hang. Tests shorten it.
var keychainTimeout = 60 * time.Second

// ErrBadItem means the keychain item exists but doesn't hold an authcli data key (exit 3, reported
// like a wrong key).
var ErrBadItem = errors.New("keychain item isn't an authcli key")

// Keychain keeps the data key in the OS secret store through go-keyring: the macOS Keychain
// (through /usr/bin/security, the value sent on stdin with `security -i`) or the Linux Secret
// Service login collection over D-Bus (ADR 0001 D7). The item is service "authcli", account
// "vault-key", value the standard base64 of the 32-byte key.
type Keychain struct{}

var _ Provider = Keychain{}

// NewKeychain returns the keychain backend.
func NewKeychain() Keychain { return Keychain{} }

// Name implements Provider.
func (Keychain) Name() string { return "keychain" }

// Create implements Provider. The item is one per OS user, shared by every data directory, so
// Create never replaces it: if the item is already there (another vault's key, or one left by a
// vault whose files were deleted) it returns ErrKeyExists and leaves it untouched. Replacing it
// would lock that other vault out for good (LUNA-47). Because a refused Create stores nothing,
// init's rollback, which only runs after a successful Create, can only ever delete an item this
// Create wrote.
//
// The check and the write are two calls: two inits racing in different data directories could
// both see no item, and the second write would still replace the first. Each init holds only its
// own directory's lock and go-keyring has no create-if-absent, so this narrows the window to two
// inits started at the same moment by the same user; it doesn't close it.
func (Keychain) Create(ctx context.Context, key []byte) error {
	if len(key) != KeySize {
		return fmt.Errorf("keychain: key must be %d bytes", KeySize)
	}
	err := withTimeout(ctx, func() error {
		_, err := keyring.Get(keychainService, keychainAccount)
		return err
	})
	switch {
	case err == nil:
		return fmt.Errorf("keychain: %w", ErrKeyExists)
	case !errors.Is(err, keyring.ErrNotFound):
		return fmt.Errorf("keychain: check for an existing key: %w", classify(err))
	}
	value := base64.StdEncoding.EncodeToString(key)
	err = withTimeout(ctx, func() error { return keyring.Set(keychainService, keychainAccount, value) })
	if err != nil {
		return fmt.Errorf("keychain: store the key: %w", classify(err))
	}
	return nil
}

// Load implements Provider. A missing item is ErrNoKey; a locked or unreachable keychain is
// ErrLocked.
func (Keychain) Load(ctx context.Context) ([]byte, error) {
	var value string
	err := withTimeout(ctx, func() error {
		v, err := keyring.Get(keychainService, keychainAccount)
		value = v
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("keychain: read the key: %w", classify(err))
	}
	key, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(key) != KeySize {
		clear(key)
		return nil, fmt.Errorf("keychain: %w", ErrBadItem)
	}
	return key, nil
}

// Delete implements Provider. A missing item isn't an error. Only init's rollback calls it, and
// only after its own Create succeeded, which means the item is the one that Create wrote.
func (Keychain) Delete(ctx context.Context) error {
	err := withTimeout(ctx, func() error { return keyring.Delete(keychainService, keychainAccount) })
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("keychain: delete the key: %w", classify(err))
	}
	return nil
}

// classify maps go-keyring's errors to the package sentinels. Anything but "not found" means the
// keychain couldn't be used: locked, unreachable, or the user dismissed the unlock prompt. The
// cause stays in the chain for AUTHCLI_DEBUG; go-keyring's errors never carry the value.
func classify(err error) error {
	switch {
	case errors.Is(err, keyring.ErrNotFound):
		return ErrNoKey
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	default:
		return fmt.Errorf("%w: %w", ErrLocked, err)
	}
}

var errTimeout = errors.New("the keychain didn't answer in time")

// withTimeout runs a blocking go-keyring call, giving up after keychainTimeout or when ctx ends.
// go-keyring takes no context, so an abandoned call finishes in the background; the process is
// short-lived and exits soon after.
func withTimeout(ctx context.Context, f func() error) error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	t := time.NewTimer(keychainTimeout)
	defer t.Stop()
	select {
	case err := <-done:
		return err
	case <-t.C:
		return errTimeout
	case <-ctx.Done():
		return ctx.Err()
	}
}
