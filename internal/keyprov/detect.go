package keyprov

import (
	"context"
	"errors"
)

// Backend names, as written in config.json and taken by `init --backend`.
const (
	BackendKeychain   = "keychain"
	BackendPassphrase = "passphrase"
)

// ErrNoSessionBus is the reason auto-detection skips the keychain on Linux: with no D-Bus
// session there is no Secret Service to talk to (typical over SSH on a headless box).
var ErrNoSessionBus = errors.New("no D-Bus session (DBUS_SESSION_BUS_ADDRESS is empty)")

// errNoKeychainOS: an OS with no supported keychain (Windows isn't a target; ENGINEERING.md §2).
var errNoKeychainOS = errors.New("no supported keychain on this OS")

// AutoBackend is init's first choice for `--backend auto` (ADR 0001 D7). macOS always uses the
// keychain. Linux uses it when a D-Bus session bus is advertised; otherwise the passphrase, with
// ErrNoSessionBus as the reason to show. Whether the Secret Service actually accepts the key is
// only known by trying: see WithFallback.
func AutoBackend(goos string, getenv func(string) string) (backend string, reason error) {
	switch goos {
	case "darwin":
		return BackendKeychain, nil
	case "linux":
		if getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
			return BackendPassphrase, ErrNoSessionBus
		}
		return BackendKeychain, nil
	default:
		return BackendPassphrase, errNoKeychainOS
	}
}

// WithFallback returns a Provider whose Create tries primary and, if primary refuses, calls
// onFallback with primary's error and uses secondary instead. Name, Load and Delete follow
// whichever stored the key. It is init's "the Secret Service doesn't answer a write" path on Linux
// (ADR 0001 D7); a forced --backend never uses it.
func WithFallback(primary, secondary Provider, onFallback func(error)) Provider {
	return &fallback{primary: primary, secondary: secondary, onFallback: onFallback}
}

type fallback struct {
	primary, secondary Provider
	onFallback         func(error)
	chosen             Provider
}

func (f *fallback) current() Provider {
	if f.chosen != nil {
		return f.chosen
	}
	return f.primary
}

func (f *fallback) Name() string { return f.current().Name() }

func (f *fallback) Create(ctx context.Context, key []byte) error {
	err := f.primary.Create(ctx, key)
	if err == nil {
		f.chosen = f.primary
		return nil
	}
	if ctx.Err() != nil {
		return err
	}
	if f.onFallback != nil {
		f.onFallback(err)
	}
	f.chosen = f.secondary
	return f.secondary.Create(ctx, key)
}

func (f *fallback) Load(ctx context.Context) ([]byte, error) { return f.current().Load(ctx) }

func (f *fallback) Delete(ctx context.Context) error { return f.current().Delete(ctx) }
