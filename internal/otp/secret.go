package otp

import (
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// Secret length bounds, in decoded bytes (ENGINEERING.md §5.4).
const (
	MinSecretBytes = 10
	MaxSecretBytes = 64
)

const redacted = "[redacted]"

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// errSecretMarshal is returned by every serialiser a Secret refuses to support.
var errSecretMarshal = errors.New("otp.Secret cannot be serialised")

// Secret holds an account's raw key bytes. It never prints itself: String, GoString and every
// fmt verb give "[redacted]", and MarshalJSON and MarshalText fail. The only ways out are Bytes
// (for the HMAC) and Base32 (for the sealed payload in internal/vault; `make check` rejects any
// other call site). The zero value is an empty, invalid secret.
type Secret struct {
	b []byte
}

// NewSecret copies raw key bytes into a Secret after checking the length bounds.
func NewSecret(raw []byte) (Secret, error) {
	if len(raw) < MinSecretBytes || len(raw) > MaxSecretBytes {
		return Secret{}, fieldErr(ErrInvalidSecret, "secret", fmt.Sprintf("must decode to %d to %d bytes", MinSecretBytes, MaxSecretBytes))
	}
	return Secret{b: append([]byte(nil), raw...)}, nil
}

// ParseSecret decodes a base32 secret as people type or paste it: spaces anywhere, lower case
// and missing or present "=" padding are all accepted. The error never contains the input.
func ParseSecret(s string) (Secret, error) {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToUpper(r)
	}, s)
	clean = strings.TrimRight(clean, "=")
	if clean == "" {
		return Secret{}, fieldErr(ErrInvalidSecret, "secret", "is empty")
	}
	raw, err := b32.DecodeString(clean)
	if err != nil {
		// err quotes an offset into the input; it is dropped, not wrapped.
		return Secret{}, fieldErr(ErrInvalidSecret, "secret", "is not valid base32")
	}
	sec, err := NewSecret(raw)
	wipe(raw)
	return sec, err
}

// Bytes returns a copy of the raw key bytes. The caller should zero it after use.
func (s Secret) Bytes() []byte { return append([]byte(nil), s.b...) }

// Base32 returns the key as upper-case base32 without padding: the payload's serialised form.
// Only internal/vault may call it (ENGINEERING.md §7).
func (s Secret) Base32() string { return b32.EncodeToString(s.b) }

// IsZero reports whether the secret holds no bytes.
func (s Secret) IsZero() bool { return len(s.b) == 0 }

// Len is the number of raw key bytes.
func (s Secret) Len() int { return len(s.b) }

// Equal compares two secrets in constant time.
func (s Secret) Equal(o Secret) bool {
	return len(s.b) == len(o.b) && subtle.ConstantTimeCompare(s.b, o.b) == 1
}

// Wipe zeroes the key bytes and empties the secret. Copies made earlier are not affected.
func (s *Secret) Wipe() {
	wipe(s.b)
	s.b = nil
}

// String returns "[redacted]".
func (s Secret) String() string { return redacted }

// GoString returns "[redacted]", so %#v never shows the bytes.
func (s Secret) GoString() string { return redacted }

// Format writes "[redacted]" for every verb, including %x, %q and %v inside a struct.
func (s Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// MarshalJSON always fails: a secret has no JSON form outside the vault's private DTO.
func (s Secret) MarshalJSON() ([]byte, error) { return nil, errSecretMarshal }

// MarshalText always fails, which also stops encoding/xml and text-based encoders.
func (s Secret) MarshalText() ([]byte, error) { return nil, errSecretMarshal }

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
