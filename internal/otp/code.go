package otp

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
	"time"
)

var pow10 = [...]uint32{1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000}

// HOTP computes the RFC 4226 code for counter, zero-padded to digits.
func HOTP(s Secret, alg Algorithm, digits int, counter uint64) (string, error) {
	if s.IsZero() {
		return "", fieldErr(ErrInvalidSecret, "secret", "is empty")
	}
	if err := validateDigits(digits); err != nil {
		return "", err
	}
	newHash, err := hashFor(alg)
	if err != nil {
		return "", err
	}

	key := s.Bytes()
	defer wipe(key)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(newHash, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	defer wipe(sum)

	// Dynamic truncation (RFC 4226 §5.3); works for any digest length.
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fff_ffff
	return pad(bin%pow10[digits], digits), nil
}

// TOTP computes the RFC 6238 code at now, with T0 = 0 and the given period in seconds.
func TOTP(s Secret, alg Algorithm, digits, period int, now time.Time) (string, error) {
	counter, err := timeStep(period, now)
	if err != nil {
		return "", err
	}
	return HOTP(s, alg, digits, counter)
}

// SecondsRemaining is how long the TOTP code shown at now stays valid, 1 to period.
func SecondsRemaining(period int, now time.Time) int {
	if period <= 0 {
		return 0
	}
	u := now.Unix()
	r := int(u % int64(period))
	if r < 0 {
		r += period
	}
	return period - r
}

// Code returns the account's current code. For HOTP it uses the stored counter as is; the
// caller increments and saves first (ADR 0001 D8).
func (a Account) Code(now time.Time) (string, error) {
	switch a.Type {
	case TypeTOTP:
		if err := validatePeriod(a.Period); err != nil {
			return "", err
		}
		return TOTP(a.Secret, a.Algorithm, a.Digits, a.Period, now)
	case TypeHOTP:
		return HOTP(a.Secret, a.Algorithm, a.Digits, a.Counter)
	}
	return "", fieldErr(ErrInvalidType, "type", "must be totp or hotp")
}

func timeStep(period int, now time.Time) (uint64, error) {
	if period <= 0 {
		return 0, fieldErr(ErrInvalidPeriod, "period", "must be positive")
	}
	u := now.Unix()
	if u < 0 {
		return 0, fieldErr(ErrInvalidTime, "time", "is before 1970")
	}
	return uint64(u) / uint64(period), nil
}

func hashFor(alg Algorithm) (func() hash.Hash, error) {
	switch alg {
	case SHA1:
		return sha1.New, nil
	case SHA256:
		return sha256.New, nil
	case SHA512:
		return sha512.New, nil
	}
	return nil, fieldErr(ErrInvalidAlgorithm, "algorithm", "must be SHA1, SHA256 or SHA512")
}

func pad(v uint32, digits int) string {
	b := make([]byte, digits)
	for i := digits - 1; i >= 0; i-- {
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b)
}
