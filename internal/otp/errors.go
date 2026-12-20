package otp

import "errors"

// ErrInvalid is wrapped by every validation error in this package, so callers can test for
// "some field was invalid" with errors.Is(err, otp.ErrInvalid).
var ErrInvalid = errors.New("invalid")

// Sentinels for each field that can fail validation. Every *FieldError unwraps to one of them
// and to ErrInvalid.
var (
	ErrInvalidSecret    = errors.New("invalid secret")
	ErrInvalidType      = errors.New("invalid type")
	ErrInvalidAlgorithm = errors.New("invalid algorithm")
	ErrInvalidDigits    = errors.New("invalid digits")
	ErrInvalidPeriod    = errors.New("invalid period")
	ErrInvalidCounter   = errors.New("invalid counter")
	ErrInvalidIssuer    = errors.New("invalid issuer")
	ErrInvalidAccount   = errors.New("invalid account")
	ErrInvalidTag       = errors.New("invalid tag")
	ErrInvalidTime      = errors.New("invalid time")
	ErrInvalidURI       = errors.New("invalid otpauth URI")
)

// ErrDuplicate means an account with the same issuer:account pair already exists. The vault
// and the commands return it; it lives here because identity is defined here.
var ErrDuplicate = errors.New("account already exists")

// FieldError names the field that failed and why. It never carries the field's value: the
// reason is a fixed phrase chosen by this package, so the error is safe to print.
type FieldError struct {
	Field  string // "secret", "digits", "issuer", "uri", ...
	Reason string // fixed text, e.g. "must be 6 to 8"
	err    error  // the field's sentinel
}

func (e *FieldError) Error() string {
	return "invalid " + e.Field + ": " + e.Reason
}

// Unwrap lets errors.Is match both the field's sentinel and ErrInvalid.
func (e *FieldError) Unwrap() []error {
	return []error{e.err, ErrInvalid}
}

func fieldErr(sentinel error, field, reason string) *FieldError {
	return &FieldError{Field: field, Reason: reason, err: sentinel}
}
