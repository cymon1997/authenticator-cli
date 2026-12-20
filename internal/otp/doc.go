// Package otp is authcli's OTP engine: the Secret type that never prints itself, account
// parameters and their validation, HOTP (RFC 4226) and TOTP (RFC 6238) code generation, and
// otpauth:// URI parsing and formatting.
//
// It imports nothing from this module (ENGINEERING.md §1), never writes to stdout or stderr,
// and never puts a secret, a URI or any other field value into an error (ENGINEERING.md §6).
package otp
