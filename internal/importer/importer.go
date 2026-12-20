// Package importer reads accounts out of the files people move them in: a QR code image (PNG or
// JPEG), a text file of otpauth:// URIs, and Google Authenticator's "Transfer accounts" export
// (otpauth-migration://, single or a multi-part batch), as a QR image or as text.
//
// It only parses. It never opens the vault, never writes to stdout or stderr, and never puts a
// secret, a URI or any other field value into an error (ENGINEERING.md §1, §6). The caller
// reads the source (capped at MaxImageBytes) and passes its bytes to Parse. Every account it
// returns has passed otp.Account.Validate, the same rules as `add` (C12).
package importer

import (
	"bytes"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/cymon1997/authenticator-cli/internal/otp"
)

// Input caps (ENGINEERING.md §5.4, C12).
const (
	MaxImageBytes  = 10 << 20   // a QR image on disk
	MaxImagePixels = 40_000_000 // width × height, checked before the image is decoded
	MaxTextBytes   = 1 << 20    // a URI file
	MaxLines       = 1000       // lines in a URI file
)

// MaxSourceBytes is how much a caller needs to read to know a source is too large: the larger
// cap plus one byte.
const MaxSourceBytes = MaxImageBytes + 1

// ErrInvalidSource is wrapped by every *Error, so callers can test for "the import input was
// bad" with errors.Is.
var ErrInvalidSource = errors.New("invalid import source")

// Error says what is wrong with a source, a line or a payload. Reason is a fixed phrase chosen
// by this package: it never quotes the input, so it is safe to print.
type Error struct{ Reason string }

func (e *Error) Error() string { return e.Reason }
func (e *Error) Unwrap() error { return ErrInvalidSource }

func errorf(reason string) *Error { return &Error{Reason: reason} }

// Entry is one account found in a source, or the reason it couldn't be read.
type Entry struct {
	Line    int         // 1-based line in a text source; 0 for an image
	Index   int         // 1-based position inside an otpauth-migration payload; 0 otherwise
	Account otp.Account // valid when Err is nil; the caller wipes its Secret
	Err     error       // an *Error or *otp.FieldError, safe to print; nil if Account is good
}

// Part identifies one QR code of a Google Authenticator export. An export of many accounts is
// split over Size codes sharing a BatchID; Index counts from 0.
type Part struct {
	BatchID int32
	Index   int
	Size    int
}

// Result is everything found in one source.
type Result struct {
	Image   bool    // the source was a QR image
	Entries []Entry // in source order
	Parts   []Part  // one per otpauth-migration payload that decoded
}

// Wipe zeroes every secret in r.
func (r *Result) Wipe() {
	for i := range r.Entries {
		r.Entries[i].Account.Secret.Wipe()
	}
}

var (
	pngMagic  = []byte("\x89PNG\r\n\x1a\n")
	jpegMagic = []byte{0xff, 0xd8, 0xff}
	utf8BOM   = []byte{0xef, 0xbb, 0xbf}
)

// Parse reads one source: a PNG or JPEG holding a QR code, or UTF-8 text with one otpauth:// or
// otpauth-migration:// URI per line (blank lines and lines starting with "#" are skipped). The
// error is for the source as a whole (too large, not an image or text, no QR code, too many
// lines); a bad line or a bad account inside a good source is an Entry with Err set.
func Parse(data []byte) (Result, error) {
	switch {
	case bytes.HasPrefix(data, pngMagic), bytes.HasPrefix(data, jpegMagic):
		if len(data) > MaxImageBytes {
			return Result{}, errorf("the image is larger than 10 MB")
		}
		text, err := decodeQR(data)
		if err != nil {
			return Result{}, err
		}
		r := Result{Image: true}
		r.add(0, text)
		return r, nil
	case !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0:
		return Result{}, errorf("isn't a PNG or JPEG image or a text file of otpauth:// URIs")
	case len(data) > MaxTextBytes:
		return Result{}, errorf("the file is larger than 1 MB")
	}
	data = bytes.TrimPrefix(data, utf8BOM)
	var r Result
	n := 0
	for line := range bytes.Lines(data) {
		n++
		if n > MaxLines {
			r.Wipe()
			return Result{}, errorf("the file has more than 1000 lines")
		}
		s := strings.TrimSpace(string(line))
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		r.add(n, s)
	}
	if len(r.Entries) == 0 {
		return Result{}, errorf("holds no otpauth:// or otpauth-migration:// URI")
	}
	return r, nil
}

// add parses one URI found at line (0 for a QR code) and appends what it held.
func (r *Result) add(line int, s string) {
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, migrationScheme+":"):
		entries, part, err := ParseMigration(s)
		if err != nil {
			r.Entries = append(r.Entries, Entry{Line: line, Err: err})
			return
		}
		for i := range entries {
			entries[i].Line = line
		}
		r.Entries = append(r.Entries, entries...)
		r.Parts = append(r.Parts, part)
	case strings.HasPrefix(lower, "otpauth:"):
		a, err := otp.ParseURI(s)
		r.Entries = append(r.Entries, Entry{Line: line, Account: a, Err: err})
	default:
		r.Entries = append(r.Entries, Entry{Line: line, Err: errorf("isn't an otpauth:// or otpauth-migration:// URI")})
	}
}

// Missing returns, for every multi-part export seen in parts, how many of its QR codes are
// missing: the caller tells the owner to import the rest. Keys are batch IDs.
func Missing(parts []Part) map[int32]Gap {
	type batch struct {
		size int
		seen map[int]bool
	}
	batches := map[int32]*batch{}
	for _, p := range parts {
		if p.Size <= 1 {
			continue
		}
		b := batches[p.BatchID]
		if b == nil {
			b = &batch{seen: map[int]bool{}}
			batches[p.BatchID] = b
		}
		b.size = max(b.size, p.Size)
		b.seen[p.Index] = true
	}
	gaps := map[int32]Gap{}
	for id, b := range batches {
		if len(b.seen) < b.size {
			gaps[id] = Gap{Seen: len(b.seen), Size: b.size}
		}
	}
	return gaps
}

// Gap is a multi-part export with QR codes missing.
type Gap struct{ Seen, Size int }
