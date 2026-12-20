package importer

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/png"
	"strings"
	"testing"

	"github.com/cymon1997/authenticator-cli/internal/importer/importertest"
	"github.com/cymon1997/authenticator-cli/internal/otp"
)

// seed is a freshly generated random secret: never a real account's.
type seed struct {
	raw []byte
	b32 string
}

func newSeed(t testing.TB, n int) seed {
	t.Helper()
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return seed{raw: raw, b32: base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)}
}

// noLeak fails if any error in r or err holds a form of a secret.
func noLeak(t *testing.T, r Result, err error, seeds ...seed) {
	t.Helper()
	texts := []string{}
	if err != nil {
		texts = append(texts, err.Error())
	}
	for _, e := range r.Entries {
		if e.Err != nil {
			texts = append(texts, e.Err.Error())
		}
	}
	for _, s := range seeds {
		for _, txt := range texts {
			if strings.Contains(txt, s.b32) || strings.Contains(txt, string(s.raw)) || strings.Contains(strings.ToUpper(txt), s.b32[:16]) {
				t.Fatalf("error text holds a secret: %q", txt)
			}
		}
	}
}

func mustSecret(t *testing.T, a otp.Account, s seed) {
	t.Helper()
	if !bytes.Equal(a.Secret.Bytes(), s.raw) {
		t.Fatalf("secret of %s doesn't match", a.ID())
	}
}

func TestParseURIFile(t *testing.T) {
	s1, s2, s3 := newSeed(t, 20), newSeed(t, 32), newSeed(t, 20)
	file := "\ufeff# exported by hand\n" +
		"otpauth://totp/Example:one@example.com?secret=" + s1.b32 + "&issuer=Example\n" +
		"\n" +
		"  otpauth://hotp/Other:two?secret=" + strings.ToLower(s2.b32) + "&counter=9&algorithm=SHA256&digits=8  \r\n" +
		"otpauth://totp/Bad:three?secret=" + s3.b32 + "&digits=12\n" +
		"https://example.com/not-a-uri\n" +
		"otpauth://totp/Bad:four?secret=" + s3.b32[:10] + "\n"
	r, err := Parse([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Wipe()
	noLeak(t, r, err, s1, s2, s3)
	if r.Image || len(r.Entries) != 5 {
		t.Fatalf("got %d entries, image=%v", len(r.Entries), r.Image)
	}
	want := []struct {
		line int
		id   string
		err  error
	}{
		{2, "Example:one@example.com", nil},
		{4, "Other:two", nil},
		{5, "", otp.ErrInvalidDigits},
		{6, "", ErrInvalidSource},
		{7, "", otp.ErrInvalidSecret},
	}
	for i, w := range want {
		e := r.Entries[i]
		if e.Line != w.line {
			t.Errorf("entry %d: line %d, want %d", i, e.Line, w.line)
		}
		if w.err != nil {
			if !errors.Is(e.Err, w.err) {
				t.Errorf("line %d: err %v, want %v", e.Line, e.Err, w.err)
			}
			continue
		}
		if e.Err != nil || e.Account.ID() != w.id {
			t.Errorf("line %d: got %q, %v", e.Line, e.Account.ID(), e.Err)
		}
	}
	mustSecret(t, r.Entries[0].Account, s1)
	mustSecret(t, r.Entries[1].Account, s2)
	if a := r.Entries[1].Account; a.Type != otp.TypeHOTP || a.Counter != 9 || a.Digits != 8 || a.Algorithm != otp.SHA256 {
		t.Errorf("hotp params: %+v", a.Params)
	}
}

func TestParseSourceErrors(t *testing.T) {
	s := newSeed(t, 20)
	line := "otpauth://totp/x?secret=" + s.b32 + "\n"
	tests := []struct {
		name string
		data []byte
		want string
	}{
		{"empty", nil, "holds no otpauth"},
		{"only comments", []byte("# nothing\n\n"), "holds no otpauth"},
		{"binary", []byte{0x00, 0x01, 0x02, 'G', 'I', 'F'}, "isn't a PNG or JPEG"},
		{"gif", []byte("GIF89a\x00\x00"), "isn't a PNG or JPEG"},
		{"too many lines", []byte(strings.Repeat(line, MaxLines+1)), "more than 1000 lines"},
		{"too large text", []byte(strings.Repeat("#", MaxTextBytes) + "\n" + line), "larger than 1 MB"},
		{"truncated png", []byte("\x89PNG\r\n\x1a\nxx"), "can't be read"},
		{"truncated jpeg", []byte{0xff, 0xd8, 0xff, 0xe0}, "can't be read"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := Parse(tt.data)
			if err == nil || !strings.Contains(err.Error(), tt.want) || !errors.Is(err, ErrInvalidSource) {
				t.Fatalf("err %v, want %q", err, tt.want)
			}
			noLeak(t, r, err, s)
		})
	}
	// Exactly MaxLines lines is fine.
	r, err := Parse([]byte(strings.Repeat(line, MaxLines)))
	if err != nil || len(r.Entries) != MaxLines {
		t.Fatalf("1000 lines: %d entries, %v", len(r.Entries), err)
	}
}

func TestParseQRImage(t *testing.T) {
	s := newSeed(t, 20)
	uri := "otpauth://totp/Example:qr@example.com?secret=" + s.b32 + "&issuer=Example&period=60"
	for name, enc := range map[string]func(string, int) ([]byte, error){"png": importertest.QRPNG, "jpeg": importertest.QRJPEG} {
		t.Run(name, func(t *testing.T) {
			img, err := enc(uri, 400)
			if err != nil {
				t.Fatal(err)
			}
			r, err := Parse(img)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Wipe()
			if !r.Image || len(r.Entries) != 1 || r.Entries[0].Err != nil {
				t.Fatalf("got %+v", r.Entries)
			}
			a := r.Entries[0].Account
			mustSecret(t, a, s)
			if a.ID() != "Example:qr@example.com" || a.Period != 60 || r.Entries[0].Line != 0 {
				t.Fatalf("got %s period %d", a.ID(), a.Period)
			}
		})
	}
}

func TestParseImageWithoutQR(t *testing.T) {
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewGray(image.Rect(0, 0, 64, 64))); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(buf.Bytes()); err == nil || !strings.Contains(err.Error(), "no QR code") {
		t.Fatalf("err %v", err)
	}
}

// TestParseImageTooLarge: a small file that declares more than 40 megapixels is refused from
// its header, before any pixel is decoded (C12).
func TestParseImageTooLarge(t *testing.T) {
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewGray(image.Rect(0, 0, 1, 1))); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	// IHDR's width and height sit at bytes 16..23, its CRC (over type and data) at 29..32.
	copy(b[16:24], []byte{0, 0, 0x27, 0x10, 0, 0, 0x27, 0x10}) // 10000 × 10000
	binary.BigEndian.PutUint32(b[29:33], crc32.ChecksumIEEE(b[12:29]))
	if _, err := Parse(b); err == nil || !strings.Contains(err.Error(), "40 megapixels") {
		t.Fatalf("err %v", err)
	}
	big := append(bytes.Clone(pngMagic), make([]byte, MaxImageBytes)...)
	if _, err := Parse(big); err == nil || !strings.Contains(err.Error(), "10 MB") {
		t.Fatalf("err %v", err)
	}
}

func TestParseMigrationBatch(t *testing.T) {
	s1, s2, s3, s4 := newSeed(t, 20), newSeed(t, 32), newSeed(t, 10), newSeed(t, 20)
	part1 := importertest.Payload([]importertest.Param{
		{Secret: s1.raw, Name: "Example:one@example.com", Issuer: "Example", Algorithm: 1, Digits: 1, Type: 2},
		{Secret: s2.raw, Name: "Plain:two", Algorithm: 3, Digits: 2, Type: 2},
	}, importertest.Batch{Size: 2, Index: 0, ID: -1234567})
	part2 := importertest.Payload([]importertest.Param{
		{Secret: s3.raw, Name: "counter", Issuer: "Other", Type: 1, Counter: 5},
		{Secret: s4.raw, Name: "md5", Issuer: "Old", Algorithm: 4, Type: 2},
		{Secret: s4.raw[:5], Name: "short", Issuer: "Old", Type: 2},
	}, importertest.Batch{Size: 2, Index: 1, ID: -1234567})

	file := importertest.MigrationURI(part1) + "\n" + importertest.MigrationURI(part2) + "\n"
	r, err := Parse([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Wipe()
	noLeak(t, r, err, s1, s2, s3, s4)
	if len(r.Entries) != 5 {
		t.Fatalf("got %d entries", len(r.Entries))
	}
	e := r.Entries
	if e[0].Err != nil || e[0].Account.ID() != "Example:one@example.com" || e[0].Line != 1 || e[0].Index != 1 {
		t.Errorf("entry 0: %+v", e[0])
	}
	mustSecret(t, e[0].Account, s1)
	if e[1].Err != nil || e[1].Account.ID() != "Plain:two" || e[1].Account.Algorithm != otp.SHA512 || e[1].Account.Digits != 8 || e[1].Index != 2 {
		t.Errorf("entry 1: %+v %v", e[1].Account.Params, e[1].Err)
	}
	mustSecret(t, e[1].Account, s2)
	if a := e[2].Account; e[2].Err != nil || a.Type != otp.TypeHOTP || a.Counter != 5 || a.Period != 0 || e[2].Line != 2 || e[2].Index != 1 {
		t.Errorf("entry 2: %+v %v", a.Params, e[2].Err)
	}
	if !errors.Is(e[3].Err, otp.ErrInvalidAlgorithm) || e[3].Index != 2 {
		t.Errorf("md5: %v", e[3].Err)
	}
	if !errors.Is(e[4].Err, otp.ErrInvalidSecret) || e[4].Index != 3 {
		t.Errorf("short secret: %v", e[4].Err)
	}
	if len(r.Parts) != 2 || r.Parts[0] != (Part{BatchID: -1234567, Index: 0, Size: 2}) || r.Parts[1].Index != 1 {
		t.Fatalf("parts %+v", r.Parts)
	}
	if gaps := Missing(r.Parts); len(gaps) != 0 {
		t.Fatalf("complete batch reported missing: %v", gaps)
	}
	if gaps := Missing(r.Parts[:1]); gaps[-1234567] != (Gap{Seen: 1, Size: 2}) {
		t.Fatalf("gaps %v", gaps)
	}
}

func TestParseMigrationQR(t *testing.T) {
	s := newSeed(t, 20)
	payload := importertest.Payload([]importertest.Param{{Secret: s.raw, Name: "qr", Issuer: "Example"}}, importertest.Batch{})
	img, err := importertest.QRPNG(importertest.MigrationURI(payload), 500)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Parse(img)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Wipe()
	if !r.Image || len(r.Entries) != 1 || r.Entries[0].Err != nil || r.Entries[0].Index != 1 {
		t.Fatalf("got %+v", r.Entries)
	}
	a := r.Entries[0].Account
	mustSecret(t, a, s)
	if a.ID() != "Example:qr" || a.Type != otp.TypeTOTP || a.Period != 30 || a.Digits != 6 || a.Algorithm != otp.SHA1 {
		t.Fatalf("got %s %+v", a.ID(), a.Params)
	}
}

func TestParseMigrationMalformed(t *testing.T) {
	s := newSeed(t, 20)
	good := importertest.Payload([]importertest.Param{{Secret: s.raw, Name: "x", Issuer: "Example"}}, importertest.Batch{})
	tests := []struct {
		name string
		uri  string
		want string
	}{
		{"wrong host", "otpauth-migration://online?data=" + importertest.MigrationURI(good)[len("otpauth-migration://offline?data="):], "isn't a valid"},
		{"no data", "otpauth-migration://offline", "isn't a valid"},
		{"two data", importertest.MigrationURI(good) + "&data=AAAA", "isn't a valid"},
		{"not base64", "otpauth-migration://offline?data=%21%21%21", "damaged"},
		{"truncated", importertest.MigrationURI(good[:len(good)-12]), "damaged"},
		{"length past the end", importertest.MigrationURI([]byte{0x0a, 0x7f, 0x0a, 0x01}), "damaged"},
		{"wrong wire type", importertest.MigrationURI([]byte{0x08, 0x01}), "damaged"},
		{"bad tag", importertest.MigrationURI([]byte{0x00}), "damaged"},
		{"index past size", importertest.MigrationURI(importertest.Payload([]importertest.Param{{Secret: s.raw, Name: "x"}}, importertest.Batch{Size: 2, Index: 2})), "damaged"},
		{"no accounts", importertest.MigrationURI(importertest.Payload(nil, importertest.Batch{})), "holds no accounts"},
		{"nested malformed", importertest.MigrationURI(append([]byte{0x0a, 0x02}, 0x0a, 0x7f)), "damaged"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entries, _, err := ParseMigration(tt.uri)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err %v, want %q", err, tt.want)
			}
			if entries != nil {
				t.Fatalf("entries returned with an error")
			}
			noLeak(t, Result{}, err, s)
		})
	}
	// A "+" turned into a space by a URL-decoding copy still reads.
	plain := "otpauth-migration://offline?data=" + strings.ReplaceAll(importertest.MigrationURI(good)[len("otpauth-migration://offline?data="):], "%2B", "+")
	if _, _, err := ParseMigration(plain); err != nil {
		t.Fatalf("unescaped plus: %v", err)
	}
}

func TestSplitName(t *testing.T) {
	for _, tt := range []struct{ issuer, name, wantI, wantN string }{
		{"", "Example:me", "Example", "me"},
		{"Example", "Example: me", "Example", "me"},
		{"Example", "example:me", "Example", "me"},
		{"Example", "Other:me", "Example", "Other:me"},
		{"Example", "me", "Example", "me"},
		{" ", " me ", "", "me"},
	} {
		if i, n := splitName(tt.issuer, tt.name); i != tt.wantI || n != tt.wantN {
			t.Errorf("splitName(%q, %q) = %q, %q", tt.issuer, tt.name, i, n)
		}
	}
}

// FuzzParseMigration: ParseMigration never panics, every account it returns is valid, and no
// error quotes the input. Seeds are random secrets built at run time, never real accounts.
func FuzzParseMigration(f *testing.F) {
	s := newSeed(f, 20)
	f.Add(importertest.MigrationURI(importertest.Payload([]importertest.Param{
		{Secret: s.raw, Name: "Example:me", Issuer: "Example", Algorithm: 2, Digits: 2, Type: 2},
		{Secret: s.raw, Name: "hotp", Type: 1, Counter: 3},
	}, importertest.Batch{Size: 3, Index: 1, ID: 7})))
	f.Add("otpauth-migration://offline?data=CgA%3D")
	f.Add("otpauth-migration://offline?data=")
	f.Add("")
	f.Fuzz(func(t *testing.T, uri string) {
		entries, part, err := ParseMigration(uri)
		if err != nil {
			if !errors.Is(err, ErrInvalidSource) {
				t.Fatalf("untyped error %T", err)
			}
			return
		}
		if len(entries) == 0 || part.Size < 1 || part.Index >= part.Size {
			t.Fatalf("accepted a payload with %d entries, part %+v", len(entries), part)
		}
		for _, e := range entries {
			if e.Err == nil {
				if err := e.Account.Validate(); err != nil {
					t.Fatalf("returned an invalid account: %v", err)
				}
			} else if strings.Contains(e.Err.Error(), "otpauth") {
				t.Fatalf("error quotes the input: %q", e.Err)
			}
		}
	})
}

// FuzzParse: whatever bytes a source holds (text, PNG, JPEG or noise), Parse never panics and
// every account it returns is valid.
func FuzzParse(f *testing.F) {
	s := newSeed(f, 20)
	uri := "otpauth://totp/Example:me?secret=" + s.b32
	img, err := importertest.QRPNG(uri, 120)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(img)
	f.Add([]byte(uri + "\n# c\n\notpauth-migration://offline?data=AAAA\n"))
	f.Add([]byte{0xff, 0xd8, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse(data)
		if err != nil {
			return
		}
		for _, e := range r.Entries {
			if e.Err == nil {
				if err := e.Account.Validate(); err != nil {
					t.Fatalf("returned an invalid account: %v", err)
				}
			}
		}
	})
}
