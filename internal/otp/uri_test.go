package otp

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestParseURI(t *testing.T) {
	raw, enc := randomSeed(t, 20)
	tests := []struct {
		name   string
		uri    string
		issuer string
		acct   string
		params Params
	}{
		{"minimal, defaults", "otpauth://totp/someone@example.com?secret=" + enc,
			"", "someone@example.com", DefaultParams()},
		{"label prefix only", "otpauth://totp/Example:someone@example.com?secret=" + enc,
			"Example", "someone@example.com", DefaultParams()},
		{"issuer param wins over prefix", "otpauth://totp/Old%20Name:someone?secret=" + enc + "&issuer=New%20Name",
			"New Name", "someone", DefaultParams()},
		{"issuer param, no prefix", "otpauth://totp/someone?issuer=Example&secret=" + enc,
			"Example", "someone", DefaultParams()},
		{"encoded colon separator and spaces after it", "otpauth://totp/Example%3A%20%20someone?secret=" + enc,
			"Example", "someone", DefaultParams()},
		{"plus in query is a space", "otpauth://totp/x?secret=" + enc + "&issuer=Big+Co",
			"Big Co", "x", DefaultParams()},
		{"unicode label", "otpauth://totp/B%C3%BCcher%20GmbH:j%C3%BCrgen%40example.de?secret=" + enc,
			"Bücher GmbH", "jürgen@example.de", DefaultParams()},
		{"raw unicode label", "otpauth://totp/日本:太郎?secret=" + enc,
			"日本", "太郎", DefaultParams()},
		{"colon inside account", "otpauth://totp/Example:user:alt?secret=" + enc,
			"Example", "user:alt", DefaultParams()},
		{"all params, upper-case scheme and type", "OTPAUTH://TOTP/Example:me?secret=" + strings.ToLower(enc) + "&algorithm=sha512&digits=8&period=60&image=https%3A%2F%2Fexample.com%2Fx.png",
			"Example", "me", Params{Type: TypeTOTP, Algorithm: SHA512, Digits: 8, Period: 60}},
		{"hotp with counter", "otpauth://hotp/Example:me?secret=" + enc + "&counter=42&algorithm=SHA256&digits=7",
			"Example", "me", Params{Type: TypeHOTP, Algorithm: SHA256, Digits: 7, Counter: 42}},
		{"hotp ignores period", "otpauth://hotp/me?secret=" + enc + "&period=999",
			"", "me", Params{Type: TypeHOTP, Algorithm: SHA1, Digits: 6}},
		{"totp ignores counter", "otpauth://totp/me?secret=" + enc + "&counter=5",
			"", "me", DefaultParams()},
		{"surrounding whitespace", "  otpauth://totp/me?secret=" + enc + "\n",
			"", "me", DefaultParams()},
	}
	for _, tt := range tests {
		a, err := ParseURI(tt.uri)
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		if a.Issuer != tt.issuer || a.Name != tt.acct || a.Params != tt.params {
			t.Errorf("%s: got %q %q %+v, want %q %q %+v", tt.name, a.Issuer, a.Name, a.Params, tt.issuer, tt.acct, tt.params)
		}
		if !a.Secret.Equal(mustSecret(t, raw)) {
			t.Errorf("%s: wrong secret", tt.name)
		}
	}
}

// Round trip: FormatURI then ParseURI gives back the same account, for awkward labels.
func TestURIRoundTrip(t *testing.T) {
	labels := []struct{ issuer, acct string }{
		{"Example", "someone@example.com"},
		{"Big Corp Inc", "first last"},
		{"With:Colon", "user:with:colons"},
		{"", "issuer-less:with colon"},
		{"", "plain"},
		{"Example", ""},
		{"Bücher & Söhne", "jürgen+tag@example.de"},
		{"日本銀行", "太郎 山田"},
		{"emoji 🔐", "100% sure?#&=/"},
		{"  padded  ", "  spaces  "},
	}
	params := []Params{
		DefaultParams(),
		{Type: TypeTOTP, Algorithm: SHA256, Digits: 8, Period: 15},
		{Type: TypeTOTP, Algorithm: SHA512, Digits: 7, Period: 120},
		{Type: TypeHOTP, Algorithm: SHA1, Digits: 6, Counter: 0},
		{Type: TypeHOTP, Algorithm: SHA512, Digits: 8, Counter: 1<<63 + 5},
	}
	for _, l := range labels {
		for _, p := range params {
			raw, _ := randomSeed(t, 10+len(l.acct)%55)
			in := Account{Issuer: l.issuer, Name: l.acct, Secret: mustSecret(t, raw), Params: p}
			uri, err := FormatURI(in)
			if err != nil {
				t.Fatalf("%q %q %+v: FormatURI: %v", l.issuer, l.acct, p, err)
			}
			out, err := ParseURI(uri)
			if err != nil {
				t.Fatalf("%q %q %+v: ParseURI: %v", l.issuer, l.acct, p, err)
			}
			if out.Issuer != strings.TrimSpace(l.issuer) || out.Name != strings.TrimSpace(l.acct) || out.Params != p || !out.Secret.Equal(in.Secret) {
				t.Errorf("%q %q %+v: round trip gave %q %q %+v", l.issuer, l.acct, p, out.Issuer, out.Name, out.Params)
			}
		}
	}
}

func TestFormatURI_Shape(t *testing.T) {
	a := Account{Issuer: "Big Co", Name: "me:you", Secret: mustSecret(t, rfcSeed20), Params: DefaultParams()}
	got, err := FormatURI(a)
	if err != nil {
		t.Fatal(err)
	}
	want := "otpauth://totp/Big%20Co:me%3Ayou?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Big%20Co&algorithm=SHA1&digits=6&period=30"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if _, err := FormatURI(Account{Name: "x", Params: DefaultParams()}); !errors.Is(err, ErrInvalidSecret) {
		t.Errorf("FormatURI without a secret: %v", err)
	}
}

// Invalid URIs return a typed error that names the problem and never contains the secret.
func TestParseURI_InvalidNeverLeaksSecret(t *testing.T) {
	raw, enc := randomSeed(t, 20)
	short, shortEnc := randomSeed(t, 5)
	tests := []struct {
		name string
		uri  string
		want error
	}{
		{"not a URL", "otpauth://totp/%zz" + enc + "?secret=" + enc, ErrInvalidURI},
		{"control char in URL", "otpauth://totp/me\x7f?secret=" + enc, ErrInvalidURI},
		{"wrong scheme", "https://totp/me?secret=" + enc, ErrInvalidURI},
		{"no scheme", "totp/me?secret=" + enc, ErrInvalidURI},
		{"migration scheme", "otpauth-migration://offline?data=" + enc, ErrInvalidURI},
		{"user info", "otpauth://" + enc + "@totp/me?secret=" + enc, ErrInvalidURI},
		{"port", "otpauth://totp:99/me?secret=" + enc, ErrInvalidURI},
		{"fragment", "otpauth://totp/me?secret=" + enc + "#" + enc, ErrInvalidURI},
		{"opaque", "otpauth:" + enc + "?secret=" + enc, ErrInvalidURI},
		{"slash in label", "otpauth://totp/a/b?secret=" + enc, ErrInvalidURI},
		{"bad query escape", "otpauth://totp/me?secret=" + enc + "&issuer=%zz" + enc, ErrInvalidURI},
		{"semicolon query", "otpauth://totp/me?secret=" + enc + ";issuer=x", ErrInvalidURI},
		{"repeated secret", "otpauth://totp/me?secret=" + enc + "&secret=" + enc, ErrInvalidURI},
		{"unknown type", "otpauth://motp/me?secret=" + enc, ErrInvalidType},
		{"no secret", "otpauth://totp/me?issuer=x", ErrInvalidSecret},
		{"empty secret", "otpauth://totp/me?secret=", ErrInvalidSecret},
		{"bad base32", "otpauth://totp/me?secret=" + enc[:12] + "189" + enc[15:], ErrInvalidSecret},
		{"short secret", "otpauth://totp/me?secret=" + shortEnc, ErrInvalidSecret},
		{"algorithm", "otpauth://totp/me?secret=" + enc + "&algorithm=MD5", ErrInvalidAlgorithm},
		{"digits word", "otpauth://totp/me?secret=" + enc + "&digits=six", ErrInvalidDigits},
		{"digits 10", "otpauth://totp/me?secret=" + enc + "&digits=10", ErrInvalidDigits},
		{"period 0", "otpauth://totp/me?secret=" + enc + "&period=0", ErrInvalidPeriod},
		{"period huge", "otpauth://totp/me?secret=" + enc + "&period=99999999999999999999", ErrInvalidPeriod},
		{"counter negative", "otpauth://hotp/me?secret=" + enc + "&counter=-1", ErrInvalidCounter},
		{"empty label", "otpauth://totp/?secret=" + enc, ErrInvalidAccount},
		{"control char in label", "otpauth://totp/Ex%07:me?secret=" + enc, ErrInvalidIssuer},
		{"control char in issuer param", "otpauth://totp/me?secret=" + enc + "&issuer=a%0Ab", ErrInvalidIssuer},
	}
	leaks := []string{enc, strings.ToLower(enc), enc[:8], shortEnc, fmt.Sprintf("%x", raw), fmt.Sprintf("%x", short)}
	for _, tt := range tests {
		a, err := ParseURI(tt.uri)
		if err == nil {
			t.Errorf("%s: parsed, want an error", tt.name)
			continue
		}
		if !errors.Is(err, tt.want) || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want %v", tt.name, err, tt.want)
		}
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Field == "" || fe.Reason == "" {
			t.Errorf("%s: not a *FieldError naming the field: %#v", tt.name, err)
		}
		if !a.Secret.IsZero() {
			t.Errorf("%s: failed parse returned a secret", tt.name)
		}
		for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
			for _, leak := range leaks {
				if strings.Contains(text, leak) {
					t.Errorf("%s: error text leaks the secret: %q", tt.name, text)
				}
			}
			if strings.Contains(text, "otpauth://") {
				t.Errorf("%s: error text quotes the URI: %q", tt.name, text)
			}
		}
	}
}

// FuzzParseURI: ParseURI never panics, every accepted URI is valid and round-trips, and an
// error never echoes the secret parameter. Seeds are RFC test keys or random, never real.
func FuzzParseURI(f *testing.F) {
	for _, s := range []string{
		"otpauth://totp/Example:someone@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example",
		"otpauth://hotp/me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=7&digits=8&algorithm=SHA256",
		"otpauth://totp/B%C3%BCcher%3A%20j%C3%BCrgen?secret=gezd gnbv gy3t qojq&period=60",
		"otpauth://totp/%zz?secret=GEZDGNBVGY3TQOJQ",
		"otpauth-migration://offline?data=AAAA",
		"",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, uri string) {
		a, err := ParseURI(uri)
		if err != nil {
			var fe *FieldError
			if !errors.As(err, &fe) {
				t.Fatalf("untyped error %T", err)
			}
			if strings.Contains(err.Error(), "otpauth://") {
				t.Fatalf("error quotes the URI: %q", err)
			}
			return
		}
		if err := a.Validate(); err != nil {
			t.Fatalf("accepted an invalid account: %v", err)
		}
		again, err := FormatURI(a)
		if err != nil {
			t.Fatalf("FormatURI of a parsed account: %v", err)
		}
		b, err := ParseURI(again)
		if err != nil {
			t.Fatalf("re-parse: %v", err)
		}
		if a.Issuer != b.Issuer || a.Name != b.Name || a.Params != b.Params || !a.Secret.Equal(b.Secret) {
			t.Fatalf("round trip changed the account: %q %q %+v -> %q %q %+v", a.Issuer, a.Name, a.Params, b.Issuer, b.Name, b.Params)
		}
	})
}
