package otp

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// randomSeed returns a fresh random key and its base32 form. Tests never use a real account.
func randomSeed(t testing.TB, n int) ([]byte, string) {
	t.Helper()
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return raw, base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
}

func TestParseSecret_Tolerant(t *testing.T) {
	raw, enc := randomSeed(t, 20) // 20 bytes = 32 chars, no padding needed
	_, enc13 := randomSeed(t, 13) // 13 bytes = 21 chars, padded to 24 with "="
	raw13, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enc13)

	spaced := func(s string) string {
		var b strings.Builder
		for i, r := range s {
			if i > 0 && i%4 == 0 {
				b.WriteByte(' ')
			}
			b.WriteRune(r)
		}
		return b.String()
	}
	tests := []struct {
		name string
		in   string
		want []byte
	}{
		{"canonical", enc, raw},
		{"lower case", strings.ToLower(enc), raw},
		{"groups of four", spaced(enc), raw},
		{"lower, spaced, tabs and edges", "  " + strings.ToLower(spaced(enc)) + "\t\n", raw},
		{"missing padding", enc13, raw13},
		{"with padding", base32.StdEncoding.EncodeToString(raw13), raw13},
		{"padding and spaces", spaced(base32.StdEncoding.EncodeToString(raw13)), raw13},
		{"RFC seed", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", rfcSeed20},
	}
	for _, tt := range tests {
		s, err := ParseSecret(tt.in)
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		if !bytes.Equal(s.Bytes(), tt.want) {
			t.Errorf("%s: wrong bytes", tt.name)
		}
		if s.Base32() != b32.EncodeToString(tt.want) {
			t.Errorf("%s: Base32 is not upper case without padding", tt.name)
		}
	}
}

func TestParseSecret_Invalid(t *testing.T) {
	_, long := randomSeed(t, MaxSecretBytes+1)
	_, short := randomSeed(t, MinSecretBytes-1)
	_, ok := randomSeed(t, 20)
	for name, in := range map[string]string{
		"empty":           "",
		"only spaces":     "   ",
		"only padding":    "====",
		"bad character 1": ok[:10] + "1" + ok[11:],
		"bad character @": ok[:10] + "@" + ok[11:],
		"impossible len":  ok[:9],
		"too short":       short,
		"too long":        long,
	} {
		_, err := ParseSecret(in)
		if !errors.Is(err, ErrInvalidSecret) || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalidSecret", name, err)
			continue
		}
		if len(in) >= 4 && strings.Contains(err.Error(), strings.TrimSpace(in)) {
			t.Errorf("%s: error contains the input", name)
		}
	}
}

func TestNewSecret_CopiesAndBounds(t *testing.T) {
	raw, _ := randomSeed(t, 16)
	s := mustSecret(t, raw)
	raw[0] ^= 0xff
	if bytes.Equal(s.Bytes(), raw) {
		t.Error("NewSecret kept a reference to the caller's slice")
	}
	out := s.Bytes()
	out[1] ^= 0xff
	if bytes.Equal(s.Bytes(), out) {
		t.Error("Bytes returned the internal slice")
	}
	for _, n := range []int{0, MinSecretBytes - 1, MaxSecretBytes + 1} {
		if _, err := NewSecret(make([]byte, n)); !errors.Is(err, ErrInvalidSecret) {
			t.Errorf("%d bytes: got %v", n, err)
		}
	}
}

func TestSecret_EqualAndWipe(t *testing.T) {
	raw, _ := randomSeed(t, 20)
	a, b := mustSecret(t, raw), mustSecret(t, raw)
	if !a.Equal(b) {
		t.Error("equal secrets compare unequal")
	}
	other, _ := randomSeed(t, 20)
	if a.Equal(mustSecret(t, other)) || a.Equal(Secret{}) {
		t.Error("different secrets compare equal")
	}
	inner := a.b
	a.Wipe()
	if !a.IsZero() || !bytes.Equal(inner, make([]byte, 20)) {
		t.Error("Wipe left key bytes behind")
	}
}

// N1.5: a Secret never formats as its bytes or its base32, alone or inside an Account.
func TestSecret_NeverFormats(t *testing.T) {
	raw, enc := randomSeed(t, 20)
	s := mustSecret(t, raw)
	acct := Account{Issuer: "Example", Name: "someone@example.com", Secret: s, Params: DefaultParams()}
	ptr := &acct

	var outs []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T"} {
		outs = append(outs, fmt.Sprintf(verb, s), fmt.Sprintf(verb, acct), fmt.Sprintf(verb, ptr))
	}
	outs = append(outs, s.String(), s.GoString(), fmt.Sprint(s), fmt.Sprintln(acct))

	hexLower := fmt.Sprintf("%x", raw)
	for _, o := range outs {
		for _, leak := range []string{enc, strings.ToLower(enc), hexLower, strings.ToUpper(hexLower), string(raw), fmt.Sprint(raw)} {
			if strings.Contains(o, leak) {
				t.Fatalf("formatted output leaks the secret: %q", o)
			}
		}
	}
	if fmt.Sprintf("%v", s) != "[redacted]" {
		t.Errorf("got %q, want [redacted]", fmt.Sprintf("%v", s))
	}

	if _, err := json.Marshal(s); err == nil {
		t.Error("json.Marshal(Secret) succeeded")
	}
	if _, err := json.Marshal(acct); err == nil {
		t.Error("json.Marshal(Account) succeeded")
	}
	if _, err := s.MarshalText(); err == nil {
		t.Error("MarshalText succeeded")
	}
}
