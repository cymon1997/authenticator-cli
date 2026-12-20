package importer

import (
	"encoding/base64"
	"net/url"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/cymon1997/authenticator-cli/internal/otp"
)

const migrationScheme = "otpauth-migration"

// Field numbers of Google Authenticator's MigrationPayload message, decoded by hand with
// protowire (ADR 0001 D10: no generated code).
//
//	message MigrationPayload {
//	  repeated OtpParameters otp_parameters = 1;
//	  int32 version = 2; int32 batch_size = 3; int32 batch_index = 4; int32 batch_id = 5;
//	}
//	message OtpParameters {
//	  bytes secret = 1; string name = 2; string issuer = 3;
//	  Algorithm algorithm = 4;   // 0 unspecified, 1 SHA1, 2 SHA256, 3 SHA512, 4 MD5
//	  DigitCount digits = 5;     // 0 unspecified, 1 six, 2 eight
//	  OtpType type = 6;          // 0 unspecified, 1 HOTP, 2 TOTP
//	  int64 counter = 7;
//	}
const (
	fieldParams     = 1
	fieldVersion    = 2
	fieldBatchSize  = 3
	fieldBatchIndex = 4
	fieldBatchID    = 5

	fieldSecret    = 1
	fieldName      = 2
	fieldIssuer    = 3
	fieldAlgorithm = 4
	fieldDigits    = 5
	fieldType      = 6
	fieldCounter   = 7
)

// maxBatchSize bounds batch_size so a crafted payload can't claim millions of parts.
const maxBatchSize = 1000

var errMalformed = errorf("the Google Authenticator export is damaged")

// ParseMigration reads one otpauth-migration://offline?data=… URI, as Google Authenticator's
// "Transfer accounts" QR codes hold. A payload that doesn't decode, or any malformed field in
// it, rejects the whole payload (C12): the error says so and quotes nothing. An account that
// decodes but fails validation (an MD5 account, a short secret) is an Entry with Err set, and the
// other accounts still import. Entries are numbered from 1 in payload order.
func ParseMigration(raw string) ([]Entry, Part, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, migrationScheme) || !strings.EqualFold(u.Host, "offline") {
		return nil, Part{}, errorf("isn't a valid otpauth-migration:// URI")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q["data"]) != 1 {
		return nil, Part{}, errorf("isn't a valid otpauth-migration:// URI")
	}
	payload, ok := decodeBase64(q["data"][0])
	if !ok {
		return nil, Part{}, errMalformed
	}
	defer clear(payload)
	return parsePayload(payload)
}

// decodeBase64 reads the data parameter. Google writes standard base64, percent-encoded; a copy
// pasted after URL-decoding has its "+" turned into spaces, which are put back. URL-safe and
// unpadded forms are accepted too.
func decodeBase64(s string) ([]byte, bool) {
	s = strings.ReplaceAll(strings.TrimSpace(s), " ", "+")
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, true
		}
	}
	return nil, false
}

func parsePayload(b []byte) ([]Entry, Part, error) {
	var (
		entries []Entry
		part    = Part{Size: 1}
	)
	fail := func() ([]Entry, Part, error) {
		for i := range entries {
			entries[i].Account.Secret.Wipe()
		}
		return nil, Part{}, errMalformed
	}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return fail()
		}
		b = b[n:]
		switch {
		case num == fieldParams && typ == protowire.BytesType:
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return fail()
			}
			b = b[n:]
			e, ok := parseParams(v)
			if !ok {
				return fail()
			}
			e.Index = len(entries) + 1
			entries = append(entries, e)
		case num >= fieldVersion && num <= fieldBatchID && typ == protowire.VarintType:
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return fail()
			}
			b = b[n:]
			switch num {
			case fieldBatchSize:
				if v < 1 || v > maxBatchSize {
					return fail()
				}
				part.Size = int(v)
			case fieldBatchIndex:
				if v >= maxBatchSize {
					return fail()
				}
				part.Index = int(v)
			case fieldBatchID:
				part.BatchID = int32(v)
			}
		case num >= fieldParams && num <= fieldBatchID:
			return fail() // a known field with the wrong wire type
		default:
			n := protowire.ConsumeFieldValue(num, typ, b)
			if n < 0 {
				return fail()
			}
			b = b[n:]
		}
	}
	if len(entries) == 0 {
		return nil, Part{}, errorf("the Google Authenticator export holds no accounts")
	}
	if part.Index >= part.Size {
		return fail()
	}
	return entries, part, nil
}

// parseParams decodes one OtpParameters message. ok is false only for a malformed message; an
// account with a value authcli doesn't support comes back as an Entry with Err set.
func parseParams(b []byte) (Entry, bool) {
	var (
		secret               []byte
		name, issuer         string
		alg, digits, otpType uint64
		counter              uint64
	)
	defer clear(secret)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return Entry{}, false
		}
		b = b[n:]
		switch {
		case num >= fieldSecret && num <= fieldIssuer && typ == protowire.BytesType:
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return Entry{}, false
			}
			b = b[n:]
			switch num {
			case fieldSecret:
				clear(secret)
				secret = append([]byte(nil), v...)
			case fieldName:
				name = string(v)
			case fieldIssuer:
				issuer = string(v)
			}
		case num >= fieldAlgorithm && num <= fieldCounter && typ == protowire.VarintType:
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return Entry{}, false
			}
			b = b[n:]
			switch num {
			case fieldAlgorithm:
				alg = v
			case fieldDigits:
				digits = v
			case fieldType:
				otpType = v
			case fieldCounter:
				counter = v
			}
		case num >= fieldSecret && num <= fieldCounter:
			return Entry{}, false
		default:
			n := protowire.ConsumeFieldValue(num, typ, b)
			if n < 0 {
				return Entry{}, false
			}
			b = b[n:]
		}
	}

	var e Entry
	a := otp.Account{Params: otp.Params{Algorithm: otp.SHA1, Digits: otp.DefaultDigits}}
	a.Issuer, a.Name = splitName(issuer, name)

	switch otpType {
	case 0, 2:
		a.Type, a.Period = otp.TypeTOTP, otp.DefaultPeriod // Google's export has no period: always 30 s
	case 1:
		a.Type, a.Counter = otp.TypeHOTP, counter
	default:
		_, e.Err = otp.ParseType("")
		return e, true
	}
	switch alg {
	case 0, 1:
	case 2:
		a.Algorithm = otp.SHA256
	case 3:
		a.Algorithm = otp.SHA512
	default: // MD5 (4) or unknown: authcli doesn't generate those codes
		_, e.Err = otp.ParseAlgorithm("")
		return e, true
	}
	switch digits {
	case 0, 1:
	case 2:
		a.Digits = 8
	default:
		a.Digits = 0 // fails validation with the digits field named
	}
	if e.Err = a.Params.Validate(); e.Err != nil {
		return e, true
	}
	if a.Secret, e.Err = otp.NewSecret(secret); e.Err != nil {
		return e, true
	}
	if e.Err = a.Validate(); e.Err != nil {
		a.Secret.Wipe()
		return e, true
	}
	e.Account = a
	return e, true
}

// splitName turns Google's name field into issuer and account. The name is often
// "Issuer:account": the prefix becomes the issuer when the issuer field is empty, and is dropped
// when it repeats the issuer.
func splitName(issuer, name string) (string, string) {
	issuer, name = strings.TrimSpace(issuer), strings.TrimSpace(name)
	if pre, post, ok := strings.Cut(name, ":"); ok {
		switch {
		case issuer == "":
			issuer, name = strings.TrimSpace(pre), strings.TrimSpace(post)
		case strings.EqualFold(strings.TrimSpace(pre), issuer):
			name = strings.TrimSpace(post)
		}
	}
	return issuer, name
}
