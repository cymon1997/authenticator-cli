package vault

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/cymon1997/authenticator-cli/internal/otp"
)

const payloadSchema = 1

// payload is the sealed JSON (ADR 0001 D5). It is the only place a secret has a serialised form,
// and it never leaves this package.
type payload struct {
	Schema     int          `json:"schema"`
	ExportedAt *string      `json:"exported_at,omitempty"` // backups only
	Accounts   []accountDTO `json:"accounts"`
}

type accountDTO struct {
	Issuer    string   `json:"issuer"`
	Account   string   `json:"account"`
	Secret    string   `json:"secret"`
	Type      string   `json:"type"`
	Algorithm string   `json:"algorithm"`
	Digits    int      `json:"digits"`
	Period    int      `json:"period"`
	Counter   uint64   `json:"counter"`
	Tags      []string `json:"tags"`
	CreatedAt string   `json:"created_at"`
	UpdatedAt string   `json:"updated_at"`
}

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// encodePayload serialises accounts. The caller zeroes the result after sealing it.
func encodePayload(accounts []otp.Account, exportedAt *time.Time) ([]byte, error) {
	p := payload{Schema: payloadSchema, Accounts: make([]accountDTO, 0, len(accounts))}
	if exportedAt != nil {
		s := formatTime(*exportedAt)
		p.ExportedAt = &s
	}
	for _, a := range accounts {
		tags := a.Tags
		if tags == nil {
			tags = []string{}
		}
		p.Accounts = append(p.Accounts, accountDTO{
			Issuer:    a.Issuer,
			Account:   a.Name,
			Secret:    a.Secret.Base32(),
			Type:      string(a.Type),
			Algorithm: string(a.Algorithm),
			Digits:    a.Digits,
			Period:    a.Period,
			Counter:   a.Counter,
			Tags:      tags,
			CreatedAt: formatTime(a.CreatedAt),
			UpdatedAt: formatTime(a.UpdatedAt),
		})
	}
	return json.Marshal(p)
}

// decodePayload is ADR 0001 D4 step 9: strict JSON (unknown fields and trailing data rejected),
// schema 1, and every account through the same validation as add. Any failure is ErrTampered: the
// AEAD already said the bytes are what authcli wrote, so a bad payload means a broken writer or a
// forged key, never something to repair.
func decodePayload(plain []byte, wantExportedAt bool) ([]otp.Account, *time.Time, error) {
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	var p payload
	if err := dec.Decode(&p); err != nil {
		return nil, nil, ErrTampered
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, ErrTampered
	}
	if p.Schema != payloadSchema || (p.ExportedAt != nil) != wantExportedAt {
		return nil, nil, ErrTampered
	}
	var exportedAt *time.Time
	if p.ExportedAt != nil {
		t, err := time.Parse(time.RFC3339, *p.ExportedAt)
		if err != nil {
			return nil, nil, ErrTampered
		}
		exportedAt = &t
	}
	accounts := make([]otp.Account, 0, len(p.Accounts))
	seen := make(map[string]bool, len(p.Accounts))
	for i, d := range p.Accounts {
		a, err := d.toAccount()
		if err != nil {
			return nil, nil, fmt.Errorf("account %d: %w", i+1, err)
		}
		if seen[a.Key()] {
			return nil, nil, fmt.Errorf("account %d: %w", i+1, ErrTampered)
		}
		seen[a.Key()] = true
		accounts = append(accounts, a)
	}
	return accounts, exportedAt, nil
}

func (d accountDTO) toAccount() (otp.Account, error) {
	sec, err := otp.ParseSecret(d.Secret)
	if err != nil {
		return otp.Account{}, ErrTampered
	}
	created, err1 := time.Parse(time.RFC3339, d.CreatedAt)
	updated, err2 := time.Parse(time.RFC3339, d.UpdatedAt)
	if err1 != nil || err2 != nil {
		return otp.Account{}, ErrTampered
	}
	var tags []string
	if len(d.Tags) > 0 {
		tags = d.Tags
	}
	a := otp.Account{
		Issuer: d.Issuer,
		Name:   d.Account,
		Secret: sec,
		Params: otp.Params{
			Type:      otp.Type(d.Type),
			Algorithm: otp.Algorithm(d.Algorithm),
			Digits:    d.Digits,
			Period:    d.Period,
			Counter:   d.Counter,
		},
		Tags:      tags,
		CreatedAt: created.UTC(),
		UpdatedAt: updated.UTC(),
	}
	if err := a.Validate(); err != nil {
		// The field error names the field only, never the value; keep it for AUTHCLI_DEBUG.
		return otp.Account{}, fmt.Errorf("%w: %w", ErrTampered, err)
	}
	return a, nil
}
