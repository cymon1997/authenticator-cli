// Package importertest builds import fixtures for tests: Google Authenticator migration
// payloads and QR code images. Tests feed it freshly generated random secrets only, never a
// real account's (ENGINEERING.md §8; the repo is public). It is never imported by the binary.
package importertest

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/draw"
	"image/jpeg"
	"image/png"
	"net/url"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"google.golang.org/protobuf/encoding/protowire"
)

// Param is one account in a migration payload, with Google's enum values: Algorithm 1 SHA1,
// 2 SHA256, 3 SHA512, 4 MD5; Digits 1 six, 2 eight; Type 1 HOTP, 2 TOTP. Zero means unset.
type Param struct {
	Secret    []byte
	Name      string
	Issuer    string
	Algorithm uint64
	Digits    uint64
	Type      uint64
	Counter   uint64
}

// Batch places a payload in a multi-part export. The zero value is a single-part export.
type Batch struct {
	Size, Index int
	ID          int32
}

// Payload encodes a MigrationPayload message.
func Payload(params []Param, b Batch) []byte {
	var out []byte
	for _, p := range params {
		var m []byte
		if p.Secret != nil {
			m = protowire.AppendTag(m, 1, protowire.BytesType)
			m = protowire.AppendBytes(m, p.Secret)
		}
		m = appendString(m, 2, p.Name)
		m = appendString(m, 3, p.Issuer)
		m = appendVarint(m, 4, p.Algorithm)
		m = appendVarint(m, 5, p.Digits)
		m = appendVarint(m, 6, p.Type)
		m = appendVarint(m, 7, p.Counter)
		out = protowire.AppendTag(out, 1, protowire.BytesType)
		out = protowire.AppendBytes(out, m)
	}
	out = appendVarint(out, 2, 1)
	if b.Size == 0 {
		b.Size = 1
	}
	out = appendVarint(out, 3, uint64(b.Size))
	out = appendVarint(out, 4, uint64(b.Index))
	out = appendVarint(out, 5, uint64(b.ID))
	return out
}

// MigrationURI wraps a payload the way Google Authenticator does.
func MigrationURI(payload []byte) string {
	return "otpauth-migration://offline?data=" + url.QueryEscape(base64.StdEncoding.EncodeToString(payload))
}

// QRPNG renders text as a QR code PNG, size×size pixels.
func QRPNG(text string, size int) ([]byte, error) {
	img, err := qr(text, size)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	err = png.Encode(&buf, img)
	return buf.Bytes(), err
}

// QRJPEG renders text as a QR code JPEG, size×size pixels.
func QRJPEG(text string, size int) ([]byte, error) {
	img, err := qr(text, size)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	err = jpeg.Encode(&buf, img, &jpeg.Options{Quality: 95})
	return buf.Bytes(), err
}

func qr(text string, size int) (image.Image, error) {
	m, err := qrcode.NewQRCodeWriter().Encode(text, gozxing.BarcodeFormat_QR_CODE, size, size, nil)
	if err != nil {
		return nil, err
	}
	img := image.NewGray(m.Bounds())
	draw.Draw(img, img.Bounds(), m, image.Point{}, draw.Src)
	return img, nil
}

func appendString(b []byte, num protowire.Number, s string) []byte {
	if s == "" {
		return b
	}
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendString(b, s)
}

func appendVarint(b []byte, num protowire.Number, v uint64) []byte {
	if v == 0 {
		return b
	}
	b = protowire.AppendTag(b, num, protowire.VarintType)
	return protowire.AppendVarint(b, v)
}
