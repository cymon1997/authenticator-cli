package vault

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// The sealed-file format shared by the vault, the key file and backups (ADR 0001 D3):
//
//	magic "AUTHCLI" | kind | version | kdf | [argon2 m, t, p, salt] | key_check | nonce | ciphertext | sha256 trailer
//
// The whole header is the AEAD's associated data. All integers are big-endian.

// Kind tells the three sealed files apart. It is in the header and in the HKDF info, so one kind
// can't be passed off as another.
type Kind byte

const (
	KindVault   Kind = 'V'
	KindKeyFile Kind = 'K'
	KindBackup  Kind = 'B'
)

func (k Kind) String() string {
	switch k {
	case KindVault:
		return "vault"
	case KindKeyFile:
		return "key file"
	case KindBackup:
		return "backup"
	}
	return "unknown"
}

const (
	magic         = "AUTHCLI"
	formatVersion = 0x01
	kdfNone       = 0x00
	kdfArgon2id   = 0x01

	keyCheckSize = 16
	saltSize     = 16
	nonceSize    = chacha20poly1305.NonceSizeX // 24
	tagSize      = chacha20poly1305.Overhead   // 16
	trailerSize  = sha256.Size                 // 32
	rootKeySize  = 32

	headerSizeNoKDF = 50 // kind V
	headerSizeKDF   = 75 // kinds K and B

	keyFileSize = headerSizeKDF + rootKeySize + tagSize + trailerSize // exactly 155
	maxFileSize = 16 << 20                                            // V and B
)

// KDFParams are the Argon2id settings carried in a K or B header.
type KDFParams struct {
	MemoryKiB uint32
	Passes    uint32
	Lanes     uint8
}

// What authcli writes (ADR 0001 D6). Raised above AEGIS's floors after timing tuf.
var (
	keyFileWriteParams = KDFParams{MemoryKiB: 512 << 10, Passes: 6, Lanes: 4}
	backupWriteParams  = KDFParams{MemoryKiB: 1 << 20, Passes: 4, Lanes: 4}
)

// What authcli accepts on open; anything outside is ErrUnsafeParams.
type kdfRange struct {
	minMemKiB, maxMemKiB uint32
	minPasses, maxPasses uint32
	minLanes, maxLanes   uint8
}

var acceptedParams = map[Kind]kdfRange{
	KindKeyFile: {64 << 10, 1 << 20, 3, 10, 4, 16},
	KindBackup:  {256 << 10, 1 << 20, 3, 10, 4, 16},
}

func (r kdfRange) allows(p KDFParams) bool {
	return p.MemoryKiB >= r.minMemKiB && p.MemoryKiB <= r.maxMemKiB &&
		p.Passes >= r.minPasses && p.Passes <= r.maxPasses &&
		p.Lanes >= r.minLanes && p.Lanes <= r.maxLanes
}

// writeParamsFor returns the Argon2id settings for a new K or B file. Tests swap the package
// variables above for the floor values through setTestKDFParams (export_test.go).
func writeParamsFor(k Kind) KDFParams {
	if k == KindBackup {
		return backupWriteParams
	}
	return keyFileWriteParams
}

func usesKDF(k Kind) bool { return k == KindKeyFile || k == KindBackup }

func headerSize(k Kind) int {
	if usesKDF(k) {
		return headerSizeKDF
	}
	return headerSizeNoKDF
}

func deriveSubkeys(root []byte, k Kind) (encKey, keyCheck []byte, err error) {
	encKey, err = hkdf.Key(sha256.New, root, nil, "authcli v1 enc "+string(rune(k)), chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, err
	}
	check, err := hkdf.Key(sha256.New, root, nil, "authcli v1 check", keyCheckSize)
	if err != nil {
		clear(encKey)
		return nil, nil, err
	}
	return encKey, check, nil
}

func argon2Root(passphrase, salt []byte, p KDFParams) []byte {
	return argon2.IDKey(passphrase, salt, p.Passes, p.MemoryKiB, p.Lanes, rootKeySize)
}

// sealWithKey seals plaintext as a kind V file under a 32-byte root key.
func sealWithKey(k Kind, root, plaintext []byte) ([]byte, error) {
	if usesKDF(k) {
		return nil, fmt.Errorf("seal %s: kind needs a passphrase", k)
	}
	if len(root) != rootKeySize {
		return nil, fmt.Errorf("seal %s: key must be %d bytes", k, rootKeySize)
	}
	return seal(k, root, nil, nil, plaintext)
}

// sealWithPassphrase seals plaintext as a kind K or B file under an Argon2id key derived from
// passphrase, with a fresh salt.
func sealWithPassphrase(k Kind, passphrase, plaintext []byte) ([]byte, error) {
	if !usesKDF(k) {
		return nil, fmt.Errorf("seal %s: kind takes a key, not a passphrase", k)
	}
	p := writeParamsFor(k)
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("seal %s: salt: %w", k, err)
	}
	root := argon2Root(passphrase, salt, p)
	defer clear(root)
	return seal(k, root, &p, salt, plaintext)
}

func seal(k Kind, root []byte, p *KDFParams, salt, plaintext []byte) ([]byte, error) {
	encKey, keyCheck, err := deriveSubkeys(root, k)
	if err != nil {
		return nil, fmt.Errorf("seal %s: derive keys: %w", k, err)
	}
	defer clear(encKey)

	hs := headerSize(k)
	out := make([]byte, 0, hs+len(plaintext)+tagSize+trailerSize)
	out = append(out, magic...)
	out = append(out, byte(k), formatVersion)
	if p != nil {
		out = append(out, kdfArgon2id)
		out = binary.BigEndian.AppendUint32(out, p.MemoryKiB)
		out = binary.BigEndian.AppendUint32(out, p.Passes)
		out = append(out, p.Lanes)
		out = append(out, salt...)
	} else {
		out = append(out, kdfNone)
	}
	out = append(out, keyCheck...)
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("seal %s: nonce: %w", k, err)
	}
	out = append(out, nonce...)
	if len(out) != hs {
		return nil, fmt.Errorf("seal %s: header is %d bytes, want %d", k, len(out), hs)
	}

	aead, err := chacha20poly1305.NewX(encKey)
	if err != nil {
		return nil, fmt.Errorf("seal %s: %w", k, err)
	}
	out = aead.Seal(out, nonce, plaintext, out[:hs])
	sum := sha256.Sum256(out)
	return append(out, sum[:]...), nil
}

// header is a parsed, trailer-checked header.
type header struct {
	kdf      *KDFParams
	salt     []byte
	keyCheck []byte
	nonce    []byte
	size     int
}

// parseHeader runs ADR 0001 D4 steps 2 to 6 on a whole file.
func parseHeader(want Kind, data []byte) (*header, error) {
	hs := headerSize(want)
	// Step 2: size.
	switch {
	case want == KindKeyFile && len(data) != keyFileSize,
		len(data) < hs+tagSize+trailerSize,
		len(data) > maxFileSize:
		return nil, ErrTampered
	}
	// Step 3: the trailer catches any accidental change before anything else is read.
	body := data[:len(data)-trailerSize]
	sum := sha256.Sum256(body)
	if subtle.ConstantTimeCompare(sum[:], data[len(data)-trailerSize:]) != 1 {
		return nil, ErrTampered
	}
	// Step 4: magic and kind.
	if !bytes.Equal(data[:len(magic)], []byte(magic)) || Kind(data[7]) != want {
		return nil, ErrTampered
	}
	// Step 5: version.
	if data[8] != formatVersion {
		return nil, ErrUnsupportedVersion
	}
	// Step 6: KDF byte and parameters.
	h := &header{size: hs}
	off := 10
	if usesKDF(want) {
		if data[9] != kdfArgon2id {
			return nil, ErrTampered
		}
		p := KDFParams{
			MemoryKiB: binary.BigEndian.Uint32(data[10:14]),
			Passes:    binary.BigEndian.Uint32(data[14:18]),
			Lanes:     data[18],
		}
		if !acceptedParams[want].allows(p) {
			return nil, ErrUnsafeParams
		}
		h.kdf = &p
		h.salt = data[19:35]
		off = 35
	} else if data[9] != kdfNone {
		return nil, ErrTampered
	}
	h.keyCheck = data[off : off+keyCheckSize]
	h.nonce = data[off+keyCheckSize : off+keyCheckSize+nonceSize]
	return h, nil
}

// openWithKey runs ADR 0001 D4 steps 2 to 8 on a kind V file.
func openWithKey(want Kind, root, data []byte) ([]byte, error) {
	if usesKDF(want) {
		return nil, fmt.Errorf("open %s: kind needs a passphrase", want)
	}
	h, err := parseHeader(want, data)
	if err != nil {
		return nil, err
	}
	return openBody(want, root, h, data)
}

// openWithPassphrase runs ADR 0001 D4 steps 2 to 8 on a kind K or B file.
func openWithPassphrase(want Kind, passphrase, data []byte) ([]byte, error) {
	if !usesKDF(want) {
		return nil, fmt.Errorf("open %s: kind takes a key, not a passphrase", want)
	}
	h, err := parseHeader(want, data)
	if err != nil {
		return nil, err
	}
	root := argon2Root(passphrase, h.salt, *h.kdf)
	defer clear(root)
	return openBody(want, root, h, data)
}

func openBody(k Kind, root []byte, h *header, data []byte) ([]byte, error) {
	encKey, keyCheck, err := deriveSubkeys(root, k)
	if err != nil {
		return nil, fmt.Errorf("open %s: derive keys: %w", k, err)
	}
	defer clear(encKey)
	// Step 7: a wrong key is told apart from a modified file.
	if subtle.ConstantTimeCompare(keyCheck, h.keyCheck) != 1 {
		return nil, ErrWrongKey
	}
	// Step 8: the AEAD, with the whole header as associated data.
	aead, err := chacha20poly1305.NewX(encKey)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", k, err)
	}
	body := data[:len(data)-trailerSize]
	plain, err := aead.Open(nil, h.nonce, body[h.size:], body[:h.size])
	if err != nil {
		return nil, ErrTampered
	}
	return plain, nil
}
