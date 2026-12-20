package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
)

func fixTrailer(b []byte) {
	sum := sha256.Sum256(b[:len(b)-trailerSize])
	copy(b[len(b)-trailerSize:], sum[:])
}

type sealedCase struct {
	kind  Kind
	seal  func(t *testing.T, plain []byte) []byte
	open  func(data []byte) ([]byte, error)
	wrong func(data []byte) ([]byte, error)
}

func sealedCases(t *testing.T) []sealedCase {
	key := randomKey(t)
	pass := []byte("correct horse battery")
	passSeal := func(k Kind) func(*testing.T, []byte) []byte {
		return func(t *testing.T, plain []byte) []byte {
			out, err := sealWithPassphrase(k, pass, plain)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
	}
	passOpen := func(k Kind, p []byte) func([]byte) ([]byte, error) {
		return func(d []byte) ([]byte, error) { return openWithPassphrase(k, p, d) }
	}
	return []sealedCase{
		{
			kind: KindVault,
			seal: func(t *testing.T, plain []byte) []byte {
				out, err := sealWithKey(KindVault, key, plain)
				if err != nil {
					t.Fatal(err)
				}
				return out
			},
			open:  func(d []byte) ([]byte, error) { return openWithKey(KindVault, key, d) },
			wrong: func(d []byte) ([]byte, error) { return openWithKey(KindVault, randomKey(t), d) },
		},
		{kind: KindKeyFile, seal: passSeal(KindKeyFile), open: passOpen(KindKeyFile, pass), wrong: passOpen(KindKeyFile, []byte("wrong passphrase!"))},
		{kind: KindBackup, seal: passSeal(KindBackup), open: passOpen(KindBackup, pass), wrong: passOpen(KindBackup, []byte("wrong passphrase!"))},
	}
}

func plaintextFor(k Kind) []byte {
	if k == KindKeyFile {
		return bytes.Repeat([]byte{0x42}, 32)
	}
	return []byte(`{"schema":1,"accounts":[]}`)
}

func TestSealOpenRoundTrip(t *testing.T) {
	defer useFloorKDF()()
	for _, c := range sealedCases(t) {
		t.Run(c.kind.String(), func(t *testing.T) {
			plain := plaintextFor(c.kind)
			data := c.seal(t, plain)
			if len(data) != headerSize(c.kind)+len(plain)+tagSize+trailerSize {
				t.Fatalf("size %d", len(data))
			}
			if c.kind == KindKeyFile && len(data) != 155 {
				t.Fatalf("key file is %d bytes, want 155", len(data))
			}
			got, err := c.open(data)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if !bytes.Equal(got, plain) {
				t.Fatal("plaintext differs")
			}
			if again := c.seal(t, plain); bytes.Equal(again, data) {
				t.Fatal("two seals of the same plaintext are identical (nonce or salt reused)")
			}
		})
	}
}

// N1.12/N1.13 at the format level: every single-byte change, header and trailer included, is
// ErrTampered.
func TestFlipEveryByteIsTampered(t *testing.T) {
	defer useFloorKDF()()
	for _, c := range sealedCases(t) {
		t.Run(c.kind.String(), func(t *testing.T) {
			data := c.seal(t, plaintextFor(c.kind))
			for i := range data {
				for _, mask := range []byte{0x01, 0x80} {
					mod := bytes.Clone(data)
					mod[i] ^= mask
					if _, err := c.open(mod); !errors.Is(err, ErrTampered) {
						t.Fatalf("byte %d ^ %#x: got %v, want ErrTampered", i, mask, err)
					}
				}
			}
			// Truncated and extended files too.
			if _, err := c.open(data[:len(data)-1]); !errors.Is(err, ErrTampered) {
				t.Fatalf("truncated: %v", err)
			}
			if _, err := c.open(append(bytes.Clone(data), 0)); !errors.Is(err, ErrTampered) {
				t.Fatalf("extended: %v", err)
			}
		})
	}
}

func TestWrongKeyIsNotTampered(t *testing.T) {
	defer useFloorKDF()()
	for _, c := range sealedCases(t) {
		t.Run(c.kind.String(), func(t *testing.T) {
			data := c.seal(t, plaintextFor(c.kind))
			if _, err := c.wrong(data); !errors.Is(err, ErrWrongKey) {
				t.Fatalf("got %v, want ErrWrongKey", err)
			}
		})
	}
}

// Deliberate edits with a recomputed trailer reach the later checks of ADR 0001 D4.
func TestHeaderEditsWithValidTrailer(t *testing.T) {
	defer useFloorKDF()()
	cases := sealedCases(t)
	vault, keyFile := cases[0], cases[1]

	t.Run("newer version", func(t *testing.T) {
		d := vault.seal(t, plaintextFor(KindVault))
		d[8] = 0x02
		fixTrailer(d)
		if _, err := vault.open(d); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("other kind", func(t *testing.T) {
		d := vault.seal(t, plaintextFor(KindVault))
		d[7] = byte(KindBackup)
		fixTrailer(d)
		if _, err := vault.open(d); !errors.Is(err, ErrTampered) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("kdf byte on a vault", func(t *testing.T) {
		d := vault.seal(t, plaintextFor(KindVault))
		d[9] = kdfArgon2id
		fixTrailer(d)
		if _, err := vault.open(d); !errors.Is(err, ErrTampered) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("nonce edited", func(t *testing.T) {
		d := vault.seal(t, plaintextFor(KindVault))
		d[headerSizeNoKDF-1] ^= 1
		fixTrailer(d)
		if _, err := vault.open(d); !errors.Is(err, ErrTampered) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("ciphertext edited", func(t *testing.T) {
		d := vault.seal(t, plaintextFor(KindVault))
		d[headerSizeNoKDF] ^= 1
		fixTrailer(d)
		if _, err := vault.open(d); !errors.Is(err, ErrTampered) {
			t.Fatalf("got %v", err)
		}
	})
	for _, p := range []struct {
		name string
		off  int
		val  uint32
		size int
	}{
		{"memory below floor", 10, 32 << 10, 4},
		{"memory above ceiling", 10, 2 << 20, 4},
		{"passes below floor", 14, 2, 4},
		{"passes above ceiling", 14, 11, 4},
		{"lanes below floor", 18, 1, 1},
		{"lanes above ceiling", 18, 17, 1},
	} {
		t.Run(p.name, func(t *testing.T) {
			d := keyFile.seal(t, plaintextFor(KindKeyFile))
			if p.size == 4 {
				binary.BigEndian.PutUint32(d[p.off:], p.val)
			} else {
				d[p.off] = byte(p.val)
			}
			fixTrailer(d)
			if _, err := keyFile.open(d); !errors.Is(err, ErrUnsafeParams) {
				t.Fatalf("got %v", err)
			}
		})
	}
	t.Run("lowered but accepted params fail the seal", func(t *testing.T) {
		d := keyFile.seal(t, plaintextFor(KindKeyFile))
		binary.BigEndian.PutUint32(d[14:], 4) // t 3 -> 4: in range, but under the AAD
		fixTrailer(d)
		if _, err := keyFile.open(d); err == nil {
			t.Fatal("opened with an edited header")
		}
	})
}

func TestWriteParamsAreInAcceptedRange(t *testing.T) {
	if !acceptedParams[KindKeyFile].allows(keyFileWriteParams) {
		t.Fatal("key file write params outside the accepted range")
	}
	if !acceptedParams[KindBackup].allows(backupWriteParams) {
		t.Fatal("backup write params outside the accepted range")
	}
}

func FuzzOpen(f *testing.F) {
	key := bytes.Repeat([]byte{7}, 32)
	good, err := sealWithKey(KindVault, key, []byte(`{"schema":1,"accounts":[]}`))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte("AUTHCLIV\x01\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		plain, err := openWithKey(KindVault, key, data)
		if err != nil {
			return
		}
		_, _, _ = decodePayload(plain, false)
	})
}
