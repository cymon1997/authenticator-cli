// Package keyprovtest provides an in-memory keyprov.Provider for tests. No real keychain is touched.
package keyprovtest

import (
	"context"
	"crypto/rand"
	"sync"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
)

// Memory keeps the data key in memory. The zero value holds no key.
type Memory struct {
	mu  sync.Mutex
	key []byte
}

// NewMemory returns a Memory holding a fresh random data key.
func NewMemory() *Memory {
	k := make([]byte, keyprov.KeySize)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return &Memory{key: k}
}

// Name implements keyprov.Provider.
func (m *Memory) Name() string { return "memory" }

// Create implements keyprov.Provider.
func (m *Memory) Create(_ context.Context, key []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.key = append([]byte(nil), key...)
	return nil
}

// Load implements keyprov.Provider. It returns a copy, so the caller may zero it.
func (m *Memory) Load(_ context.Context) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.key == nil {
		return nil, keyprov.ErrNoKey
	}
	return append([]byte(nil), m.key...), nil
}

// Delete implements keyprov.Provider.
func (m *Memory) Delete(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.key)
	m.key = nil
	return nil
}
