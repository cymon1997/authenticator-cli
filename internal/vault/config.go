package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"time"
)

const (
	configSchema  = 1
	maxConfigSize = 64 << 10
)

// ErrBadConfig: config.json isn't one this authcli wrote (exit 1). It holds no secret, so a bad one
// can only stop authcli from unlocking, never reveal anything (ADR 0001 D2).
var ErrBadConfig = errors.New("config.json is damaged")

// Config is config.json (ADR 0001 D2): which backend holds the data key, and when the vault was
// created and last exported. Nothing in it is secret.
type Config struct {
	Backend      string
	CreatedAt    time.Time
	LastExportAt *time.Time
}

type configDTO struct {
	Schema       int     `json:"schema"`
	Backend      string  `json:"backend"`
	CreatedAt    string  `json:"created_at"`
	LastExportAt *string `json:"last_export_at"`
}

// ReadConfig reads dir's config.json. No file is ErrNotInitialised; a file this authcli can't
// have written is ErrBadConfig.
func ReadConfig(dir string) (Config, error) {
	if err := checkDir(dir); err != nil {
		return Config{}, err
	}
	data, _, err := readSafe(filepath.Join(dir, ConfigFile), maxConfigSize)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Config{}, ErrNotInitialised
		}
		if errors.Is(err, ErrTampered) { // over the size cap
			return Config{}, ErrBadConfig
		}
		return Config{}, err
	}
	var d configDTO
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return Config{}, ErrBadConfig
	}
	if _, err := dec.Token(); err != io.EOF {
		return Config{}, ErrBadConfig
	}
	if d.Schema != configSchema || d.Backend == "" {
		return Config{}, ErrBadConfig
	}
	c := Config{Backend: d.Backend}
	if c.CreatedAt, err = time.Parse(time.RFC3339, d.CreatedAt); err != nil {
		return Config{}, ErrBadConfig
	}
	if d.LastExportAt != nil {
		t, err := time.Parse(time.RFC3339, *d.LastExportAt)
		if err != nil {
			return Config{}, ErrBadConfig
		}
		c.LastExportAt = &t
	}
	return c, nil
}

// writeConfig atomically writes dir's config.json, mode 0600. Callers hold the lock.
func writeConfig(dir string, c Config) error {
	d := configDTO{Schema: configSchema, Backend: c.Backend, CreatedAt: formatTime(c.CreatedAt)}
	if c.LastExportAt != nil {
		s := formatTime(*c.LastExportAt)
		d.LastExportAt = &s
	}
	data, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	if err := writeAtomic(filepath.Join(dir, ConfigFile), append(data, '\n')); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	return nil
}
