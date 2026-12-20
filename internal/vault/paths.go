package vault

import (
	"errors"
	"os"
	"path/filepath"
)

// File names inside the data directory (ADR 0001 D2).
const (
	VaultFile   = "vault.authcli"
	KeyFile     = "key.authcli"
	ConfigFile  = "config.json"
	LockFile    = "lock"
	dirName     = "authcli"
	dirMode     = 0o700
	fileMode    = 0o600
	tmpInfix    = ".tmp-"
	tmpPattern  = "*.authcli" + tmpInfix + "????????"
	envDir      = "AUTHCLI_DIR"
	envXDGData  = "XDG_DATA_HOME"
	defaultData = ".local/share"
)

// Dir resolves the data directory, first match wins (ADR 0001 D2): the --dir flag, AUTHCLI_DIR,
// $XDG_DATA_HOME/authcli, ~/.local/share/authcli. The same rule on Linux and macOS.
func Dir(flagDir string) (string, error) {
	if flagDir != "" {
		return filepath.Abs(flagDir)
	}
	if d := os.Getenv(envDir); d != "" {
		return filepath.Abs(d)
	}
	// The XDG spec says a relative XDG_DATA_HOME is invalid and must be ignored.
	if d := os.Getenv(envXDGData); d != "" && filepath.IsAbs(d) {
		return filepath.Join(d, dirName), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if home == "" {
		return "", errors.New("no home directory")
	}
	return filepath.Join(home, defaultData, dirName), nil
}
