package keyprov

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// diskEncryption asks fdesetup whether FileVault is on. fdesetup gets no input and no secret.
func diskEncryption(string) (DiskState, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "/usr/bin/fdesetup", "isactive").Output()
	switch strings.TrimSpace(string(out)) {
	case "true":
		return DiskEncrypted, "FileVault"
	case "false":
		return DiskPlain, "FileVault is off"
	default:
		return DiskUnknown, "fdesetup gave no answer"
	}
}
