package keyprov

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// sysDevBlock is sysfs's index of block devices by major:minor; tests point it at a fake tree.
var sysDevBlock = "/sys/dev/block"

// maxStackDepth bounds the walk down a device stack (LVM on LUKS on a partition is three).
const maxStackDepth = 8

// diskEncryption finds the block device under dir and walks down its device-mapper stack looking
// for a dm-crypt layer (a dm uuid starting "CRYPT-", which is what cryptsetup gives LUKS and plain
// dm-crypt mappings). No process is started: it reads stat(2) and sysfs only.
func diskEncryption(dir string) (DiskState, string) {
	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		return DiskUnknown, "can't stat the data directory"
	}
	dev := uint64(st.Dev) //nolint:unconvert // Dev's type differs by architecture
	major, minor := unix.Major(dev), unix.Minor(dev)
	if major == 0 {
		return DiskUnknown, "the filesystem has no block device"
	}
	node := filepath.Join(sysDevBlock, fmt.Sprintf("%d:%d", major, minor))
	if _, err := os.Stat(node); err != nil {
		return DiskUnknown, "the block device isn't in sysfs"
	}
	if hasCrypt(node, 0) {
		return DiskEncrypted, "dm-crypt"
	}
	return DiskPlain, "no dm-crypt layer under it"
}

func hasCrypt(node string, depth int) bool {
	if depth > maxStackDepth {
		return false
	}
	if uuid, err := os.ReadFile(filepath.Join(node, "dm", "uuid")); err == nil &&
		strings.HasPrefix(strings.TrimSpace(string(uuid)), "CRYPT-") {
		return true
	}
	slaves, err := os.ReadDir(filepath.Join(node, "slaves"))
	if err != nil {
		return false
	}
	for _, s := range slaves {
		if hasCrypt(filepath.Join(node, "slaves", s.Name()), depth+1) {
			return true
		}
	}
	return false
}
