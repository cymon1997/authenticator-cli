package keyprov

// DiskState is what DiskEncryption found for the data directory (C14).
type DiskState int

const (
	// DiskUnknown: authcli couldn't tell (a filesystem with no block device, a container, an OS
	// with no check).
	DiskUnknown DiskState = iota
	// DiskEncrypted: the directory sits on a dm-crypt device (Linux) or FileVault is on (macOS).
	DiskEncrypted
	// DiskPlain: the directory's device isn't encrypted.
	DiskPlain
)

// DiskEncryption reports whether the data directory is on an encrypted disk, the prerequisite
// security.md C14 names: the vault key in the keychain is only as safe as the disk the keychain
// lives on. It lives in this package because it asks the OS about at-rest protection, and this is
// the package allowed to run the OS's tools (ENGINEERING.md §1). detail names the mechanism found.
func DiskEncryption(dir string) (state DiskState, detail string) { return diskEncryption(dir) }
