//go:build !linux && !darwin

package keyprov

func diskEncryption(string) (DiskState, string) {
	return DiskUnknown, "no check on this OS"
}
