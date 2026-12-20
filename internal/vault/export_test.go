package vault

import "time"

// useFloorKDF makes K and B files cheap to write in tests (ADR 0001 D6's test hook).
func useFloorKDF() (restore func()) {
	k, b := keyFileWriteParams, backupWriteParams
	keyFileWriteParams = KDFParams{MemoryKiB: 64 << 10, Passes: 3, Lanes: 4}
	backupWriteParams = KDFParams{MemoryKiB: 256 << 10, Passes: 3, Lanes: 4}
	return func() { keyFileWriteParams, backupWriteParams = k, b }
}

func setLockWait(d time.Duration) (restore func()) {
	old := lockWait
	lockWait = d
	return func() { lockWait = old }
}
