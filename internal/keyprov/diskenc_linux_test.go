package keyprov

import (
	"os"
	"path/filepath"
	"testing"
)

// fakeSysfs builds a /sys/dev/block-like tree: node "8:2" is a plain partition; "253:1" is LVM
// on dm-crypt ("253:0"); "253:2" is a dm-crypt mapping itself.
func fakeSysfs(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	mk := func(rel, uuid string) string {
		d := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Join(d, "slaves"), 0o700); err != nil {
			t.Fatal(err)
		}
		if uuid != "" {
			if err := os.MkdirAll(filepath.Join(d, "dm"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, "dm", "uuid"), []byte(uuid+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	mk("8:2", "")
	crypt := mk("253:0", "CRYPT-LUKS2-0123456789abcdef-luks")
	lvm := mk("253:1", "LVM-abcdef")
	if err := os.Symlink(crypt, filepath.Join(lvm, "slaves", "dm-0")); err != nil {
		t.Fatal(err)
	}
	mk("253:2", "CRYPT-PLAIN-swap")
	return root
}

func TestHasCrypt(t *testing.T) {
	root := fakeSysfs(t)
	cases := map[string]bool{"8:2": false, "253:0": true, "253:1": true, "253:2": true}
	for node, want := range cases {
		if got := hasCrypt(filepath.Join(root, node), 0); got != want {
			t.Errorf("hasCrypt(%s) = %v, want %v", node, got, want)
		}
	}
}

func TestDiskEncryptionRuns(t *testing.T) {
	// The real answer depends on the machine; it must not panic and must name what it found.
	state, detail := DiskEncryption(t.TempDir())
	if detail == "" {
		t.Fatalf("state %d with no detail", state)
	}
	if s, _ := DiskEncryption(filepath.Join(t.TempDir(), "missing")); s != DiskUnknown {
		t.Fatalf("a missing directory = %d, want DiskUnknown", s)
	}
}
