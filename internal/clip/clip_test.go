package clip

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeTools writes stand-in clipboard tools into a temp dir: each keeps "the clipboard" in the
// file $FAKE_CLIP and logs its argv to $FAKE_CLIP.log.
func fakeTools(t *testing.T, names ...string) (dir, board string) {
	t.Helper()
	dir = t.TempDir()
	board = filepath.Join(dir, "board")
	t.Setenv("FAKE_CLIP", board)
	script := `#!/bin/sh
echo "$(basename "$0") $*" >> "$FAKE_CLIP.log"
case "$(basename "$0") $*" in
  pbpaste*|wl-paste*) cat "$FAKE_CLIP" 2>/dev/null || exit 1 ;;
  *--help*) echo "usage: wl-copy [--sensitive]" ;;
  *-out*|*--output*) cat "$FAKE_CLIP" 2>/dev/null || exit 1 ;;
  *--clear*) : > "$FAKE_CLIP" ;;
  *) cat > "$FAKE_CLIP" ;;
esac
`
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir, board
}

func envIn(dir, goos string, vars map[string]string) Env {
	return Env{
		GOOS:   goos,
		Getenv: func(k string) string { return vars[k] },
		LookPath: func(n string) (string, error) {
			p := filepath.Join(dir, n)
			if _, err := os.Stat(p); err != nil {
				return "", errors.New("not found")
			}
			return p, nil
		},
	}
}

func TestFindOrder(t *testing.T) {
	wayland := map[string]string{"WAYLAND_DISPLAY": "wayland-0"}
	tests := []struct {
		name  string
		goos  string
		tools []string
		vars  map[string]string
		want  string // "" = ErrNoTool
	}{
		{"mac", "darwin", []string{"pbcopy", "pbpaste", "xclip"}, nil, "pbcopy"},
		{"mac without pbpaste", "darwin", []string{"pbcopy"}, nil, ""},
		{"wayland", "linux", []string{"wl-copy", "wl-paste", "xclip"}, wayland, "wl-copy"},
		{"wayland without wl-paste falls to xclip", "linux", []string{"wl-copy", "xclip"}, wayland, "xclip"},
		{"x11 ignores wl-copy", "linux", []string{"wl-copy", "wl-paste", "xclip"}, nil, "xclip"},
		{"xclip before xsel", "linux", []string{"xsel", "xclip"}, nil, "xclip"},
		{"xsel", "linux", []string{"xsel"}, nil, "xsel"},
		{"nothing", "linux", nil, nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir, _ := fakeTools(t, tt.tools...)
			tool, err := Find(envIn(dir, tt.goos, tt.vars))
			if tt.want == "" {
				if !errors.Is(err, ErrNoTool) {
					t.Fatalf("err = %v, want ErrNoTool", err)
				}
				return
			}
			if err != nil || tool.Name != tt.want {
				t.Fatalf("Find = %q, %v; want %q", tool.Name, err, tt.want)
			}
		})
	}
}

func TestWlCopySensitive(t *testing.T) {
	dir, _ := fakeTools(t, "wl-copy", "wl-paste")
	tool, err := Find(envIn(dir, "linux", map[string]string{"WAYLAND_DISPLAY": "w"}))
	if err != nil || !slices.Contains(tool.copy, "--sensitive") {
		t.Fatalf("wl-copy args %v, %v; want --sensitive", tool.copy, err)
	}
}

func TestCopyPasteClearIfHolds(t *testing.T) {
	for _, set := range [][]string{{"xclip"}, {"xsel"}, {"wl-copy", "wl-paste"}, {"pbcopy", "pbpaste"}} {
		t.Run(set[0], func(t *testing.T) {
			dir, board := fakeTools(t, set...)
			goos := "linux"
			if set[0] == "pbcopy" {
				goos = "darwin"
			}
			tool, err := Find(envIn(dir, goos, map[string]string{"WAYLAND_DISPLAY": "w"}))
			if err != nil || tool.Name != set[0] {
				t.Fatalf("Find = %q %v", tool.Name, err)
			}
			ctx := context.Background()
			if err := tool.Copy(ctx, "123456"); err != nil {
				t.Fatal(err)
			}
			if got, _ := tool.Paste(ctx); got != "123456" {
				t.Fatalf("paste = %q", got)
			}
			// Something else on the clipboard: left alone.
			if err := os.WriteFile(board, []byte("my note"), 0o600); err != nil {
				t.Fatal(err)
			}
			if cleared, err := tool.ClearIfHolds(ctx, "123456"); err != nil || cleared {
				t.Fatalf("cleared someone else's text: %v %v", cleared, err)
			}
			if b, _ := os.ReadFile(board); string(b) != "my note" {
				t.Fatalf("board = %q", b)
			}
			// Still the code (with a trailing newline, as xclip -out gives): emptied.
			if err := os.WriteFile(board, []byte("123456\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if cleared, err := tool.ClearIfHolds(ctx, "123456"); err != nil || !cleared {
				t.Fatalf("not cleared: %v %v", cleared, err)
			}
			if b, _ := os.ReadFile(board); len(b) != 0 {
				t.Fatalf("board after clear = %q", b)
			}
			// The code never appears in a tool's argv (C4).
			log, _ := os.ReadFile(board + ".log")
			if strings.Contains(string(log), "123456") {
				t.Fatalf("code in argv: %s", log)
			}
		})
	}
}

func TestPasteEmptyClipboard(t *testing.T) {
	dir, _ := fakeTools(t, "xclip")
	tool, _ := Find(envIn(dir, "linux", nil))
	// No board file: the fake exits 1, as xclip does on an empty selection.
	if got, err := tool.Paste(context.Background()); got != "" || err != nil {
		t.Fatalf("paste = %q, %v", got, err)
	}
	if cleared, err := tool.ClearIfHolds(context.Background(), "123456"); cleared || err != nil {
		t.Fatalf("ClearIfHolds on empty = %v, %v", cleared, err)
	}
}

func TestStartClearerPassesCodeOnStdin(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	exe := filepath.Join(dir, "authcli")
	script := "#!/bin/sh\n{ echo \"args: $*\"; cat; } > " + out + ".tmp && mv " + out + ".tmp " + out + "\n"
	if err := os.WriteFile(exe, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := startClearer(exe, []string{ClearCommand}, "654321"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		b, err := os.ReadFile(out)
		if err == nil {
			if want := "args: " + ClearCommand + "\n654321"; string(b) != want {
				t.Fatalf("child saw %q, want %q", b, want)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the clearer never ran")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
