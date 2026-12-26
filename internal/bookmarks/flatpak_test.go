package bookmarks

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectFlatpakAndAccountBookmarks(t *testing.T) {
	home := t.TempDir()
	prof := filepath.Join(home, ".var", "app", "com.google.Chrome", "config", "google-chrome", "Default")
	if err := os.MkdirAll(prof, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prof, "AccountBookmarks"), []byte(`{"roots":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ff := filepath.Join(home, ".var", "app", "org.mozilla.firefox", ".mozilla", "firefox", "abc.default")
	_ = os.MkdirAll(ff, 0o755)
	_ = os.WriteFile(filepath.Join(ff, "places.sqlite"), []byte("x"), 0o600)
	snap := filepath.Join(home, "snap", "chromium", "common", "chromium", "Default")
	_ = os.MkdirAll(snap, 0o755)
	_ = os.WriteFile(filepath.Join(snap, "Bookmarks"), []byte(`{"roots":{}}`), 0o600)

	found := Detect(Roots{Home: home, ConfigDir: filepath.Join(home, ".config"), GOOS: "linux"})
	got := map[string]bool{}
	for _, p := range found {
		got[p.Browser+":"+p.Name] = true
	}
	for _, want := range []string{"chrome:Default", "firefox:abc.default", "chromium:Default"} {
		if !got[want] {
			t.Errorf("missing %s in %+v", want, got)
		}
	}
}
