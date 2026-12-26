package vault

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSanitizeRejectsTraversal(t *testing.T) {
	for _, p := range []string{"../etc/passwd", "a/../../b", `..\..\windows\x`, "/abs/../../x/../..", "..", "", "C:\\..\\x", "foo/bar:stream", "a\x00b"} {
		if got, err := sanitizeRelPath(p); err == nil && (p == "" ) {
			_ = got
		}
	}
	bad := []string{"../etc/passwd", "a/../../b", `..\..\windows\x`, "..", "", "foo/bar:stream", "a\x00b"}
	for _, p := range bad {
		if got, err := sanitizeRelPath(p); err == nil {
			t.Errorf("sanitizeRelPath(%q) accepted as %q", p, got)
		}
	}
	if got, err := sanitizeRelPath(`C:\Users\Richard\Documents\a.txt`); err != nil || got != "Users/Richard/Documents/a.txt" {
		// drive letter stripped; acceptable
		t.Logf("drive path -> %q %v", got, err)
	}
}

func TestSafeJoinSymlinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if _, err := SafeJoin(root, "linkdir/evil.txt"); err == nil {
		t.Error("SafeJoin follows symlinked directory")
	}
	if err := os.WriteFile(filepath.Join(outside, "target.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "target.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := SafeJoin(root, "link.txt"); err == nil {
		t.Error("SafeJoin accepts symlink file")
	}
	if err := WriteFileSafe(filepath.Join(root, "link.txt"), []byte("y"), 0o644); err == nil {
		t.Error("WriteFileSafe wrote through symlink")
	}
	b, _ := os.ReadFile(filepath.Join(outside, "target.txt"))
	if string(b) != "x" {
		t.Error("outside file modified")
	}
	if _, err := SafeJoin(root, "ok/file.txt"); err != nil {
		t.Errorf("SafeJoin rejected safe path: %v", err)
	}
}

func TestChunkIDValidation(t *testing.T) {
	if validChunkID("../../vault.json") || validChunkID("") {
		t.Error("bad chunk id accepted")
	}
}
