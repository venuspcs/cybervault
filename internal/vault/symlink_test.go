package vault

import (
	"os"
	"path/filepath"
	"testing"
)

func writeN(t *testing.T, dir string, n int) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := os.WriteFile(filepath.Join(dir, "f"+string(rune('a'+i%26))+string(rune('a'+i/26))+".txt"), []byte("data"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBackupFollowsSymlinkedSourceFolders(t *testing.T) {
	base := t.TempDir()
	library := filepath.Join(base, "Library", "backup")
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	writeN(t, filepath.Join(library, "Desktop"), 30)
	writeN(t, filepath.Join(library, "Downloads", "sub"), 40)
	// vault lives in the same parent as the real folders
	vaultDir := library
	for _, d := range []string{"Desktop", "Downloads"} {
		if err := os.Symlink(filepath.Join(library, d), filepath.Join(home, d)); err != nil {
			t.Fatal(err)
		}
	}
	// a symlinked sub-folder and a loop
	writeN(t, filepath.Join(base, "extra"), 5)
	if err := os.Symlink(filepath.Join(base, "extra"), filepath.Join(library, "Desktop", "extra-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(library, filepath.Join(library, "Downloads", "loop")); err != nil {
		t.Fatal(err)
	}

	res, err := RunBackup(BackupRequest{VaultDir: vaultDir, VaultName: "t", Passphrase: "pw pw pw", Mode: "continuous",
		SourcePaths: []string{filepath.Join(home, "Desktop"), filepath.Join(home, "Downloads")}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Snapshot.FileCount != 75 {
		t.Fatalf("expected 75 files through symlinked sources, got %d", res.Snapshot.FileCount)
	}
	meta, _ := LoadMeta(vaultDir)
	key, err := UnlockVault(meta, "pw pw pw")
	if err != nil {
		t.Fatal(err)
	}
	m, err := LoadManifest(vaultDir, res.Snapshot.ID, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, fe := range m.Files {
		if filepath.Base(fe.RelPath) == "vault.json" || len(fe.RelPath) > 6 && (fe.RelPath[:6] == "chunks" || fe.RelPath[:5] == "snaps") {
			t.Errorf("vault internal data was backed up: %s", fe.RelPath)
		}
	}

	// Second backup: vault internals now exist and the loop points at the vault parent.
	res2, err := RunBackup(BackupRequest{VaultDir: vaultDir, Passphrase: "pw pw pw", Mode: "continuous",
		SourcePaths: []string{library, filepath.Join(home, "Desktop")}})
	if err != nil {
		t.Fatal(err)
	}
	m2, err := LoadManifest(vaultDir, res2.Snapshot.ID, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, fe := range m2.Files {
		r := filepath.ToSlash(fe.RelPath)
		for _, bad := range []string{"vault.json", "chunks/", "snapshots/", "restore-bins/"} {
			if r == bad || len(r) >= len(bad) && r[:len(bad)] == bad {
				t.Errorf("vault internal backed up: %s", r)
			}
		}
	}
	if res2.Snapshot.FileCount < 75 {
		t.Errorf("second backup lost files: %d", res2.Snapshot.FileCount)
	}
}

func TestResolveVaultDir(t *testing.T) {
	v := t.TempDir()
	_ = os.MkdirAll(filepath.Join(v, "snapshots"), 0o755)
	_ = os.MkdirAll(filepath.Join(v, "chunks", "ab"), 0o755)
	_ = os.WriteFile(filepath.Join(v, "vault.json"), []byte("{}"), 0o600)
	for _, in := range []string{v, filepath.Join(v, "snapshots"), filepath.Join(v, "chunks"), filepath.Join(v, "chunks", "ab"), filepath.Join(v, "vault.json"), filepath.Join(v, "snapshots") + "/"} {
		if got := ResolveVaultDir(in); got != v {
			t.Errorf("ResolveVaultDir(%q) = %q, want %q", in, got, v)
		}
	}
	other := t.TempDir()
	if got := ResolveVaultDir(other); got != other {
		t.Errorf("unrelated folder changed: %q", got)
	}
}
