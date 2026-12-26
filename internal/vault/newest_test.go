package vault

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRestoreKeepNewest(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "src")
	vaultDir := filepath.Join(base, "vault")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	backupTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	newerFile := filepath.Join(src, "newer-in-backup.txt")
	olderFile := filepath.Join(src, "older-in-backup.txt")
	if err := os.WriteFile(newerFile, []byte("backup newer"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(olderFile, []byte("backup older"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(newerFile, backupTime, backupTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(olderFile, backupTime, backupTime); err != nil {
		t.Fatal(err)
	}
	if _, err := RunBackup(BackupRequest{
		VaultDir: vaultDir, VaultName: "t", Passphrase: "correct horse battery",
		Mode: "versioned", SourcePaths: []string{src},
	}); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(base, "dest")
	if err := os.MkdirAll(filepath.Join(dest, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Existing copy of newer-in-backup is older than the backup.
	oldExisting := filepath.Join(dest, "src", "newer-in-backup.txt")
	// Existing copy of older-in-backup is newer than the backup.
	newExisting := filepath.Join(dest, "src", "older-in-backup.txt")
	if err := os.WriteFile(oldExisting, []byte("disk older"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newExisting, []byte("disk newer"), 0o644); err != nil {
		t.Fatal(err)
	}
	older := backupTime.Add(-2 * time.Hour)
	newer := backupTime.Add(2 * time.Hour)
	if err := os.Chtimes(oldExisting, older, older); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(newExisting, newer, newer); err != nil {
		t.Fatal(err)
	}

	prev, err := RestoreSnapshotWithOptions(vaultDir, "", "correct horse battery", dest, RestoreOptions{Conflict: ConflictNewest, Preview: true})
	if err != nil {
		t.Fatal(err)
	}
	if prev.Overwrote != 1 || prev.Skipped != 1 {
		t.Fatalf("preview newest: overwritten=%d skipped=%d items=%+v", prev.Overwrote, prev.Skipped, prev.Items)
	}
	if b, _ := os.ReadFile(oldExisting); string(b) != "disk older" {
		t.Fatalf("preview changed disk: %q", b)
	}

	rep, err := RestoreSnapshotWithOptions(vaultDir, "", "correct horse battery", dest, RestoreOptions{Conflict: ConflictNewest})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Overwrote != 1 || rep.Skipped != 1 {
		t.Fatalf("restore newest: overwritten=%d skipped=%d items=%+v", rep.Overwrote, rep.Skipped, rep.Items)
	}
	if b, _ := os.ReadFile(oldExisting); string(b) != "backup newer" {
		t.Errorf("backup newer should replace older disk file, got %q", b)
	}
	if b, _ := os.ReadFile(newExisting); string(b) != "disk newer" {
		t.Errorf("newer disk file should be kept, got %q", b)
	}
	notes := map[string]string{}
	for _, it := range rep.Items {
		notes[filepath.Base(it.RelPath)] = it.Action + "|" + it.Note
	}
	if notes["newer-in-backup.txt"] != "overwrite|backup copy is newer; replaces the existing file" {
		t.Errorf("unexpected note for replaced file: %q", notes["newer-in-backup.txt"])
	}
	if notes["older-in-backup.txt"] != "skip|existing file is newer or the same age; kept unchanged" {
		t.Errorf("unexpected note for skipped file: %q", notes["older-in-backup.txt"])
	}
}
