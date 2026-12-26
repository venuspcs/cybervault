package vault

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestContinuousSlotRotation(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "src")
	vaultDir := filepath.Join(base, "vault")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func() *BackupResult {
		t.Helper()
		res, err := RunBackup(BackupRequest{VaultDir: vaultDir, Passphrase: "slot pass", Mode: ModeContinuous, SourcePaths: []string{src}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	r1 := run()
	if r1.Slot != SlotA || r1.BackupKind != "full" || r1.ModeNote != "Full backup 1 of 3 complete; Continuous Incremental activates once 3 full backups exist." {
		t.Fatalf("run1: slot=%s kind=%s note=%q", r1.Slot, r1.BackupKind, r1.ModeNote)
	}
	r2 := run()
	if r2.Slot != SlotB || r2.BackupKind != "full" || r2.ModeNote != "Full backup 2 of 3 complete; Continuous Incremental activates once 3 full backups exist." {
		t.Fatalf("run2: slot=%s kind=%s note=%q", r2.Slot, r2.BackupKind, r2.ModeNote)
	}
	r3 := run()
	if r3.Slot != SlotC || r3.BackupKind != "full" || r3.ModeNote != "Full backup 3 of 3 complete; Continuous Incremental is now active." {
		t.Fatalf("run3: slot=%s kind=%s note=%q", r3.Slot, r3.BackupKind, r3.ModeNote)
	}
	slotPath := func(id string) string { return filepath.Join(vaultDir, "snapshots", id+".cvm") }
	read := func(id string) string {
		b, err := os.ReadFile(slotPath(id))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	a0, b0, c0 := read(SlotA), read(SlotB), read(SlotC)
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("two"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Incremental passes cycle A -> B -> C -> A.
	r4 := run()
	if r4.Slot != SlotA || r4.BackupKind != "incremental" {
		t.Fatalf("run4: slot=%s kind=%s", r4.Slot, r4.BackupKind)
	}
	if read(SlotB) != b0 || read(SlotC) != c0 {
		t.Fatal("incremental pass on Slot A changed Slot B or Slot C")
	}
	if read(SlotA) == a0 {
		t.Fatal("Slot A was not updated")
	}
	a1 := read(SlotA)
	r5 := run()
	if r5.Slot != SlotB || r5.BackupKind != "incremental" {
		t.Fatalf("run5: slot=%s kind=%s", r5.Slot, r5.BackupKind)
	}
	if read(SlotA) != a1 || read(SlotC) != c0 {
		t.Fatal("incremental pass on Slot B changed Slot A or Slot C")
	}
	b1 := read(SlotB)
	r6 := run()
	if r6.Slot != SlotC || r6.BackupKind != "incremental" {
		t.Fatalf("run6: slot=%s kind=%s", r6.Slot, r6.BackupKind)
	}
	if read(SlotA) != a1 || read(SlotB) != b1 {
		t.Fatal("incremental pass on Slot C changed Slot A or Slot B")
	}
	r7 := run()
	if r7.Slot != SlotA || r7.BackupKind != "incremental" {
		t.Fatalf("run7: slot=%s kind=%s", r7.Slot, r7.BackupKind)
	}
	meta, err := LoadMeta(vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	if meta.FullSlots != 3 || meta.LastUpdatedSlot != SlotA || meta.NextSlot != SlotB {
		t.Fatalf("meta slots=%d last=%s next=%s", meta.FullSlots, meta.LastUpdatedSlot, meta.NextSlot)
	}
}

// A vault left at the earlier 2-slot setup gets its third full backup in Slot C
// before Continuous Incremental starts cycling.
func TestContinuousUpgradesTwoSlotVault(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "src")
	vaultDir := filepath.Join(base, "vault")
	_ = os.MkdirAll(src, 0o755)
	_ = os.WriteFile(filepath.Join(src, "a.txt"), []byte("one"), 0o644)
	for i := 0; i < 2; i++ {
		if _, err := RunBackup(BackupRequest{VaultDir: vaultDir, Passphrase: "slot pass", Mode: ModeContinuous, SourcePaths: []string{src}}); err != nil {
			t.Fatal(err)
		}
	}
	meta, err := LoadMeta(vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	meta.FullSlots = 2
	meta.NextSlot = SlotA // old 2-slot vaults pointed back at Slot A
	b, _ := json.MarshalIndent(meta, "", "  ")
	if err := os.WriteFile(filepath.Join(vaultDir, "vault.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := RunBackup(BackupRequest{VaultDir: vaultDir, Passphrase: "slot pass", Mode: ModeContinuous, SourcePaths: []string{src}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Slot != SlotC || res.BackupKind != "full" {
		t.Fatalf("upgrade run: slot=%s kind=%s", res.Slot, res.BackupKind)
	}
}
