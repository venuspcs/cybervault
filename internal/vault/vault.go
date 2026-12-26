package vault

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	cvcrypto "github.com/venuspcs/cybervault/internal/crypto"
	"github.com/venuspcs/cybervault/internal/version"
)

const (
	// ChunkSize is 1 MiB for block-level deduplication.
	ChunkSize = 1024 * 1024
	// VerifyTokenPlaintext is encrypted with the master key to verify passphrases on unlock.
	VerifyTokenPlaintext = "CYBERVAULT-KEY-CHECK-OK"
)

// Mode constants
const (
	ModeContinuous = "continuous"
	SlotA          = "slot-a"
	SlotB          = "slot-b"
	SlotC          = "slot-c"
	ModeVersioned  = "versioned"
)

// VaultMeta is stored in <vault_dir>/vault.json.
type VaultMeta struct {
	VaultID       string             `json:"vault_id"`
	Name          string             `json:"name"`
	AppVersion    string             `json:"app_version"`
	CreatedAt     string             `json:"created_at"`
	Mode          string             `json:"mode"` // "continuous" or "versioned"
	RetentionKeep int                `json:"retention_keep"`
	KDF           cvcrypto.KDFParams `json:"kdf"`
	VerifyToken   string             `json:"verify_token_hex"`
	// Continuous incremental rotation: full backups land in Slot A, Slot B, then Slot C;
	// afterwards incremental passes cycle through the three slots so the other slots
	// always stays untouched as the clean rollback copy.
	FullSlots         int    `json:"continuous_full_slots,omitempty"`
	NextSlot          string `json:"continuous_next_slot,omitempty"`
	LastUpdatedSlot   string `json:"continuous_last_slot,omitempty"`
}

// FileEntry describes a backed-up file inside a snapshot manifest.
type FileEntry struct {
	RelPath  string   `json:"rel_path"`
	OrigPath string   `json:"orig_path"`
	Size     int64    `json:"size"`
	ModTime     int64    `json:"mod_time_unix"`
	ModTimeNano int64    `json:"mod_time_nano,omitempty"`
	Mode     uint32   `json:"mode"`
	SHA256   string   `json:"sha256"`
	Chunks   []string `json:"chunks"` // ordered chunk SHA-256 hex IDs
}

// SnapshotManifest is stored encrypted as snapshots/<id>.cvm.
type SnapshotManifest struct {
	ID          string      `json:"id"`
	CreatedAt   string      `json:"created_at"`
	Mode        string      `json:"mode"`
	Immutable   bool        `json:"immutable"`
	FileCount   int         `json:"file_count"`
	TotalBytes  int64       `json:"total_bytes"`
	StoredBytes int64       `json:"stored_bytes"`
	NewChunks   int         `json:"new_chunks"`
	ReusedChunks int        `json:"reused_chunks"`
	Files       []FileEntry `json:"files"`
}

// SnapshotSummary is stored unencrypted in snapshots/index.json for quick listing.
type SnapshotSummary struct {
	ID           string  `json:"id"`
	CreatedAt    string  `json:"created_at"`
	Mode         string  `json:"mode"`
	Immutable    bool    `json:"immutable"`
	FileCount    int     `json:"file_count"`
	TotalBytes   int64   `json:"total_bytes"`
	StoredBytes  int64   `json:"stored_bytes"`
	NewChunks    int     `json:"new_chunks"`
	ReusedChunks int     `json:"reused_chunks"`
	DedupRatio   float64 `json:"dedup_ratio"`
	// RestoreRoot is the folder that, used as the restore destination, puts every
	// backed-up file back where it came from. SourcePaths are the folders/files backed up.
	RestoreRoot string   `json:"restore_root,omitempty"`
	SourcePaths []string `json:"source_paths,omitempty"`
}

// SnapshotIndex is snapshots/index.json.
type SnapshotIndex struct {
	Snapshots []SnapshotSummary `json:"snapshots"`
}

// BackupRequest holds inputs for running a backup job.
type BackupRequest struct {
	VaultDir      string   `json:"vault_dir"`
	VaultName     string   `json:"vault_name"`
	Passphrase    string   `json:"passphrase"`
	Mode          string   `json:"mode"` // "continuous" or "versioned"
	RetentionKeep int      `json:"retention_keep"`
	SourcePaths   []string `json:"source_paths"`
	BaseRoot      string   `json:"base_root"`
	AutoVerify    bool     `json:"auto_verify"`
}

// BackupResult summarizes a completed backup run.
type BackupResult struct {
	VaultID          string           `json:"vault_id"`
	VaultDir         string           `json:"vault_dir"`
	Snapshot         SnapshotSummary  `json:"snapshot"`
	PortableBundled  []string         `json:"portable_bundled"`
	Verification     *VerifyResult    `json:"verification,omitempty"`
	RecoveryKey      string           `json:"recovery_key,omitempty"`
	DurationMs       int64            `json:"duration_ms"`
	Slot             string           `json:"slot,omitempty"`
	BackupKind       string           `json:"backup_kind,omitempty"` // "full" or "incremental"
	ModeNote         string           `json:"mode_note,omitempty"`
}

// VerifyResult reports the outcome of chunk SHA-256 + decrypt verification.
type VerifyResult struct {
	VaultDir        string   `json:"vault_dir"`
	CheckedAt       string   `json:"checked_at"`
	SnapshotsChecked int     `json:"snapshots_checked"`
	ChunksChecked   int      `json:"chunks_checked"`
	BytesVerified   int64    `json:"bytes_verified"`
	Healthy         bool     `json:"healthy"`
	CorruptedChunks []string `json:"corrupted_chunks"`
	AffectedFiles   []string `json:"affected_files"`
	Errors          []string `json:"errors"`
}

// InitOrOpenVault initializes a new vault or unlocks an existing one, returning (meta, masterKey).
func InitOrOpenVault(vaultDir, name, passphrase, mode string, retentionKeep int) (*VaultMeta, []byte, error) {
	if strings.TrimSpace(passphrase) == "" {
		return nil, nil, errors.New("passphrase is required")
	}
	if mode != ModeVersioned {
		mode = ModeContinuous
	}
	if retentionKeep <= 0 {
		retentionKeep = 10
	}
	metaPath := filepath.Join(vaultDir, "vault.json")
	if data, err := os.ReadFile(metaPath); err == nil {
		var meta VaultMeta
		if err := json.Unmarshal(data, &meta); err != nil {
			return nil, nil, fmt.Errorf("corrupted vault.json: %w", err)
		}
		key, err := UnlockVault(&meta, passphrase)
		if err != nil {
			return nil, nil, err
		}
		return &meta, key, nil
	}

	if err := os.MkdirAll(filepath.Join(vaultDir, "chunks"), 0o700); err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(filepath.Join(vaultDir, "snapshots"), 0o700); err != nil {
		return nil, nil, err
	}

	salt, err := cvcrypto.RandomBytes(cvcrypto.SaltSize)
	if err != nil {
		return nil, nil, err
	}
	idBytes, err := cvcrypto.RandomBytes(8)
	if err != nil {
		return nil, nil, err
	}
	key, err := cvcrypto.DeriveKey(passphrase, salt, cvcrypto.DefaultPBKDF2Iterations)
	if err != nil {
		return nil, nil, err
	}
	token, err := cvcrypto.EncryptChunk(key, []byte(VerifyTokenPlaintext), []byte("verify-token"))
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(name) == "" {
		name = filepath.Base(vaultDir)
	}
	meta := &VaultMeta{
		VaultID:       "CV-" + strings.ToUpper(hex.EncodeToString(idBytes)),
		Name:          name,
		AppVersion:    version.Version(),
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		Mode:          mode,
		RetentionKeep: retentionKeep,
		KDF: cvcrypto.KDFParams{
			Algorithm:  "PBKDF2-HMAC-SHA256",
			Iterations: cvcrypto.DefaultPBKDF2Iterations,
			SaltHex:    hex.EncodeToString(salt),
		},
		VerifyToken: hex.EncodeToString(token),
	}
	b, _ := json.MarshalIndent(meta, "", "  ")
	if err := os.WriteFile(metaPath, b, 0o600); err != nil {
		return nil, nil, err
	}
	return meta, key, nil
}

// UnlockVault derives or parses the master key (accepts passphrase or CVRK-... recovery key) and verifies it.
func UnlockVault(meta *VaultMeta, passphraseOrRecoveryKey string) ([]byte, error) {
	var key []byte
	var err error
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(passphraseOrRecoveryKey)), "CVRK-") {
		key, err = cvcrypto.ParseRecoveryKey(passphraseOrRecoveryKey)
		if err != nil {
			return nil, err
		}
	} else {
		salt, err := hex.DecodeString(meta.KDF.SaltHex)
		if err != nil {
			return nil, errors.New("corrupted vault salt")
		}
		key, err = cvcrypto.DeriveKey(passphraseOrRecoveryKey, salt, meta.KDF.Iterations)
		if err != nil {
			return nil, err
		}
	}
	tokenBlob, err := hex.DecodeString(meta.VerifyToken)
	if err != nil {
		return nil, errors.New("corrupted verify token")
	}
	pt, err := cvcrypto.DecryptChunk(key, tokenBlob, []byte("verify-token"))
	if err != nil || string(pt) != VerifyTokenPlaintext {
		return nil, errors.New("incorrect vault passphrase or recovery key")
	}
	return key, nil
}

// LoadMeta reads vault.json from vaultDir.
func LoadMeta(vaultDir string) (*VaultMeta, error) {
	data, err := os.ReadFile(filepath.Join(vaultDir, "vault.json"))
	if err != nil {
		return nil, err
	}
	var meta VaultMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, err
	}
	return &meta, nil
}

// RunBackup executes a deduplicated, compressed, AES-256-GCM encrypted backup.
func RunBackup(req BackupRequest) (*BackupResult, error) {
	req.VaultDir = ResolveVaultDir(req.VaultDir)
	start := time.Now()
	if strings.TrimSpace(req.VaultDir) == "" {
		return nil, errors.New("vault_dir is required")
	}
	if len(req.SourcePaths) == 0 {
		return nil, errors.New("at least one source path is required")
	}
	mode := req.Mode
	if mode != ModeVersioned {
		mode = ModeContinuous
	}

	meta, key, err := InitOrOpenVault(req.VaultDir, req.VaultName, req.Passphrase, mode, req.RetentionKeep)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	// Collect all files to back up
	type fileToBackup struct {
		absPath string
		relPath string
		info    os.FileInfo
	}
	var collected []fileToBackup
	seenRel := map[string]bool{}

	vaultReal := realPath(req.VaultDir)
	visitedDirs := map[string]bool{}
	for _, sp := range req.SourcePaths {
		clean := filepath.Clean(strings.TrimSpace(sp))
		if clean == "" || clean == "." && strings.TrimSpace(sp) == "" {
			continue
		}
		// Follow symlinks: on some systems ~/Desktop, ~/Downloads and similar are
		// symlinks to another drive. Lstat would see a symlink and skip the tree.
		real := realPath(clean)
		fi, err := os.Stat(real)
		if err != nil {
			continue
		}
		if !fi.IsDir() {
			if !fi.Mode().IsRegular() || insideVaultInternals(real, vaultReal) {
				continue
			}
			rel := computeRelPath(req.BaseRoot, clean)
			if !seenRel[rel] {
				seenRel[rel] = true
				collected = append(collected, fileToBackup{absPath: real, relPath: rel, info: fi})
			}
			continue
		}
		base := req.BaseRoot
		if base == "" {
			base = filepath.Dir(clean)
		}
		walkFollow(real, clean, vaultReal, visitedDirs, func(logical, realFile string, info os.FileInfo) {
			rel := computeRelPath(base, logical)
			if !seenRel[rel] {
				seenRel[rel] = true
				collected = append(collected, fileToBackup{absPath: realFile, relPath: rel, info: info})
			}
		})
	}

	if len(collected) == 0 {
		return nil, errors.New("no readable files found in source_paths")
	}

	// Continuous mode: decide which slot this pass writes and whether it is a
	// full backup (first three passes) or an incremental pass (afterwards).
	slot := ""
	kind := ""
	modeNote := ""
	if mode == ModeContinuous {
		if meta.FullSlots == 0 {
			if _, err := os.Stat(filepath.Join(req.VaultDir, "snapshots", "active.cvm")); err == nil {
				// Vaults made before slots existed keep their "active" snapshot as Slot A.
				if old, err := LoadManifest(req.VaultDir, "active", key); err == nil {
					old.ID = SlotA
					_ = SaveManifest(req.VaultDir, old, key)
					meta.FullSlots = 1
				}
			}
		}
		switch {
		case meta.FullSlots <= 0:
			slot, kind = SlotA, "full"
		case meta.FullSlots == 1:
			slot, kind = SlotB, "full"
		case meta.FullSlots == 2:
			// Also upgrades vaults that finished the earlier 2-slot setup.
			slot, kind = SlotC, "full"
		default:
			kind = "incremental"
			slot = meta.NextSlot
			if slot != SlotA && slot != SlotB && slot != SlotC {
				slot = SlotA
			}
		}
	}

	// Incremental passes reuse unchanged files from the slot being updated.
	prevFiles := map[string]FileEntry{}
	if kind == "incremental" {
		if prev, err := LoadManifest(req.VaultDir, slot, key); err == nil {
			for _, f := range prev.Files {
				prevFiles[f.RelPath] = f
			}
		}
	}
	_ = modeNote

	var entries []FileEntry
	var totalBytes int64
	var storedBytes int64
	newChunks := 0
	reusedChunks := 0

	for _, item := range collected {
		totalBytes += item.info.Size()
		if prev, ok := prevFiles[item.relPath]; ok && prev.Size == item.info.Size() && prev.ModTimeNano != 0 && prev.ModTimeNano == item.info.ModTime().UnixNano() {
			// Check all chunks still exist
			allExist := true
			for _, cid := range prev.Chunks {
				if _, err := os.Stat(ChunkPath(req.VaultDir, cid)); err != nil {
					allExist = false
					break
				}
			}
			if allExist {
				reusedChunks += len(prev.Chunks)
				entries = append(entries, prev)
				continue
			}
		}

		fe, nc, rc, sb, err := backupOneFile(req.VaultDir, key, item.absPath, item.relPath, item.info)
		if err != nil {
			return nil, fmt.Errorf("backup %s: %w", item.absPath, err)
		}
		newChunks += nc
		reusedChunks += rc
		storedBytes += sb
		entries = append(entries, fe)
	}

	// Continuous mode keeps files from the previous active snapshot that this
	// run does not touch (for example documents stay when only bookmarks are
	// backed up). Carried-over entries stay only while all chunks exist.
	if kind == "incremental" && len(prevFiles) > 0 {
		inNew := map[string]bool{}
		for _, e := range entries {
			inNew[e.RelPath] = true
		}
		for rel, prev := range prevFiles {
			if inNew[rel] {
				continue
			}
			ok := true
			for _, cid := range prev.Chunks {
				if _, err := os.Stat(ChunkPath(req.VaultDir, cid)); err != nil {
					ok = false
					break
				}
			}
			if ok {
				entries = append(entries, prev)
				totalBytes += prev.Size
				reusedChunks += len(prev.Chunks)
			}
		}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].RelPath < entries[j].RelPath })

	snapID := "active"
	immutable := false
	if mode == ModeContinuous {
		snapID = slot
	}
	if mode == ModeVersioned {
		randSuffix, _ := cvcrypto.RandomBytes(3)
		snapID = fmt.Sprintf("snap-%s-%s", time.Now().UTC().Format("20060102-150405"), hex.EncodeToString(randSuffix))
		immutable = true
	}

	manifest := SnapshotManifest{
		ID:           snapID,
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
		Mode:         mode,
		Immutable:    immutable,
		FileCount:    len(entries),
		TotalBytes:   totalBytes,
		StoredBytes:  storedBytes,
		NewChunks:    newChunks,
		ReusedChunks: reusedChunks,
		Files:        entries,
	}

	if err := SaveManifest(req.VaultDir, &manifest, key); err != nil {
		return nil, err
	}
	if mode == ModeContinuous {
		switch {
		case kind == "full" && slot == SlotA:
			meta.FullSlots = 1
			meta.NextSlot = SlotB
			modeNote = "Full backup 1 of 3 complete; Continuous Incremental activates once 3 full backups exist."
		case kind == "full" && slot == SlotB:
			meta.FullSlots = 2
			meta.NextSlot = SlotC
			modeNote = "Full backup 2 of 3 complete; Continuous Incremental activates once 3 full backups exist."
		case kind == "full" && slot == SlotC:
			meta.FullSlots = 3
			meta.NextSlot = SlotA
			modeNote = "Full backup 3 of 3 complete; Continuous Incremental is now active."
		default:
			switch slot {
			case SlotA:
				meta.NextSlot = SlotB
			case SlotB:
				meta.NextSlot = SlotC
			default:
				meta.NextSlot = SlotA
			}
			others := []string{}
			for _, sl := range []string{SlotA, SlotB, SlotC} {
				if sl != slot {
					others = append(others, "Slot "+strings.ToUpper(sl[len(sl)-1:]))
				}
			}
			modeNote = fmt.Sprintf("Continuous Incremental updated Slot %s; %s stay untouched as clean rollback copies.", strings.ToUpper(slot[len(slot)-1:]), strings.Join(others, " and "))
		}
		meta.LastUpdatedSlot = slot
		if b, err := json.MarshalIndent(meta, "", "  "); err == nil {
			_ = os.WriteFile(filepath.Join(req.VaultDir, "vault.json"), b, 0o600)
		}
		// Keep "active" as an alias of the slot just written for the virtual drive.
		alias := manifest
		alias.ID = "active"
		_ = SaveManifest(req.VaultDir, &alias, key)
	}

	var dedupRatio float64
	if totalBytes > 0 {
		dedupRatio = 1.0 - (float64(storedBytes) / float64(totalBytes))
		if dedupRatio < 0 {
			dedupRatio = 0
		}
	}
	summary := SnapshotSummary{
		ID:           manifest.ID,
		CreatedAt:    manifest.CreatedAt,
		Mode:         manifest.Mode,
		Immutable:    manifest.Immutable,
		FileCount:    manifest.FileCount,
		TotalBytes:   manifest.TotalBytes,
		StoredBytes:  manifest.StoredBytes,
		NewChunks:    manifest.NewChunks,
		ReusedChunks: manifest.ReusedChunks,
		DedupRatio:   dedupRatio,
		RestoreRoot:  restoreRootFor(req, manifest.Files),
		SourcePaths:  cleanSources(req.SourcePaths),
	}

	if err := updateSnapshotIndex(req.VaultDir, summary, meta.RetentionKeep); err != nil {
		return nil, err
	}

	bundled, _ := BundlePortableRestorer(req.VaultDir)

	res := &BackupResult{
		VaultID:         meta.VaultID,
		VaultDir:        req.VaultDir,
		Snapshot:        summary,
		PortableBundled: bundled,
		RecoveryKey:     cvcrypto.FormatRecoveryKey(key),
		DurationMs:      time.Since(start).Milliseconds(),
		Slot:            slot,
		BackupKind:      kind,
		ModeNote:        modeNote,
	}

	if req.AutoVerify {
		vr, err := VerifyVault(req.VaultDir, req.Passphrase)
		if err == nil {
			res.Verification = vr
		}
	}

	return res, nil
}

func computeRelPath(baseRoot, absPath string) string {
	if baseRoot != "" {
		if rel, err := filepath.Rel(baseRoot, absPath); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.Base(absPath)
}

func backupOneFile(vaultDir string, key []byte, absPath, relPath string, info os.FileInfo) (FileEntry, int, int, int64, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return FileEntry{}, 0, 0, 0, err
	}
	defer f.Close()

	fileHasher := sha256.New()
	var chunks []string
	newChunks := 0
	reusedChunks := 0
	var storedBytes int64

	buf := make([]byte, ChunkSize)
	for {
		n, readErr := io.ReadFull(f, buf)
		if n > 0 {
			raw := buf[:n]
			fileHasher.Write(raw)
			sum := sha256.Sum256(raw)
			cid := hex.EncodeToString(sum[:])
			chunks = append(chunks, cid)

			cp := ChunkPath(vaultDir, cid)
			if st, err := os.Stat(cp); err == nil && st.Size() > 0 {
				reusedChunks++
			} else {
				compressed, err := compressBytes(raw)
				if err != nil {
					return FileEntry{}, 0, 0, 0, err
				}
				enc, err := cvcrypto.EncryptChunk(key, compressed, []byte(cid))
				if err != nil {
					return FileEntry{}, 0, 0, 0, err
				}
				if err := os.MkdirAll(filepath.Dir(cp), 0o700); err != nil {
					return FileEntry{}, 0, 0, 0, err
				}
				if err := os.WriteFile(cp, enc, 0o444); err != nil {
					return FileEntry{}, 0, 0, 0, err
				}
				newChunks++
				storedBytes += int64(len(enc))
			}
		}
		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
		if readErr != nil {
			return FileEntry{}, 0, 0, 0, readErr
		}
	}

	return FileEntry{
		RelPath:  relPath,
		OrigPath: absPath,
		Size:     info.Size(),
		ModTime:     info.ModTime().Unix(),
		ModTimeNano: info.ModTime().UnixNano(),
		Mode:     uint32(info.Mode().Perm()),
		SHA256:   hex.EncodeToString(fileHasher.Sum(nil)),
		Chunks:   chunks,
	}, newChunks, reusedChunks, storedBytes, nil
}

// ChunkPath returns the content-addressed path of a chunk inside a vault.
func ChunkPath(vaultDir, chunkID string) string {
	prefix := "00"
	if len(chunkID) >= 2 {
		prefix = chunkID[:2]
	}
	return filepath.Join(vaultDir, "chunks", prefix, chunkID+".cvc")
}

// SaveManifest encrypts and writes a snapshot manifest.
func SaveManifest(vaultDir string, m *SnapshotManifest, key []byte) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	comp, err := compressBytes(raw)
	if err != nil {
		return err
	}
	enc, err := cvcrypto.EncryptChunk(key, comp, []byte("manifest:"+m.ID))
	if err != nil {
		return err
	}
	p := filepath.Join(vaultDir, "snapshots", m.ID+".cvm")
	// If overwriting active manifest, ensure writable
	_ = os.Chmod(p, 0o600)
	perm := os.FileMode(0o600)
	if m.Immutable {
		perm = 0o444
	}
	if err := os.WriteFile(p, enc, perm); err != nil {
		return err
	}
	return nil
}

// LoadManifest decrypts and parses a snapshot manifest.
func LoadManifest(vaultDir, snapID string, key []byte) (*SnapshotManifest, error) {
	if strings.Contains(snapID, "/") || strings.Contains(snapID, "\\") || strings.Contains(snapID, "..") {
		return nil, errors.New("invalid snapshot ID")
	}
	p := filepath.Join(vaultDir, "snapshots", snapID+".cvm")
	enc, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	comp, err := cvcrypto.DecryptChunk(key, enc, []byte("manifest:"+snapID))
	if err != nil {
		return nil, err
	}
	raw, err := decompressBytes(comp)
	if err != nil {
		return nil, err
	}
	var m SnapshotManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// ListSnapshots returns all snapshot summaries from snapshots/index.json.
func ListSnapshots(vaultDir string) ([]SnapshotSummary, error) {
	vaultDir = ResolveVaultDir(vaultDir)
	data, err := os.ReadFile(filepath.Join(vaultDir, "snapshots", "index.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var idx SnapshotIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		return nil, err
	}
	return idx.Snapshots, nil
}

func updateSnapshotIndex(vaultDir string, summary SnapshotSummary, retentionKeep int) error {
	snaps, _ := ListSnapshots(vaultDir)
	var updated []SnapshotSummary
	for _, s := range snaps {
		if s.ID == summary.ID {
			continue
		}
		updated = append(updated, s)
	}
	updated = append(updated, summary)

	// Apply retention policy to immutable versioned snapshots (keep newest retentionKeep)
	if retentionKeep > 0 {
		var versioned []SnapshotSummary
		var others []SnapshotSummary
		for _, s := range updated {
			if s.Immutable {
				versioned = append(versioned, s)
			} else {
				others = append(others, s)
			}
		}
		sort.Slice(versioned, func(i, j int) bool { return versioned[i].CreatedAt < versioned[j].CreatedAt })
		if len(versioned) > retentionKeep {
			toDrop := versioned[:len(versioned)-retentionKeep]
			versioned = versioned[len(versioned)-retentionKeep:]
			for _, old := range toDrop {
				p := filepath.Join(vaultDir, "snapshots", old.ID+".cvm")
				_ = os.Chmod(p, 0o600)
				_ = os.Remove(p)
			}
		}
		updated = append(others, versioned...)
	}

	idx := SnapshotIndex{Snapshots: updated}
	b, _ := json.MarshalIndent(idx, "", "  ")
	return os.WriteFile(filepath.Join(vaultDir, "snapshots", "index.json"), b, 0o600)
}

// ReadFileBytes decrypts and reassembles a single file from a snapshot manifest.
func ReadFileBytes(vaultDir string, key []byte, fe FileEntry) ([]byte, error) {
	var out bytes.Buffer
	hasher := sha256.New()
	for _, cid := range fe.Chunks {
		raw, err := ReadAndVerifyChunk(vaultDir, key, cid)
		if err != nil {
			return nil, fmt.Errorf("chunk %s: %w", cid, err)
		}
		out.Write(raw)
		hasher.Write(raw)
	}
	if fe.SHA256 != "" && hex.EncodeToString(hasher.Sum(nil)) != fe.SHA256 {
		return nil, errors.New("restored file SHA-256 mismatch")
	}
	return out.Bytes(), nil
}

// ReadAndVerifyChunk decrypts, decompresses, and checks the SHA-256 of a chunk.
func validChunkID(cid string) bool {
	if len(cid) != 64 {
		return false
	}
	for _, c := range cid {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func ReadAndVerifyChunk(vaultDir string, key []byte, cid string) ([]byte, error) {
	if !validChunkID(cid) {
		return nil, errors.New("invalid chunk id in manifest")
	}
	enc, err := os.ReadFile(ChunkPath(vaultDir, cid))
	if err != nil {
		return nil, err
	}
	comp, err := cvcrypto.DecryptChunk(key, enc, []byte(cid))
	if err != nil {
		return nil, err
	}
	raw, err := decompressBytes(comp)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != cid {
		return nil, errors.New("decrypted chunk SHA-256 mismatch")
	}
	return raw, nil
}

// WriteActiveFile adds or updates a single file inside the "active" continuous vault (used by WebDAV R/W mount).
func WriteActiveFile(vaultDir string, key []byte, relPath string, data []byte) error {
	cleanRel, err := sanitizeRelPath(relPath)
	if err != nil {
		return err
	}
	manifest, err := LoadManifest(vaultDir, "active", key)
	if err != nil {
		manifest = &SnapshotManifest{
			ID:        "active",
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
			Mode:      ModeContinuous,
			Immutable: false,
		}
	}

	// Chunk and store data
	fileHasher := sha256.New()
	var chunks []string
	for off := 0; off < len(data); off += ChunkSize {
		end := off + ChunkSize
		if end > len(data) {
			end = len(data)
		}
		raw := data[off:end]
		fileHasher.Write(raw)
		sum := sha256.Sum256(raw)
		cid := hex.EncodeToString(sum[:])
		chunks = append(chunks, cid)

		cp := ChunkPath(vaultDir, cid)
		if _, err := os.Stat(cp); err != nil {
			comp, err := compressBytes(raw)
			if err != nil {
				return err
			}
			enc, err := cvcrypto.EncryptChunk(key, comp, []byte(cid))
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(cp), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(cp, enc, 0o444); err != nil {
				return err
			}
		}
	}

	newEntry := FileEntry{
		RelPath: cleanRel,
		Size:    int64(len(data)),
		ModTime: time.Now().Unix(),
		Mode:    0o644,
		SHA256:  hex.EncodeToString(fileHasher.Sum(nil)),
		Chunks:  chunks,
	}

	replaced := false
	for i := range manifest.Files {
		if manifest.Files[i].RelPath == cleanRel {
			manifest.Files[i] = newEntry
			replaced = true
			break
		}
	}
	if !replaced {
		manifest.Files = append(manifest.Files, newEntry)
	}
	manifest.FileCount = len(manifest.Files)
	var total int64
	for _, f := range manifest.Files {
		total += f.Size
	}
	manifest.TotalBytes = total
	manifest.CreatedAt = time.Now().UTC().Format(time.RFC3339)

	if err := SaveManifest(vaultDir, manifest, key); err != nil {
		return err
	}
	return updateSnapshotIndex(vaultDir, SnapshotSummary{
		ID:         manifest.ID,
		CreatedAt:  manifest.CreatedAt,
		Mode:       manifest.Mode,
		Immutable:  false,
		FileCount:  manifest.FileCount,
		TotalBytes: manifest.TotalBytes,
	}, 0)
}

// DeleteActiveFile removes a file from the "active" continuous vault (used by WebDAV R/W mount).
func DeleteActiveFile(vaultDir string, key []byte, relPath string) error {
	cleanRel, err := sanitizeRelPath(relPath)
	if err != nil {
		return err
	}
	manifest, err := LoadManifest(vaultDir, "active", key)
	if err != nil {
		return err
	}
	var kept []FileEntry
	found := false
	for _, f := range manifest.Files {
		if f.RelPath == cleanRel || strings.HasPrefix(f.RelPath, cleanRel+"/") {
			found = true
			continue
		}
		kept = append(kept, f)
	}
	if !found {
		return os.ErrNotExist
	}
	manifest.Files = kept
	manifest.FileCount = len(kept)
	var total int64
	for _, f := range kept {
		total += f.Size
	}
	manifest.TotalBytes = total
	manifest.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := SaveManifest(vaultDir, manifest, key); err != nil {
		return err
	}
	return updateSnapshotIndex(vaultDir, SnapshotSummary{
		ID:         manifest.ID,
		CreatedAt:  manifest.CreatedAt,
		Mode:       manifest.Mode,
		Immutable:  false,
		FileCount:  manifest.FileCount,
		TotalBytes: manifest.TotalBytes,
	}, 0)
}

// Conflict policies for restore.
const (
	ConflictSkip      = "skip"      // never overwrite an existing file (default, safest)
	ConflictKeepBoth  = "keep-both" // write the restored copy beside the existing file
	ConflictOverwrite = "overwrite" // replace the existing regular file
	ConflictNewest    = "newest"    // replace only when the backed-up file is newer
)

// RestoreOptions controls conflict handling and preview.
type RestoreOptions struct {
	Conflict string `json:"conflict"`
	Preview  bool   `json:"preview"`
}

// RestoreItem describes one file in a restore preview or result.
type RestoreItem struct {
	RelPath string `json:"rel_path"`
	OutPath string `json:"out_path"`
	Size    int64  `json:"size"`
	Action  string `json:"action"` // "write", "skip", "keep-both", "overwrite", "blocked"
	Note    string `json:"note,omitempty"`
}

// RestoreReport summarizes a restore or preview.
type RestoreReport struct {
	SnapshotID string        `json:"snapshot_id"`
	DestDir    string        `json:"dest_dir"`
	Preview    bool          `json:"preview"`
	Conflict   string        `json:"conflict"`
	Written    int           `json:"written"`
	Skipped    int           `json:"skipped"`
	KeptBoth   int           `json:"kept_both"`
	Overwrote  int           `json:"overwritten"`
	Blocked    int           `json:"blocked"`
	Bytes      int64         `json:"bytes"`
	Items      []RestoreItem `json:"items"`
}

// RestoreSnapshot decrypts and restores files from a snapshot into destDir.
// Existing files are never overwritten (safe default).
func RestoreSnapshot(vaultDir, snapID, passphraseOrKey, destDir string) (int, int64, error) {
	rep, err := RestoreSnapshotWithOptions(vaultDir, snapID, passphraseOrKey, destDir, RestoreOptions{Conflict: ConflictSkip})
	if rep == nil {
		return 0, 0, err
	}
	return rep.Written + rep.KeptBoth + rep.Overwrote, rep.Bytes, err
}

// BackupModTime returns the modification time stored for a backed-up file.
func BackupModTime(fe FileEntry) time.Time {
	if fe.ModTimeNano != 0 {
		return time.Unix(0, fe.ModTimeNano)
	}
	return time.Unix(fe.ModTime, 0)
}

func normalizeConflict(c string) string {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case ConflictKeepBoth:
		return ConflictKeepBoth
	case ConflictOverwrite:
		return ConflictOverwrite
	case ConflictNewest:
		return ConflictNewest
	default:
		return ConflictSkip
	}
}

// SafeJoin joins a sanitized relative path under root and refuses any path that
// escapes root or passes through a symlinked directory or file.
func SafeJoin(root, rel string) (string, error) {
	safeRel, err := sanitizeRelPath(rel)
	if err != nil {
		return "", err
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	out := filepath.Join(rootAbs, filepath.FromSlash(safeRel))
	if !strings.HasPrefix(out, rootAbs+string(os.PathSeparator)) {
		return "", fmt.Errorf("path traversal blocked: %s", rel)
	}
	// Walk every component below root and refuse symlinks (symlink attacks).
	cur := rootAbs
	parts := strings.Split(filepath.FromSlash(safeRel), string(os.PathSeparator))
	for _, part := range parts {
		cur = filepath.Join(cur, part)
		st, lerr := os.Lstat(cur)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				break
			}
			return "", lerr
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing to write through symlink at %s", cur)
		}
	}
	return out, nil
}

// keepBothPath returns a non-existing sibling name like "file (CyberVault restored 1).txt".
func keepBothPath(p string) string {
	ext := filepath.Ext(p)
	base := strings.TrimSuffix(p, ext)
	for i := 1; i < 10000; i++ {
		cand := fmt.Sprintf("%s (CyberVault restored %d)%s", base, i, ext)
		if _, err := os.Lstat(cand); os.IsNotExist(err) {
			return cand
		}
	}
	return fmt.Sprintf("%s (CyberVault restored %d)%s", base, time.Now().UnixNano(), ext)
}

// WriteFileSafe writes data to outPath without following a symlink at the final component.
func WriteFileSafe(outPath string, data []byte, perm os.FileMode) error {
	if st, err := os.Lstat(outPath); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to overwrite symlink at %s", outPath)
	}
	f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|noFollowFlag, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// RestoreSnapshotWithOptions restores with conflict handling, or previews without writing.
func RestoreSnapshotWithOptions(vaultDir, snapID, passphraseOrKey, destDir string, opts RestoreOptions) (*RestoreReport, error) {
	vaultDir = ResolveVaultDir(vaultDir)
	meta, err := LoadMeta(vaultDir)
	if err != nil {
		return nil, err
	}
	key, err := UnlockVault(meta, passphraseOrKey)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	if snapID == "" {
		snaps, err := ListSnapshots(vaultDir)
		if err != nil || len(snaps) == 0 {
			return nil, errors.New("no snapshots found in vault")
		}
		snapID = snaps[len(snaps)-1].ID
	}
	manifest, err := LoadManifest(vaultDir, snapID, key)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(destDir) == "" {
		return nil, errors.New("restore destination directory is required")
	}
	cleanDest, err := filepath.Abs(destDir)
	if err != nil {
		return nil, err
	}
	if st, lerr := os.Lstat(cleanDest); lerr == nil && st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("restore destination %s is a symlink; choose a real folder", cleanDest)
	}
	if !opts.Preview {
		if err := os.MkdirAll(cleanDest, 0o755); err != nil {
			return nil, err
		}
	}
	conflict := normalizeConflict(opts.Conflict)
	rep := &RestoreReport{SnapshotID: snapID, DestDir: cleanDest, Preview: opts.Preview, Conflict: conflict, Items: []RestoreItem{}}

	for _, fe := range manifest.Files {
		item := RestoreItem{RelPath: fe.RelPath, Size: fe.Size}
		outPath, err := SafeJoin(cleanDest, fe.RelPath)
		if err != nil {
			item.Action = "blocked"
			item.Note = err.Error()
			rep.Blocked++
			rep.Items = append(rep.Items, item)
			continue
		}
		item.OutPath = outPath
		exists := false
		var existingMod time.Time
		if st, lerr := os.Lstat(outPath); lerr == nil {
			if st.IsDir() {
				item.Action = "blocked"
				item.Note = "a folder already uses this name"
				rep.Blocked++
				rep.Items = append(rep.Items, item)
				continue
			}
			exists = true
			existingMod = st.ModTime()
		}
		target := outPath
		switch {
		case !exists:
			item.Action = "write"
		case conflict == ConflictNewest:
			if BackupModTime(fe).After(existingMod) {
				item.Action = "overwrite"
				item.Note = "backup copy is newer; replaces the existing file"
			} else {
				item.Action = "skip"
				item.Note = "existing file is newer or the same age; kept unchanged"
				rep.Skipped++
				rep.Items = append(rep.Items, item)
				continue
			}
		case conflict == ConflictSkip:
			item.Action = "skip"
			item.Note = "file already exists; kept unchanged"
			rep.Skipped++
			rep.Items = append(rep.Items, item)
			continue
		case conflict == ConflictKeepBoth:
			item.Action = "keep-both"
			target = keepBothPath(outPath)
			item.OutPath = target
		default:
			item.Action = "overwrite"
		}
		if opts.Preview {
			switch item.Action {
			case "write":
				rep.Written++
			case "keep-both":
				rep.KeptBoth++
			case "overwrite":
				rep.Overwrote++
			}
			rep.Items = append(rep.Items, item)
			continue
		}
		data, err := ReadFileBytes(vaultDir, key, fe)
		if err != nil {
			return rep, fmt.Errorf("restore %s: %w", fe.RelPath, err)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return rep, err
		}
		perm := os.FileMode(fe.Mode) & 0o777
		if perm == 0 {
			perm = 0o644
		}
		// Never restore setuid/setgid/sticky bits.
		if err := WriteFileSafe(target, data, perm); err != nil {
			return rep, err
		}
		if fe.ModTime > 0 {
			mt := time.Unix(fe.ModTime, fe.ModTimeNano%1e9)
			_ = os.Chtimes(target, mt, mt)
		}
		switch item.Action {
		case "write":
			rep.Written++
		case "keep-both":
			rep.KeptBoth++
		case "overwrite":
			rep.Overwrote++
		}
		rep.Bytes += int64(len(data))
		rep.Items = append(rep.Items, item)
	}
	return rep, nil
}

// VerifyVault runs full chunk SHA-256 + AES-256-GCM decrypt + decompress verification across all snapshots.
func VerifyVault(vaultDir, passphraseOrKey string) (*VerifyResult, error) {
	vaultDir = ResolveVaultDir(vaultDir)
	meta, err := LoadMeta(vaultDir)
	if err != nil {
		return nil, err
	}
	key, err := UnlockVault(meta, passphraseOrKey)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	snaps, err := ListSnapshots(vaultDir)
	if err != nil {
		return nil, err
	}

	vr := &VerifyResult{
		VaultDir:  vaultDir,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
		Healthy:   true,
	}
	checkedChunks := map[string]bool{}
	badChunks := map[string]bool{}
	badFiles := map[string]bool{}

	for _, s := range snaps {
		manifest, err := LoadManifest(vaultDir, s.ID, key)
		if err != nil {
			vr.Healthy = false
			vr.Errors = append(vr.Errors, fmt.Sprintf("snapshot %s manifest corrupted: %v", s.ID, err))
			continue
		}
		vr.SnapshotsChecked++
		for _, fe := range manifest.Files {
			for _, cid := range fe.Chunks {
				if badChunks[cid] {
					badFiles[fe.RelPath] = true
					continue
				}
				if checkedChunks[cid] {
					continue
				}
				raw, err := ReadAndVerifyChunk(vaultDir, key, cid)
				checkedChunks[cid] = true
				vr.ChunksChecked++
				if err != nil {
					vr.Healthy = false
					badChunks[cid] = true
					badFiles[fe.RelPath] = true
					vr.CorruptedChunks = append(vr.CorruptedChunks, cid)
					vr.Errors = append(vr.Errors, fmt.Sprintf("chunk %s failed verification: %v", cid, err))
				} else {
					vr.BytesVerified += int64(len(raw))
				}
			}
		}
	}

	for f := range badFiles {
		vr.AffectedFiles = append(vr.AffectedFiles, f)
	}
	sort.Strings(vr.AffectedFiles)
	return vr, nil
}

func sanitizeRelPath(p string) (string, error) {
	if strings.ContainsRune(p, 0) {
		return "", errors.New("invalid relative path: NUL byte")
	}
	p = strings.ReplaceAll(p, "\\", "/")
	// Drop a Windows drive prefix such as "C:/" so a Windows backup never
	// creates a literal "C:" folder, and reject NTFS alternate data streams.
	if len(p) >= 2 && p[1] == ':' && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) {
		p = p[2:]
	}
	p = strings.TrimLeft(p, "/")
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", errors.New("invalid relative path: parent traversal")
		}
		if strings.Contains(seg, ":") {
			return "", errors.New("invalid relative path: colon")
		}
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == "." || clean == "" || strings.HasPrefix(clean, "../") || clean == ".." || strings.HasPrefix(clean, "/") {
		return "", errors.New("invalid relative path")
	}
	return clean, nil
}

func compressBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := zlib.NewWriterLevel(&buf, zlib.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decompressBytes(data []byte) ([]byte, error) {
	r, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	// Cap decompression output to stop decompression bombs (chunk is <= 1 MiB,
	// manifests are bounded generously at 512 MiB).
	data, err = io.ReadAll(io.LimitReader(r, maxDecompressedBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxDecompressedBytes {
		return nil, errors.New("decompressed data exceeds safe size limit")
	}
	return data, nil
}

const maxDecompressedBytes = 512 << 20


func cleanSources(in []string) []string {
	var out []string
	for _, sp := range in {
		if strings.TrimSpace(sp) == "" {
			continue
		}
		if abs, err := filepath.Abs(filepath.Clean(sp)); err == nil {
			out = append(out, abs)
		}
	}
	return out
}

// restoreRootFor finds the folder that recreates the original locations on restore.
func restoreRootFor(req BackupRequest, files []FileEntry) string {
	if strings.TrimSpace(req.BaseRoot) != "" {
		if abs, err := filepath.Abs(filepath.Clean(req.BaseRoot)); err == nil {
			return abs
		}
	}
	return inferRestoreRoot(files)
}

// inferRestoreRoot derives the original base folder by comparing each file's
// original absolute path with the relative path stored in the snapshot.
func inferRestoreRoot(files []FileEntry) string {
	root := ""
	for _, fe := range files {
		orig := filepath.ToSlash(fe.OrigPath)
		rel := strings.TrimPrefix(filepath.ToSlash(fe.RelPath), "/")
		if orig == "" || rel == "" || strings.HasPrefix(rel, "bookmarks/") || strings.HasPrefix(rel, "_bookmarks/") {
			continue
		}
		var cand string
		if strings.HasSuffix(orig, "/"+rel) {
			cand = orig[:len(orig)-len(rel)-1]
		} else if filepath.Base(orig) == rel {
			cand = filepath.ToSlash(filepath.Dir(filepath.FromSlash(orig)))
		} else {
			continue
		}
		if cand == "" {
			cand = "/"
		}
		if root == "" {
			root = cand
		} else if root != cand {
			return "" // mixed bases: no single original location
		}
	}
	return filepath.FromSlash(root)
}

// SnapshotRestoreRoot returns the original location for a snapshot: the stored
// restore root when present, otherwise inferred from the encrypted manifest
// when a passphrase or recovery key is supplied.
func SnapshotRestoreRoot(vaultDir, snapID, passphraseOrKey string) (string, []string) {
	vaultDir = ResolveVaultDir(vaultDir)
	snaps, _ := ListSnapshots(vaultDir)
	if snapID == "" && len(snaps) > 0 {
		snapID = snaps[len(snaps)-1].ID
	}
	for _, sn := range snaps {
		if sn.ID == snapID && sn.RestoreRoot != "" {
			return sn.RestoreRoot, sn.SourcePaths
		}
	}
	if strings.TrimSpace(passphraseOrKey) == "" || snapID == "" {
		return "", nil
	}
	meta, err := LoadMeta(vaultDir)
	if err != nil {
		return "", nil
	}
	key, err := UnlockVault(meta, passphraseOrKey)
	if err != nil {
		return "", nil
	}
	defer clear(key)
	m, err := LoadManifest(vaultDir, snapID, key)
	if err != nil {
		return "", nil
	}
	return inferRestoreRoot(m.Files), nil
}

// ResolveVaultDir returns the vault root for a user-supplied folder. If the
// folder itself has no vault.json but is a vault subfolder (snapshots, chunks,
// restore-bins) whose parent holds vault.json, the parent is returned.
func ResolveVaultDir(vaultDir string) string {
	v := strings.TrimSpace(vaultDir)
	if v == "" {
		return vaultDir
	}
	clean := filepath.Clean(v)
	if st, err := os.Stat(clean); err == nil && !st.IsDir() {
		// The user picked vault.json (or another file inside the vault).
		clean = filepath.Dir(clean)
	} else if err != nil && strings.EqualFold(filepath.Base(clean), "vault.json") {
		clean = filepath.Dir(clean)
	}
	if _, err := os.Stat(filepath.Join(clean, "vault.json")); err == nil {
		return clean
	}
	check := clean
	for i := 0; i < 3; i++ {
		base := strings.ToLower(filepath.Base(check))
		parent := filepath.Dir(check)
		if parent == check {
			break
		}
		if _, err := os.Stat(filepath.Join(parent, "vault.json")); err == nil {
			if base == "snapshots" || base == "chunks" || base == "restore-bins" || i > 0 {
				return parent
			}
			break
		}
		// chunks/<2-hex>/ is two levels down
		if filepath.Base(strings.ToLower(parent)) == "chunks" {
			check = parent
			continue
		}
		break
	}
	return clean
}

func realPath(p string) string {
	if strings.TrimSpace(p) == "" {
		return p
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = p
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		return r
	}
	return abs
}

func isWithin(p, root string) bool {
	if root == "" {
		return false
	}
	if p == root {
		return true
	}
	return strings.HasPrefix(p, strings.TrimRight(root, string(os.PathSeparator))+string(os.PathSeparator))
}

// insideVaultInternals reports whether real path p is part of the vault's own
// encrypted data (vault.json, chunks/, snapshots/, restore-bins/, restore tools).
func insideVaultInternals(p, vaultReal string) bool {
	if vaultReal == "" || !isWithin(p, vaultReal) {
		return false
	}
	rel, err := filepath.Rel(vaultReal, p)
	if err != nil {
		return false
	}
	rel = filepath.ToSlash(rel)
	if rel == "." {
		return false
	}
	top := strings.SplitN(rel, "/", 2)[0]
	switch top {
	case "vault.json", "chunks", "snapshots", "restore-bins", "RESTORE-README.txt":
		return true
	}
	return strings.HasPrefix(top, "CyberVault-Restore")
}


// walkFollow walks realDir (symlinks already resolved) and calls fn for every
// regular file. logicalDir is the path the user chose, so relative paths keep
// the folder names the user knows. Symlinked sub-directories are followed,
// directory loops are stopped by visited inode tracking, and the vault's own
// encrypted data is never collected.
func walkFollow(realDir, logicalDir, vaultReal string, visited map[string]bool, fn func(logical, realFile string, info os.FileInfo)) {
	if info, err := os.Stat(realDir); err == nil {
		k := dirKey(realDir, info)
		if visited[k] {
			return
		}
		visited[k] = true
	}
	entries, err := os.ReadDir(realDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		realChild := filepath.Join(realDir, e.Name())
		logicalChild := filepath.Join(logicalDir, e.Name())
		if insideVaultInternals(realChild, vaultReal) {
			continue
		}
		info, err := os.Stat(realChild) // follows symlinks
		if err != nil {
			continue
		}
		if info.IsDir() {
			resolved := realPath(realChild)
			if insideVaultInternals(resolved, vaultReal) {
				continue
			}
			walkFollow(resolved, logicalChild, vaultReal, visited, fn)
			continue
		}
		if info.Mode().IsRegular() {
			fn(logicalChild, realChild, info)
		}
	}
}
