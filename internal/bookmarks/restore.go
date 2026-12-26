package bookmarks

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/venuspcs/cybervault/internal/vault"
)

// RestoreRequest restores bookmarks from a vault.
type RestoreRequest struct {
	VaultDir   string `json:"vault_dir"`
	SnapshotID string `json:"snapshot_id"`
	Passphrase string `json:"passphrase"`
	// Mode: "profiles" puts bookmarks back into the matching browser profile on
	// this computer; "folder" writes them into DestDir only.
	Mode     string `json:"mode"`
	DestDir  string `json:"dest_dir"`
	Conflict string `json:"conflict"` // skip (default), keep-both, overwrite
	Preview  bool   `json:"preview"`
}

// RestoreItem is one bookmark file in the preview or result.
type RestoreItem struct {
	Browser string `json:"browser"`
	Profile string `json:"profile"`
	File    string `json:"file"`
	Target  string `json:"target"`
	Action  string `json:"action"`
	Note    string `json:"note,omitempty"`
}

// RestoreReport summarizes a bookmark restore.
type RestoreReport struct {
	Preview bool          `json:"preview"`
	Mode    string        `json:"mode"`
	Items   []RestoreItem `json:"items"`
	Written int           `json:"written"`
	Skipped int           `json:"skipped"`
	Notes   []string      `json:"notes"`
}

func openSnapshot(vaultDir, snapID, pass string) (*vault.SnapshotManifest, []byte, error) {
	vaultDir = vault.ResolveVaultDir(vaultDir)
	meta, err := vault.LoadMeta(vaultDir)
	if err != nil {
		return nil, nil, err
	}
	key, err := vault.UnlockVault(meta, pass)
	if err != nil {
		return nil, nil, err
	}
	if snapID == "" {
		snaps, err := vault.ListSnapshots(vaultDir)
		if err != nil || len(snaps) == 0 {
			return nil, nil, errors.New("no snapshots found in vault")
		}
		snapID = snaps[len(snaps)-1].ID
	}
	m, err := vault.LoadManifest(vaultDir, snapID, key)
	if err != nil {
		return nil, nil, err
	}
	return m, key, nil
}

// ListInVault lists bookmark profiles stored in a snapshot.
func ListInVault(vaultDir, snapID, pass string) (*Manifest, error) {
	m, key, err := openSnapshot(vaultDir, snapID, pass)
	if err != nil {
		return nil, err
	}
	for _, fe := range m.Files {
		if fe.RelPath == Prefix+"/bookmarks-manifest.json" {
			data, err := vault.ReadFileBytes(vaultDir, key, fe)
			if err != nil {
				return nil, err
			}
			var man Manifest
			if err := json.Unmarshal(data, &man); err != nil {
				return nil, err
			}
			return &man, nil
		}
	}
	return nil, errors.New("this snapshot holds no browser bookmark backup")
}

func normConflict(c string) string {
	switch c {
	case vault.ConflictKeepBoth, vault.ConflictOverwrite, vault.ConflictNewest:
		return c
	}
	return vault.ConflictSkip
}

func keepBoth(p string) string {
	ext := filepath.Ext(p)
	base := strings.TrimSuffix(p, ext)
	for i := 1; i < 10000; i++ {
		c := fmt.Sprintf("%s (CyberVault restored %d)%s", base, i, ext)
		if _, err := os.Lstat(c); os.IsNotExist(err) {
			return c
		}
	}
	return fmt.Sprintf("%s (CyberVault restored %d)%s", base, time.Now().UnixNano(), ext)
}

// profileLocked reports whether a Firefox profile looks open (lock file present).
func profileLocked(dir string) bool {
	for _, l := range []string{"parent.lock", ".parentlock", "lock"} {
		if _, err := os.Lstat(filepath.Join(dir, l)); err == nil {
			return true
		}
	}
	return false
}

// Restore writes bookmark files back, never following symlinks.
func Restore(r Roots, req RestoreRequest) (*RestoreReport, error) {
	m, key, err := openSnapshot(req.VaultDir, req.SnapshotID, req.Passphrase)
	if err != nil {
		return nil, err
	}
	man, err := ListInVault(req.VaultDir, req.SnapshotID, req.Passphrase)
	if err != nil {
		return nil, err
	}
	mode := req.Mode
	if mode != "folder" {
		mode = "profiles"
	}
	conflict := normConflict(req.Conflict)
	rep := &RestoreReport{Preview: req.Preview, Mode: mode, Items: []RestoreItem{}, Notes: []string{}}
	if man.SourceOS != "" && man.SourceOS != r.GOOS {
		rep.Notes = append(rep.Notes, fmt.Sprintf("Bookmarks come from %s; CyberVault maps them to the matching browser folders on %s.", man.SourceOS, r.GOOS))
	}
	local := Detect(r)

	byFolder := map[string]ManifestEntry{}
	for _, p := range man.Profiles {
		byFolder[safeName(p.Browser)+"/"+safeName(p.Name)] = p
	}

	for _, fe := range m.Files {
		rel := strings.ReplaceAll(fe.RelPath, "\\", "/")
		if !strings.HasPrefix(rel, Prefix+"/") || rel == Prefix+"/bookmarks-manifest.json" {
			continue
		}
		sub := strings.TrimPrefix(rel, Prefix+"/")
		parts := strings.SplitN(sub, "/", 3)
		if len(parts) < 3 {
			continue
		}
		entry, ok := byFolder[parts[0]+"/"+parts[1]]
		if !ok {
			entry = ManifestEntry{Browser: parts[0], Name: parts[1], Engine: "chromium"}
		}
		fileRel := parts[2]
		item := RestoreItem{Browser: entry.Browser, Profile: entry.Name, File: fileRel}

		var root, relTarget string
		if mode == "folder" {
			if strings.TrimSpace(req.DestDir) == "" {
				return nil, errors.New("dest_dir is required when restoring bookmarks to a folder")
			}
			root = req.DestDir
			relTarget = parts[0] + "/" + parts[1] + "/" + fileRel
		} else {
			// Find the matching local profile: same browser + same profile name,
			// else the browser's Default profile, else the default location.
			targetDir := ""
			var fallback string
			for _, lp := range local {
				if lp.Browser != entry.Browser {
					continue
				}
				if lp.Name == entry.Name {
					targetDir = lp.Dir
					break
				}
				if lp.Name == "Default" || fallback == "" {
					fallback = lp.Dir
				}
			}
			if targetDir == "" {
				targetDir = fallback
			}
			if targetDir == "" {
				name := entry.Name
				if entry.Engine == "firefox" {
					name = entry.Name
				}
				targetDir = DefaultProfileDir(r, entry.Browser, entry.Engine, name)
				item.Note = "browser profile does not exist yet; CyberVault creates the folder"
			}
			if targetDir == "" {
				item.Action = "blocked"
				item.Note = "unknown browser"
				rep.Items = append(rep.Items, item)
				continue
			}
			root = targetDir
			relTarget = fileRel
			if entry.Engine == "firefox" && profileLocked(targetDir) && !req.Preview {
				item.Action = "skipped"
				item.Note = "Firefox looks open; close Firefox and restore again"
				item.Target = filepath.Join(targetDir, filepath.FromSlash(fileRel))
				rep.Skipped++
				rep.Items = append(rep.Items, item)
				continue
			}
		}
		if !req.Preview {
			if err := os.MkdirAll(root, 0o700); err != nil {
				return rep, err
			}
		}
		target, err := vault.SafeJoin(root, relTarget)
		if err != nil {
			// SafeJoin needs root to exist for symlink checks; for preview of a
			// missing root, fall back to a plain join after sanitizing.
			if req.Preview {
				target = filepath.Join(root, filepath.FromSlash(relTarget))
			} else {
				item.Action = "blocked"
				item.Note = err.Error()
				rep.Items = append(rep.Items, item)
				continue
			}
		}
		item.Target = target
		exists := false
		var existingMod time.Time
		if st, lerr := os.Lstat(target); lerr == nil {
			if st.Mode()&os.ModeSymlink != 0 || st.IsDir() {
				item.Action = "blocked"
				item.Note = "target is a symlink or folder"
				rep.Items = append(rep.Items, item)
				continue
			}
			exists = true
			existingMod = st.ModTime()
		}
		writeTo := target
		switch {
		case !exists:
			item.Action = "write"
		case conflict == vault.ConflictNewest:
			if vault.BackupModTime(fe).After(existingMod) {
				item.Action = "overwrite"
				item.Note = "backup copy is newer; replaces the existing bookmark file"
			} else {
				item.Action = "skip"
				item.Note = "existing bookmark file is newer or the same age; kept unchanged"
				rep.Skipped++
				rep.Items = append(rep.Items, item)
				continue
			}
		case conflict == vault.ConflictSkip:
			item.Action = "skip"
			item.Note = "bookmark file already exists; kept unchanged"
			rep.Skipped++
			rep.Items = append(rep.Items, item)
			continue
		case conflict == vault.ConflictKeepBoth:
			item.Action = "keep-both"
			writeTo = keepBoth(target)
			item.Target = writeTo
		default:
			item.Action = "overwrite"
		}
		if req.Preview {
			rep.Written++
			rep.Items = append(rep.Items, item)
			continue
		}
		data, err := vault.ReadFileBytes(req.VaultDir, key, fe)
		if err != nil {
			return rep, err
		}
		if err := os.MkdirAll(filepath.Dir(writeTo), 0o700); err != nil {
			return rep, err
		}
		if item.Action == "overwrite" && entry.Engine != "" {
			// Keep a safety copy of the bookmarks being replaced.
			if old, rerr := os.ReadFile(writeTo); rerr == nil {
				_ = os.WriteFile(writeTo+".cybervault-before-restore", old, 0o600)
			}
		}
		if err := vault.WriteFileSafe(writeTo, data, 0o600); err != nil {
			return rep, err
		}
		rep.Written++
		rep.Items = append(rep.Items, item)
	}
	if len(rep.Items) == 0 {
		return rep, errors.New("this snapshot holds no browser bookmark backup")
	}
	return rep, nil
}
