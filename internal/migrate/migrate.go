// Package migrate restores a backup made on Windows (or Linux) into the user's
// Linux home folders, for people switching to Cyberdeck OS. It maps Windows
// known folders (Documents, Pictures, Music, Videos, Desktop, Downloads) to the
// matching Linux folders, previews every file, and never overwrites by default.
package migrate

import (
	"time"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/venuspcs/cybervault/internal/bookmarks"
	"github.com/venuspcs/cybervault/internal/vault"
)

// KnownFolders maps lower-case Windows/Linux folder names to the Linux folder.
var KnownFolders = map[string]string{
	"documents":    "Documents",
	"my documents": "Documents",
	"pictures":     "Pictures",
	"my pictures":  "Pictures",
	"music":        "Music",
	"my music":     "Music",
	"videos":       "Videos",
	"my videos":    "Videos",
	"desktop":      "Desktop",
	"downloads":    "Downloads",
}

// Request is a migration restore request.
type Request struct {
	VaultDir   string `json:"vault_dir"`
	SnapshotID string `json:"snapshot_id"`
	Passphrase string `json:"passphrase"`
	// HomeDir is the destination home (default: current user's home).
	HomeDir  string `json:"home_dir"`
	Conflict string `json:"conflict"`
	Preview  bool   `json:"preview"`
	// Bookmarks: "profiles" (default) restores into local browser profiles,
	// "folder" writes them to <home>/CyberVault-Restored-Bookmarks, "skip" leaves them.
	Bookmarks string `json:"bookmarks"`
}

// Item is one planned or completed file placement.
type Item struct {
	RelPath  string `json:"rel_path"`
	OrigPath string `json:"orig_path"`
	Target   string `json:"target"`
	Category string `json:"category"`
	Action   string `json:"action"`
	Note     string `json:"note,omitempty"`
}

// Report summarizes a migration restore.
type Report struct {
	Preview    bool                      `json:"preview"`
	SourceOS   string                    `json:"source_os"`
	HomeDir    string                    `json:"home_dir"`
	Conflict   string                    `json:"conflict"`
	Written    int                       `json:"written"`
	Skipped    int                       `json:"skipped"`
	KeptBoth   int                       `json:"kept_both"`
	Overwrote  int                       `json:"overwritten"`
	Blocked    int                       `json:"blocked"`
	Bytes      int64                     `json:"bytes"`
	Items      []Item                    `json:"items"`
	Bookmarks  *bookmarks.RestoreReport  `json:"bookmarks,omitempty"`
}

func splitAny(p string) []string {
	p = strings.ReplaceAll(p, "\\", "/")
	var out []string
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func isDrive(s string) bool {
	return len(s) == 2 && s[1] == ':'
}

// MapPath decides where a backed-up file lands under home.
// Returns (relative target under home, category).
func MapPath(origPath, relPath string) (string, string) {
	rel := splitAny(relPath)
	if len(rel) > 0 && rel[0] == bookmarks.Prefix {
		return strings.Join(rel, "/"), "Bookmarks"
	}
	orig := splitAny(origPath)
	windows := strings.Contains(origPath, "\\") || (len(orig) > 0 && isDrive(orig[0]))

	// Search the original path for a known folder that sits inside the user's
	// profile (Users/<name>/... or Documents and Settings/<name>/...).
	if len(orig) > 0 {
		start := 0
		for i, s := range orig {
			ls := strings.ToLower(s)
			if ls == "users" || ls == "documents and settings" || ls == "home" {
				start = i + 2 // skip the user name
				break
			}
		}
		if start > len(orig) {
			start = len(orig)
		}
		for i := start; i < len(orig)-1; i++ {
			ls := strings.ToLower(orig[i])
			if ls == "onedrive" || strings.HasPrefix(ls, "onedrive - ") {
				continue
			}
			if folder, ok := KnownFolders[ls]; ok {
				rest := orig[i+1:]
				return folder + "/" + strings.Join(rest, "/"), folder
			}
			break // only the first folder under the profile decides
		}
	}

	// Fall back to the stored relative path.
	if len(rel) > 0 {
		if folder, ok := KnownFolders[strings.ToLower(rel[0])]; ok {
			return folder + "/" + strings.Join(rel[1:], "/"), folder
		}
		if len(rel) > 1 {
			if folder, ok := KnownFolders[strings.ToLower(rel[1])]; ok && (strings.EqualFold(rel[0], "onedrive") || strings.HasPrefix(strings.ToLower(rel[0]), "onedrive - ")) {
				return folder + "/" + strings.Join(rel[2:], "/"), folder
			}
		}
	}
	clean := strings.Join(rel, "/")
	if clean == "" && len(orig) > 0 {
		clean = orig[len(orig)-1]
	}
	if windows {
		return "Restored-from-Windows/" + clean, "Other"
	}
	return "Restored-from-Backup/" + clean, "Other"
}

func detectSourceOS(files []vault.FileEntry) string {
	for _, f := range files {
		o := f.OrigPath
		parts := splitAny(o)
		if strings.Contains(o, "\\") || (len(parts) > 0 && isDrive(parts[0])) {
			return "windows"
		}
	}
	return "linux"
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
	return p + ".cybervault-restored"
}

// Run previews or performs a migration restore.
func Run(req Request) (*Report, error) {
	req.VaultDir = vault.ResolveVaultDir(req.VaultDir)
	meta, err := vault.LoadMeta(req.VaultDir)
	if err != nil {
		return nil, err
	}
	key, err := vault.UnlockVault(meta, req.Passphrase)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	snapID := req.SnapshotID
	if snapID == "" {
		snaps, err := vault.ListSnapshots(req.VaultDir)
		if err != nil || len(snaps) == 0 {
			return nil, errors.New("no snapshots found in vault")
		}
		snapID = snaps[len(snaps)-1].ID
	}
	m, err := vault.LoadManifest(req.VaultDir, snapID, key)
	if err != nil {
		return nil, err
	}
	home := strings.TrimSpace(req.HomeDir)
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	home, err = filepath.Abs(home)
	if err != nil {
		return nil, err
	}
	if st, lerr := os.Lstat(home); lerr != nil || !st.IsDir() {
		return nil, fmt.Errorf("destination home folder %s does not exist", home)
	}
	conflict := normConflict(req.Conflict)
	rep := &Report{Preview: req.Preview, HomeDir: home, Conflict: conflict, SourceOS: detectSourceOS(m.Files), Items: []Item{}}

	for _, fe := range m.Files {
		relSlash := strings.ReplaceAll(fe.RelPath, "\\", "/")
		if strings.HasPrefix(relSlash, bookmarks.Prefix+"/") {
			continue // handled by the bookmarks restore below
		}
		target, category := MapPath(fe.OrigPath, fe.RelPath)
		item := Item{RelPath: fe.RelPath, OrigPath: fe.OrigPath, Category: category}
		out, err := vault.SafeJoin(home, target)
		if err != nil {
			item.Action = "blocked"
			item.Note = err.Error()
			item.Target = target
			rep.Blocked++
			rep.Items = append(rep.Items, item)
			continue
		}
		item.Target = out
		exists := false
		var existingMod time.Time
		if st, lerr := os.Lstat(out); lerr == nil {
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
		writeTo := out
		switch {
		case !exists:
			item.Action = "write"
		case conflict == vault.ConflictNewest:
			if vault.BackupModTime(fe).After(existingMod) {
				item.Action = "overwrite"
				item.Note = "backup copy is newer; replaces the existing file"
			} else {
				item.Action = "skip"
				item.Note = "existing file is newer or the same age; kept unchanged"
				rep.Skipped++
				rep.Items = append(rep.Items, item)
				continue
			}
		case conflict == vault.ConflictSkip:
			item.Action = "skip"
			item.Note = "file already exists; kept unchanged"
			rep.Skipped++
			rep.Items = append(rep.Items, item)
			continue
		case conflict == vault.ConflictKeepBoth:
			item.Action = "keep-both"
			writeTo = keepBoth(out)
			item.Target = writeTo
		default:
			item.Action = "overwrite"
		}
		if !req.Preview {
			data, err := vault.ReadFileBytes(req.VaultDir, key, fe)
			if err != nil {
				return rep, fmt.Errorf("restore %s: %w", fe.RelPath, err)
			}
			if err := os.MkdirAll(filepath.Dir(writeTo), 0o755); err != nil {
				return rep, err
			}
			perm := os.FileMode(fe.Mode) & 0o644
			if perm == 0 {
				perm = 0o644
			}
			if err := vault.WriteFileSafe(writeTo, data, perm); err != nil {
				return rep, err
			}
			rep.Bytes += int64(len(data))
		}
		switch item.Action {
		case "write":
			rep.Written++
		case "keep-both":
			rep.KeptBoth++
		case "overwrite":
			rep.Overwrote++
		}
		rep.Items = append(rep.Items, item)
	}

	bm := req.Bookmarks
	if bm == "" {
		bm = "profiles"
	}
	if bm != "skip" {
		roots := bookmarks.DefaultRoots()
		breq := bookmarks.RestoreRequest{VaultDir: req.VaultDir, SnapshotID: snapID, Passphrase: req.Passphrase, Conflict: conflict, Preview: req.Preview, Mode: "profiles"}
		if bm == "folder" {
			breq.Mode = "folder"
			breq.DestDir = filepath.Join(home, "CyberVault-Restored-Bookmarks")
		}
		// When restoring into profiles, a custom home means test/alternate home:
		// point detection at that home.
		if breq.Mode == "profiles" && home != "" {
			if runtime.GOOS == "windows" {
				roots.Home = home
			} else {
				roots.Home = home
				roots.ConfigDir = filepath.Join(home, ".config")
			}
		}
		br, berr := bookmarks.Restore(roots, breq)
		if berr == nil {
			rep.Bookmarks = br
		} else if br != nil {
			rep.Bookmarks = br
		}
	}
	return rep, nil
}
