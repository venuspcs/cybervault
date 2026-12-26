// Package bookmarks detects browser profiles (Chrome, Chromium, Brave, Edge,
// Firefox, CyberSurf) on Windows and Linux, backs up their bookmark files into
// an encrypted CyberVault vault, and restores them safely with conflict handling.
package bookmarks

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/venuspcs/cybervault/internal/vault"
)

// Prefix is the folder inside a vault snapshot that holds bookmark backups.
const Prefix = "CyberVault-Bookmarks"

// Profile describes one detected browser profile.
type Profile struct {
	ID       string   `json:"id"`
	Browser  string   `json:"browser"` // chrome, chromium, brave, edge, firefox, cybersurf
	Engine   string   `json:"engine"`  // chromium or firefox
	Name     string   `json:"name"`
	Dir      string   `json:"dir"`
	Files    []string `json:"files"`
	Running  bool     `json:"browser_running_hint"`
	SourceOS string   `json:"source_os"`
}

// Roots lets tests point detection at mock home folders.
type Roots struct {
	GOOS         string
	Home         string
	ConfigDir    string // Linux XDG config (~/.config) or Windows %LOCALAPPDATA%
	RoamingDir   string // Windows %APPDATA%
	ExtraCybersurf []string
}

// DefaultRoots returns the real user locations for the current OS.
func DefaultRoots() Roots {
	home, _ := os.UserHomeDir()
	r := Roots{GOOS: runtime.GOOS, Home: home}
	if runtime.GOOS == "windows" {
		r.ConfigDir = os.Getenv("LOCALAPPDATA")
		if r.ConfigDir == "" {
			r.ConfigDir = filepath.Join(home, "AppData", "Local")
		}
		r.RoamingDir = os.Getenv("APPDATA")
		if r.RoamingDir == "" {
			r.RoamingDir = filepath.Join(home, "AppData", "Roaming")
		}
	} else {
		r.ConfigDir = os.Getenv("XDG_CONFIG_HOME")
		if r.ConfigDir == "" {
			r.ConfigDir = filepath.Join(home, ".config")
		}
	}
	return r
}

type browserRoot struct {
	browser string
	engine  string
	roots   []string
}

func browserRoots(r Roots) []browserRoot {
	j := filepath.Join
	var out []browserRoot
	if r.GOOS == "windows" {
		la, ro := r.ConfigDir, r.RoamingDir
		out = []browserRoot{
			{"chrome", "chromium", []string{j(la, "Google", "Chrome", "User Data"), j(la, "Google", "Chrome Beta", "User Data")}},
			{"chromium", "chromium", []string{j(la, "Chromium", "User Data")}},
			{"brave", "chromium", []string{j(la, "BraveSoftware", "Brave-Browser", "User Data"), j(la, "BraveSoftware", "Brave-Browser-Beta", "User Data")}},
			{"edge", "chromium", []string{j(la, "Microsoft", "Edge", "User Data"), j(la, "Microsoft", "Edge Beta", "User Data")}},
			{"firefox", "firefox", []string{j(ro, "Mozilla", "Firefox", "Profiles")}},
			{"cybersurf", "chromium", append([]string{j(la, "CyberSurf", "User Data"), j(la, "CyberSurf"), j(ro, "CyberSurf", "User Data"), j(ro, "CyberSurf")}, r.ExtraCybersurf...)},
		}
		return out
	}
	c, h := r.ConfigDir, r.Home
	out = []browserRoot{
		{"chrome", "chromium", []string{j(c, "google-chrome"), j(c, "google-chrome-beta"),
			j(h, ".var", "app", "com.google.Chrome", "config", "google-chrome"),
			j(h, ".var", "app", "com.google.ChromeDev", "config", "google-chrome-unstable"),
			j(h, ".var", "app", "com.google.ChromeBeta", "config", "google-chrome-beta")}},
		{"chromium", "chromium", []string{j(c, "chromium"), j(h, "snap", "chromium", "common", "chromium"),
			j(h, ".var", "app", "org.chromium.Chromium", "config", "chromium"),
			j(h, ".var", "app", "io.github.ungoogled_software.ungoogled_chromium", "config", "chromium"),
			j(h, "snap", "ungoogled-chromium", "common", "chromium")}},
		{"brave", "chromium", []string{j(c, "BraveSoftware", "Brave-Browser"),
			j(h, ".var", "app", "com.brave.Browser", "config", "BraveSoftware", "Brave-Browser"),
			j(h, "snap", "brave", "common", "BraveSoftware", "Brave-Browser")}},
		{"edge", "chromium", []string{j(c, "microsoft-edge"), j(c, "microsoft-edge-beta"),
			j(h, ".var", "app", "com.microsoft.Edge", "config", "microsoft-edge")}},
		{"firefox", "firefox", []string{j(h, ".mozilla", "firefox"), j(h, "snap", "firefox", "common", ".mozilla", "firefox"), j(h, ".var", "app", "org.mozilla.firefox", ".mozilla", "firefox"),
			j(h, ".librewolf"), j(h, ".var", "app", "io.gitlab.librewolf-community", ".librewolf"),
			j(h, ".zen"), j(h, ".var", "app", "app.zen_browser.zen", ".zen"), j(h, ".var", "app", "io.github.zen_browser.zen", ".zen"),
			j(h, "snap", "firefox", "common", ".mozilla", "firefox")}},
		{"cybersurf", "chromium", append([]string{j(c, "cybersurf"), j(c, "CyberSurf"), j(c, "cybersurf-browser"),
			j(h, ".var", "app", "org.cybersurf.CyberSurf", "config", "cybersurf"), j(h, ".var", "app", "io.github.venuspcs.CyberSurf", "config", "cybersurf")}, r.ExtraCybersurf...)},
	}
	return out
}

func isRegular(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode().IsRegular()
}

func profileID(browser, name string) string {
	return browser + ":" + name
}

// Detect returns every browser profile that holds bookmark data.
func Detect(r Roots) []Profile {
	var found []Profile
	seen := map[string]bool{}
	for _, br := range browserRoots(r) {
		for _, root := range br.roots {
			entries, err := os.ReadDir(root)
			if err != nil {
				continue
			}
			if br.engine == "chromium" {
				// Some layouts keep Bookmarks directly in the root.
				cands := []string{}
				if isRegular(filepath.Join(root, "Bookmarks")) {
					cands = append(cands, root)
				}
				for _, e := range entries {
					if !e.IsDir() {
						continue
					}
					n := e.Name()
					if n == "Default" || strings.HasPrefix(n, "Profile ") || n == "Guest Profile" {
						cands = append(cands, filepath.Join(root, n))
					}
				}
				for _, dir := range cands {
					var files []string
					// Signed-in Chrome profiles can keep bookmarks in AccountBookmarks
					// (same JSON format) instead of, or in addition to, Bookmarks.
					for _, f := range []string{"Bookmarks", "Bookmarks.bak", "AccountBookmarks", "AccountBookmarks.bak"} {
						if isRegular(filepath.Join(dir, f)) {
							files = append(files, f)
						}
					}
					if len(files) == 0 {
						continue
					}
					name := filepath.Base(dir)
					if dir == root {
						name = "Default"
					}
					id := profileID(br.browser, name)
					if seen[id] {
						continue
					}
					seen[id] = true
					found = append(found, Profile{ID: id, Browser: br.browser, Engine: "chromium", Name: name, Dir: dir, Files: files, SourceOS: r.GOOS})
				}
				continue
			}
			// Firefox: every sub-folder with places.sqlite is a profile.
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				dir := filepath.Join(root, e.Name())
				if !isRegular(filepath.Join(dir, "places.sqlite")) {
					continue
				}
				var files []string
				for _, f := range []string{"places.sqlite", "places.sqlite-wal", "bookmarkbackups"} {
					p := filepath.Join(dir, f)
					st, err := os.Lstat(p)
					if err == nil && (st.Mode().IsRegular() || (f == "bookmarkbackups" && st.IsDir())) {
						files = append(files, f)
					}
				}
				id := profileID(br.browser, e.Name())
				if seen[id] {
					continue
				}
				seen[id] = true
				found = append(found, Profile{ID: id, Browser: br.browser, Engine: "firefox", Name: e.Name(), Dir: dir, Files: files, SourceOS: r.GOOS})
			}
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].ID < found[j].ID })
	return found
}

// DefaultProfileDir returns where a browser keeps its default profile on roots r.
func DefaultProfileDir(r Roots, browser, engine, name string) string {
	for _, br := range browserRoots(r) {
		if br.browser != browser || len(br.roots) == 0 {
			continue
		}
		if engine == "firefox" {
			return filepath.Join(br.roots[0], name)
		}
		if name == "" {
			name = "Default"
		}
		return filepath.Join(br.roots[0], name)
	}
	return ""
}

// Manifest describes bookmark backups stored inside the vault.
type Manifest struct {
	Format    string          `json:"format"`
	SourceOS  string          `json:"source_os"`
	CreatedAt string          `json:"created_at"`
	Profiles  []ManifestEntry `json:"profiles"`
}

// ManifestEntry maps one stored profile folder back to its browser.
type ManifestEntry struct {
	Browser  string            `json:"browser"`
	Engine   string            `json:"engine"`
	Name     string            `json:"name"`
	OrigDir  string            `json:"orig_dir"`
	Files    map[string]string `json:"sha256"`
}

func safeName(s string) string {
	s = strings.Map(func(c rune) rune {
		if c == '/' || c == '\\' || c == ':' || c == 0 || c < 32 {
			return '_'
		}
		return c
	}, s)
	if s == "" || s == "." || s == ".." {
		return "_"
	}
	return s
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyRegular(src, dst string) error {
	st, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("skipping non-regular file %s", src)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// Stage copies bookmark files of the chosen profiles (all when ids is empty)
// into stagingDir/CyberVault-Bookmarks and returns that folder.
func Stage(r Roots, profiles []Profile, ids []string, stagingDir string) (string, *Manifest, error) {
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	base := filepath.Join(stagingDir, Prefix)
	_ = os.RemoveAll(base)
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", nil, err
	}
	man := &Manifest{Format: "cybervault-bookmarks-1", SourceOS: r.GOOS, CreatedAt: time.Now().UTC().Format(time.RFC3339)}
	for _, p := range profiles {
		if len(want) > 0 && !want[p.ID] {
			continue
		}
		folder := safeName(p.Browser) + "/" + safeName(p.Name)
		entry := ManifestEntry{Browser: p.Browser, Engine: p.Engine, Name: p.Name, OrigDir: p.Dir, Files: map[string]string{}}
		for _, f := range p.Files {
			src := filepath.Join(p.Dir, f)
			st, err := os.Lstat(src)
			if err != nil {
				continue
			}
			if st.IsDir() && f == "bookmarkbackups" {
				subs, _ := os.ReadDir(src)
				for _, s := range subs {
					if !s.Type().IsRegular() {
						continue
					}
					rel := f + "/" + s.Name()
					dst := filepath.Join(base, filepath.FromSlash(folder), f, safeName(s.Name()))
					if err := copyRegular(filepath.Join(src, s.Name()), dst); err == nil {
						h, _ := hashFile(dst)
						entry.Files[rel] = h
					}
				}
				continue
			}
			dst := filepath.Join(base, filepath.FromSlash(folder), f)
			if err := copyRegular(src, dst); err != nil {
				continue
			}
			h, _ := hashFile(dst)
			entry.Files[f] = h
		}
		if len(entry.Files) > 0 {
			man.Profiles = append(man.Profiles, entry)
		}
	}
	if len(man.Profiles) == 0 {
		return "", nil, errors.New("no browser bookmark files found to back up")
	}
	b, _ := json.MarshalIndent(man, "", "  ")
	if err := os.WriteFile(filepath.Join(base, "bookmarks-manifest.json"), b, 0o600); err != nil {
		return "", nil, err
	}
	return base, man, nil
}

// BackupRequest backs up bookmarks (and optional extra sources) into a vault.
type BackupRequest struct {
	VaultDir     string   `json:"vault_dir"`
	Passphrase   string   `json:"passphrase"`
	ProfileIDs   []string `json:"profile_ids"`
	ExtraSources []string `json:"extra_sources"`
	Mode         string   `json:"mode"`
}

// BackupResult reports a bookmark backup.
type BackupResult struct {
	Profiles []ManifestEntry      `json:"profiles"`
	Backup   *vault.BackupResult  `json:"backup"`
}

// Backup stages bookmarks and stores them encrypted in the vault.
func Backup(r Roots, stagingDir string, req BackupRequest) (*BackupResult, error) {
	req.VaultDir = vault.ResolveVaultDir(req.VaultDir)
	profiles := Detect(r)
	base, man, err := Stage(r, profiles, req.ProfileIDs, stagingDir)
	if err != nil {
		return nil, err
	}
	sources := append([]string{base}, req.ExtraSources...)
	res, err := vault.RunBackup(vault.BackupRequest{
		VaultDir:    req.VaultDir,
		Passphrase:  req.Passphrase,
		Mode:        req.Mode,
		SourcePaths: sources,
		BaseRoot:    stagingDir,
		AutoVerify:  true,
	})
	if err != nil {
		return nil, err
	}
	return &BackupResult{Profiles: man.Profiles, Backup: res}, nil
}
