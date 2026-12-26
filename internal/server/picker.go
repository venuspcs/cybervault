package server

import (
	"github.com/venuspcs/cybervault/internal/vault"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Folder picking: native OS dialog when available, otherwise a JSON listing the UI shows as a modal.

type pickRequest struct {
	Initial  string `json:"initial"`
	Title    string `json:"title"`
	ListOnly bool   `json:"list_only"`
	Vault    bool   `json:"vault"`
}

type dirEntry struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

func startDir(initial string) string {
	initial = strings.TrimSpace(initial)
	if initial != "" {
		if abs, err := filepath.Abs(initial); err == nil {
			for p := abs; ; p = filepath.Dir(p) {
				if st, err := os.Stat(p); err == nil && st.IsDir() {
					return p
				}
				if filepath.Dir(p) == p {
					break
				}
			}
		}
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return string(os.PathSeparator)
	}
	return home
}

func hasDisplay() bool {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return true
	}
	return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

// nativePick opens the OS folder dialog. Returns (path, cancelled, error).
func nativePick(start, title string) (string, bool, error) {
	if os.Getenv("CYBERVAULT_NO_NATIVE_DIALOG") != "" || !hasDisplay() {
		return "", false, errors.New("native dialog disabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		ps := `Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description = $env:CV_PICK_TITLE; $d.SelectedPath = $env:CV_PICK_START; $d.ShowNewFolderButton = $true; if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($d.SelectedPath) } else { exit 3 }`
		cmd = exec.CommandContext(ctx, "powershell", "-NoProfile", "-STA", "-Command", ps)
	case "darwin":
		cmd = exec.CommandContext(ctx, "osascript", "-e", `POSIX path of (choose folder with prompt "Choose a folder")`)
	default:
		if p, err := exec.LookPath("kdialog"); err == nil {
			cmd = exec.CommandContext(ctx, p, "--title", title, "--getexistingdirectory", start)
		} else if p, err := exec.LookPath("zenity"); err == nil {
			cmd = exec.CommandContext(ctx, p, "--file-selection", "--directory", "--title", title, "--filename", strings.TrimRight(start, "/")+"/")
		} else if p, err := exec.LookPath("yad"); err == nil {
			cmd = exec.CommandContext(ctx, p, "--file", "--directory", "--title", title, "--filename", strings.TrimRight(start, "/")+"/")
		} else {
			return "", false, errors.New("no native folder dialog tool (kdialog or zenity)")
		}
	}
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && (ee.ExitCode() == 1 || ee.ExitCode() == 3) {
			return "", true, nil // user cancelled
		}
		return "", false, err
	}
	p := strings.TrimSpace(string(out))
	if p == "" {
		return "", true, nil
	}
	return filepath.Clean(p), false, nil
}

func listDirs(path string, includeVaultFile bool) (string, string, []dirEntry, []dirEntry, error) {
	dir := startDir(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", "", nil, nil, err
	}
	dirs := []dirEntry{}
	for _, e := range entries {
		full := filepath.Join(dir, e.Name())
		isDir := e.IsDir()
		if !isDir && e.Type()&os.ModeSymlink != 0 {
			if st, err := os.Stat(full); err == nil && st.IsDir() {
				isDir = true
			}
		}
		if isDir {
			dirs = append(dirs, dirEntry{Name: e.Name(), Path: full})
		} else if includeVaultFile && e.Name() == "vault.json" {
			dirs = append(dirs, dirEntry{Name: "vault.json (vault folder)", Path: full})
		}
	}
	sort.Slice(dirs, func(i, j int) bool { return strings.ToLower(dirs[i].Name) < strings.ToLower(dirs[j].Name) })
	places := []dirEntry{}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		places = append(places, dirEntry{Name: "Home", Path: home})
	}
	for _, base := range []string{"/media", "/run/media", "/mnt"} {
		if runtime.GOOS == "windows" {
			break
		}
		subs, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, s := range subs {
			if !s.IsDir() {
				continue
			}
			full := filepath.Join(base, s.Name())
			if inner, err := os.ReadDir(full); err == nil && strings.HasPrefix(base, "/media") || (err == nil && base == "/run/media") {
				added := false
				for _, in := range inner {
					if in.IsDir() {
						places = append(places, dirEntry{Name: in.Name(), Path: filepath.Join(full, in.Name())})
						added = true
					}
				}
				if added {
					continue
				}
			}
			places = append(places, dirEntry{Name: s.Name(), Path: full})
		}
	}
	if runtime.GOOS == "windows" {
		for c := 'A'; c <= 'Z'; c++ {
			p := string(c) + `:\`
			if st, err := os.Stat(p); err == nil && st.IsDir() {
				places = append(places, dirEntry{Name: string(c) + ":", Path: p})
			}
		}
	}
	parent := filepath.Dir(dir)
	if parent == dir {
		parent = ""
	}
	return dir, parent, dirs, places, nil
}

func (s *Server) handlePickFolder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req pickRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = "Choose a folder"
	}
	if !req.ListOnly {
		if p, cancelled, err := nativePick(startDir(req.Initial), title); err == nil {
			if cancelled {
				writeJSON(w, http.StatusOK, map[string]any{"cancelled": true, "native": true})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"path": p, "native": true})
			return
		}
	}
	dir, parent, dirs, places, err := listDirs(req.Initial, req.Vault)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Cannot list folder: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"native": false, "fallback": true, "path": dir, "parent": parent, "dirs": dirs, "places": places})
}

func (s *Server) handleResolveVault(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimSpace(r.URL.Query().Get("path"))
	if r.Method == http.MethodPost {
		var req struct {
			Path string `json:"path"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		p = strings.TrimSpace(req.Path)
	}
	resolved := vault.ResolveVaultDir(p)
	_, err := os.Stat(filepath.Join(resolved, "vault.json"))
	writeJSON(w, http.StatusOK, map[string]any{"path": resolved, "is_vault": err == nil, "changed": resolved != filepath.Clean(p)})
}
