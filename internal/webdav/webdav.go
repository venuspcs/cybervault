package webdav

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/venuspcs/cybervault/internal/vault"
)

// MountStatus describes the running virtual drive WebDAV server.
type MountStatus struct {
	Mounted          bool   `json:"mounted"`
	VaultDir         string `json:"vault_dir,omitempty"`
	URL              string `json:"url,omitempty"`
	ActiveURL        string `json:"active_url,omitempty"`
	SnapshotsURL     string `json:"snapshots_url,omitempty"`
	WindowsMountCmd  string `json:"windows_mount_cmd,omitempty"`
	LinuxMountCmd    string `json:"linux_mount_cmd,omitempty"`
}

// Manager manages the local RFC 4918 WebDAV virtual drive mount.
type Manager struct {
	mu       sync.Mutex
	srv      *http.Server
	ln       net.Listener
	vaultDir string
	key      []byte
	port     int
}

func NewManager() *Manager {
	return &Manager{}
}

// Mount starts a local 127.0.0.1 WebDAV server exposing:
//   - /active/...           -> Read/Write (browse, search, add, update, remove)
//   - /snapshots/<id>/...   -> Strictly Read-Only (403 Forbidden on any write)
func (m *Manager) Mount(vaultDir, passphraseOrKey string, preferredPort int) (MountStatus, error) {
	vaultDir = vault.ResolveVaultDir(vaultDir)
	meta, err := vault.LoadMeta(vaultDir)
	if err != nil {
		return MountStatus{}, err
	}
	key, err := vault.UnlockVault(meta, passphraseOrKey)
	if err != nil {
		return MountStatus{}, err
	}

	m.Unmount()

	addr := fmt.Sprintf("127.0.0.1:%d", preferredPort)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return MountStatus{}, err
		}
	}

	m.mu.Lock()
	m.ln = ln
	m.vaultDir = vaultDir
	m.key = key
	m.port = ln.Addr().(*net.TCPAddr).Port
	m.srv = &http.Server{
		Handler:           http.HandlerFunc(m.handleDAV),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func(s *http.Server, l net.Listener) {
		_ = s.Serve(l)
	}(m.srv, ln)
	m.mu.Unlock()

	return m.Status(), nil
}

// Unmount cleanly shuts down the virtual drive server and clears the key from memory.
func (m *Manager) Unmount() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = m.srv.Shutdown(ctx)
		cancel()
		m.srv = nil
	}
	if m.ln != nil {
		_ = m.ln.Close()
		m.ln = nil
	}
	for i := range m.key {
		m.key[i] = 0
	}
	m.key = nil
	m.vaultDir = ""
	m.port = 0
}

// Status returns current mount details and OS file manager mount commands.
func (m *Manager) Status() MountStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.srv == nil || m.port == 0 {
		return MountStatus{Mounted: false}
	}
	base := fmt.Sprintf("http://127.0.0.1:%d", m.port)
	return MountStatus{
		Mounted:         true,
		VaultDir:        m.vaultDir,
		URL:             base + "/",
		ActiveURL:       base + "/active/",
		SnapshotsURL:    base + "/snapshots/",
		WindowsMountCmd: fmt.Sprintf("net use V: %s/active", base),
		LinuxMountCmd:   fmt.Sprintf("gio mount dav://127.0.0.1:%d/active", m.port),
	}
}

func (m *Manager) handleDAV(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	vaultDir := m.vaultDir
	key := append([]byte(nil), m.key...)
	m.mu.Unlock()

	if vaultDir == "" || len(key) == 0 {
		http.Error(w, "Vault not mounted", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("DAV", "1, 2")
	w.Header().Set("MS-Author-Via", "DAV")
	w.Header().Set("Allow", "OPTIONS, GET, HEAD, PROPFIND, PUT, DELETE, MKCOL, MOVE")

	rawPath := r.URL.RawPath
	if rawPath == "" {
		rawPath = r.URL.Path
	}
	rawLower := strings.ToLower(rawPath)
	if strings.Contains(rawPath, "\x00") || strings.Contains(rawPath, "\\") ||
		strings.Contains(rawPath, "..") || strings.Contains(rawLower, "%2e") || strings.Contains(rawLower, "%5c") || strings.Contains(rawLower, "%00") {
		http.Error(w, "400 Bad Request: path traversal or invalid characters rejected", http.StatusBadRequest)
		return
	}
	cleanPath := path.Clean("/" + r.URL.Path)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}

	// Search helper: GET /search?q=term
	if cleanPath == "/search" && r.Method == http.MethodGet {
		m.handleSearch(w, r, vaultDir, key)
		return
	}

	// Strictly block ALL write methods outside /active/... (especially /snapshots/...)
	isWrite := r.Method == http.MethodPut || r.Method == http.MethodDelete ||
		r.Method == "MKCOL" || r.Method == "MOVE" || r.Method == http.MethodPost || r.Method == http.MethodPatch

	if strings.HasPrefix(cleanPath, "/snapshots") {
		if isWrite {
			http.Error(w, "403 Forbidden: Historical versioned snapshots are strictly read-only for ransomware protection", http.StatusForbidden)
			return
		}
		m.handleSnapshotsRead(w, r, vaultDir, key, cleanPath)
		return
	}

	if cleanPath == "/" {
		if r.Method == "PROPFIND" {
			writeMultiStatus(w, []davEntry{
				{Href: "/", IsDir: true},
				{Href: "/active/", IsDir: true},
				{Href: "/snapshots/", IsDir: true},
			})
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("CyberVault Virtual Drive\n- /active/ (Read/Write)\n- /snapshots/ (Strictly Read-Only)\n"))
		return
	}

	if strings.HasPrefix(cleanPath, "/active") {
		rel := strings.TrimPrefix(cleanPath, "/active")
		rel = strings.TrimPrefix(rel, "/")
		m.handleActive(w, r, vaultDir, key, rel)
		return
	}

	http.NotFound(w, r)
}

func (m *Manager) handleActive(w http.ResponseWriter, r *http.Request, vaultDir string, key []byte, rel string) {
	switch r.Method {
	case "PROPFIND":
		manifest, err := vault.LoadManifest(vaultDir, "active", key)
		var entries []davEntry
		entries = append(entries, davEntry{Href: "/active/", IsDir: true})
		if err == nil {
			for _, f := range manifest.Files {
				if rel == "" || f.RelPath == rel || strings.HasPrefix(f.RelPath, rel+"/") {
					entries = append(entries, davEntry{
						Href:    "/active/" + encodePath(f.RelPath),
						Size:    f.Size,
						ModTime: time.Unix(f.ModTime, 0).UTC(),
						IsDir:   false,
					})
				}
			}
		}
		writeMultiStatus(w, entries)

	case http.MethodGet, http.MethodHead:
		if rel == "" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("CyberVault Active Vault (Read/Write)\n"))
			return
		}
		manifest, err := vault.LoadManifest(vaultDir, "active", key)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		for _, f := range manifest.Files {
			if f.RelPath == rel {
				data, err := vault.ReadFileBytes(vaultDir, key, f)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
				w.WriteHeader(http.StatusOK)
				if r.Method == http.MethodGet {
					_, _ = w.Write(data)
				}
				return
			}
		}
		http.NotFound(w, r)

	case http.MethodPut:
		if rel == "" {
			http.Error(w, "filename required", http.StatusBadRequest)
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, 256*1024*1024))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := vault.WriteActiveFile(vaultDir, key, rel, data); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)

	case http.MethodDelete:
		if rel == "" {
			http.Error(w, "cannot delete vault root", http.StatusForbidden)
			return
		}
		if err := vault.DeleteActiveFile(vaultDir, key, rel); err != nil {
			if errors.Is(err, vaultErrNotExist()) {
				http.NotFound(w, r)
				return
			}
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	case "MKCOL":
		w.WriteHeader(http.StatusCreated)

	case "MOVE":
		if rel == "" {
			http.Error(w, "source filename required", http.StatusBadRequest)
			return
		}
		destHdr := strings.TrimSpace(r.Header.Get("Destination"))
		if destHdr == "" {
			http.Error(w, "Destination header required", http.StatusBadRequest)
			return
		}
		destURL, err := url.Parse(destHdr)
		if err != nil {
			http.Error(w, "invalid Destination header", http.StatusBadRequest)
			return
		}
		destRaw := strings.ToLower(destURL.Path)
		if strings.Contains(destURL.Path, "..") || strings.Contains(destURL.Path, "\\") || strings.Contains(destRaw, "%2e") {
			http.Error(w, "path traversal rejected", http.StatusBadRequest)
			return
		}
		destClean := path.Clean("/" + destURL.Path)
		if strings.HasPrefix(destClean, "/snapshots") {
			http.Error(w, "403 Forbidden: cannot move into read-only snapshots", http.StatusForbidden)
			return
		}
		if !strings.HasPrefix(destClean, "/active/") {
			http.Error(w, "Destination must be inside /active/", http.StatusForbidden)
			return
		}
		destRel := strings.TrimPrefix(destClean, "/active/")
		manifest, err := vault.LoadManifest(vaultDir, "active", key)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		var movedData []byte
		found := false
		for _, f := range manifest.Files {
			if f.RelPath == rel {
				movedData, err = vault.ReadFileBytes(vaultDir, key, f)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				found = true
				break
			}
		}
		if !found {
			http.NotFound(w, r)
			return
		}
		if err := vault.WriteActiveFile(vaultDir, key, destRel, movedData); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = vault.DeleteActiveFile(vaultDir, key, rel)
		w.WriteHeader(http.StatusCreated)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func vaultErrNotExist() error { return errors.New("file does not exist") }

func (m *Manager) handleSnapshotsRead(w http.ResponseWriter, r *http.Request, vaultDir string, key []byte, cleanPath string) {
	rest := strings.TrimPrefix(cleanPath, "/snapshots")
	rest = strings.TrimPrefix(rest, "/")

	if rest == "" {
		snaps, _ := vault.ListSnapshots(vaultDir)
		if r.Method == "PROPFIND" {
			entries := []davEntry{{Href: "/snapshots/", IsDir: true}}
			for _, s := range snaps {
				if s.Immutable {
					entries = append(entries, davEntry{Href: "/snapshots/" + s.ID + "/", IsDir: true})
				}
			}
			writeMultiStatus(w, entries)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		for _, s := range snaps {
			if s.Immutable {
				_, _ = fmt.Fprintf(w, "%s (%d files, read-only)\n", s.ID, s.FileCount)
			}
		}
		return
	}

	parts := strings.SplitN(rest, "/", 2)
	snapID := parts[0]
	rel := ""
	if len(parts) == 2 {
		rel = parts[1]
	}

	manifest, err := vault.LoadManifest(vaultDir, snapID, key)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	if r.Method == "PROPFIND" {
		entries := []davEntry{{Href: "/snapshots/" + snapID + "/", IsDir: true}}
		for _, f := range manifest.Files {
			if rel == "" || f.RelPath == rel || strings.HasPrefix(f.RelPath, rel+"/") {
				entries = append(entries, davEntry{
					Href:    "/snapshots/" + snapID + "/" + encodePath(f.RelPath),
					Size:    f.Size,
					ModTime: time.Unix(f.ModTime, 0).UTC(),
					IsDir:   false,
				})
			}
		}
		writeMultiStatus(w, entries)
		return
	}

	if rel == "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		for _, f := range manifest.Files {
			_, _ = fmt.Fprintf(w, "%s (%d bytes)\n", f.RelPath, f.Size)
		}
		return
	}

	for _, f := range manifest.Files {
		if f.RelPath == rel {
			data, err := vault.ReadFileBytes(vaultDir, key, f)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write(data)
			}
			return
		}
	}
	http.NotFound(w, r)
}

func (m *Manager) handleSearch(w http.ResponseWriter, r *http.Request, vaultDir string, key []byte) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	manifest, err := vault.LoadManifest(vaultDir, "active", key)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if err != nil {
		return
	}
	for _, f := range manifest.Files {
		if q == "" || strings.Contains(strings.ToLower(f.RelPath), q) {
			_, _ = fmt.Fprintf(w, "/active/%s\n", f.RelPath)
		}
	}
}

type davEntry struct {
	Href    string
	Size    int64
	ModTime time.Time
	IsDir   bool
}

func writeMultiStatus(w http.ResponseWriter, entries []davEntry) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusMultiStatus)
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>`)
	b.WriteString(`<D:multistatus xmlns:D="DAV:">`)
	for _, e := range entries {
		var escHref strings.Builder
		_ = xml.EscapeText(&escHref, []byte(e.Href))
		b.WriteString("<D:response><D:href>")
		b.WriteString(escHref.String())
		b.WriteString("</D:href><D:propstat><D:prop>")
		if e.IsDir {
			b.WriteString("<D:resourcetype><D:collection/></D:resourcetype>")
		} else {
			b.WriteString("<D:resourcetype/>")
			fmt.Fprintf(&b, "<D:getcontentlength>%d</D:getcontentlength>", e.Size)
		}
		if !e.ModTime.IsZero() {
			fmt.Fprintf(&b, "<D:getlastmodified>%s</D:getlastmodified>", e.ModTime.Format(http.TimeFormat))
		}
		b.WriteString("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>")
	}
	b.WriteString("</D:multistatus>")
	_, _ = w.Write([]byte(b.String()))
}

func encodePath(rel string) string {
	parts := strings.Split(rel, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}
