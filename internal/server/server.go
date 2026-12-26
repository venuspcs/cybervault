package server

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/venuspcs/cybervault"
	"github.com/venuspcs/cybervault/internal/bugreport"
	"github.com/venuspcs/cybervault/internal/health"
	"github.com/venuspcs/cybervault/internal/bookmarks"
	"github.com/venuspcs/cybervault/internal/migrate"
	"github.com/venuspcs/cybervault/internal/prefs"
	"github.com/venuspcs/cybervault/internal/optical"
	"github.com/venuspcs/cybervault/internal/recovery"
	"github.com/venuspcs/cybervault/internal/scanner"
	"github.com/venuspcs/cybervault/internal/scheduler"
	"github.com/venuspcs/cybervault/internal/targets"
	"github.com/venuspcs/cybervault/internal/vault"
	"github.com/venuspcs/cybervault/internal/version"
	"github.com/venuspcs/cybervault/internal/webdav"
)

const maxAPIBodyBytes = 4 << 20 // 4 MiB request body cap

// Server wires all CyberVault subsystems into a local-only HTTP API + Web UI.
type Server struct {
	configDir string
	elevated  bool
	prefs     *prefs.Store
	firstRun  bool
	targets   *targets.Store
	history   *health.HistoryStore
	scheduler *scheduler.Manager
	webdav    *webdav.Manager
	cloud     *targets.CloudManager
	logs      *bugreport.RingLog
	mux       *http.ServeMux
	life      Lifecycle
	jobs      jobTracker
}

// New creates a new CyberVault HTTP server.
func New(configDir string, elevated bool) (*Server, error) {
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return nil, err
	}
	logs := bugreport.NewRingLog(120)
	logs.Add(fmt.Sprintf("CyberVault v%s (%s) initialized", version.Version(), version.Target()))
	s := &Server{
		configDir: configDir,
		elevated:  elevated,
		prefs:     prefs.New(configDir),
		targets:   targets.NewStore(configDir),
		history:   health.NewHistoryStore(configDir),
		scheduler: scheduler.NewManager(configDir),
		webdav:    webdav.NewManager(),
		logs:      logs,
		mux:       http.NewServeMux(),
	}
	// First run: decided once per launch from the saved user config, then
	// recorded so every later launch opens straight to Backup & Restore.
	if p := s.prefs.Load(); !p.FirstRunDone {
		s.firstRun = true
		_, _ = s.prefs.Update(func(p *prefs.Prefs) { p.FirstRunDone = true })
	}
	s.cloud = targets.NewCloudManager(s.targets)
	s.registerRoutes()
	return s, nil
}

// Close cleans up active mounts and keys on shutdown.
func (s *Server) Close() {
	s.webdav.Unmount()
}

// Handler returns the hardened HTTP handler with DNS-rebinding, CSRF Origin/Referer, body cap, and security headers.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Prevent DNS rebinding: only allow localhost / 127.0.0.1 / [::1] Host headers
		host := strings.ToLower(r.Host)
		if host != "" && !isLoopbackHost(host) {
			http.Error(w, "Forbidden Host", http.StatusForbidden)
			return
		}

		// 2. CSRF protection on all mutating /api/ requests:
		//    If Origin or Referer is present, it MUST match a loopback origin.
		if strings.HasPrefix(r.URL.Path, "/api/") && isMutatingMethod(r.Method) {
			if orig := strings.TrimSpace(r.Header.Get("Origin")); orig != "" {
				if !isLoopbackOrigin(orig) {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "CSRF blocked: non-localhost Origin rejected"})
					return
				}
			}
			if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
				if !isLoopbackOrigin(ref) {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "CSRF blocked: non-localhost Referer rejected"})
					return
				}
			}
			// 3. Enforce request body size limit to prevent memory exhaustion
			r.Body = http.MaxBytesReader(w, r.Body, maxAPIBodyBytes)
		}

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; script-src 'self'; frame-src 'self' blob: data:")
		if name, ok := jobPaths[r.URL.Path]; ok && r.Method == http.MethodPost {
			s.jobs.begin(name)
			defer s.jobs.end(name)
		}
		s.mux.ServeHTTP(w, r)
	})
}

func isLoopbackHost(host string) bool {
	return host == "127.0.0.1" || strings.HasPrefix(host, "127.0.0.1:") ||
		host == "localhost" || strings.HasPrefix(host, "localhost:") ||
		host == "[::1]" || strings.HasPrefix(host, "[::1]:")
}

func isLoopbackOrigin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return isLoopbackHost(strings.ToLower(u.Host))
}

func isMutatingMethod(m string) bool {
	return m == http.MethodPost || m == http.MethodPut || m == http.MethodDelete || m == http.MethodPatch
}

func (s *Server) registerRoutes() {
	// Static embedded Web UI
	webSub, _ := fs.Sub(cybervault.WebFS, "web")
	fileServer := http.FileServer(http.FS(webSub))
	s.mux.Handle("/", fileServer)

	s.mux.HandleFunc("/api/version", s.handleVersion)
	s.mux.HandleFunc("/api/prefs", s.handlePrefs)
	s.mux.HandleFunc("/api/bug-report", s.handleBugReport)
	s.mux.HandleFunc("/api/bug-report/export", s.handleBugReportExport)

	s.mux.HandleFunc("/api/drives", s.handleDrives)
	s.mux.HandleFunc("/api/scan", s.handleScan)
	s.mux.HandleFunc("/api/backup", s.handleBackup)
	s.mux.HandleFunc("/api/restore", s.handleRestore)
	s.mux.HandleFunc("/api/snapshots", s.handleSnapshots)
	s.mux.HandleFunc("/api/verify", s.handleVerify)
	s.mux.HandleFunc("/api/optical/build", s.handleOpticalBuild)
	s.mux.HandleFunc("/api/mount/status", s.handleMountStatus)
	s.mux.HandleFunc("/api/mount", s.handleMount)
	s.mux.HandleFunc("/api/unmount", s.handleUnmount)
	s.mux.HandleFunc("/api/recovery-sheet", s.handleRecoverySheet)
	s.mux.HandleFunc("/api/targets", s.handleTargets)
	s.mux.HandleFunc("/api/targets/test", s.handleTargetTest)
	s.mux.HandleFunc("/api/targets/sync", s.handleTargetSync)
	s.mux.HandleFunc("/api/cloud/services", s.handleCloudServices)
	s.mux.HandleFunc("/api/cloud/remotes", s.handleCloudRemotes)
	s.mux.HandleFunc("/api/cloud/start", s.handleCloudStart)
	s.mux.HandleFunc("/api/cloud/status", s.handleCloudStatus)
	s.mux.HandleFunc("/api/cloud/cancel", s.handleCloudCancel)
	s.mux.HandleFunc("/api/pick-folder", s.handlePickFolder)
	s.mux.HandleFunc("/api/resolve-vault", s.handleResolveVault)
	s.mux.HandleFunc("/api/schedules", s.handleSchedules)
	s.mux.HandleFunc("/api/health", s.handleHealth)
	s.mux.HandleFunc("/api/bookmarks/detect", s.handleBookmarksDetect)
	s.mux.HandleFunc("/api/bookmarks/backup", s.handleBookmarksBackup)
	s.mux.HandleFunc("/api/bookmarks/list", s.handleBookmarksList)
	s.mux.HandleFunc("/api/bookmarks/restore", s.handleBookmarksRestore)
	s.mux.HandleFunc("/api/migrate/restore", s.handleMigrateRestore)
	s.mux.HandleFunc("/api/folders", s.handleFolders)
	s.mux.HandleFunc("/api/system/status", s.handleSystemStatus)
	s.mux.HandleFunc("/api/system/dependencies", s.handleDependencies)
	s.mux.HandleFunc("/api/system/install-dependency", s.handleInstallDependency)
	s.mux.HandleFunc("/api/system/install-status", s.handleInstallStatus)
	s.mux.HandleFunc("/api/system/restart", s.handleSystemAction("restart"))
	s.mux.HandleFunc("/api/system/shutdown", s.handleSystemAction("shutdown"))
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"app":           version.AppName,
		"version":       version.Version(),
		"target":        version.Target(),
		"os":            runtime.GOOS,
		"arch":          runtime.GOARCH,
		"edition":      "Free Edition",
		"elevated":     s.elevated,
		"first_run":    s.firstRun,
		"start_tab":    map[bool]string{true: "about", false: "backup"}[s.firstRun],
		"why_free_url": WhyFreeURL,
	})
}

func (s *Server) handleBugReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req bugreport.ReportInput
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	res, err := bugreport.Submit(req, s.logs)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	s.logs.Add("Bug report submitted cleanly")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBugReportExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req bugreport.ReportInput
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	res, err := bugreport.Export(req, s.logs, filepath.Join(s.configDir, "bug-reports"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDrives(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"scan_roots":   scanner.DetectDrives(),
		"local_drives": targets.DetectLocalDrives(),
	})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var opts scanner.ScanOptions
	if err := json.NewDecoder(r.Body).Decode(&opts); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	res, err := scanner.ScanPaths(opts)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.logs.Add(fmt.Sprintf("AI scan completed: %d files kept, %d junk skipped", res.TotalFiles, res.SkippedJunk))
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		vault.BackupRequest
		TargetID string `json:"target_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	opticalTarget := false
	if req.TargetID != "" {
		for _, t := range s.targets.List() {
			if t.ID == req.TargetID && (t.Type == targets.TypeOptical || strings.EqualFold(t.Protocol, "iso")) {
				opticalTarget = true
			}
		}
	}
	if opticalTarget && req.Mode != vault.ModeVersioned {
		// Optical media is written once: Continuous Incremental is not offered for DVD/Blu-ray.
		req.Mode = vault.ModeVersioned
	}
	res, err := vault.RunBackup(req.BackupRequest)
	if err != nil {
		s.logs.Add("Backup failed: " + err.Error())
		s.history.Add(health.JobRecord{
			Type:     "backup",
			Status:   "failed",
			VaultDir: req.VaultDir,
			TargetID: req.TargetID,
			Summary:  err.Error(),
		})
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.TargetID != "" {
		s.targets.MarkBackup(req.TargetID, time.Now())
	}
	summary := fmt.Sprintf("Snapshot %s (%s): %d files, %d new chunks, %d reused", res.Snapshot.ID, res.Snapshot.Mode, res.Snapshot.FileCount, res.Snapshot.NewChunks, res.Snapshot.ReusedChunks)
	s.logs.Add("Backup OK: " + summary)
	s.history.Add(health.JobRecord{
		Type:       "backup",
		Status:     "success",
		VaultDir:   req.VaultDir,
		TargetID:   req.TargetID,
		Summary:    summary,
		DurationMs: res.DurationMs,
	})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		VaultDir   string `json:"vault_dir"`
		SnapshotID string `json:"snapshot_id"`
		Passphrase string `json:"passphrase"`
		DestDir    string `json:"dest_dir"`
		Conflict   string `json:"conflict"`
		Preview    bool   `json:"preview"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	start := time.Now()
	rep, err := vault.RestoreSnapshotWithOptions(req.VaultDir, req.SnapshotID, req.Passphrase, req.DestDir, vault.RestoreOptions{Conflict: req.Conflict, Preview: req.Preview})
	var files int
	var nbytes int64
	if rep != nil {
		files = rep.Written + rep.KeptBoth + rep.Overwrote
		nbytes = rep.Bytes
	}
	if req.Preview && err == nil {
		writeJSON(w, http.StatusOK, rep)
		return
	}
	if err != nil {
		s.logs.Add("Restore failed: " + err.Error())
		s.history.Add(health.JobRecord{Type: "restore", Status: "failed", VaultDir: req.VaultDir, Summary: err.Error()})
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	dur := time.Since(start).Milliseconds()
	s.logs.Add(fmt.Sprintf("Restore OK: %d files (%d bytes)", files, nbytes))
	s.history.Add(health.JobRecord{
		Type:       "restore",
		Status:     "success",
		VaultDir:   req.VaultDir,
		Summary:    fmt.Sprintf("Restored %d files (%d bytes) to %s", files, nbytes, req.DestDir),
		DurationMs: dur,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"restored_files": files,
		"restored_bytes": nbytes,
		"dest_dir":       req.DestDir,
		"duration_ms":    dur,
		"report":         rep,
	})
}

func (s *Server) handleSnapshots(w http.ResponseWriter, r *http.Request) {
	vaultDir := strings.TrimSpace(r.URL.Query().Get("vault_dir"))
	snapID := strings.TrimSpace(r.URL.Query().Get("snapshot_id"))
	pass := ""
	if r.Method == http.MethodPost {
		var req struct {
			VaultDir   string `json:"vault_dir"`
			SnapshotID string `json:"snapshot_id"`
			Passphrase string `json:"passphrase"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		vaultDir = strings.TrimSpace(req.VaultDir)
		snapID = strings.TrimSpace(req.SnapshotID)
		pass = req.Passphrase
	}
	if vaultDir == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "vault_dir required"})
		return
	}
	snaps, err := vault.ListSnapshots(vaultDir)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	root, sources := vault.SnapshotRestoreRoot(vaultDir, snapID, pass)
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": snaps, "restore_root": root, "source_paths": sources})
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		VaultDir   string `json:"vault_dir"`
		Passphrase string `json:"passphrase"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	start := time.Now()
	vr, err := vault.VerifyVault(req.VaultDir, req.Passphrase)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	status := "success"
	summary := fmt.Sprintf("Verified %d chunks across %d snapshots — healthy", vr.ChunksChecked, vr.SnapshotsChecked)
	if !vr.Healthy {
		status = "failed"
		summary = fmt.Sprintf("CORRUPTION DETECTED: %d corrupted chunk(s), %d affected file(s)", len(vr.CorruptedChunks), len(vr.AffectedFiles))
	}
	s.logs.Add("Verify: " + summary)
	s.history.Add(health.JobRecord{
		Type:       "verify",
		Status:     status,
		VaultDir:   req.VaultDir,
		Summary:    summary,
		DurationMs: time.Since(start).Milliseconds(),
	})
	writeJSON(w, http.StatusOK, vr)
}

func (s *Server) handleOpticalBuild(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req optical.BuildRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	start := time.Now()
	res, err := optical.BuildMultiDiscISO(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.history.Add(health.JobRecord{
		Type:       "optical",
		Status:     "success",
		VaultDir:   req.VaultDir,
		Summary:    fmt.Sprintf("Built %d ISO disc(s) [%s] with portable restorer on Disc 1", res.TotalDiscs, res.MediaPreset),
		DurationMs: time.Since(start).Milliseconds(),
	})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleMountStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.webdav.Status())
}

func (s *Server) handleMount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		VaultDir   string `json:"vault_dir"`
		Passphrase string `json:"passphrase"`
		Port       int    `json:"port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	st, err := s.webdav.Mount(req.VaultDir, req.Passphrase, req.Port)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.logs.Add("Virtual drive mounted at " + st.URL)
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleUnmount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	s.webdav.Unmount()
	s.logs.Add("Virtual drive unmounted")
	writeJSON(w, http.StatusOK, s.webdav.Status())
}

func (s *Server) handleRecoverySheet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		VaultDir   string `json:"vault_dir"`
		Passphrase string `json:"passphrase"`
		OutputDir  string `json:"output_dir"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	res, err := recovery.GenerateSheet(req.VaultDir, req.Passphrase, req.OutputDir)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTargets(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"targets": s.targets.List()})
	case http.MethodPost:
		var t targets.TargetConfig
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if err := s.targets.Upsert(t); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"targets": s.targets.List()})
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if err := s.targets.Delete(id); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"targets": s.targets.List()})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleTargetTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var t targets.TargetConfig
	if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	writeJSON(w, http.StatusOK, targets.TestConnection(t))
}

func (s *Server) handleTargetSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		VaultDir string               `json:"vault_dir"`
		Target   targets.TargetConfig `json:"target"`
		Password string               `json:"password,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	var res *targets.SyncResult
	var err error
	if targets.IsCloudProtocol(req.Target.Protocol) {
		res, err = targets.CloudSync(req.VaultDir, req.Target)
	} else {
		res, err = targets.SyncVaultToWebDAV(req.VaultDir, req.Target, req.Password)
	}
	if err != nil {
		s.logs.Add("Remote TLS sync failed: " + err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	if req.Target.ID != "" {
		s.targets.MarkBackup(req.Target.ID, time.Now())
	}
	s.logs.Add(fmt.Sprintf("Remote TLS sync OK: %d encrypted files (%d bytes)", res.FilesUploaded, res.BytesUploaded))
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSchedules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"schedules": s.scheduler.List()})
	case http.MethodPost:
		var sc scheduler.Schedule
		if err := json.NewDecoder(r.Body).Decode(&sc); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		saved, err := s.scheduler.Upsert(sc)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, saved)
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		_ = s.scheduler.Delete(id)
		writeJSON(w, http.StatusOK, map[string]any{"schedules": s.scheduler.List()})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	report := health.Evaluate321(s.targets.List(), s.history.List(30), 7)
	writeJSON(w, http.StatusOK, struct {
		health.DashboardReport
		BootID string `json:"boot_id"`
		PID    int    `json:"pid"`
	}{report, s.bootID(), os.Getpid()})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// WhyFreeURL is the only support page CyberVault links to.
const WhyFreeURL = "https://www.veteranprepper.org/p/why-its-free.html"

func (s *Server) handlePrefs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		p := s.prefs.Load()
		writeJSON(w, http.StatusOK, map[string]any{"theme": p.Theme, "first_run": s.firstRun})
	case http.MethodPost:
		var req struct {
			Theme string `json:"theme"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if req.Theme != "light" && req.Theme != "dark" && req.Theme != "system" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "theme must be system, light, or dark"})
			return
		}
		p, err := s.prefs.Update(func(p *prefs.Prefs) { p.Theme = req.Theme })
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"theme": p.Theme, "first_run": s.firstRun})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleBookmarksDetect(w http.ResponseWriter, r *http.Request) {
	roots := bookmarks.DefaultRoots()
	profiles := bookmarks.Detect(roots)
	if profiles == nil {
		profiles = []bookmarks.Profile{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"os": roots.GOOS, "profiles": profiles})
}

func (s *Server) handleBookmarksBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req bookmarks.BackupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	res, err := bookmarks.Backup(bookmarks.DefaultRoots(), filepath.Join(s.configDir, "bookmark-staging"), req)
	if err != nil {
		s.logs.Add("Bookmark backup failed: " + err.Error())
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.logs.Add(fmt.Sprintf("Bookmark backup OK: %d profile(s)", len(res.Profiles)))
	s.history.Add(health.JobRecord{Type: "bookmarks", Status: "success", VaultDir: req.VaultDir, Summary: fmt.Sprintf("Backs up bookmarks for %d browser profile(s)", len(res.Profiles))})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBookmarksList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		VaultDir   string `json:"vault_dir"`
		SnapshotID string `json:"snapshot_id"`
		Passphrase string `json:"passphrase"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	man, err := bookmarks.ListInVault(req.VaultDir, req.SnapshotID, req.Passphrase)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, man)
}

func (s *Server) handleBookmarksRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req bookmarks.RestoreRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	rep, err := bookmarks.Restore(bookmarks.DefaultRoots(), req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !req.Preview {
		s.logs.Add(fmt.Sprintf("Bookmark restore: %d written, %d skipped", rep.Written, rep.Skipped))
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleMigrateRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req migrate.Request
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	rep, err := migrate.Run(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !req.Preview {
		s.logs.Add(fmt.Sprintf("Switch restore: %d written, %d skipped, %d kept both", rep.Written, rep.Skipped, rep.KeptBoth))
		s.history.Add(health.JobRecord{Type: "switch-restore", Status: "success", VaultDir: req.VaultDir, Summary: fmt.Sprintf("Restores %d file(s) into %s", rep.Written+rep.KeptBoth+rep.Overwrote, rep.HomeDir)})
	}
	writeJSON(w, http.StatusOK, rep)
}

// handleFolders returns the user's personal folders so the UI can offer them.
func (s *Server) handleFolders(w http.ResponseWriter, r *http.Request) {
	home, _ := os.UserHomeDir()
	out := map[string]string{"home": home}
	for _, n := range []string{"Documents", "Pictures", "Music", "Videos", "Desktop", "Downloads"} {
		p := filepath.Join(home, n)
		if runtime.GOOS == "windows" {
			if od := filepath.Join(home, "OneDrive", n); dirExists(od) && !dirExists(p) {
				p = od
			}
		}
		out[strings.ToLower(n)] = p
	}
	writeJSON(w, http.StatusOK, out)
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func (s *Server) handleCloudServices(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"rclone": targets.CheckRclone(), "services": targets.CloudServices()})
}

func (s *Server) handleCloudRemotes(w http.ResponseWriter, r *http.Request) {
	svc := r.URL.Query().Get("service")
	remotes, err := targets.ListCloudRemotes(svc)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rclone": targets.CheckRclone(), "remotes": remotes})
}

func (s *Server) handleCloudStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req targets.CloudStartRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	sess, err := s.cloud.Start(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.logs.Add("Cloud target setup: " + sess.Label + " -> " + sess.State)
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleCloudStatus(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.cloud.Status(r.URL.Query().Get("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown cloud setup session"})
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleCloudCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	sess, ok := s.cloud.Cancel(req.ID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown cloud setup session"})
		return
	}
	writeJSON(w, http.StatusOK, sess)
}
