package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

// Lifecycle lets the HTTP API ask the process to restart or shut down.
// main wires the callbacks; they run after the HTTP response is flushed.
type Lifecycle struct {
	BootID   string
	Restart  func()
	Shutdown func()
}

func newBootID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "boot"
	}
	return hex.EncodeToString(b)
}

var jobPaths = map[string]string{
	"/api/backup":            "backup",
	"/api/restore":           "restore",
	"/api/verify":            "verify",
	"/api/optical/build":     "optical build",
	"/api/bookmarks/backup":  "bookmark backup",
	"/api/bookmarks/restore": "bookmark restore",
	"/api/migrate/restore":   "Switch to Cyberdeck OS restore",
	"/api/targets/sync":      "target sync",
	"/api/scan":              "drive scan",
}

type jobTracker struct {
	mu     sync.Mutex
	active map[string]int
	total  atomic.Int32
}

func (j *jobTracker) begin(name string) {
	j.mu.Lock()
	if j.active == nil {
		j.active = map[string]int{}
	}
	j.active[name]++
	j.mu.Unlock()
	j.total.Add(1)
}

func (j *jobTracker) end(name string) {
	j.mu.Lock()
	if j.active[name] > 0 {
		j.active[name]--
		if j.active[name] == 0 {
			delete(j.active, name)
		}
	}
	j.mu.Unlock()
	j.total.Add(-1)
}

func (j *jobTracker) list() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := []string{}
	for k := range j.active {
		out = append(out, k)
	}
	return out
}

// SetLifecycle installs the restart/shutdown hooks used by the banner buttons.
func (s *Server) SetLifecycle(l Lifecycle) {
	if l.BootID == "" {
		l.BootID = newBootID()
	}
	s.life = l
}

func (s *Server) bootID() string {
	if s.life.BootID == "" {
		s.life.BootID = newBootID()
	}
	return s.life.BootID
}

// controlAllowed rejects requests that do not come from the CyberVault page itself.
// The custom header cannot be sent by a cross-site form, and a cross-origin fetch
// that sets it triggers a CORS preflight that this server never approves.
func controlAllowed(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return false
	}
	if r.Header.Get("X-CyberVault-Control") != "1" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing CyberVault control header"})
		return false
	}
	if site := strings.ToLower(r.Header.Get("Sec-Fetch-Site")); site != "" && site != "same-origin" && site != "none" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-site request rejected"})
		return false
	}
	return true
}

func (s *Server) handleSystemStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"boot_id":     s.bootID(),
		"pid":         os.Getpid(),
		"active_jobs": s.jobs.list(),
	})
}

func (s *Server) handleSystemAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !controlAllowed(w, r) {
			return
		}
		var req struct {
			Force bool `json:"force"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if jobs := s.jobs.list(); len(jobs) > 0 && !req.Force {
			writeJSON(w, http.StatusConflict, map[string]any{
				"ok":          false,
				"busy":        true,
				"active_jobs": jobs,
				"error":       "A job is still running: " + strings.Join(jobs, ", "),
			})
			return
		}
		status := "shutting_down"
		fn := s.life.Shutdown
		if action == "restart" {
			status = "restarting"
			fn = s.life.Restart
		}
		if fn == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "lifecycle control unavailable"})
			return
		}
		s.logs.Add("CyberVault " + status + " from the top banner")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": status, "boot_id": s.bootID()})
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		go fn()
	}
}
