package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInstallCommandAllowlist(t *testing.T) {
	for _, bad := range []string{"", "bash", "rclone; rm -rf /", "rclone && id", "../rclone", "RCLONE", "curl"} {
		if _, _, err := installCommand(bad, "apt-get"); err == nil {
			t.Errorf("key %q should be rejected", bad)
		}
	}
	for _, m := range []string{"", "brew", "sh", "apt-get; id"} {
		if _, _, err := installCommand("rclone", m); err == nil {
			t.Errorf("manager %q should be rejected", m)
		}
	}
	prog, args, err := installCommand("rclone", "apt-get")
	if err != nil || prog != "/bin/sh" || len(args) != 2 || !strings.HasSuffix(args[1], "apt-get install -y rclone") {
		t.Fatalf("apt rclone: %s %v %v", prog, args, err)
	}
	if prog, args, err = installCommand("rclone", "dnf"); err != nil || prog != "dnf" || strings.Join(args, " ") != "install -y rclone" {
		t.Fatalf("dnf rclone: %s %v %v", prog, args, err)
	}
	if prog, args, err = installCommand("zenity", "pacman"); err != nil || prog != "pacman" || strings.Join(args, " ") != "-S --noconfirm --needed zenity" {
		t.Fatalf("pacman zenity: %s %v %v", prog, args, err)
	}
	if prog, args, err = installCommand("kdialog", "zypper"); err != nil || prog != "zypper" || strings.Join(args, " ") != "--non-interactive install kdialog" {
		t.Fatalf("zypper kdialog: %s %v %v", prog, args, err)
	}
	for _, d := range dependencyAllowlist {
		for _, pkg := range d.Pkgs {
			if !safePkgName.MatchString(pkg) {
				t.Errorf("unsafe package name %q", pkg)
			}
		}
	}
}

func newTestServer(t *testing.T) *Server {
	t.Helper()
	s, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestInstallDependencyRejectsUnsafeRequests(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	do := func(method, body string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://127.0.0.1:8765/api/system/install-dependency", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}
	ctl := map[string]string{"X-CyberVault-Control": "1"}
	if rr := do(http.MethodGet, "", ctl); rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", rr.Code)
	}
	if rr := do(http.MethodPost, `{"key":"rclone"}`, nil); rr.Code != http.StatusForbidden {
		t.Errorf("missing control header: %d", rr.Code)
	}
	if rr := do(http.MethodPost, `{"key":"rclone"}`, map[string]string{"X-CyberVault-Control": "1", "Origin": "http://evil.example"}); rr.Code != http.StatusForbidden {
		t.Errorf("cross origin: %d", rr.Code)
	}
	if rr := do(http.MethodPost, `{"key":"rclone"}`, map[string]string{"X-CyberVault-Control": "1", "Sec-Fetch-Site": "cross-site"}); rr.Code != http.StatusForbidden {
		t.Errorf("cross site: %d", rr.Code)
	}
	for _, body := range []string{`{"key":"bash"}`, `{"key":"rclone; id"}`, `{"key":""}`, `{"command":"id"}`} {
		if rr := do(http.MethodPost, body, ctl); rr.Code != http.StatusBadRequest {
			t.Errorf("body %s: %d", body, rr.Code)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "http://evil.example:8765/api/system/dependencies", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("DNS rebinding host: %d", rr.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/api/system/dependencies", nil)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var out struct {
		Dependencies []struct {
			Key string `json:"key"`
		} `json:"dependencies"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	if rr.Code != 200 || len(out.Dependencies) == 0 || out.Dependencies[0].Key != "rclone" {
		t.Errorf("dependencies: %d %s", rr.Code, rr.Body.String())
	}
}

func TestSystemRestartShutdownGuards(t *testing.T) {
	s := newTestServer(t)
	called := ""
	s.SetLifecycle(Lifecycle{BootID: "boot-1", Restart: func() { called = "restart" }, Shutdown: func() { called = "shutdown" }})
	h := s.Handler()
	post := func(path string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765"+path, strings.NewReader("{}"))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}
	if rr := post("/api/system/shutdown", nil); rr.Code != http.StatusForbidden || called != "" {
		t.Errorf("no header shutdown: %d called=%s", rr.Code, called)
	}
	if rr := post("/api/system/restart", map[string]string{"X-CyberVault-Control": "1", "Origin": "https://evil.example"}); rr.Code != http.StatusForbidden || called != "" {
		t.Errorf("cross origin restart: %d called=%s", rr.Code, called)
	}
	rr := post("/api/system/restart", map[string]string{"X-CyberVault-Control": "1", "Origin": "http://127.0.0.1:8765"})
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"status":"restarting"`) {
		t.Errorf("restart: %d %s", rr.Code, rr.Body.String())
	}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/api/system/status", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `"boot_id":"boot-1"`) {
		t.Errorf("status: %s", rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/api/health", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `"boot_id":"boot-1"`) || !strings.Contains(rec.Body.String(), `"score"`) {
		t.Errorf("health: %s", rec.Body.String())
	}
}
