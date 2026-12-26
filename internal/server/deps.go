package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Dependency describes an optional external tool CyberVault can use.
type Dependency struct {
	Key     string            `json:"key"`
	Name    string            `json:"name"`
	Purpose string            `json:"purpose"`
	Bins    []string          `json:"-"`
	Pkgs    map[string]string `json:"-"` // package manager -> package name
}

// dependencyAllowlist is the ONLY set of things the installer can install.
// Keys and package names are hardcoded; nothing from the request is ever
// passed to a shell or package manager except by looking it up here.
var dependencyAllowlist = []Dependency{
	{Key: "rclone", Name: "rclone", Purpose: "sign in to and back up to cloud services", Bins: []string{"rclone"},
		Pkgs: map[string]string{"apt-get": "rclone", "dnf": "rclone", "pacman": "rclone", "zypper": "rclone"}},
	{Key: "zenity", Name: "Zenity", Purpose: "open the desktop folder picker (CyberVault uses its built-in picker otherwise)", Bins: []string{"zenity", "kdialog", "yad"},
		Pkgs: map[string]string{"apt-get": "zenity", "dnf": "zenity", "pacman": "zenity", "zypper": "zenity"}},
	{Key: "kdialog", Name: "KDialog", Purpose: "open the KDE folder picker (CyberVault uses its built-in picker otherwise)", Bins: []string{"kdialog", "zenity", "yad"},
		Pkgs: map[string]string{"apt-get": "kdialog", "dnf": "kdialog", "pacman": "kdialog", "zypper": "kdialog"}},
	{Key: "xdg-utils", Name: "xdg-utils", Purpose: "open your browser and sign-in pages automatically", Bins: []string{"xdg-open"},
		Pkgs: map[string]string{"apt-get": "xdg-utils", "dnf": "xdg-utils", "pacman": "xdg-utils", "zypper": "xdg-utils"}},
	{Key: "pkexec", Name: "pkexec (PolicyKit)", Purpose: "ask for the administrator password in a desktop window", Bins: []string{"pkexec"},
		Pkgs: map[string]string{"apt-get": "pkexec", "dnf": "polkit", "pacman": "polkit", "zypper": "pkexec"}},
}

var safePkgName = regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]*$`)

func findDependency(key string) (Dependency, bool) {
	for _, d := range dependencyAllowlist {
		if d.Key == key {
			return d, true
		}
	}
	return Dependency{}, false
}

func dependencyInstalled(d Dependency) bool {
	for _, b := range d.Bins {
		if _, err := exec.LookPath(b); err == nil {
			return true
		}
	}
	return false
}

// detectPackageManager returns the first supported manager found.
func detectPackageManager() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	for _, m := range []string{"apt-get", "dnf", "pacman", "zypper"} {
		if _, err := exec.LookPath(m); err == nil {
			return m
		}
	}
	return ""
}

// installCommand builds the fixed argument vector for an allowlisted dependency.
// It returns an error for anything not on the allowlist.
func installCommand(key, manager string) (string, []string, error) {
	d, ok := findDependency(key)
	if !ok {
		return "", nil, errors.New("unknown dependency")
	}
	pkg, ok := d.Pkgs[manager]
	if !ok || !safePkgName.MatchString(pkg) {
		return "", nil, errors.New("no supported package manager found")
	}
	switch manager {
	case "apt-get":
		return "/bin/sh", []string{"-c", "export DEBIAN_FRONTEND=noninteractive; apt-get update; apt-get install -y " + pkg}, nil
	case "dnf":
		return "dnf", []string{"install", "-y", pkg}, nil
	case "pacman":
		return "pacman", []string{"-S", "--noconfirm", "--needed", pkg}, nil
	case "zypper":
		return "zypper", []string{"--non-interactive", "install", pkg}, nil
	}
	return "", nil, errors.New("unsupported package manager")
}

type installJob struct {
	ID        string `json:"id"`
	Key       string `json:"key"`
	State     string `json:"state"` // running, done, failed, cancelled
	Message   string `json:"message"`
	Output    string `json:"output"`
	Installed bool   `json:"installed"`
}

type installManager struct {
	mu   sync.Mutex
	jobs map[string]*installJob
	busy bool
	seq  int
}

var installer = &installManager{jobs: map[string]*installJob{}}

func (s *Server) handleDependencies(w http.ResponseWriter, r *http.Request) {
	mgr := detectPackageManager()
	_, pkexecErr := exec.LookPath("pkexec")
	list := []map[string]any{}
	for _, d := range dependencyAllowlist {
		list = append(list, map[string]any{
			"key": d.Key, "name": d.Name, "purpose": d.Purpose, "installed": dependencyInstalled(d),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"os": runtime.GOOS, "package_manager": mgr, "pkexec": pkexecErr == nil,
		"can_install":  runtime.GOOS == "linux" && mgr != "" && (pkexecErr == nil || os.Geteuid() == 0),
		"dependencies": list,
	})
}

func (s *Server) handleInstallDependency(w http.ResponseWriter, r *http.Request) {
	if !controlAllowed(w, r) {
		return
	}
	var req struct {
		Key string `json:"key"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	dep, ok := findDependency(strings.TrimSpace(req.Key))
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown dependency"})
		return
	}
	if dependencyInstalled(dep) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": "done", "installed": true, "message": dep.Name + " is already installed."})
		return
	}
	if runtime.GOOS != "linux" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Automatic install works on Linux. Install " + dep.Name + " with your system's software installer."})
		return
	}
	mgr := detectPackageManager()
	prog, args, err := installCommand(dep.Key, mgr)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var argv []string
	name := prog
	if os.Geteuid() != 0 {
		pk, err := exec.LookPath("pkexec")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pkexec is not installed, so CyberVault cannot ask for the administrator password."})
			return
		}
		name = pk
		argv = append([]string{prog}, args...)
	} else {
		argv = args
	}

	installer.mu.Lock()
	if installer.busy {
		installer.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]string{"error": "Another install is already running."})
		return
	}
	installer.busy = true
	installer.seq++
	job := &installJob{ID: fmt.Sprintf("inst-%d-%d", time.Now().UnixNano(), installer.seq), Key: dep.Key, State: "running", Message: "Waiting for the administrator password…"}
	installer.jobs[job.ID] = job
	installer.mu.Unlock()

	go runInstall(job, dep, name, argv)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": job.ID, "state": "running"})
}

func runInstall(job *installJob, dep Dependency, name string, argv []string) {
	defer func() {
		installer.mu.Lock()
		installer.busy = false
		installer.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, argv...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive", "LC_ALL=C")
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = cmd.Stdout
	if stdout == nil {
		// fall back
	}
	var pr io.Reader = stdout
	if err := cmd.Start(); err != nil {
		setJob(job, "failed", "Could not start the installer: "+err.Error(), false)
		return
	}
	sc := bufio.NewScanner(pr)
	for sc.Scan() {
		line := sc.Text()
		installer.mu.Lock()
		job.Output = trimTail(job.Output+"\n"+line, 4000)
		if job.Message == "Waiting for the administrator password…" && strings.TrimSpace(line) != "" {
			job.Message = "Installing " + dep.Name + "…"
		}
		installer.mu.Unlock()
	}
	err := cmd.Wait()
	installed := dependencyInstalled(dep)
	switch {
	case installed:
		setJob(job, "done", dep.Name+" is installed.", true)
	case err != nil:
		msg := "The install does not finish."
		var ee *exec.ExitError
		if errors.As(err, &ee) && (ee.ExitCode() == 126 || ee.ExitCode() == 127) {
			msg = "The administrator password prompt is cancelled or not approved."
		} else if err != nil {
			msg = "The install does not finish: " + err.Error()
		}
		setJob(job, "failed", msg, false)
	default:
		setJob(job, "failed", dep.Name+" is still not available after the install.", false)
	}
}

func setJob(job *installJob, state, msg string, installed bool) {
	installer.mu.Lock()
	job.State, job.Message, job.Installed = state, msg, installed
	installer.mu.Unlock()
}

func trimTail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func (s *Server) handleInstallStatus(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	installer.mu.Lock()
	job, ok := installer.jobs[id]
	var cp installJob
	if ok {
		cp = *job
	}
	installer.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown install"})
		return
	}
	writeJSON(w, http.StatusOK, cp)
}

func decodeJSON(r *http.Request, v any) error {
	return json.NewDecoder(r.Body).Decode(v)
}
