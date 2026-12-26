package targets

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// CloudField describes one credential the user types for a key-based cloud service.
type CloudField struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Secret      bool   `json:"secret"`
	Required    bool   `json:"required"`
	Placeholder string `json:"placeholder,omitempty"`
	Help        string `json:"help,omitempty"`
}

// CloudService describes one online cloud service CyberVault can set up through rclone.
type CloudService struct {
	ID       string       `json:"id"`
	Label    string       `json:"label"`
	Backend  string       `json:"backend"`
	Auth     string       `json:"auth"` // "oauth" or "credentials"
	Provider string       `json:"provider,omitempty"`
	Fields   []CloudField `json:"fields,omitempty"`
}

func s3Fields(endpointHelp string, endpointRequired bool) []CloudField {
	return []CloudField{
		{Key: "access_key_id", Label: "Access key ID", Required: true},
		{Key: "secret_access_key", Label: "Secret access key", Secret: true, Required: true},
		{Key: "region", Label: "Region", Placeholder: "us-east-1", Help: "Leave blank if your provider does not use regions."},
		{Key: "endpoint", Label: "Endpoint URL", Required: endpointRequired, Placeholder: "https://…", Help: endpointHelp},
		{Key: "folder", Label: "Bucket or folder (optional)", Placeholder: "my-bucket/CyberVault"},
	}
}

// CloudServices lists every supported online cloud service.
func CloudServices() []CloudService {
	return []CloudService{
		{ID: "gdrive", Label: "Google Drive", Backend: "drive", Auth: "oauth"},
		{ID: "onedrive", Label: "Microsoft OneDrive", Backend: "onedrive", Auth: "oauth"},
		{ID: "dropbox", Label: "Dropbox", Backend: "dropbox", Auth: "oauth"},
		{ID: "box", Label: "Box", Backend: "box", Auth: "oauth"},
		{ID: "pcloud", Label: "pCloud", Backend: "pcloud", Auth: "oauth"},
		{ID: "yandex", Label: "Yandex Disk", Backend: "yandex", Auth: "oauth"},
		{ID: "hidrive", Label: "HiDrive", Backend: "hidrive", Auth: "oauth"},
		{ID: "s3", Label: "Amazon S3", Backend: "s3", Auth: "credentials", Provider: "AWS", Fields: s3Fields("Leave blank for Amazon S3.", false)},
		{ID: "r2", Label: "Cloudflare R2", Backend: "s3", Auth: "credentials", Provider: "Cloudflare", Fields: s3Fields("Your R2 S3 API endpoint, for example https://<account-id>.r2.cloudflarestorage.com", true)},
		{ID: "wasabi", Label: "Wasabi", Backend: "s3", Auth: "credentials", Provider: "Wasabi", Fields: s3Fields("Leave blank to use the Wasabi region endpoint.", false)},
		{ID: "s3compat", Label: "Other S3-compatible storage", Backend: "s3", Auth: "credentials", Provider: "Other", Fields: s3Fields("The S3 endpoint of your provider, for example https://s3.example.com", true)},
		{ID: "b2", Label: "Backblaze B2", Backend: "b2", Auth: "credentials", Fields: []CloudField{
			{Key: "account", Label: "Key ID (or Account ID)", Required: true},
			{Key: "key", Label: "Application key", Secret: true, Required: true},
			{Key: "folder", Label: "Bucket or folder (optional)", Placeholder: "my-bucket/CyberVault"},
		}},
		{ID: "webdav", Label: "Nextcloud / ownCloud / WebDAV", Backend: "webdav", Auth: "credentials", Fields: []CloudField{
			{Key: "url", Label: "WebDAV address", Required: true, Placeholder: "https://cloud.example.com/remote.php/dav/files/you/"},
			{Key: "user", Label: "Username", Required: true},
			{Key: "pass", Label: "Password (or app password)", Secret: true, Required: true},
			{Key: "folder", Label: "Folder (optional)", Placeholder: "CyberVault"},
		}},
	}
}

func findService(id string) (CloudService, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, s := range CloudServices() {
		if s.ID == id {
			return s, true
		}
	}
	return CloudService{}, false
}

// IsCloudProtocol reports whether a target protocol names a cloud service handled by rclone.
func IsCloudProtocol(p string) bool {
	_, ok := findService(p)
	return ok
}

func rcloneBin() (string, error) {
	if p := strings.TrimSpace(os.Getenv("CYBERVAULT_RCLONE")); p != "" {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
		return "", errors.New("rclone was not found")
	}
	if p, err := exec.LookPath("rclone"); err == nil {
		return p, nil
	}
	cands := []string{"/usr/bin/rclone", "/usr/local/bin/rclone"}
	if runtime.GOOS == "windows" {
		cands = []string{`C:\Program Files\rclone\rclone.exe`}
	}
	for _, p := range cands {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", errors.New("rclone is not installed")
}

func rcloneArgs(args ...string) []string {
	if cfg := strings.TrimSpace(os.Getenv("CYBERVAULT_RCLONE_CONFIG")); cfg != "" {
		return append([]string{"--config", cfg}, args...)
	}
	return args
}

// RcloneStatus reports whether rclone is available.
type RcloneStatus struct {
	Available bool   `json:"available"`
	Version   string `json:"version,omitempty"`
	Message   string `json:"message"`
	Install   string `json:"install_hint,omitempty"`
}

// CheckRclone reports whether rclone is installed.
func CheckRclone() RcloneStatus {
	p, err := rcloneBin()
	if err != nil {
		hint := "Use the Install rclone button below (it asks for your sudo password), or install it with your software manager, then come back here."
		if runtime.GOOS == "windows" {
			hint = "Install rclone from https://rclone.org/downloads/ and make sure rclone.exe is on PATH, then come back here."
		}
		return RcloneStatus{Available: false, Message: "rclone is not installed on this computer. CyberVault uses rclone to sign in to cloud services.", Install: hint}
	}
	ver := ""
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, p, "version").Output(); err == nil {
		ver = strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	}
	return RcloneStatus{Available: true, Version: ver, Message: "rclone is ready (" + ver + ")."}
}

// CloudRemote is an existing rclone remote that matches a service.
type CloudRemote struct {
	Name     string `json:"name"`
	Backend  string `json:"backend"`
	SignedIn bool   `json:"signed_in"`
	Managed  bool   `json:"managed_by_cybervault"`
}

var remoteNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_. -]{0,63}$`)

func rcloneConfigPath() string {
	bin, err := rcloneBin()
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, rcloneArgs("config", "file")...).CombinedOutput()
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// readRcloneConfig parses the rclone config into sections. Values never leave the backend.
func readRcloneConfig() map[string]map[string]string {
	sections := map[string]map[string]string{}
	path := rcloneConfigPath()
	if path == "" {
		return sections
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return sections
	}
	cur := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			cur = strings.TrimSpace(line[1 : len(line)-1])
			sections[cur] = map[string]string{}
			continue
		}
		if cur == "" {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			sections[cur][strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return sections
}

func remoteSignedIn(backend string, kv map[string]string) bool {
	switch backend {
	case "s3":
		return true
	case "b2":
		return kv["account"] != "" && kv["key"] != ""
	case "webdav":
		return kv["url"] != ""
	default:
		return kv["token"] != ""
	}
}

func serviceMatchesRemote(s CloudService, kv map[string]string) bool {
	if kv["type"] != s.Backend {
		return false
	}
	if s.Backend == "s3" {
		prov := kv["provider"]
		switch s.ID {
		case "s3":
			return prov == "" || prov == "AWS"
		case "r2":
			return prov == "Cloudflare"
		case "wasabi":
			return prov == "Wasabi"
		case "s3compat":
			return prov != "" && prov != "AWS" && prov != "Cloudflare" && prov != "Wasabi"
		}
	}
	return true
}

// ListCloudRemotes returns existing rclone remotes for a service.
func ListCloudRemotes(serviceID string) ([]CloudRemote, error) {
	s, ok := findService(serviceID)
	if !ok {
		return nil, errors.New("unknown cloud service")
	}
	out := []CloudRemote{}
	for name, kv := range readRcloneConfig() {
		if serviceMatchesRemote(s, kv) {
			out = append(out, CloudRemote{Name: name, Backend: kv["type"], SignedIn: remoteSignedIn(kv["type"], kv), Managed: strings.HasPrefix(name, "cybervault-")})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func nextRemoteName(serviceID string) string {
	sections := readRcloneConfig()
	base := "cybervault-" + serviceID
	if _, exists := sections[base]; !exists {
		return base
	}
	for i := 2; i < 1000; i++ {
		n := fmt.Sprintf("%s-%d", base, i)
		if _, exists := sections[n]; !exists {
			return n
		}
	}
	return fmt.Sprintf("%s-%d", base, time.Now().Unix())
}

func deleteRemote(name string) {
	bin, err := rcloneBin()
	if err != nil || !remoteNameRe.MatchString(name) || !strings.HasPrefix(name, "cybervault-") {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, bin, rcloneArgs("config", "delete", name)...).Run()
}

func remoteFolder(remote, folder string) string {
	folder = strings.Trim(strings.TrimSpace(folder), "/")
	if folder == "" {
		return remote + ":"
	}
	return remote + ":" + folder
}

func lastErrorLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l == "" || strings.HasPrefix(l, "{") || strings.HasPrefix(l, "}") {
			continue
		}
		if idx := strings.Index(l, " ERROR : "); idx >= 0 {
			l = l[idx+len(" ERROR : "):]
		} else if idx := strings.Index(l, " NOTICE: "); idx >= 0 {
			l = l[idx+len(" NOTICE: "):]
		}
		if len(l) > 300 {
			l = l[:300]
		}
		return l
	}
	return ""
}

// CloudTest checks that a configured cloud remote answers.
func CloudTest(remotePath string) TestResult {
	start := time.Now()
	bin, err := rcloneBin()
	if err != nil {
		return TestResult{OK: false, Protocol: "cloud", Message: "rclone is not installed on this computer, so CyberVault cannot reach cloud targets. Install rclone and try again."}
	}
	remote, rest, _ := strings.Cut(remotePath, ":")
	if !remoteNameRe.MatchString(remote) {
		return TestResult{OK: false, Protocol: "cloud", Message: "This cloud target has no configured cloud account."}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, rcloneArgs("lsd", remote+":"+rest, "--max-depth", "1", "--retries", "1", "--low-level-retries", "1", "--contimeout", "15s", "--timeout", "30s")...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err = cmd.Run()
	lat := time.Since(start).Milliseconds()
	if err != nil {
		msg := lastErrorLine(stderr.String())
		if ctx.Err() != nil {
			msg = "the cloud service did not answer in time"
		}
		if msg == "" {
			msg = err.Error()
		}
		return TestResult{OK: false, Protocol: "cloud", LatencyMs: lat, Message: "Could not connect to " + remote + ": " + msg}
	}
	return TestResult{OK: true, Protocol: "cloud", LatencyMs: lat, Message: "Connected to cloud account " + remote + "."}
}

// CloudSetupSession tracks one cloud sign-in or credential setup.
type CloudSetupSession struct {
	ID        string        `json:"id"`
	Service   string        `json:"service"`
	Label     string        `json:"label"`
	Auth      string        `json:"auth"`
	Remote    string        `json:"remote"`
	Folder    string        `json:"folder,omitempty"`
	State     string        `json:"state"` // starting, waiting_login, testing, connected, failed, cancelled
	AuthURL   string        `json:"auth_url,omitempty"`
	Message   string        `json:"message"`
	Target    *TargetConfig `json:"target,omitempty"`
	StartedAt time.Time     `json:"started_at"`

	cmd    *exec.Cmd
	cancel context.CancelFunc
}

type cloudManager struct {
	mu       sync.Mutex
	sessions map[string]*CloudSetupSession
	store    *Store
}

// CloudManager is the server-facing handle.
type CloudManager struct{ m *cloudManager }

// NewCloudManager creates the cloud setup manager.
func NewCloudManager(store *Store) *CloudManager {
	return &CloudManager{m: &cloudManager{sessions: map[string]*CloudSetupSession{}, store: store}}
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *CloudSetupSession) snapshot() *CloudSetupSession {
	c := *s
	c.cmd = nil
	c.cancel = nil
	if s.Target != nil {
		t := *s.Target
		c.Target = &t
	}
	return &c
}

func (m *cloudManager) get(id string) (*CloudSetupSession, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return nil, false
	}
	return s.snapshot(), true
}

func (m *cloudManager) set(id string, fn func(s *CloudSetupSession)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[id]; ok {
		fn(s)
	}
}

func (m *cloudManager) saveTarget(s *CloudSetupSession, name string) *TargetConfig {
	if strings.TrimSpace(name) == "" {
		name = s.Label + " (" + s.Remote + ")"
	}
	t := TargetConfig{
		ID:         "tgt-" + newID(),
		Name:       name,
		Type:       TypeCloud,
		Protocol:   s.Service,
		PathOrURL:  remoteFolder(s.Remote, s.Folder),
		Offsite:    true,
		LastSeenAt: time.Now().UTC().Format(time.RFC3339),
	}
	if m.store != nil {
		_ = m.store.Upsert(t)
	}
	return &t
}

// CloudStartRequest starts cloud setup for a service.
type CloudStartRequest struct {
	Service     string            `json:"service"`
	TargetName  string            `json:"target_name"`
	Folder      string            `json:"folder"`
	Remote      string            `json:"remote"` // reuse an existing remote
	Fields      map[string]string `json:"fields"`
	OpenBrowser bool              `json:"open_browser"`
}

var authURLRe = regexp.MustCompile(`https?://127\.0\.0\.1:\d+/auth[^\s"]*`)

type oauthQuestion struct {
	State  string `json:"State"`
	Error  string `json:"Error"`
	Option *struct {
		Name    string `json:"Name"`
		Default any    `json:"Default"`
	} `json:"Option"`
}

func parseQuestion(out string) (*oauthQuestion, bool) {
	i := strings.Index(out, "{")
	j := strings.LastIndex(out, "}")
	if i < 0 || j <= i {
		return nil, false
	}
	var q oauthQuestion
	if err := json.Unmarshal([]byte(out[i:j+1]), &q); err != nil {
		return nil, false
	}
	return &q, true
}

func defaultAnswer(q *oauthQuestion) string {
	if q.Option == nil || q.Option.Default == nil {
		return ""
	}
	switch v := q.Option.Default.(type) {
	case bool:
		if v {
			return "true"
		}
		return "false"
	case string:
		return v
	case float64:
		return fmt.Sprintf("%v", v)
	}
	return fmt.Sprint(q.Option.Default)
}

func runRcloneConfig(timeout time.Duration, args ...string) (string, error) {
	bin, err := rcloneBin()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, rcloneArgs(args...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Start begins setup. For OAuth services it launches the sign-in flow in the background.
func (cm *CloudManager) Start(req CloudStartRequest) (*CloudSetupSession, error) {
	m := cm.m
	svc, ok := findService(req.Service)
	if !ok {
		return nil, errors.New("choose a cloud service")
	}
	if _, err := rcloneBin(); err != nil {
		st := CheckRclone()
		return nil, errors.New(st.Message + " " + st.Install)
	}
	if req.Remote != "" {
		if !remoteNameRe.MatchString(req.Remote) {
			return nil, errors.New("invalid cloud account name")
		}
		found := false
		remotes, _ := ListCloudRemotes(svc.ID)
		for _, r := range remotes {
			if r.Name == req.Remote {
				found = true
			}
		}
		if !found {
			return nil, errors.New("that cloud account is not configured for " + svc.Label)
		}
		s := &CloudSetupSession{ID: newID(), Service: svc.ID, Label: svc.Label, Auth: svc.Auth, Remote: req.Remote, Folder: req.Folder, State: "testing", Message: "Checking the connection to " + svc.Label + "…", StartedAt: time.Now()}
		res := CloudTest(remoteFolder(req.Remote, req.Folder))
		if !res.OK {
			s.State = "failed"
			s.Message = res.Message
			return s, nil
		}
		s.State = "connected"
		s.Message = "Connected to " + svc.Label + " using " + req.Remote + ". Target saved."
		s.Target = m.saveTarget(s, req.TargetName)
		return s, nil
	}

	remote := nextRemoteName(svc.ID)
	s := &CloudSetupSession{ID: newID(), Service: svc.ID, Label: svc.Label, Auth: svc.Auth, Remote: remote, Folder: req.Folder, State: "starting", Message: "Setting up " + svc.Label + "…", StartedAt: time.Now()}
	m.mu.Lock()
	// Only one sign-in at a time: rclone's sign-in helper listens on a fixed local port.
	for _, other := range m.sessions {
		if other.Auth == "oauth" && (other.State == "starting" || other.State == "waiting_login") {
			other.State = "cancelled"
			other.Message = "Replaced by a newer sign-in."
			if other.cancel != nil {
				other.cancel()
			}
			if other.cmd != nil && other.cmd.Process != nil {
				_ = other.cmd.Process.Kill()
			}
		}
	}
	m.sessions[s.ID] = s
	m.mu.Unlock()

	if svc.Auth == "credentials" {
		go m.runCredentials(s.ID, svc, req)
	} else {
		go m.runOAuth(s.ID, svc, req)
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		snap, _ := m.get(s.ID)
		if snap.State != "starting" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	snap, _ := m.get(s.ID)
	return snap, nil
}

func (m *cloudManager) runCredentials(id string, svc CloudService, req CloudStartRequest) {
	vals := map[string]string{}
	for k, v := range req.Fields {
		vals[k] = strings.TrimSpace(v)
	}
	for _, f := range svc.Fields {
		if f.Required && vals[f.Key] == "" {
			m.set(id, func(s *CloudSetupSession) { s.State = "failed"; s.Message = f.Label + " is required." })
			return
		}
	}
	m.mu.Lock()
	remote := m.sessions[id].Remote
	if f := vals["folder"]; f != "" {
		m.sessions[id].Folder = f
	}
	m.mu.Unlock()

	args := []string{"config", "create", remote, svc.Backend}
	if svc.Provider != "" {
		args = append(args, "provider="+svc.Provider)
	}
	for _, f := range svc.Fields {
		if f.Key == "folder" {
			continue
		}
		if v := vals[f.Key]; v != "" {
			args = append(args, f.Key+"="+v)
		}
	}
	if svc.Backend == "webdav" {
		vendor := "other"
		u := strings.ToLower(vals["url"])
		if strings.Contains(u, "remote.php") || strings.Contains(u, "nextcloud") {
			vendor = "nextcloud"
		} else if strings.Contains(u, "owncloud") {
			vendor = "owncloud"
		}
		args = append(args, "vendor="+vendor)
		if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://127.0.0.1") && !strings.HasPrefix(u, "http://localhost") {
			m.set(id, func(s *CloudSetupSession) { s.State = "failed"; s.Message = "Use an https:// WebDAV address." })
			return
		}
	}
	args = append(args, "--obscure", "--non-interactive")
	out, err := runRcloneConfig(30*time.Second, args...)
	if err != nil {
		deleteRemote(remote)
		m.set(id, func(s *CloudSetupSession) {
			s.State = "failed"
			s.Message = "Could not save the " + svc.Label + " settings: " + lastErrorLine(out)
		})
		return
	}
	m.set(id, func(s *CloudSetupSession) { s.State = "testing"; s.Message = "Checking the connection to " + svc.Label + "…" })
	m.mu.Lock()
	folder := m.sessions[id].Folder
	m.mu.Unlock()
	res := CloudTest(remoteFolder(remote, folder))
	if !res.OK {
		deleteRemote(remote)
		m.set(id, func(s *CloudSetupSession) { s.State = "failed"; s.Message = res.Message + " Check the details and try again." })
		return
	}
	m.mu.Lock()
	s := m.sessions[id]
	s.State = "connected"
	s.Message = "Connected to " + svc.Label + ". Target saved."
	s.Target = m.saveTarget(s, req.TargetName)
	m.mu.Unlock()
}

func (m *cloudManager) cancelled(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	return ok && s.State == "cancelled"
}

func (m *cloudManager) runOAuth(id string, svc CloudService, req CloudStartRequest) {
	bin, err := rcloneBin()
	if err != nil {
		m.set(id, func(s *CloudSetupSession) { s.State = "failed"; s.Message = err.Error() })
		return
	}
	m.mu.Lock()
	remote := m.sessions[id].Remote
	m.mu.Unlock()
	fail := func(msg string) {
		deleteRemote(remote)
		if m.cancelled(id) {
			return
		}
		m.set(id, func(s *CloudSetupSession) { s.State = "failed"; s.Message = msg })
	}

	out, err := runRcloneConfig(20*time.Second, "config", "create", remote, svc.Backend, "--non-interactive")
	if err != nil {
		fail("rclone could not start " + svc.Label + " setup: " + lastErrorLine(out))
		return
	}
	state := ""
	answer := ""
	ready := false
	for step := 0; step < 12; step++ {
		q, ok := parseQuestion(out)
		if !ok || q.Option == nil {
			break
		}
		if q.Error != "" {
			fail(q.Error)
			return
		}
		state = q.State
		switch q.Option.Name {
		case "config_is_local":
			answer = "true"
			ready = true
		case "config_token":
			fail("Sign-in needs a web browser on this computer.")
			return
		default:
			answer = defaultAnswer(q)
		}
		if ready {
			break
		}
		out, _ = runRcloneConfig(20*time.Second, "config", "create", remote, svc.Backend, "--non-interactive", "--continue", "--state", state, "--result", answer)
	}
	if !ready {
		fail("rclone did not offer a browser sign-in for " + svc.Label + ".")
		return
	}
	if m.cancelled(id) {
		deleteRemote(remote)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, rcloneArgs("config", "create", remote, svc.Backend, "--non-interactive", "--continue", "--state", state, "--result", answer)...)
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw
	if err := cmd.Start(); err != nil {
		fail("Could not start sign-in: " + err.Error())
		return
	}
	m.set(id, func(s *CloudSetupSession) { s.cmd = cmd; s.cancel = cancel })

	var collected bytes.Buffer
	done := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			collected.WriteString(line + "\n")
			if u := authURLRe.FindString(line); u != "" {
				m.set(id, func(s *CloudSetupSession) {
					if s.State == "starting" {
						s.State = "waiting_login"
						s.AuthURL = u
						s.Message = "Sign in to " + svc.Label + " in your browser and allow access. CyberVault finishes setup automatically."
					}
				})
				if req.OpenBrowser {
					openBrowser(u)
				}
			}
			}
		close(done)
	}()
	werr := cmd.Wait()
	_ = pw.Close()
	<-done
	text := collected.String()

	if m.cancelled(id) {
		deleteRemote(remote)
		return
	}
	if ctx.Err() == context.DeadlineExceeded {
		fail("Sign-in timed out after 10 minutes. Start again when you are ready.")
		return
	}

	// Finish follow-up questions with defaults (for example the OneDrive drive choice).
	if q, ok := parseQuestion(text); ok && q.Option != nil {
		st := q.State
		for step := 0; step < 12 && q != nil && q.Option != nil; step++ {
			if q.Option.Name == "config_token" || q.Option.Name == "config_is_local" {
				break
			}
			text, _ = runRcloneConfig(60*time.Second, "config", "create", remote, svc.Backend, "--non-interactive", "--continue", "--state", st, "--result", defaultAnswer(q))
			nq, ok := parseQuestion(text)
			if !ok {
				break
			}
			q = nq
			st = q.State
		}
	}

	kv, exists := readRcloneConfig()[remote]
	if werr != nil || !exists || !remoteSignedIn(svc.Backend, kv) {
		msg := "Sign-in to " + svc.Label + " did not finish."
		if e := lastErrorLine(text); e != "" {
			msg += " " + e
		}
		fail(msg)
		return
	}
	m.set(id, func(s *CloudSetupSession) {
		s.State = "testing"
		s.Message = "Signed in. Checking the connection to " + svc.Label + "…"
	})
	m.mu.Lock()
	folder := m.sessions[id].Folder
	m.mu.Unlock()
	res := CloudTest(remoteFolder(remote, folder))
	if !res.OK {
		m.set(id, func(s *CloudSetupSession) { s.State = "failed"; s.Message = "Signed in, but " + res.Message })
		return
	}
	m.mu.Lock()
	s := m.sessions[id]
	if s.State != "cancelled" {
		s.State = "connected"
		s.AuthURL = ""
		s.Message = "Connected to " + svc.Label + ". Target saved."
		s.Target = m.saveTarget(s, req.TargetName)
	}
	m.mu.Unlock()
}

func openBrowser(u string) {
	if os.Getenv("CYBERVAULT_NO_BROWSER") != "" {
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	case "darwin":
		cmd = exec.Command("open", u)
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return
		}
		cmd = exec.Command("xdg-open", u)
	}
	if err := cmd.Start(); err == nil {
		go func() { _ = cmd.Wait() }()
	}
}

// Status returns a session snapshot.
func (cm *CloudManager) Status(id string) (*CloudSetupSession, bool) { return cm.m.get(id) }

// Cancel stops a pending sign-in.
func (cm *CloudManager) Cancel(id string) (*CloudSetupSession, bool) {
	m := cm.m
	m.mu.Lock()
	s, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return nil, false
	}
	if s.State == "starting" || s.State == "waiting_login" || s.State == "testing" {
		s.State = "cancelled"
		s.Message = "Sign-in cancelled."
		if s.cancel != nil {
			s.cancel()
		}
		if s.cmd != nil && s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
		}
	}
	snap := s.snapshot()
	m.mu.Unlock()
	return snap, true
}

func encryptedArtifact(rel string) bool {
	return rel == "vault.json" || rel == "RESTORE-README.txt" || strings.HasPrefix(rel, "chunks/") || strings.HasPrefix(rel, "snapshots/")
}

// CloudSync copies ONLY client-side encrypted vault artifacts to a configured cloud remote.
func CloudSync(vaultDir string, t TargetConfig) (*SyncResult, error) {
	bin, err := rcloneBin()
	if err != nil {
		return nil, errors.New("rclone is not installed on this computer")
	}
	dest := strings.TrimSpace(t.PathOrURL)
	remote, _, ok := strings.Cut(dest, ":")
	if !ok || !remoteNameRe.MatchString(remote) {
		return nil, errors.New("this cloud target has no configured cloud account")
	}
	if st, err := os.Stat(vaultDir); err != nil || !st.IsDir() {
		return nil, errors.New("vault folder not found")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
	defer cancel()
	args := rcloneArgs("copy", vaultDir, dest,
		"--filter", "+ /vault.json",
		"--filter", "+ /RESTORE-README.txt",
		"--filter", "+ /chunks/**",
		"--filter", "+ /snapshots/**",
		"--filter", "- **",
		"--retries", "2")
	cmd := exec.CommandContext(ctx, bin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("cloud copy failed: %s", lastErrorLine(stderr.String()))
	}
	res := &SyncResult{OK: true, Endpoint: dest}
	_ = filepath.WalkDir(vaultDir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(vaultDir, p)
		if encryptedArtifact(filepath.ToSlash(rel)) {
			if info, err := d.Info(); err == nil {
				res.FilesUploaded++
				res.BytesUploaded += info.Size()
			}
		}
		return nil
	})
	return res, nil
}
