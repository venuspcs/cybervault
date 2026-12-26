package targets

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	cvcrypto "github.com/venuspcs/cybervault/internal/crypto"
)

// TargetType enumerates supported backup destinations.
const (
	TypeUSB     = "usb"
	TypeLocal   = "local"
	TypeNAS     = "nas"
	TypeCloud   = "cloud"
	TypeOptical = "optical"
)

// TargetConfig stores one configured backup target.
type TargetConfig struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Type          string `json:"type"`     // usb, local, nas, cloud, optical
	Protocol      string `json:"protocol"` // local, smb, nfs, sftp, webdav, gdrive, onedrive, dropbox, s3, b2, iso
	PathOrURL     string `json:"path_or_url"`
	Host          string `json:"host,omitempty"`
	Port          int    `json:"port,omitempty"`
	ShareOrBucket string `json:"share_or_bucket,omitempty"`
	Username      string `json:"username,omitempty"`
	LastSeenAt    string `json:"last_seen_at,omitempty"`
	LastBackupAt  string `json:"last_backup_at,omitempty"`
	Offsite            bool   `json:"offsite"`
	Removable          bool   `json:"removable"`
	AllowInsecureLocal bool   `json:"allow_insecure_local,omitempty"`
}

// DetectedDrive describes an auto-detected USB or local storage volume.
type DetectedDrive struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	Removable bool   `json:"removable"`
	Writable  bool   `json:"writable"`
}

// TestResult is returned by TestConnection.
type TestResult struct {
	OK        bool   `json:"ok"`
	Protocol  string `json:"protocol"`
	LatencyMs int64  `json:"latency_ms"`
	Message   string `json:"message"`
	TLSInfo   string `json:"tls_info,omitempty"`
}

// Store persists configured targets in targets.json.
type Store struct {
	mu       sync.RWMutex
	filePath string
	targets  []TargetConfig
}

func NewStore(configDir string) *Store {
	s := &Store{filePath: filepath.Join(configDir, "targets.json")}
	if data, err := os.ReadFile(s.filePath); err == nil {
		_ = json.Unmarshal(data, &s.targets)
	}
	return s
}

func (s *Store) List() []TargetConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]TargetConfig, len(s.targets))
	copy(out, s.targets)
	return out
}

func (s *Store) Upsert(t TargetConfig) error {
	if strings.TrimSpace(t.Name) == "" {
		return errors.New("target name is required")
	}
	if strings.TrimSpace(t.ID) == "" {
		t.ID = fmt.Sprintf("tgt-%d", time.Now().UnixNano())
	}
	if t.Type == TypeCloud {
		t.Offsite = true
	}
	if t.Type == TypeUSB {
		t.Removable = true
	}
	s.mu.Lock()
	found := false
	for i := range s.targets {
		if s.targets[i].ID == t.ID {
			s.targets[i] = t
			found = true
			break
		}
	}
	if !found {
		s.targets = append(s.targets, t)
	}
	err := s.saveLocked()
	s.mu.Unlock()
	return err
}

func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var kept []TargetConfig
	for _, t := range s.targets {
		if t.ID != id {
			kept = append(kept, t)
		}
	}
	s.targets = kept
	return s.saveLocked()
}

func (s *Store) MarkBackup(targetID string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ts := at.UTC().Format(time.RFC3339)
	for i := range s.targets {
		if s.targets[i].ID == targetID {
			s.targets[i].LastBackupAt = ts
			s.targets[i].LastSeenAt = ts
			break
		}
	}
	_ = s.saveLocked()
}

func (s *Store) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.filePath), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s.targets, "", "  ")
	return os.WriteFile(s.filePath, b, 0o600)
}

// DetectLocalDrives discovers mounted removable USB drives and local storage roots.
func DetectLocalDrives() []DetectedDrive {
	var drives []DetectedDrive
	if runtime.GOOS == "windows" {
		for c := 'C'; c <= 'Z'; c++ {
			p := string(c) + ":\\"
			if st, err := os.Stat(p); err == nil && st.IsDir() {
				drives = append(drives, DetectedDrive{
					Name:      "Drive " + string(c) + ":",
					Path:      p,
					Removable: c != 'C',
					Writable:  true,
				})
			}
		}
		return drives
	}

	seen := map[string]bool{}
	for _, base := range []string{"/media", "/mnt", "/run/media"} {
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			full := filepath.Join(base, e.Name())
			// Check one level deeper for /media/<user>/<drive>
			sub, err := os.ReadDir(full)
			addedSub := false
			if err == nil {
				for _, se := range sub {
					if se.IsDir() {
						p := filepath.Join(full, se.Name())
						if !seen[p] {
							seen[p] = true
							drives = append(drives, DetectedDrive{
								Name:      se.Name(),
								Path:      p,
								Removable: true,
								Writable:  isWritable(p),
							})
							addedSub = true
						}
					}
				}
			}
			if !addedSub && !seen[full] {
				seen[full] = true
				drives = append(drives, DetectedDrive{
					Name:      e.Name(),
					Path:      full,
					Removable: true,
					Writable:  isWritable(full),
				})
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		drives = append(drives, DetectedDrive{
			Name:      "Home Directory",
			Path:      home,
			Removable: false,
			Writable:  isWritable(home),
		})
	}
	return drives
}

func isWritable(dir string) bool {
	testPath := filepath.Join(dir, ".cybervault-write-test")
	if err := os.WriteFile(testPath, []byte("ok"), 0o600); err != nil {
		return false
	}
	_ = os.Remove(testPath)
	return true
}

// TestConnection tests connectivity to a local/USB, NAS (SMB/NFS/SFTP/WebDAV), or Cloud target.
func TestConnection(t TargetConfig) TestResult {
	start := time.Now()
	proto := strings.ToLower(strings.TrimSpace(t.Protocol))

	switch proto {
	case "local", "usb", "":
		p := strings.TrimSpace(t.PathOrURL)
		if p == "" {
			return TestResult{OK: false, Protocol: proto, Message: "Path is required"}
		}
		if err := os.MkdirAll(p, 0o755); err != nil {
			return TestResult{OK: false, Protocol: proto, LatencyMs: time.Since(start).Milliseconds(), Message: err.Error()}
		}
		if !isWritable(p) {
			return TestResult{OK: false, Protocol: proto, LatencyMs: time.Since(start).Milliseconds(), Message: "Directory exists but is not writable"}
		}
		return TestResult{OK: true, Protocol: proto, LatencyMs: time.Since(start).Milliseconds(), Message: "Local/USB path is mounted and writable"}

	case "smb", "nfs", "sftp":
		host := strings.TrimSpace(t.Host)
		if host == "" {
			return TestResult{OK: false, Protocol: proto, Message: "NAS host is required"}
		}
		port := t.Port
		if port <= 0 {
			switch proto {
			case "smb":
				port = 445
			case "nfs":
				port = 2049
			case "sftp":
				port = 22
			}
		}
		addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			return TestResult{OK: false, Protocol: proto, LatencyMs: time.Since(start).Milliseconds(), Message: fmt.Sprintf("Cannot reach NAS %s: %v", addr, err)}
		}
		_ = conn.Close()
		return TestResult{OK: true, Protocol: proto, LatencyMs: time.Since(start).Milliseconds(), Message: fmt.Sprintf("NAS %s reachable on %s", strings.ToUpper(proto), addr)}

	case "webdav", "s3", "b2":
		if rp := strings.TrimSpace(t.PathOrURL); rp != "" && !strings.Contains(rp, "://") && strings.Contains(rp, ":") {
			return CloudTest(rp)
		}
		rawURL := strings.TrimSpace(t.PathOrURL)
		u, err := url.Parse(rawURL)
		if err != nil || u.Host == "" {
			return TestResult{OK: false, Protocol: proto, Message: "Valid https:// endpoint URL is required"}
		}
		if u.Scheme != "https" {
			hostOnly := strings.ToLower(u.Hostname())
			if !(u.Scheme == "http" && t.AllowInsecureLocal && (hostOnly == "127.0.0.1" || hostOnly == "localhost")) {
				return TestResult{OK: false, Protocol: proto, Message: "Plaintext HTTP is blocked for remote targets; use https:// (TLS 1.3 + X25519MLKEM768)"}
			}
		}
		tlsCfg, err := buildTargetTLSConfig()
		if err != nil {
			return TestResult{OK: false, Protocol: proto, Message: err.Error()}
		}
		client := &http.Client{
			Timeout: 4 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodOptions, rawURL, nil)
		resp, err := client.Do(req)
		if err != nil {
			return TestResult{OK: false, Protocol: proto, LatencyMs: time.Since(start).Milliseconds(), Message: err.Error()}
		}
		resp.Body.Close()
		tlsNote := ""
		if resp.TLS != nil {
			tlsNote = fmt.Sprintf("TLS 0x%x verified", resp.TLS.Version)
		}
		return TestResult{
			OK:        resp.StatusCode < 500,
			Protocol:  proto,
			LatencyMs: time.Since(start).Milliseconds(),
			Message:   fmt.Sprintf("Endpoint responded HTTP %d", resp.StatusCode),
			TLSInfo:   tlsNote,
		}

	case "gdrive", "onedrive", "dropbox", "box", "pcloud", "yandex", "hidrive", "r2", "wasabi", "s3compat":
		return CloudTest(t.PathOrURL)

	case "__unused_cloud":
		// Check if rclone is available for OAuth cloud sync; otherwise report config ready
		rclonePath, err := exec.LookPath("rclone")
		if err != nil {
			return TestResult{
				OK:        true,
				Protocol:  proto,
				LatencyMs: time.Since(start).Milliseconds(),
				Message:   fmt.Sprintf("Cloud target (%s) configured; install rclone for live OAuth cloud sync or sync to local mounted cloud folder", proto),
			}
		}
		return TestResult{
			OK:        true,
			Protocol:  proto,
			LatencyMs: time.Since(start).Milliseconds(),
			Message:   fmt.Sprintf("Cloud adapter ready via %s (%s)", filepath.Base(rclonePath), proto),
		}
	}

	return TestResult{OK: false, Protocol: proto, Message: "Unsupported target protocol: " + proto}
}

// SyncHint returns the safe, non-shell-interpolated sync command or status for external NAS/Cloud targets.
func SyncHint(vaultDir string, t TargetConfig) string {
	switch strings.ToLower(t.Protocol) {
	case "smb":
		return fmt.Sprintf("Mount //%s/%s and target its mount path directly for incremental encrypted backups", t.Host, t.ShareOrBucket)
	case "nfs":
		return fmt.Sprintf("Mount %s:/%s via NFS and target its mount path for incremental encrypted backups", t.Host, t.ShareOrBucket)
	case "sftp":
		return fmt.Sprintf("rclone sync %q :sftp,host=%s,user=%s:%s", vaultDir, t.Host, t.Username, t.ShareOrBucket)
	case "gdrive", "onedrive", "dropbox", "s3", "b2":
		return fmt.Sprintf("rclone sync %q %s:%s", vaultDir, t.Protocol, t.ShareOrBucket)
	default:
		return "Direct encrypted local/USB backup target"
	}
}

// SyncResult summarizes an encrypted remote WebDAV/Cloud sync.
type SyncResult struct {
	OK            bool   `json:"ok"`
	FilesUploaded int    `json:"files_uploaded"`
	BytesUploaded int64  `json:"bytes_uploaded"`
	TLSVersion    string `json:"tls_version"`
	Endpoint      string `json:"endpoint"`
}

func buildTargetTLSConfig() (*tls.Config, error) {
	cfg := cvcrypto.ModernTLSConfig()
	if caFile := strings.TrimSpace(os.Getenv("CYBERVAULT_TLS_CA_FILE")); caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("failed reading CYBERVAULT_TLS_CA_FILE: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("invalid PEM in CYBERVAULT_TLS_CA_FILE")
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// SyncVaultToWebDAV uploads ONLY client-side AES-256-GCM encrypted vault artifacts
// (vault.json, snapshots/*.cvm, snapshots/index.json, chunks/*/*.cvc) over strict TLS 1.3+ (X25519MLKEM768).
// Plaintext source files, filenames, passphrases, and recovery keys NEVER cross the wire.
func SyncVaultToWebDAV(vaultDir string, t TargetConfig, password string) (*SyncResult, error) {
	rawURL := strings.TrimRight(strings.TrimSpace(t.PathOrURL), "/")
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("remote sync strictly requires an https:// endpoint (TLS 1.3 + X25519MLKEM768)")
	}
	tlsCfg, err := buildTargetTLSConfig()
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}

	res := &SyncResult{OK: true, Endpoint: rawURL}
	err = filepath.WalkDir(vaultDir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, _ := filepath.Rel(vaultDir, p)
		relSlash := filepath.ToSlash(rel)
		// Only transmit encrypted vault metadata/chunks/manifests + portable restore kit
		if !(relSlash == "vault.json" ||
			strings.HasPrefix(relSlash, "chunks/") ||
			strings.HasPrefix(relSlash, "snapshots/") ||
			relSlash == "RESTORE-README.txt") {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		targetURL := rawURL + "/" + relSlash
		req, err := http.NewRequest(http.MethodPut, targetURL, bytes.NewReader(data))
		if err != nil {
			return err
		}
		if t.Username != "" {
			req.SetBasicAuth(t.Username, password)
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("TLS upload failed for %s: %w", relSlash, err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.TLS != nil && res.TLSVersion == "" {
			res.TLSVersion = fmt.Sprintf("0x%x", resp.TLS.Version)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("remote WebDAV returned HTTP %d for %s", resp.StatusCode, relSlash)
		}
		res.FilesUploaded++
		res.BytesUploaded += int64(len(data))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}
