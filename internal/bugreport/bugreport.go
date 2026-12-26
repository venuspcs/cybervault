package bugreport

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	cvcrypto "github.com/venuspcs/cybervault/internal/crypto"
	"github.com/venuspcs/cybervault/internal/version"
)

const DefaultRelayURL = "https://bugs.veteranprepper.org/api/cybervault/bug-report"

var validCategories = map[string]bool{
	"Backup": true, "Restore": true, "Scanner": true, "Virtual Drive": true,
	"Optical": true, "UI": true, "Other": true,
}

// RingLog stores recent sanitized diagnostic log lines in memory (never writes secrets to /tmp).
type RingLog struct {
	mu    sync.Mutex
	lines []string
	cap   int
}

func NewRingLog(capacity int) *RingLog {
	if capacity <= 0 {
		capacity = 100
	}
	return &RingLog{cap: capacity}
}

func (r *RingLog) Add(line string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	clean := ScrubSecrets(line)
	entry := time.Now().UTC().Format(time.RFC3339) + " " + clean
	r.lines = append(r.lines, entry)
	if len(r.lines) > r.cap {
		r.lines = r.lines[len(r.lines)-r.cap:]
	}
}

func (r *RingLog) Snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.lines))
	copy(out, r.lines)
	return out
}

// ReportInput is submitted by the Web UI "Report a Bug" modal.
type ReportInput struct {
	Title               string `json:"title"`
	Category            string `json:"category"`
	Description         string `json:"description"`
	StepsToReproduce    string `json:"steps_to_reproduce"`
	ContactEmail        string `json:"contact_email,omitempty"`
	IncludeDiagnostics  bool   `json:"include_diagnostics"`
	ExtraLogs           string `json:"extra_logs,omitempty"`
	RelayURLOverride    string `json:"relay_url,omitempty"`
	ExportDir           string `json:"export_dir,omitempty"`
}

// Diagnostics holds strictly sanitized system & runtime metadata.
type Diagnostics struct {
	AppName      string   `json:"app_name"`
	AppVersion   string   `json:"app_version"`
	BuildTarget  string   `json:"build_target"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	GoVersion    string   `json:"go_version"`
	StoreEdition bool     `json:"store_edition"`
	RecentLogs   []string `json:"recent_logs,omitempty"`
}

// SanitizedBundle is the final redacted payload sent to the relay or exported offline.
type SanitizedBundle struct {
	SchemaVersion    string       `json:"schema_version"`
	SubmittedAt      string       `json:"submitted_at"`
	Title            string       `json:"title"`
	Category         string       `json:"category"`
	Description      string       `json:"description"`
	StepsToReproduce string       `json:"steps_to_reproduce"`
	ContactEmail     string       `json:"contact_email,omitempty"`
	Diagnostics      *Diagnostics `json:"diagnostics,omitempty"`
}

// SubmitResult reports the relay submission or offline export outcome.
type SubmitResult struct {
	OK           bool            `json:"ok"`
	Submitted    bool            `json:"submitted"`
	RelayURL     string          `json:"relay_url,omitempty"`
	IssueRef     string          `json:"issue_ref,omitempty"`
	TLSVersion   string          `json:"tls_version,omitempty"`
	ExportPath   string          `json:"export_path,omitempty"`
	Bundle       SanitizedBundle `json:"bundle"`
	Message      string          `json:"message"`
}

var (
	reRecoveryKey = regexp.MustCompile(`(?i)CVRK-[A-Z0-9-]{8,}`)
	reLicenseKey  = regexp.MustCompile(`CVLT\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}`)
	reBearer      = regexp.MustCompile(`(?i)(Bearer|Token)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reGitHubPAT   = regexp.MustCompile(`(ghp_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|gho_[A-Za-z0-9]{16,})`)
	reStripeKey   = regexp.MustCompile(`(sk_live_|sk_test_|rk_live_|whsec_)[A-Za-z0-9]{10,}`)
	rePassKV      = regexp.MustCompile(`(?i)(passphrase|password|secret|api[_-]?key)\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;}\]]+)`)
	reLinuxHome   = regexp.MustCompile(`/home/[^/\s"']+`)
	reMacHome     = regexp.MustCompile(`/Users/[^/\s"']+`)
	reWinHome     = regexp.MustCompile(`(?i)[A-Z]:\\Users\\[^\\\s"']+`)
)

// ScrubSecrets redacts passphrases, CVRK recovery keys, CVLT license keys, tokens, and user home paths.
func ScrubSecrets(s string) string {
	if s == "" {
		return ""
	}
	s = reRecoveryKey.ReplaceAllString(s, "[REDACTED-RECOVERY-KEY]")
	s = reLicenseKey.ReplaceAllString(s, "[REDACTED-LICENSE-KEY]")
	s = reGitHubPAT.ReplaceAllString(s, "[REDACTED-GITHUB-TOKEN]")
	s = reStripeKey.ReplaceAllString(s, "[REDACTED-API-KEY]")
	s = reBearer.ReplaceAllString(s, "$1 [REDACTED-TOKEN]")
	s = rePassKV.ReplaceAllString(s, "$1=[REDACTED]")
	s = reLinuxHome.ReplaceAllString(s, "/home/[USER]")
	s = reMacHome.ReplaceAllString(s, "/Users/[USER]")
	s = reWinHome.ReplaceAllString(s, "C:\\Users\\[USER]")
	return s
}

// BuildBundle validates input and returns a strictly sanitized bug bundle.
func BuildBundle(in ReportInput, ring *RingLog) (SanitizedBundle, error) {
	title := strings.TrimSpace(ScrubSecrets(in.Title))
	if title == "" {
		return SanitizedBundle{}, errors.New("bug report title is required")
	}
	if len(title) > 200 {
		title = title[:200]
	}
	cat := strings.TrimSpace(in.Category)
	if !validCategories[cat] {
		cat = "Other"
	}
	desc := strings.TrimSpace(ScrubSecrets(in.Description))
	if desc == "" {
		return SanitizedBundle{}, errors.New("bug description is required")
	}
	if len(desc) > 10000 {
		desc = desc[:10000]
	}
	steps := strings.TrimSpace(ScrubSecrets(in.StepsToReproduce))
	if len(steps) > 5000 {
		steps = steps[:5000]
	}
	email := strings.TrimSpace(ScrubSecrets(in.ContactEmail))
	if len(email) > 160 {
		email = email[:160]
	}

	b := SanitizedBundle{
		SchemaVersion:    "1",
		SubmittedAt:      time.Now().UTC().Format(time.RFC3339),
		Title:            title,
		Category:         cat,
		Description:      desc,
		StepsToReproduce: steps,
		ContactEmail:     email,
	}

	if in.IncludeDiagnostics {
		var logs []string
		if ring != nil {
			logs = ring.Snapshot()
		}
		if strings.TrimSpace(in.ExtraLogs) != "" {
			for _, line := range strings.Split(in.ExtraLogs, "\n") {
				line = strings.TrimSpace(line)
				if line != "" {
					logs = append(logs, ScrubSecrets(line))
				}
			}
		}
		if len(logs) > 80 {
			logs = logs[len(logs)-80:]
		}
		b.Diagnostics = &Diagnostics{
			AppName:      version.AppName,
			AppVersion:   version.Version(),
			BuildTarget:  version.Target(),
			OS:           runtime.GOOS,
			Arch:         runtime.GOARCH,
			GoVersion:    runtime.Version(),
			RecentLogs:   logs,
		}
	}
	return b, nil
}

// Submit sends a sanitized bug report over TLS 1.3+ (X25519MLKEM768) to the configured relay URL.
func Submit(in ReportInput, ring *RingLog) (*SubmitResult, error) {
	bundle, err := BuildBundle(in, ring)
	if err != nil {
		return nil, err
	}

	relayURL := strings.TrimSpace(in.RelayURLOverride)
	if relayURL == "" {
		relayURL = strings.TrimSpace(os.Getenv("CYBERVAULT_BUG_RELAY_URL"))
	}
	if relayURL == "" {
		relayURL = DefaultRelayURL
	}

	u, err := url.Parse(relayURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("bug relay URL must use HTTPS (plaintext HTTP is strictly disallowed)")
	}

	tlsCfg := cvcrypto.ModernTLSConfig()
	// Optional custom CA bundle ONLY when explicitly configured via env (e.g., local TLS test relay)
	if caFile := strings.TrimSpace(os.Getenv("CYBERVAULT_TLS_CA_FILE")); caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("failed reading CYBERVAULT_TLS_CA_FILE: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("invalid PEM in CYBERVAULT_TLS_CA_FILE")
		}
		tlsCfg.RootCAs = pool
	}

	bodyBytes, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}

	client := &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, relayURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", fmt.Sprintf("CyberVault/%s (%s)", version.Version(), version.Target()))

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to submit bug report to relay: %w", err)
	}
	defer resp.Body.Close()

	respRaw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	tlsVer := ""
	if resp.TLS != nil {
		tlsVer = fmt.Sprintf("0x%x", resp.TLS.Version)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("bug relay returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respRaw)))
	}

	var relayResp struct {
		OK       bool   `json:"ok"`
		IssueRef string `json:"issue_ref"`
		Message  string `json:"message"`
	}
	_ = json.Unmarshal(respRaw, &relayResp)

	msg := relayResp.Message
	if msg == "" {
		msg = "Bug report submitted cleanly over TLS 1.3"
	}
	return &SubmitResult{
		OK:         true,
		Submitted:  true,
		RelayURL:   relayURL,
		IssueRef:   relayResp.IssueRef,
		TLSVersion: tlsVer,
		Bundle:     bundle,
		Message:    msg,
	}, nil
}

// Export writes a sanitized offline bug bundle JSON file (for air-gapped or pre-relay users).
func Export(in ReportInput, ring *RingLog, defaultDir string) (*SubmitResult, error) {
	bundle, err := BuildBundle(in, ring)
	if err != nil {
		return nil, err
	}
	outDir := strings.TrimSpace(in.ExportDir)
	if outDir == "" {
		outDir = defaultDir
	}
	var savedPath string
	if outDir != "" {
		if err := os.MkdirAll(outDir, 0o700); err != nil {
			return nil, err
		}
		fname := fmt.Sprintf("CyberVault-BugReport-%s.json", time.Now().UTC().Format("20060102-150405"))
		savedPath = filepath.Join(outDir, fname)
		b, _ := json.MarshalIndent(bundle, "", "  ")
		if err := os.WriteFile(savedPath, b, 0o600); err != nil {
			return nil, err
		}
	}
	return &SubmitResult{
		OK:         true,
		Submitted:  false,
		ExportPath: savedPath,
		Bundle:     bundle,
		Message:    "Sanitized offline bug bundle exported cleanly",
	}, nil
}
