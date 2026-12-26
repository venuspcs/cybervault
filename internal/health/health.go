package health

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/venuspcs/cybervault/internal/targets"
)

// JobRecord records a backup, restore, verify, or optical job in history.json.
type JobRecord struct {
	ID         string `json:"id"`
	Timestamp  string `json:"timestamp"`
	Type       string `json:"type"`   // backup, verify, restore, optical, schedule
	Status     string `json:"status"` // success, warning, failed
	VaultDir   string `json:"vault_dir,omitempty"`
	TargetID   string `json:"target_id,omitempty"`
	Summary    string `json:"summary"`
	DurationMs int64  `json:"duration_ms"`
}

// StaleAlert flags an unplugged or overdue removable/USB backup drive.
type StaleAlert struct {
	TargetID   string `json:"target_id"`
	TargetName string `json:"target_name"`
	DaysStale  int    `json:"days_stale"`
	Severity   string `json:"severity"` // warning, critical
	Message    string `json:"message"`
}

// DashboardReport is the 3-2-1 Backup Health & Stale-Drive summary.
type DashboardReport struct {
	Status          string       `json:"status"` // green, yellow, red
	Score           int          `json:"score"`  // 0..100
	CopiesCount     int          `json:"copies_count"`
	MediaTypes      []string     `json:"media_types"`
	HasOffsite      bool         `json:"has_offsite"`
	Rule3Met        bool         `json:"rule_3_copies_met"`
	Rule2Met        bool         `json:"rule_2_media_met"`
	Rule1Met        bool         `json:"rule_1_offsite_met"`
	StaleAlerts     []StaleAlert `json:"stale_alerts"`
	Recommendations []string     `json:"recommendations"`
	RecentJobs      []JobRecord  `json:"recent_jobs"`
}

// HistoryStore persists job history on disk.
type HistoryStore struct {
	mu       sync.RWMutex
	filePath string
	jobs     []JobRecord
}

func NewHistoryStore(configDir string) *HistoryStore {
	h := &HistoryStore{filePath: filepath.Join(configDir, "history.json")}
	if data, err := os.ReadFile(h.filePath); err == nil {
		_ = json.Unmarshal(data, &h.jobs)
	}
	return h
}

func (h *HistoryStore) Add(rec JobRecord) {
	if rec.Timestamp == "" {
		rec.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	if rec.ID == "" {
		rec.ID = "job-" + time.Now().UTC().Format("20060102150405.000")
	}
	h.mu.Lock()
	h.jobs = append([]JobRecord{rec}, h.jobs...)
	if len(h.jobs) > 200 {
		h.jobs = h.jobs[:200]
	}
	_ = os.MkdirAll(filepath.Dir(h.filePath), 0o700)
	b, _ := json.MarshalIndent(h.jobs, "", "  ")
	_ = os.WriteFile(h.filePath, b, 0o600)
	h.mu.Unlock()
}

func (h *HistoryStore) List(limit int) []JobRecord {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if limit <= 0 || limit > len(h.jobs) {
		limit = len(h.jobs)
	}
	out := make([]JobRecord, limit)
	copy(out, h.jobs[:limit])
	return out
}

// Evaluate321 computes the 3-2-1 Backup Health score, stale USB alerts, and recommendations.
func Evaluate321(tgts []targets.TargetConfig, history []JobRecord, staleDays int) DashboardReport {
	if staleDays <= 0 {
		staleDays = 7
	}
	mediaSet := map[string]bool{}
	hasOffsite := false
	backupCopies := 0
	var alerts []StaleAlert
	now := time.Now().UTC()

	for _, t := range tgts {
		backupCopies++
		mediaSet[t.Type] = true
		if t.Offsite || t.Type == targets.TypeCloud || t.Type == targets.TypeOptical {
			hasOffsite = true
		}
		if t.Removable || t.Type == targets.TypeUSB {
			if t.LastBackupAt == "" {
				alerts = append(alerts, StaleAlert{
					TargetID:   t.ID,
					TargetName: t.Name,
					DaysStale:  staleDays,
					Severity:   "warning",
					Message:    "Removable drive '" + t.Name + "' has never completed a backup yet",
				})
			} else if ts, err := time.Parse(time.RFC3339, t.LastBackupAt); err == nil {
				days := int(now.Sub(ts).Hours() / 24)
				if days >= staleDays {
					sev := "warning"
					if days >= staleDays*2 {
						sev = "critical"
					}
					alerts = append(alerts, StaleAlert{
						TargetID:   t.ID,
						TargetName: t.Name,
						DaysStale:  days,
						Severity:   sev,
						Message:    "USB drive '" + t.Name + "' is overdue — last backed up " + time.Duration(days*24*int(time.Hour)).String(),
					})
				}
			}
		}
	}

	// Total copies = 1 (primary machine) + configured backup targets
	totalCopies := 1 + backupCopies
	var mediaList []string
	for m := range mediaSet {
		mediaList = append(mediaList, m)
	}

	rule3 := totalCopies >= 3
	rule2 := len(mediaList) >= 2
	rule1 := hasOffsite

	score := 0
	if rule3 {
		score += 40
	} else if totalCopies == 2 {
		score += 20
	}
	if rule2 {
		score += 30
	} else if len(mediaList) == 1 {
		score += 15
	}
	if rule1 {
		score += 30
	}

	// Check for recent failed jobs
	failedRecent := false
	for i := 0; i < len(history) && i < 5; i++ {
		if history[i].Status == "failed" {
			failedRecent = true
			break
		}
	}
	if failedRecent && score >= 15 {
		score -= 15
	}

	var recs []string
	if !rule3 {
		recs = append(recs, "Add at least 2 backup targets (3 total copies including your PC) to satisfy the '3' in 3-2-1.")
	}
	if !rule2 {
		recs = append(recs, "Use at least 2 different media types (e.g., USB drive + NAS, or USB + Blu-ray/Cloud) for the '2' in 3-2-1.")
	}
	if !rule1 {
		recs = append(recs, "Add an offsite cloud target or offline optical disc stored away from home for the '1' in 3-2-1.")
	}
	if len(alerts) > 0 {
		recs = append(recs, "Plug in overdue removable USB drives and run an incremental backup.")
	}
	if failedRecent {
		recs = append(recs, "Inspect recent failed job(s) in the Job History log.")
	}

	status := "red"
	if score >= 85 && len(alerts) == 0 && !failedRecent {
		status = "green"
	} else if score >= 50 {
		status = "yellow"
	}

	return DashboardReport{
		Status:          status,
		Score:           score,
		CopiesCount:     totalCopies,
		MediaTypes:      mediaList,
		HasOffsite:      hasOffsite,
		Rule3Met:        rule3,
		Rule2Met:        rule2,
		Rule1Met:        rule1,
		StaleAlerts:     alerts,
		Recommendations: recs,
		RecentJobs:      history,
	}
}
