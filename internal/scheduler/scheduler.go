package scheduler

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Schedule defines a recurring backup or integrity verification job.
type Schedule struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	JobType         string   `json:"job_type"` // "backup" or "verify"
	VaultDir        string   `json:"vault_dir"`
	Mode            string   `json:"mode"` // "continuous" or "versioned"
	SourcePaths     []string `json:"source_paths,omitempty"`
	IntervalMinutes int      `json:"interval_minutes"` // e.g. 60, 1440, 10080
	Enabled         bool     `json:"enabled"`
	LastRunAt       string   `json:"last_run_at,omitempty"`
	NextRunAt       string   `json:"next_run_at,omitempty"`
}

// Manager persists and manages scheduled backup/verification jobs.
type Manager struct {
	mu       sync.RWMutex
	filePath string
	items    []Schedule
}

func NewManager(configDir string) *Manager {
	m := &Manager{filePath: filepath.Join(configDir, "schedules.json")}
	if data, err := os.ReadFile(m.filePath); err == nil {
		_ = json.Unmarshal(data, &m.items)
	}
	return m
}

func (m *Manager) List() []Schedule {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Schedule, len(m.items))
	copy(out, m.items)
	return out
}

func (m *Manager) Upsert(s Schedule) (Schedule, error) {
	if strings.TrimSpace(s.Name) == "" {
		return Schedule{}, errors.New("schedule name is required")
	}
	if strings.TrimSpace(s.VaultDir) == "" {
		return Schedule{}, errors.New("vault_dir is required")
	}
	if s.IntervalMinutes <= 0 {
		s.IntervalMinutes = 1440 // daily default
	}
	if s.JobType == "" {
		s.JobType = "backup"
	}
	if s.ID == "" {
		s.ID = fmt.Sprintf("sched-%d", time.Now().UnixNano())
	}
	if s.NextRunAt == "" {
		s.NextRunAt = time.Now().UTC().Add(time.Duration(s.IntervalMinutes) * time.Minute).Format(time.RFC3339)
	}

	m.mu.Lock()
	found := false
	for i := range m.items {
		if m.items[i].ID == s.ID {
			m.items[i] = s
			found = true
			break
		}
	}
	if !found {
		m.items = append(m.items, s)
	}
	err := m.saveLocked()
	m.mu.Unlock()
	return s, err
}

func (m *Manager) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var kept []Schedule
	for _, s := range m.items {
		if s.ID != id {
			kept = append(kept, s)
		}
	}
	m.items = kept
	return m.saveLocked()
}

func (m *Manager) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(m.filePath), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(m.items, "", "  ")
	return os.WriteFile(m.filePath, b, 0o600)
}
