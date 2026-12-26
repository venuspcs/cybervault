// Package prefs stores small per-user CyberVault settings, such as whether the
// About view already opens on the first run.
package prefs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// Prefs is the on-disk user settings file.
type Prefs struct {
	FirstRunDone bool   `json:"first_run_done"`
	Theme        string `json:"theme,omitempty"` // system, light, dark
}

// Store reads and writes prefs.json inside the config directory.
type Store struct {
	path string
	mu   sync.Mutex
}

func New(configDir string) *Store {
	return &Store{path: filepath.Join(configDir, "prefs.json")}
}

func (s *Store) Load() Prefs {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

func (s *Store) load() Prefs {
	var p Prefs
	if b, err := os.ReadFile(s.path); err == nil {
		_ = json.Unmarshal(b, &p)
	}
	if p.Theme == "" {
		p.Theme = "system"
	}
	return p
}

func (s *Store) save(p Prefs) error {
	b, _ := json.MarshalIndent(p, "", "  ")
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Update applies fn and saves.
func (s *Store) Update(fn func(*Prefs)) (Prefs, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.load()
	fn(&p)
	return p, s.save(p)
}
