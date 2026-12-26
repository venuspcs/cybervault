package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Category constants for AI drive classification.
const (
	CatMilitaryVA   = "Military/VA Records"
	CatFinancialTax = "Financial/Tax"
	CatDocuments    = "Documents"
	CatPhotos       = "Photos"
	CatVideos       = "Videos"
	CatProjectsCode = "Projects/Code"
	CatConfigs      = "Configs"
)

// ScannedFile represents one discovered, classified file.
type ScannedFile struct {
	Path        string  `json:"path"`
	RelPath     string  `json:"rel_path"`
	Name        string  `json:"name"`
	Size        int64   `json:"size"`
	ModTime     string  `json:"mod_time"`
	Category    string  `json:"category"`
	Priority    string  `json:"priority"` // Critical, High, Medium
	Confidence  float64 `json:"confidence"`
	Reason      string  `json:"reason"`
	Selected    bool    `json:"selected"`
}

// CategorySummary aggregates counts and bytes per category.
type CategorySummary struct {
	Category string `json:"category"`
	Priority string `json:"priority"`
	Count    int    `json:"count"`
	Bytes    int64  `json:"bytes"`
}

// ScanResult is returned by ScanPaths.
type ScanResult struct {
	Roots         []string          `json:"roots"`
	TotalFiles    int               `json:"total_files"`
	TotalBytes    int64             `json:"total_bytes"`
	SkippedJunk   int               `json:"skipped_junk"`
	DurationMs    int64             `json:"duration_ms"`
	OllamaUsed    bool              `json:"ollama_used"`
	Categories    []CategorySummary `json:"categories"`
	Files         []ScannedFile     `json:"files"`
}

// ScanOptions configures the AI drive scanner.
type ScanOptions struct {
	Roots      []string `json:"roots"`
	MaxFiles   int      `json:"max_files"`
	UseOllama  bool     `json:"use_ollama"`
	OllamaURL  string   `json:"ollama_url"`
	OllamaModel string  `json:"ollama_model"`
}

var skipDirNames = map[string]bool{
	".git": true, ".svn": true, ".hg": true, "node_modules": true,
	"__pycache__": true, ".cache": true, ".npm": true, ".cargo": true,
	".venv": true, "venv": true, "env": true, ".tox": true,
	"dist": true, "build": true, "target": true, "out": true, "coverage": true,
	".next": true, ".nuxt": true, ".gradle": true, "obj": true, "bin": true,
	"$recycle.bin": true, "system volume information": true, "windows": true,
	"program files": true, "program files (x86)": true, "programdata": true,
	"proc": true, "sys": true, "dev": true, "run": true, "tmp": true, "var": true,
	"snap": true, "lost+found": true, ".local": true, ".mozilla": true,
	"caches": true, "temp": true, "thumbnails": true, ".trash": true, "trash": true,
}

var skipExts = map[string]bool{
	".tmp": true, ".temp": true, ".swp": true, ".swo": true, ".bak": true,
	".log": true, ".pid": true, ".lock": true, ".o": true, ".a": true,
	".so": true, ".dll": true, ".exe": true, ".msi": true, ".sys": true,
	".pyc": true, ".pyo": true, ".class": true, ".wasm": true, ".d": true,
	".cache": true, ".crdownload": true, ".part": true, ".ds_store": true,
}

var photoExts = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true, ".heic": true, ".heif": true,
	".webp": true, ".raw": true, ".cr2": true, ".nef": true, ".arw": true,
	".dng": true, ".tif": true, ".tiff": true, ".bmp": true, ".gif": true, ".svg": true,
}

var videoExts = map[string]bool{
	".mp4": true, ".mov": true, ".mkv": true, ".avi": true, ".wmv": true,
	".webm": true, ".m4v": true, ".flv": true, ".3gp": true, ".mts": true,
}

var docExts = map[string]bool{
	".pdf": true, ".doc": true, ".docx": true, ".odt": true, ".rtf": true,
	".txt": true, ".md": true, ".xls": true, ".xlsx": true, ".ods": true,
	".csv": true, ".ppt": true, ".pptx": true, ".odp": true, ".epub": true,
	".pages": true, ".numbers": true,
}

var codeExts = map[string]bool{
	".go": true, ".py": true, ".js": true, ".ts": true, ".tsx": true, ".jsx": true,
	".rs": true, ".c": true, ".cpp": true, ".h": true, ".hpp": true, ".java": true,
	".cs": true, ".rb": true, ".php": true, ".sh": true, ".ps1": true, ".sql": true,
	".html": true, ".css": true, ".scss": true, ".lua": true, ".swift": true, ".kt": true,
}

var configExts = map[string]bool{
	".json": true, ".yaml": true, ".yml": true, ".toml": true, ".ini": true,
	".conf": true, ".cfg": true, ".env": true, ".pem": true, ".pub": true,
	".ovpn": true, ".wg": true, ".kdbx": true, ".xml": true, ".properties": true,
}

var militaryKeywords = []string{
	"dd214", "dd-214", "dd_214", "veteran", "va_claim", "va-claim", "va claim",
	"disability", "c&p", "c-and-p", "service_record", "military", "navy", "army",
	"air_force", "marines", "coast_guard", "vso", "buddy_statement", "nexus",
	"tricare", "gi_bill", "dfas", "les_", "deployment", "med_board", "rating_decision",
}

var financialKeywords = []string{
	"tax", "1040", "w2", "w-2", "1099", "irs", "bank", "statement", "invoice",
	"receipt", "mortgage", "deed", "title", "insurance", "policy", "401k",
	"ira", "social_security", "ssa", "payroll", "budget", "ledger", "credit",
	"crypto_seed", "wallet", "will", "trust", "estate", "beneficiary",
}

// DetectDrives returns candidate user-data roots on Linux or Windows.
func DetectDrives() []string {
	var roots []string
	if runtime.GOOS == "windows" {
		for c := 'C'; c <= 'Z'; c++ {
			p := string(c) + ":\\"
			if st, err := os.Stat(p); err == nil && st.IsDir() {
				roots = append(roots, p)
			}
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			roots = append([]string{home}, roots...)
		}
		return roots
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		roots = append(roots, home)
	}
	for _, base := range []string{"/media", "/mnt", "/run/media"} {
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				full := filepath.Join(base, e.Name())
				roots = append(roots, full)
			}
		}
	}
	return roots
}

// ScanPaths scans the specified directories with the built-in local AI classifier.
func ScanPaths(opts ScanOptions) (*ScanResult, error) {
	start := time.Now()
	roots := opts.Roots
	if len(roots) == 0 {
		roots = DetectDrives()
	}
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 || maxFiles > 50000 {
		maxFiles = 10000
	}

	ollamaAvailable := false
	ollamaURL := opts.OllamaURL
	if ollamaURL == "" {
		ollamaURL = "http://127.0.0.1:11434"
	}
	if opts.UseOllama {
		ollamaAvailable = checkOllama(ollamaURL)
	}

	res := &ScanResult{
		Roots:      roots,
		OllamaUsed: ollamaAvailable,
	}
	catMap := map[string]*CategorySummary{}

	for _, root := range roots {
		cleanRoot := filepath.Clean(root)
		info, err := os.Stat(cleanRoot)
		if err != nil || !info.IsDir() {
			continue
		}

		_ = filepath.WalkDir(cleanRoot, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			nameLower := strings.ToLower(d.Name())
			if d.Type()&os.ModeSymlink != 0 {
				res.SkippedJunk++
				return nil
			}
			if d.IsDir() {
				if path != cleanRoot {
					if skipDirNames[nameLower] || strings.HasPrefix(nameLower, ".") {
						res.SkippedJunk++
						return filepath.SkipDir
					}
				}
				return nil
			}
			if len(res.Files) >= maxFiles {
				return filepath.SkipAll
			}
			ext := strings.ToLower(filepath.Ext(nameLower))
			if skipExts[ext] || strings.HasPrefix(nameLower, "~$") || nameLower == "thumbs.db" || nameLower == "desktop.ini" {
				res.SkippedJunk++
				return nil
			}
			fi, err := d.Info()
			if err != nil || !fi.Mode().IsRegular() {
				res.SkippedJunk++
				return nil
			}

			rel, _ := filepath.Rel(cleanRoot, path)
			cat, prio, conf, reason, keep := classifyFile(path, rel, nameLower, ext, fi.Size())
			if !keep {
				res.SkippedJunk++
				return nil
			}

			// Optional local Ollama refinement for ambiguous text documents
			if ollamaAvailable && conf < 0.78 && docExts[ext] && fi.Size() < 128*1024 {
				if aiCat := refineWithOllama(ollamaURL, opts.OllamaModel, d.Name(), readSnippet(path, 512)); aiCat != "" {
					cat = aiCat
					conf = 0.90
					reason = "local Ollama semantic classification"
				}
			}

			sf := ScannedFile{
				Path:       path,
				RelPath:    filepath.ToSlash(rel),
				Name:       d.Name(),
				Size:       fi.Size(),
				ModTime:    fi.ModTime().UTC().Format(time.RFC3339),
				Category:   cat,
				Priority:   prio,
				Confidence: conf,
				Reason:     reason,
				Selected:   true,
			}
			res.Files = append(res.Files, sf)
			res.TotalFiles++
			res.TotalBytes += fi.Size()

			cs, ok := catMap[cat]
			if !ok {
				cs = &CategorySummary{Category: cat, Priority: prio}
				catMap[cat] = cs
			}
			cs.Count++
			cs.Bytes += fi.Size()
			return nil
		})
	}

	// Sort categories by priority then bytes desc
	prioRank := map[string]int{"Critical": 0, "High": 1, "Medium": 2}
	for _, cs := range catMap {
		res.Categories = append(res.Categories, *cs)
	}
	sort.Slice(res.Categories, func(i, j int) bool {
		ri, rj := prioRank[res.Categories[i].Priority], prioRank[res.Categories[j].Priority]
		if ri != rj {
			return ri < rj
		}
		return res.Categories[i].Bytes > res.Categories[j].Bytes
	})

	// Sort files by priority then name
	sort.Slice(res.Files, func(i, j int) bool {
		ri, rj := prioRank[res.Files[i].Priority], prioRank[res.Files[j].Priority]
		if ri != rj {
			return ri < rj
		}
		return res.Files[i].RelPath < res.Files[j].RelPath
	})

	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

func classifyFile(fullPath, relPath, nameLower, ext string, size int64) (cat, prio string, conf float64, reason string, keep bool) {
	pathLower := strings.ToLower(relPath)

	// 1. High-signal path & filename keywords (Military/VA and Financial/Tax)
	for _, kw := range militaryKeywords {
		if strings.Contains(nameLower, kw) || strings.Contains(pathLower, kw) {
			return CatMilitaryVA, "Critical", 0.96, "matched military/VA keyword: " + kw, true
		}
	}
	for _, kw := range financialKeywords {
		if strings.Contains(nameLower, kw) || strings.Contains(pathLower, kw) {
			return CatFinancialTax, "Critical", 0.94, "matched financial/tax keyword: " + kw, true
		}
	}

	// 2. Content inspection for text/document/config files (first 2 KB)
	if (docExts[ext] || configExts[ext] || ext == "") && size <= 10*1024*1024 {
		snippet := strings.ToLower(readSnippet(fullPath, 2048))
		if snippet != "" {
			for _, kw := range militaryKeywords {
				if strings.Contains(snippet, kw) {
					return CatMilitaryVA, "Critical", 0.92, "content matched military/VA signal: " + kw, true
				}
			}
			for _, kw := range financialKeywords {
				if strings.Contains(snippet, kw) {
					return CatFinancialTax, "Critical", 0.90, "content matched financial/tax signal: " + kw, true
				}
			}
		}
	}

	// 3. Extension-based classification
	if photoExts[ext] {
		return CatPhotos, "High", 0.93, "image/photo media extension", true
	}
	if videoExts[ext] {
		return CatVideos, "Medium", 0.93, "video media extension", true
	}
	if docExts[ext] {
		return CatDocuments, "High", 0.88, "document extension", true
	}
	if configExts[ext] || strings.Contains(nameLower, "config") || strings.Contains(nameLower, "id_ed25519") || strings.Contains(nameLower, "id_rsa") {
		return CatConfigs, "High", 0.86, "configuration/credential file", true
	}
	if codeExts[ext] || nameLower == "makefile" || nameLower == "dockerfile" {
		return CatProjectsCode, "Medium", 0.85, "source code / project file", true
	}

	// Skip unknown binary/unclassified junk
	return "", "", 0, "", false
}

func readSnippet(path string, maxBytes int) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, maxBytes)
	n, _ := io.ReadFull(f, buf)
	if n <= 0 {
		return ""
	}
	buf = buf[:n]
	// Ignore binary files with NUL bytes (except PDFs which can still have ASCII strings)
	if bytes.IndexByte(buf, 0) >= 0 && !bytes.HasPrefix(buf, []byte("%PDF")) {
		return ""
	}
	return string(buf)
}

func checkOllama(baseURL string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/tags", nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func refineWithOllama(baseURL, model, filename, snippet string) string {
	if model == "" {
		model = "llama3.2:1b"
	}
	prompt := "Classify this file into exactly one category: Military/VA Records, Financial/Tax, Documents, Configs, Projects/Code. Reply with only the category name.\nFilename: " + filename + "\nSnippet: " + snippet
	body, _ := json.Marshal(map[string]any{
		"model":  model,
		"prompt": prompt,
		"stream": false,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/generate", bytes.NewReader(body))
	if err != nil {
		return ""
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var out struct {
		Response string `json:"response"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return ""
	}
	r := strings.TrimSpace(out.Response)
	for _, valid := range []string{CatMilitaryVA, CatFinancialTax, CatDocuments, CatConfigs, CatProjectsCode} {
		if strings.Contains(r, valid) {
			return valid
		}
	}
	return ""
}
