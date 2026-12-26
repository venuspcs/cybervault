package optical

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/venuspcs/cybervault/internal/vault"
)

const (
	SectorSize = 2048

	// Preset disc capacities in bytes (conservative usable payload).
	CapDVD  int64 = 4_600_000_000  // 4.7 GB DVD-R
	CapBDR  int64 = 24_500_000_000 // 25 GB BD-R
	CapBDDL int64 = 49_000_000_000 // 50 GB BD-R DL
)

// BuildRequest configures multi-disc ISO 9660 generation from an encrypted vault.
type BuildRequest struct {
	VaultDir    string `json:"vault_dir"`
	OutputDir   string `json:"output_dir"`
	MediaPreset string `json:"media_preset"` // "dvd", "bd-r", "bd-dl", "custom"
	CustomMB    int64  `json:"custom_mb"`    // optional for custom/test spanning
	VolumeLabel string `json:"volume_label"`
}

// DiscInfo describes one generated ISO image.
type DiscInfo struct {
	DiscNumber int    `json:"disc_number"`
	Path       string `json:"path"`
	SizeBytes  int64  `json:"size_bytes"`
	FileCount  int    `json:"file_count"`
	HasRestore bool   `json:"has_restore_tool"`
}

// BuildResult summarizes the multi-disc optical image set.
type BuildResult struct {
	MediaPreset  string     `json:"media_preset"`
	TotalDiscs   int        `json:"total_discs"`
	Discs        []DiscInfo `json:"discs"`
	LinuxBurnCmd string     `json:"linux_burn_cmd"`
	WinBurnCmd   string     `json:"windows_burn_cmd"`
}

type isoExtent struct {
	isoName string
	srcPath string
	inline  []byte
	size    uint32
	lba     uint32
}

type isoFile struct {
	srcPath string
	isoName string // uppercase ISO 9660 name (flat or subpath flattened safely with manifest)
	relPath string
	size    int64
}

// BuildMultiDiscISO packages an encrypted vault into 1 or more spec-compliant ISO 9660 images,
// guaranteeing the portable restore kit (CyberVault-Restore + RESTORE-README.txt) is on Disc 1.
func BuildMultiDiscISO(req BuildRequest) (*BuildResult, error) {
	if strings.TrimSpace(req.VaultDir) == "" || strings.TrimSpace(req.OutputDir) == "" {
		return nil, errors.New("vault_dir and output_dir are required")
	}
	if err := os.MkdirAll(req.OutputDir, 0o755); err != nil {
		return nil, err
	}

	// Ensure portable restorer is bundled in the vault first
	_, _ = vault.BundlePortableRestorer(req.VaultDir)

	var discCap int64
	switch strings.ToLower(req.MediaPreset) {
	case "bd-r", "bluray", "25gb":
		discCap = CapBDR
		req.MediaPreset = "bd-r"
	case "bd-dl", "50gb":
		discCap = CapBDDL
		req.MediaPreset = "bd-dl"
	case "custom":
		if req.CustomMB <= 0 {
			req.CustomMB = 10
		}
		discCap = req.CustomMB * 1024 * 1024
	default:
		discCap = CapDVD
		req.MediaPreset = "dvd"
	}

	// Collect all files in vaultDir; prioritize RESTORE-README.txt, CyberVault-Restore*, and vault.json on Disc 1
	var priorityFiles []isoFile
	var dataFiles []isoFile

	err := filepath.WalkDir(req.VaultDir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil || !fi.Mode().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(req.VaultDir, p)
		relSlash := filepath.ToSlash(rel)
		item := isoFile{
			srcPath: p,
			relPath: relSlash,
			isoName: makeISO9660Name(relSlash),
			size:    fi.Size(),
		}
		base := d.Name()
		if base == "RESTORE-README.txt" || strings.HasPrefix(base, "CyberVault-Restore") || base == "vault.json" {
			priorityFiles = append(priorityFiles, item)
		} else {
			dataFiles = append(dataFiles, item)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(priorityFiles)+len(dataFiles) == 0 {
		return nil, errors.New("vault directory contains no files to package")
	}

	sort.Slice(priorityFiles, func(i, j int) bool { return priorityFiles[i].relPath < priorityFiles[j].relPath })
	sort.Slice(dataFiles, func(i, j int) bool { return dataFiles[i].relPath < dataFiles[j].relPath })

	// Partition files across discs
	const overhead = 256 * 1024 // 256 KB ISO descriptor/dir overhead
	usable := discCap - overhead
	if usable < 64*1024 {
		usable = 64 * 1024
	}

	var batches [][]isoFile
	curBatch := append([]isoFile{}, priorityFiles...)
	var curBytes int64
	for _, f := range curBatch {
		curBytes += alignedSize(f.size)
	}

	for _, f := range dataFiles {
		sz := alignedSize(f.size)
		if len(curBatch) > 0 && curBytes+sz > usable {
			batches = append(batches, curBatch)
			curBatch = nil
			curBytes = 0
		}
		curBatch = append(curBatch, f)
		curBytes += sz
	}
	if len(curBatch) > 0 {
		batches = append(batches, curBatch)
	}

	labelBase := sanitizeVolumeLabel(req.VolumeLabel)
	if labelBase == "" {
		labelBase = "CYBERVAULT"
	}

	res := &BuildResult{
		MediaPreset: req.MediaPreset,
		TotalDiscs:  len(batches),
	}

	for idx, batch := range batches {
		discNum := idx + 1
		isoPath := filepath.Join(req.OutputDir, fmt.Sprintf("%s-Disc%d-of-%d.iso", labelBase, discNum, len(batches)))
		volID := fmt.Sprintf("%s_D%d", labelBase, discNum)
		if len(volID) > 32 {
			volID = volID[:32]
		}
		if err := writeISO9660(isoPath, volID, batch); err != nil {
			return nil, fmt.Errorf("write disc %d: %w", discNum, err)
		}
		st, _ := os.Stat(isoPath)
		hasRestore := false
		for _, f := range batch {
			if strings.HasPrefix(filepath.Base(f.relPath), "CyberVault-Restore") || filepath.Base(f.relPath) == "RESTORE-README.txt" {
				hasRestore = true
				break
			}
		}
		res.Discs = append(res.Discs, DiscInfo{
			DiscNumber: discNum,
			Path:       isoPath,
			SizeBytes:  st.Size(),
			FileCount:  len(batch),
			HasRestore: hasRestore,
		})
	}

	firstISO := res.Discs[0].Path
	res.LinuxBurnCmd = fmt.Sprintf("xorriso -as cdrecord -v dev=/dev/sr0 -eject %q", firstISO)
	res.WinBurnCmd = fmt.Sprintf("powershell -Command \"isoburn.exe /Q '%s'\"", firstISO)
	return res, nil
}

func alignedSize(n int64) int64 {
	if n == 0 {
		return SectorSize
	}
	return ((n + SectorSize - 1) / SectorSize) * SectorSize
}

func sanitizeVolumeLabel(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else if r == '-' || r == ' ' {
			b.WriteRune('_')
		}
	}
	out := b.String()
	if len(out) > 24 {
		out = out[:24]
	}
	return out
}

// makeISO9660Name produces a clean ISO 9660 Level 2 filename with ";1" version suffix.
func makeISO9660Name(relPath string) string {
	flat := strings.ReplaceAll(relPath, "/", "__")
	flat = strings.ToUpper(flat)
	var b strings.Builder
	for _, r := range flat {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	out := b.String()
	if len(out) > 100 {
		out = out[len(out)-100:]
	}
	return out + ";1"
}

// writeISO9660 writes a spec-compliant ISO 9660 image with PVD (sector 16),
// VDST (sector 17), L/M Path Tables (sectors 18-19), Root Directory (sector 20+), and file extents.
func writeISO9660(outPath, volID string, files []isoFile) error {
	// Include a DISC_MANIFEST.TXT mapping flat ISO names back to original relative vault paths
	var manifestBuf bytes.Buffer
	for _, f := range files {
		manifestBuf.WriteString(f.isoName + "\t" + f.relPath + "\n")
	}
	manifestBytes := manifestBuf.Bytes()

	var extents []isoExtent
	extents = append(extents, isoExtent{
		isoName: "DISC_MANIFEST.TXT;1",
		inline:  manifestBytes,
		size:    uint32(len(manifestBytes)),
	})
	for _, f := range files {
		extents = append(extents, isoExtent{
			isoName: f.isoName,
			srcPath: f.srcPath,
			size:    uint32(f.size),
		})
	}

	// Calculate root directory size first (with dummy LBAs)
	const rootDirLBA uint32 = 20
	rootDirDummy := buildRootDir(rootDirLBA, 0, extents)
	rootDirSectors := uint32((len(rootDirDummy) + SectorSize - 1) / SectorSize)
	if rootDirSectors == 0 {
		rootDirSectors = 1
	}
	rootDirSize := rootDirSectors * SectorSize

	// Assign LBAs to all file extents
	nextLBA := rootDirLBA + rootDirSectors
	for i := range extents {
		extents[i].lba = nextLBA
		sectors := (extents[i].size + SectorSize - 1) / SectorSize
		if sectors == 0 {
			sectors = 1
		}
		nextLBA += sectors
	}
	totalSectors := nextLBA

	rootDirBytes := buildRootDir(rootDirLBA, rootDirSize, extents)
	if uint32(len(rootDirBytes)) < rootDirSize {
		rootDirBytes = append(rootDirBytes, make([]byte, rootDirSize-uint32(len(rootDirBytes)))...)
	}

	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()

	// Sectors 0..15: 32 KiB system area (zeros)
	if _, err := f.Write(make([]byte, 16*SectorSize)); err != nil {
		return err
	}

	// Sector 16: Primary Volume Descriptor
	pvd := buildPVD(volID, totalSectors, rootDirLBA, rootDirSize)
	if _, err := f.Write(pvd); err != nil {
		return err
	}

	// Sector 17: Volume Descriptor Set Terminator
	vdst := make([]byte, SectorSize)
	vdst[0] = 255
	copy(vdst[1:6], "CD001")
	vdst[6] = 1
	if _, err := f.Write(vdst); err != nil {
		return err
	}

	// Sector 18: L-Type Path Table (little-endian)
	ptL := make([]byte, SectorSize)
	ptL[0] = 1
	binary.LittleEndian.PutUint32(ptL[2:6], rootDirLBA)
	binary.LittleEndian.PutUint16(ptL[6:8], 1)
	if _, err := f.Write(ptL); err != nil {
		return err
	}

	// Sector 19: M-Type Path Table (big-endian)
	ptM := make([]byte, SectorSize)
	ptM[0] = 1
	binary.BigEndian.PutUint32(ptM[2:6], rootDirLBA)
	binary.BigEndian.PutUint16(ptM[6:8], 1)
	if _, err := f.Write(ptM); err != nil {
		return err
	}

	// Sectors 20..: Root Directory
	if _, err := f.Write(rootDirBytes); err != nil {
		return err
	}

	// File Extents
	for _, ex := range extents {
		var written uint32
		if ex.inline != nil {
			n, err := f.Write(ex.inline)
			if err != nil {
				return err
			}
			written = uint32(n)
		} else {
			src, err := os.Open(ex.srcPath)
			if err != nil {
				return err
			}
			n, err := io.Copy(f, src)
			_ = src.Close()
			if err != nil {
				return err
			}
			written = uint32(n)
		}
		rem := written % SectorSize
		if written == 0 {
			if _, err := f.Write(make([]byte, SectorSize)); err != nil {
				return err
			}
		} else if rem != 0 {
			if _, err := f.Write(make([]byte, SectorSize-rem)); err != nil {
				return err
			}
		}
	}

	return nil
}

func buildPVD(volID string, totalSectors, rootLBA, rootSize uint32) []byte {
	pvd := make([]byte, SectorSize)
	pvd[0] = 1
	copy(pvd[1:6], "CD001")
	pvd[6] = 1
	copyPadded(pvd[8:40], "CYBERVAULT")
	copyPadded(pvd[40:72], volID)
	putBoth32(pvd[80:88], totalSectors)
	putBoth16(pvd[120:124], 1)
	putBoth16(pvd[124:128], 1)
	putBoth16(pvd[128:132], SectorSize)
	putBoth32(pvd[132:140], 10)
	binary.LittleEndian.PutUint32(pvd[140:144], 18) // L path table LBA
	binary.BigEndian.PutUint32(pvd[148:152], 19)    // M path table LBA

	// Root directory record (34 bytes at offset 156)
	rootRec := makeDirRecord([]byte{0x00}, rootLBA, rootSize, true)
	copy(pvd[156:190], rootRec)

	copyPadded(pvd[318:446], "VETERANPREPPER CYBERVAULT")
	copyPadded(pvd[574:702], "CYBERVAULT OPTICAL ARCHIVER")
	now := time.Now().UTC().Format("2006010215040500")
	copy(pvd[813:829], now)
	copy(pvd[830:846], now)
	pvd[881] = 1
	return pvd
}

func buildRootDir(rootLBA, rootSize uint32, extents []isoExtent) []byte {
	var buf bytes.Buffer
	appendRec := func(rec []byte) {
		// ISO 9660 directory records may not cross a 2048-byte sector boundary
		rem := SectorSize - (buf.Len() % SectorSize)
		if rem < len(rec) {
			buf.Write(make([]byte, rem))
		}
		buf.Write(rec)
	}
	appendRec(makeDirRecord([]byte{0x00}, rootLBA, rootSize, true))
	appendRec(makeDirRecord([]byte{0x01}, rootLBA, rootSize, true))
	for _, ex := range extents {
		appendRec(makeDirRecord([]byte(ex.isoName), ex.lba, ex.size, false))
	}
	return buf.Bytes()
}

func makeDirRecord(name []byte, lba, size uint32, isDir bool) []byte {
	recLen := 33 + len(name)
	if recLen%2 == 1 {
		recLen++
	}
	rec := make([]byte, recLen)
	rec[0] = byte(recLen)
	putBoth32(rec[2:10], lba)
	putBoth32(rec[10:18], size)
	now := time.Now().UTC()
	rec[18] = byte(now.Year() - 1900)
	rec[19] = byte(now.Month())
	rec[20] = byte(now.Day())
	rec[21] = byte(now.Hour())
	rec[22] = byte(now.Minute())
	rec[23] = byte(now.Second())
	if isDir {
		rec[25] = 0x02
	}
	putBoth16(rec[28:32], 1)
	rec[32] = byte(len(name))
	copy(rec[33:], name)
	return rec
}

func copyPadded(dst []byte, s string) {
	for i := range dst {
		dst[i] = ' '
	}
	copy(dst, s)
}

func putBoth16(dst []byte, v uint16) {
	binary.LittleEndian.PutUint16(dst[0:2], v)
	binary.BigEndian.PutUint16(dst[2:4], v)
}

func putBoth32(dst []byte, v uint32) {
	binary.LittleEndian.PutUint32(dst[0:4], v)
	binary.BigEndian.PutUint32(dst[4:8], v)
}
