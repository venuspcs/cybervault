package vault

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/venuspcs/cybervault/internal/version"
)

// BundlePortableRestorer copies the self-contained CyberVault-Restore binaries (Linux & Windows)
// and writes RESTORE-README.txt directly into the backup root directory.
func BundlePortableRestorer(backupDir string) ([]string, error) {
	var bundled []string

	// Write RESTORE-README.txt
	readmePath := filepath.Join(backupDir, "RESTORE-README.txt")
	readme := fmt.Sprintf(`====================================================================
  CYBERVAULT PORTABLE RESTORE KIT (v%s)
  Encrypted Backup Recovery — No Installation Required
====================================================================

This backup is encrypted with AES-256-GCM + PBKDF2-HMAC-SHA256.
You can decrypt and restore your files on any Linux or Windows PC
without installing CyberVault.

LINUX (x86-64 / ARM64):
  chmod +x ./CyberVault-Restore-linux-x86_64
  ./CyberVault-Restore-linux-x86_64 --vault . --dest ./Restored --passphrase "YOUR_PASSPHRASE"

  Or with your Emergency Recovery Sheet key (CVRK-...):
  ./CyberVault-Restore-linux-x86_64 --vault . --dest ./Restored --passphrase "CVRK-XXXX-..."

WINDOWS (x64 / ARM64):
  CyberVault-Restore-windows-x64.exe --vault . --dest C:\Restored --passphrase "YOUR_PASSPHRASE"

LIST SNAPSHOTS:
  ./CyberVault-Restore-linux-x86_64 --vault . --list

VERIFY INTEGRITY BEFORE RESTORING:
  ./CyberVault-Restore-linux-x86_64 --vault . --verify --passphrase "YOUR_PASSPHRASE"

TIP: Keep your printed Emergency Recovery Sheet in a safe place!
====================================================================
`, version.Version())

	if err := os.WriteFile(readmePath, []byte(readme), 0o644); err == nil {
		bundled = append(bundled, "RESTORE-README.txt")
	}

	// Search for portable restore binaries in standard locations next to executable or workspace
	searchDirs := []string{}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		searchDirs = append(searchDirs,
			filepath.Join(exeDir, "restore-bins"),
			exeDir,
		)
	}
	if cwd, err := os.Getwd(); err == nil {
		searchDirs = append(searchDirs, filepath.Join(cwd, "restore-bins"))
	}
	if envDir := os.Getenv("CYBERVAULT_RESTORE_BINS"); envDir != "" {
		searchDirs = append([]string{envDir}, searchDirs...)
	}

	candidates := []string{
		"CyberVault-Restore-linux-x86_64",
		"CyberVault-Restore-linux-arm64",
		"CyberVault-Restore-windows-x64.exe",
		"CyberVault-Restore-windows-arm64.exe",
	}
	copied := map[string]bool{}
	for _, dir := range searchDirs {
		for _, name := range candidates {
			if copied[name] {
				continue
			}
			src := filepath.Join(dir, name)
			if st, err := os.Stat(src); err == nil && st.Mode().IsRegular() {
				dst := filepath.Join(backupDir, name)
				if err := copyFile(src, dst, 0o755); err == nil {
					copied[name] = true
					bundled = append(bundled, name)
				}
			}
		}
	}

	// Also provide a convenience platform-specific alias if current platform binary was copied
	if runtime.GOOS == "linux" && copied["CyberVault-Restore-linux-x86_64"] {
		// already executable in backupDir
	}

	return bundled, nil
}

func copyFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}
