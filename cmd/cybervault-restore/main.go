package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/venuspcs/cybervault/internal/vault"
	"github.com/venuspcs/cybervault/internal/version"
)

func main() {
	vaultDir := flag.String("vault", ".", "Path to encrypted CyberVault backup directory")
	destDir := flag.String("dest", "", "Destination directory to restore decrypted files into")
	snapshotID := flag.String("snapshot", "", "Snapshot ID to restore (default: latest)")
	passphrase := flag.String("passphrase", "", "Vault passphrase or Emergency Recovery Key (CVRK-...)")
	listOnly := flag.Bool("list", false, "List snapshots in the vault and exit")
	verifyOnly := flag.Bool("verify", false, "Run full chunk SHA-256 + AES-256-GCM integrity verification")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("CyberVault-Restore v%s (%s)\n", version.Version(), version.Target())
		return
	}

	if *listOnly {
		snaps, err := vault.ListSnapshots(*vaultDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error listing snapshots: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("CyberVault-Restore v%s — Snapshots in %s:\n", version.Version(), *vaultDir)
		for _, s := range snaps {
			fmt.Printf("  %-26s  mode=%-10s  immutable=%-5v  files=%d  bytes=%d  created=%s\n",
				s.ID, s.Mode, s.Immutable, s.FileCount, s.TotalBytes, s.CreatedAt)
		}
		return
	}

	if *passphrase == "" {
		fmt.Fprintln(os.Stderr, "Error: --passphrase (or CVRK-... recovery key) is required")
		flag.Usage()
		os.Exit(2)
	}

	if *verifyOnly {
		vr, err := vault.VerifyVault(*vaultDir, *passphrase)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Verification error: %v\n", err)
			os.Exit(1)
		}
		if vr.Healthy {
			fmt.Printf("OK: Verified %d chunks (%d bytes) across %d snapshot(s) — 100%% healthy.\n",
				vr.ChunksChecked, vr.BytesVerified, vr.SnapshotsChecked)
			return
		}
		fmt.Fprintf(os.Stderr, "CORRUPTION DETECTED: %d corrupted chunk(s), %d affected file(s):\n",
			len(vr.CorruptedChunks), len(vr.AffectedFiles))
		for _, e := range vr.Errors {
			fmt.Fprintln(os.Stderr, "  -", e)
		}
		os.Exit(1)
	}

	if *destDir == "" {
		fmt.Fprintln(os.Stderr, "Error: --dest directory is required for restore")
		flag.Usage()
		os.Exit(2)
	}

	files, nbytes, err := vault.RestoreSnapshot(*vaultDir, *snapshotID, *passphrase, *destDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Restore failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("SUCCESS: CyberVault-Restore v%s restored %d file(s) (%d bytes) to %s\n",
		version.Version(), files, nbytes, *destDir)
}
