# CyberVault 1.1.0

> **[💖 Help me keep this free - Sponsor Now →](https://github.com/sponsors/venuspcs)**

**Free encrypted backup and restore suite** by VeteranPrepper.

CyberVault is free for everyone. Read why here: [Why It's Free!](https://www.veteranprepper.org/p/why-its-free.html)

CyberVault protects your documents, pictures, music, videos, desktop, downloads and browser bookmarks with AES-256-GCM encryption, and it works fully offline. It runs on Linux (x86-64 and ARM64) and Windows (x64 and ARM64), and its window is a local page in your browser.

## Features

- **Encrypted backups.** AES-256-GCM encryption with block-level SHA-256 deduplication and compression (PBKDF2-HMAC-SHA256, 600,000 iterations).
- **Many backup targets.** Back up to USB drives, NAS shares (SMB, NFS, SFTP, WebDAV), optical ISO images for DVD and Blu-ray, and cloud storage.
- **Cloud storage through rclone.** Connect Google Drive, Microsoft OneDrive, Dropbox, Box, pCloud, Amazon S3, Cloudflare R2, Wasabi, Backblaze B2 or other S3-compatible storage.
- **One-click install for missing tools.** When CyberVault needs a tool that is not on your Linux system, such as `rclone` or a desktop folder picker, it shows an **Install (requires sudo password)** button. The desktop asks for your password, and CyberVault refreshes by itself once the tool is installed, so you never need to open a terminal.
- **Continuous Incremental with 3 slots.** The first three runs make full backup 1 of 3 (Slot A), 2 of 3 (Slot B) and 3 of 3 (Slot C). After that, each incremental pass cycles through Slot A, Slot B and Slot C, so two slots always stay untouched as clean rollback copies. This matches the 3-2-1 backup rule.
- **Restart and Shutdown in the top banner.** **Restart** restarts CyberVault on the same port and reloads the page. **Shutdown** stops CyberVault, frees the port and closes the tab, or shows a "CyberVault is shut down" notice if the browser does not allow the tab to close. Both ask first if a job is running.
- **Browser bookmarks.** Back up and restore bookmarks for Chrome, Chromium, Brave, Edge, Firefox and CyberSurf on Windows and Linux.
- **Switch to Cyberdeck OS.** Restore a Windows backup into Linux home folders (Documents, Pictures, Music, Videos, Desktop, Downloads, bookmarks), with a preview and conflict choices (skip, keep both, replace).
- **Safe restores.** Restore never overwrites existing files by default, and it refuses symlinks and path traversal.
- **Recovery tools.** A portable CyberVault-Restore tool sits inside every vault. CyberVault also offers integrity verification, a printable emergency recovery sheet with an offline QR code, a virtual drive mount, a local AI drive scanner, a 3-2-1 health dashboard and schedules.
- **Light and dark themes.** CyberVault follows the system, and you can pick a theme yourself.
- **First run.** CyberVault opens to About on the first run, then to Backup & Restore.

## Downloads

Get the packages from the [latest release](https://github.com/venuspcs/cybervault/releases/latest).

| File | For |
| --- | --- |
| `cybervault_1.1.0_amd64.deb` | Debian, Ubuntu and Cyberdeck OS on x86-64 (installs a menu entry) |
| `CyberVault-1.1.0-linux-x86_64.tar.gz` | Linux x86-64, portable |
| `CyberVault-1.1.0-linux-arm64.tar.gz` | Linux ARM64, portable |
| `CyberVault-1.1.0-windows-x64.zip` | Windows x64 |
| `CyberVault-1.1.0-windows-arm64.zip` | Windows ARM64 |
| `SHA256SUMS.txt` | SHA-256 checksums |

## Verify your download

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
```

On Windows, compare with `Get-FileHash .\CyberVault-1.1.0-windows-x64.zip`.

## Install and run

### Debian package (needs an admin password)

```sh
sudo apt install ./cybervault_1.1.0_amd64.deb
```

Then open **CyberVault** from the application menu, or run `cybervault`.

### Linux portable

```sh
tar -xzf CyberVault-1.1.0-linux-x86_64.tar.gz
cd CyberVault-1.1.0-linux-x86_64
./launch-cybervault.sh
```

### Windows

Unpack the ZIP file and double-click `Launch-CyberVault.bat`.

`cybervault --version` (or `CyberVault.exe --version`) prints the version.

## Build from source

You need Go 1.27 or newer.

```sh
go build -trimpath -o CyberVault ./cmd/cybervault
bash tools/build-release.sh
```

`tools/build-release.sh` builds the portable CyberVault-Restore tools and the release packages.

## Why it's free

CyberVault is free for everyone. Read why here: [Why It's Free!](https://www.veteranprepper.org/p/why-its-free.html)

Website: https://www.veteranprepper.org

## Screenshots (Design Playbook v1.1.0)

| Light Mode | Dark Mode |
| --- | --- |
| ![CyberVault Light Mode](docs/screenshots/design-playbook-gate/main-light-1280.png) | ![CyberVault Dark Mode](docs/screenshots/design-playbook-gate/main-dark-1280.png) |
