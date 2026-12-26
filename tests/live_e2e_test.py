#!/usr/bin/env python3
"""
CyberVault v0.1.0 Comprehensive Live End-to-End Verification Suite
Tests EVERY feature against the real compiled CyberVault binary + bundled CyberVault-Restore.
"""

import hashlib
import http.client
import json
import os
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path("/workspace/cybervault")
BIN = ROOT / "CyberVault"
VERSION = (ROOT / "VERSION").read_text().strip()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def api_req(port: int, method: str, path: str, body=None):
    url = f"http://127.0.0.1:{port}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw.startswith("{") else raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def wait_server(port: int, timeout: float = 8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            st, _ = api_req(port, "GET", "/api/version")
            if st == 200:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"Server on port {port} did not start in time")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_all():
    results = []

    def record(name, ok, detail=""):
        results.append((name, ok, detail))
        mark = "PASS" if ok else "FAIL"
        print(f"[{mark}] {name}: {detail}")
        if not ok:
            raise AssertionError(f"Test failed: {name} — {detail}")

    # Generate a fresh test license key via tools/keygen.py
    kg = subprocess.run(
        ["python3", str(ROOT / "tools" / "keygen.py"), "--holder", "Richard (VeteranPrepper)", "--tier", "pro", "--id", "VP01TEST"],
        capture_output=True, text=True, check=True
    )
    valid_key = ""
    for line in kg.stdout.splitlines():
        if line.startswith("KEY:"):
            valid_key = line.split("KEY:", 1)[1].strip()
    record("Keygen Ed25519 Key", valid_key.startswith("CVLT.") and len(valid_key.split(".")) == 3, valid_key[:28] + "...")

    with tempfile.TemporaryDirectory(prefix="cv_e2e_") as tmp:
        tmp_path = Path(tmp)
        cfg_dir = tmp_path / "config"
        fixture_dir = tmp_path / "fixture"
        vault_dir = tmp_path / "vault"
        iso_dir = tmp_path / "isos"
        rec_dir = tmp_path / "recovery"
        restore_dir_1 = tmp_path / "restored_pass"
        restore_dir_2 = tmp_path / "restored_rk"

        port = free_port()
        proc = subprocess.Popen(
            [str(BIN), "--port", str(port), "--config-dir", str(cfg_dir), "--no-browser", "--no-elevate"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**os.environ, "CYBERVAULT_RESTORE_BINS": str(ROOT / "restore-bins")}
        )
        try:
            wait_server(port)

            # 1. Version & Pricing & Strict Locked State
            st, ver = api_req(port, "GET", "/api/version")
            record("Version Single-Source-of-Truth", st == 200 and ver["version"] == VERSION and ver["authorized"] is False,
                   f"v{ver['version']}, authorized={ver['authorized']}, pricing={ver['pricing']['regular']}")

            gated = [
                ("GET", "/api/drives", None),
                ("POST", "/api/scan", {"roots": [str(tmp_path)]}),
                ("POST", "/api/backup", {"vault_dir": str(vault_dir), "passphrase": "x", "source_paths": [str(tmp_path)]}),
                ("POST", "/api/restore", {"vault_dir": str(vault_dir), "passphrase": "x", "dest_dir": str(restore_dir_1)}),
                ("POST", "/api/mount", {"vault_dir": str(vault_dir), "passphrase": "x"}),
                ("POST", "/api/verify", {"vault_dir": str(vault_dir), "passphrase": "x"}),
                ("POST", "/api/optical/build", {"vault_dir": str(vault_dir), "output_dir": str(iso_dir)}),
                ("GET", "/api/health", None),
            ]
            all_402 = True
            for m, p, b in gated:
                code, resp = api_req(port, m, p, b)
                if code != 402:
                    all_402 = False
                    record(f"Locked Gate {p}", False, f"expected 402, got {code}: {resp}")
            record("Strict Unlicensed Lockdown (all 8 functional APIs -> HTTP 402)", all_402,
                   "Every scan/backup/restore/mount/verify/optical/health endpoint blocked with 402")

            # 2. Tampered/Invalid Key Rejected
            tampered_key = valid_key[:-2] + ("AA" if not valid_key.endswith("AA") else "BB")
            code, resp = api_req(port, "POST", "/api/license/activate", {"key": tampered_key})
            record("Tampered Ed25519 Key Rejected", code == 403 and resp.get("activated") is False, resp.get("error", ""))

            code, resp = api_req(port, "POST", "/api/license/activate", {"key": "INVALID-KEY"})
            record("Malformed Key Rejected", code == 403 and resp.get("activated") is False, resp.get("error", ""))

            # Headless Chrome DOM check in LOCKED state
            chrome_locked = subprocess.run(
                ["/usr/bin/google-chrome", "--headless=new", "--no-sandbox", "--disable-gpu", "--virtual-time-budget=3000", "--dump-dom", f"http://127.0.0.1:{port}/"],
                capture_output=True, text=True, timeout=20
            )
            dom_locked = chrome_locked.stdout
            record("Live Chrome UI (Locked State)",
                   f"v{VERSION}" in dom_locked and "$21.99" in dom_locked and "$16.99" in dom_locked and "Donate" not in dom_locked and "LOCKED" in dom_locked,
                   "Rendered dynamic version, $21.99/$16.99 pricing, LOCKED pill, zero Donate button")

            # 3. Valid Ed25519 License Activation
            code, resp = api_req(port, "POST", "/api/license/activate", {"key": valid_key})
            record("Valid Ed25519 License Activation",
                   code == 200 and resp.get("activated") is True and resp["payload"]["holder"] == "Richard (VeteranPrepper)",
                   f"Activated for {resp['payload']['holder']} (tier={resp['payload']['tier']}, id={resp['payload']['id']})")

            # Headless Chrome DOM check in UNLOCKED state
            chrome_unlocked = subprocess.run(
                ["/usr/bin/google-chrome", "--headless=new", "--no-sandbox", "--disable-gpu", "--virtual-time-budget=3000", "--dump-dom", f"http://127.0.0.1:{port}/"],
                capture_output=True, text=True, timeout=20
            )
            dom_unlocked = chrome_unlocked.stdout
            record("Live Chrome UI (Unlocked State)",
                   "LICENSED (PRO)" in dom_unlocked and "3-2-1" in dom_unlocked and "Donate" not in dom_unlocked,
                   "Unlocked workspace rendered with LICENSED (PRO) pill & 3-2-1 dashboard")

            # 4. AI Drive Scanner Live Test
            fixture_files = {
                "VA_Records/DD-214_Discharge.pdf": b"%PDF-1.4 Veteran DD-214 Honorable Discharge Navy Chief",
                "Taxes/2025_Form_1040_Return.txt": b"IRS Form 1040 Tax Return 2025 W-2 income summary",
                "Photos/family_reunion.jpg": b"\xff\xd8\xff\xe0" + os.urandom(4096),
                "Videos/homestead_tour.mp4": b"\x00\x00\x00\x18ftypmp42" + os.urandom(8192),
                "Code/backup_script.py": b"#!/usr/bin/env python3\nprint('cybervault')\n",
                "Configs/wireguard.conf": b"[Interface]\nPrivateKey = redacted\n",
                "Docs/survival_notes.md": b"# Homestead Water Storage Notes\nKeep 1 gallon per person per day.\n",
                # Junk that MUST be skipped:
                ".git/HEAD": b"ref: refs/heads/main\n",
                "node_modules/pkg/index.js": b"module.exports = 1;\n",
                "build/artifact.bin": b"\x00\x01\x02\x03",
                "temp_cache.tmp": b"junk",
                "debug.log": b"log line",
            }
            for rel, content in fixture_files.items():
                p = fixture_dir / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(content)

            code, scan = api_req(port, "POST", "/api/scan", {"roots": [str(fixture_dir)], "use_ollama": False})
            cats_found = {f["rel_path"]: f["category"] for f in scan.get("files", [])}
            scan_ok = (
                code == 200
                and scan["total_files"] == 7
                and scan["skipped_junk"] >= 5
                and cats_found.get("VA_Records/DD-214_Discharge.pdf") == "Military/VA Records"
                and cats_found.get("Taxes/2025_Form_1040_Return.txt") == "Financial/Tax"
                and cats_found.get("Photos/family_reunion.jpg") == "Photos"
                and cats_found.get("Videos/homestead_tour.mp4") == "Videos"
                and cats_found.get("Code/backup_script.py") == "Projects/Code"
                and cats_found.get("Configs/wireguard.conf") == "Configs"
                and cats_found.get("Docs/survival_notes.md") == "Documents"
            )
            record("Local AI Drive Scanner", scan_ok,
                   f"classified={scan['total_files']}/7 categories accurate, skipped_junk={scan['skipped_junk']}, {scan['duration_ms']}ms")

            # 5. Encrypted Deduplicated Backup (Run 1: Continuous + Auto-Verify)
            passphrase = "Tactical-Vault-Passphrase-2026!"
            src_paths = [f["path"] for f in scan["files"]]
            code, bk1 = api_req(port, "POST", "/api/backup", {
                "vault_dir": str(vault_dir),
                "vault_name": "Richard Bug-Out Vault",
                "passphrase": passphrase,
                "mode": "continuous",
                "source_paths": src_paths,
                "base_root": str(fixture_dir),
                "auto_verify": True,
            })
            rec_key = bk1.get("recovery_key", "")
            record("Encrypted Backup Run #1 (Continuous + Auto-Verify + Portable Restorer)",
                   code == 200
                   and bk1["snapshot"]["file_count"] == 7
                   and bk1["verification"]["healthy"] is True
                   and rec_key.startswith("CVRK-")
                   and "RESTORE-README.txt" in bk1["portable_bundled"]
                   and "CyberVault-Restore-linux-x86_64" in bk1["portable_bundled"]
                   and "CyberVault-Restore-windows-x64.exe" in bk1["portable_bundled"],
                   f"vault_id={bk1['vault_id']}, files=7, new_chunks={bk1['snapshot']['new_chunks']}, bundled={len(bk1['portable_bundled'])} restore files")

            # Run 2: Incremental (add 1 new file, leave 7 unchanged -> verify deduplication!)
            new_doc = fixture_dir / "Docs/added_later.txt"
            new_doc.write_text("Added in incremental run #2\n")
            src_paths.append(str(new_doc))
            code, bk2 = api_req(port, "POST", "/api/backup", {
                "vault_dir": str(vault_dir),
                "passphrase": passphrase,
                "mode": "continuous",
                "source_paths": src_paths,
                "base_root": str(fixture_dir),
            })
            record("Incremental Deduplicated Backup Run #2",
                   code == 200 and bk2["snapshot"]["file_count"] == 8 and bk2["snapshot"]["new_chunks"] == 1 and bk2["snapshot"]["reused_chunks"] == 7,
                   f"new_chunks={bk2['snapshot']['new_chunks']}, reused_chunks={bk2['snapshot']['reused_chunks']} (dedup working!)")

            # Run 3: Versioned Immutable Snapshot (ransomware protection)
            code, bk3 = api_req(port, "POST", "/api/backup", {
                "vault_dir": str(vault_dir),
                "passphrase": passphrase,
                "mode": "versioned",
                "retention_keep": 5,
                "source_paths": src_paths,
                "base_root": str(fixture_dir),
            })
            snap_id = bk3["snapshot"]["id"]
            snap_file = vault_dir / "snapshots" / f"{snap_id}.cvm"
            snap_mode = oct(snap_file.stat().st_mode & 0o777)
            record("Versioned Immutable Snapshot",
                   code == 200 and bk3["snapshot"]["immutable"] is True and snap_id.startswith("snap-") and snap_mode == "0o444",
                   f"id={snap_id}, immutable=True, file_perm={snap_mode}")

            # 6. Bundled Portable Restore Tool Live Test (both Passphrase and CVRK Recovery Key!)
            bundled_restore = vault_dir / "CyberVault-Restore-linux-x86_64"
            subprocess.run(
                [str(bundled_restore), "--vault", str(vault_dir), "--dest", str(restore_dir_1), "--passphrase", passphrase],
                capture_output=True, text=True, check=True
            )
            subprocess.run(
                [str(bundled_restore), "--vault", str(vault_dir), "--snapshot", snap_id, "--dest", str(restore_dir_2), "--passphrase", rec_key],
                capture_output=True, text=True, check=True
            )
            expected_rels = [
                "VA_Records/DD-214_Discharge.pdf",
                "Taxes/2025_Form_1040_Return.txt",
                "Photos/family_reunion.jpg",
                "Videos/homestead_tour.mp4",
                "Code/backup_script.py",
                "Configs/wireguard.conf",
                "Docs/survival_notes.md",
                "Docs/added_later.txt",
            ]
            all_match = True
            for rel in expected_rels:
                orig_h = sha256_file(fixture_dir / rel)
                r1_h = sha256_file(restore_dir_1 / rel)
                r2_h = sha256_file(restore_dir_2 / rel)
                if orig_h != r1_h or orig_h != r2_h:
                    all_match = False
            record("Bundled Portable Restore (Passphrase + CVRK Recovery Key, Byte-for-Byte SHA-256)",
                   all_match, f"Verified byte-for-byte SHA-256 equality on all {len(expected_rels)} files across both restores")

            # 7. Optical Multi-Disc ISO 9660 Generation Live Test
            code, opt = api_req(port, "POST", "/api/optical/build", {
                "vault_dir": str(vault_dir),
                "output_dir": str(iso_dir),
                "media_preset": "dvd",
                "volume_label": "CYBERVAULT_TEST",
            })
            iso1 = Path(opt["discs"][0]["path"])
            iso_bytes = iso1.read_bytes()
            pvd_magic = iso_bytes[16 * 2048 + 1 : 16 * 2048 + 6]
            record("Optical ISO 9660 Generation (Disc 1 Portable Restorer + Valid CD001 PVD)",
                   code == 200 and opt["total_discs"] >= 1 and opt["discs"][0]["has_restore_tool"] is True and pvd_magic == b"CD001" and b"CYBERVAULT_RESTORE" in iso_bytes.upper(),
                   f"ISO={iso1.name} ({iso1.stat().st_size} bytes), PVD={pvd_magic.decode()}, has_restore_tool=True")

            # 8. Integrity Verification + Intentional 1-Byte Corruption Detection
            code, v_ok = api_req(port, "POST", "/api/verify", {"vault_dir": str(vault_dir), "passphrase": passphrase})
            record("Integrity Verification (Healthy Vault)", code == 200 and v_ok["healthy"] is True and v_ok["chunks_checked"] >= 8,
                   f"chunks_checked={v_ok['chunks_checked']}, bytes_verified={v_ok['bytes_verified']}")

            chunk_files = sorted((vault_dir / "chunks").rglob("*.cvc"))
            target_chunk = chunk_files[0]
            orig_chunk_bytes = target_chunk.read_bytes()
            os.chmod(target_chunk, 0o600)
            corrupted = bytearray(orig_chunk_bytes)
            corrupted[-1] ^= 0xFF  # Flip 1 byte!
            target_chunk.write_bytes(bytes(corrupted))

            code, v_bad = api_req(port, "POST", "/api/verify", {"vault_dir": str(vault_dir), "passphrase": passphrase})
            target_chunk.write_bytes(orig_chunk_bytes)
            os.chmod(target_chunk, 0o444)
            record("1-Byte Corruption Detection",
                   code == 200 and v_bad["healthy"] is False and len(v_bad["corrupted_chunks"]) == 1 and len(v_bad["affected_files"]) >= 1,
                   f"Detected corrupted chunk {v_bad['corrupted_chunks'][0][:12]}..., affected_files={v_bad['affected_files']}")

            # 9. Printable Emergency Recovery Sheet (Offline QR SVG + PNG)
            code, sheet = api_req(port, "POST", "/api/recovery-sheet", {
                "vault_dir": str(vault_dir),
                "passphrase": passphrase,
                "output_dir": str(rec_dir),
            })
            png_bytes = Path(sheet["qr_png_path"]).read_bytes()
            record("Printable Emergency Recovery Sheet + Offline QR Code",
                   code == 200 and "<svg" in sheet["qr_svg"] and sheet["recovery_key"] == rec_key and png_bytes.startswith(b"\x89PNG"),
                   f"HTML={Path(sheet['html_path']).name}, QR PNG={len(png_bytes)} bytes, RecoveryKey={rec_key[:18]}...")

            # 10. File Manager Virtual Drive WebDAV Mount (Active R/W + Snapshot Strictly R/O 403)
            code, mt = api_req(port, "POST", "/api/mount", {"vault_dir": str(vault_dir), "passphrase": passphrase})
            dav_port = int(mt["url"].split(":")[2].rstrip("/"))

            def dav_call(method, path, body=None):
                conn = http.client.HTTPConnection("127.0.0.1", dav_port, timeout=10)
                conn.request(method, path, body=body)
                r = conn.getresponse()
                data = r.read()
                conn.close()
                return r.status, data

            st_pf, _ = dav_call("PROPFIND", "/active/")
            st_get, get_data = dav_call("GET", "/active/Docs/survival_notes.md")
            st_srch, srch_data = dav_call("GET", "/search?q=DD-214")
            st_put, _ = dav_call("PUT", "/active/webdav_added.txt", b"Added via File Manager WebDAV!")
            st_get2, get_data2 = dav_call("GET", "/active/webdav_added.txt")
            st_del, _ = dav_call("DELETE", "/active/webdav_added.txt")
            st_snap_get, snap_data = dav_call("GET", f"/snapshots/{snap_id}/Docs/survival_notes.md")
            st_snap_put, _ = dav_call("PUT", f"/snapshots/{snap_id}/ransomware.txt", b"ENCRYPTED!")
            st_snap_del, _ = dav_call("DELETE", f"/snapshots/{snap_id}/Docs/survival_notes.md")
            api_req(port, "POST", "/api/unmount")

            record("WebDAV Virtual Drive (Active R/W + Search + Snapshot Strictly R/O 403)",
                   st_pf == 207 and st_get == 200 and b"Homestead Water" in get_data
                   and st_srch == 200 and b"DD-214" in srch_data
                   and st_put == 201 and st_get2 == 200 and get_data2 == b"Added via File Manager WebDAV!"
                   and st_del == 204
                   and st_snap_get == 200 and b"Homestead Water" in snap_data
                   and st_snap_put == 403 and st_snap_del == 403,
                   f"PROPFIND={st_pf}, Active PUT={st_put}/GET={st_get2}/DEL={st_del}, Snapshot GET={st_snap_get}, Snapshot PUT={st_snap_put}/DEL={st_snap_del} (blocked!)")

            # 11. 3-2-1 Health Dashboard + Targets + Stale USB Alert
            api_req(port, "POST", "/api/targets", {"name": "Bug-Out USB", "type": "usb", "protocol": "usb", "path_or_url": str(vault_dir)})
            api_req(port, "POST", "/api/targets", {"name": "TrueNAS Array", "type": "nas", "protocol": "smb", "host": "127.0.0.1", "share_or_bucket": "backups"})
            api_req(port, "POST", "/api/targets", {"name": "Google Drive Offsite", "type": "cloud", "protocol": "gdrive", "share_or_bucket": "CyberVault"})
            code, h = api_req(port, "GET", "/api/health")
            record("3-2-1 Health Dashboard & Stale USB Alerts",
                   code == 200 and h["rule_3_copies_met"] is True and h["rule_2_media_met"] is True and h["rule_1_offsite_met"] is True and len(h["stale_alerts"]) == 1 and len(h["recent_jobs"]) >= 4,
                   f"status={h['status']}, score={h['score']}, copies={h['copies_count']}, media={h['media_types']}, stale_alerts={len(h['stale_alerts'])}, jobs={len(h['recent_jobs'])}")

        finally:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=5)

        # 12. STORE_EDITION Bypass Test
        store_bin = tmp_path / "CyberVault-Store"
        subprocess.run(
            ["go", "build", "-ldflags", "-X github.com/venuspcs/cybervault/internal/version.StoreEdition=true", "-o", str(store_bin), "./cmd/cybervault"],
            cwd=str(ROOT), check=True
        )
        sport = free_port()
        sproc = subprocess.Popen(
            [str(store_bin), "--port", str(sport), "--config-dir", str(tmp_path / "store_cfg"), "--no-browser", "--no-elevate"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        try:
            wait_server(sport)
            st, lic = api_req(sport, "GET", "/api/license")
            st2, _ = api_req(sport, "GET", "/api/health")
            record("STORE_EDITION Bypass", st == 200 and lic["activated"] is True and lic["store_edition"] is True and st2 == 200,
                   "Microsoft Store build bypasses Ed25519 license gate cleanly")
        finally:
            sproc.send_signal(signal.SIGTERM)
            sproc.wait(timeout=5)

        # 13. Packaged Linux Elevated Launcher (--no-elevate --version)
        extract_dir = tmp_path / "extracted_linux"
        extract_dir.mkdir()
        subprocess.run(["tar", "-xzf", str(ROOT / "release-artifacts" / f"CyberVault-{VERSION}-linux-x86_64.tar.gz"), "-C", str(extract_dir)], check=True)
        pkg_launcher = extract_dir / f"CyberVault-{VERSION}-linux-x86_64" / "launch-cybervault.sh"
        lres2 = subprocess.run([str(pkg_launcher), "--no-elevate", "--version"], capture_output=True, text=True, check=True)
        record("Packaged Linux Launcher (--no-elevate --version)",
               f"v{VERSION}" in lres2.stdout, lres2.stdout.strip())

    print(f"\nALL {len(results)} LIVE END-TO-END TESTS PASSED!")


if __name__ == "__main__":
    run_all()
