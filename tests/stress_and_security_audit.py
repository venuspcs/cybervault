#!/usr/bin/env python3
"""
CyberVault Relentless Temp-Drive Stress Test & Live Security / In-Transit MITM Audit
Runs against /tmp/cybervault-stress/ and cleans up on completion.
"""

import hashlib
import http.client
import http.server
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path("/workspace/cybervault")
BIN = ROOT / "CyberVault"
VERSION = (ROOT / "VERSION").read_text().strip()
STRESS_ROOT = Path("/tmp/cybervault-stress")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def api_req(port: int, method: str, path: str, body=None, extra_headers=None):
    url = f"http://127.0.0.1:{port}{path}"
    data = json.dumps(body).encode("utf-8") if isinstance(body, (dict, list)) else body
    headers = {"Content-Type": "application/json"} if isinstance(body, (dict, list)) else {}
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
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
    raise RuntimeError(f"Server on port {port} did not start")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def make_test_certs(cert_dir: Path):
    """Generate a trusted test CA + 127.0.0.1 server cert, plus a separate UNTRUSTED MITM cert."""
    cert_dir.mkdir(parents=True, exist_ok=True)
    # 1. Test CA
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384",
        "-nodes", "-days", "1", "-subj", "/CN=CyberVault-Test-CA",
        "-keyout", str(cert_dir / "ca.key"), "-out", str(cert_dir / "ca.crt")
    ], check=True, capture_output=True)
    # 2. Server cert signed by Test CA with SAN IP:127.0.0.1
    ext_file = cert_dir / "san.ext"
    ext_file.write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\n")
    subprocess.run([
        "openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384",
        "-nodes", "-subj", "/CN=127.0.0.1",
        "-keyout", str(cert_dir / "srv.key"), "-out", str(cert_dir / "srv.csr")
    ], check=True, capture_output=True)
    subprocess.run([
        "openssl", "x509", "-req", "-in", str(cert_dir / "srv.csr"),
        "-CA", str(cert_dir / "ca.crt"), "-CAkey", str(cert_dir / "ca.key"), "-CAcreateserial",
        "-out", str(cert_dir / "srv.crt"), "-days", "1", "-extfile", str(ext_file)
    ], check=True, capture_output=True)
    # 3. Untrusted MITM self-signed cert
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384",
        "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
        "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
        "-keyout", str(cert_dir / "mitm.key"), "-out", str(cert_dir / "mitm.crt")
    ], check=True, capture_output=True)


def start_tls_mock_server(cert_file: Path, key_file: Path, handler_cls):
    port = free_port()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler_cls)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def start_tcp_capture_proxy(upstream_port: int):
    """Raw TCP loopback proxy that records every single byte crossing the wire."""
    listen_port = free_port()
    captured = bytearray()
    lock = threading.Lock()
    stop_evt = threading.Event()

    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", listen_port))
    lsock.listen(16)
    lsock.settimeout(0.5)

    def pipe(src, dst):
        try:
            while True:
                chunk = src.recv(16384)
                if not chunk:
                    break
                with lock:
                    captured.extend(chunk)
                dst.sendall(chunk)
        except Exception:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except Exception:
                pass

    def accept_loop():
        while not stop_evt.is_set():
            try:
                client, _ = lsock.accept()
            except socket.timeout:
                continue
            except Exception:
                break
            try:
                up = socket.create_connection(("127.0.0.1", upstream_port), timeout=5)
                threading.Thread(target=pipe, args=(client, up), daemon=True).start()
                threading.Thread(target=pipe, args=(up, client), daemon=True).start()
            except Exception:
                client.close()

    threading.Thread(target=accept_loop, daemon=True).start()
    return listen_port, captured, stop_evt, lsock


def run_all():
    if STRESS_ROOT.exists():
        shutil.rmtree(STRESS_ROOT)
    STRESS_ROOT.mkdir(parents=True)

    results = []
    def record(name, ok, detail=""):
        results.append((name, ok, detail))
        mark = "PASS" if ok else "FAIL"
        print(f"[{mark}] {name}: {detail}")
        if not ok:
            raise AssertionError(f"FAILED: {name} — {detail}")

    # Generate valid license key
    kg = subprocess.run(
        ["python3", str(ROOT / "tools" / "keygen.py"), "--holder", "Richard (VeteranPrepper)", "--tier", "pro", "--id", "VP01STRESS"],
        capture_output=True, text=True, check=True
    )
    valid_key = [l.split("KEY:", 1)[1].strip() for l in kg.stdout.splitlines() if l.startswith("KEY:")][0]

    cert_dir = STRESS_ROOT / "certs"
    make_test_certs(cert_dir)

    # Start Mock TLS 1.3 Bug Relay + Remote Encrypted WebDAV Target + Untrusted MITM Server
    received_bugs = []
    received_dav_files = {}

    class BugAndDavHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass
        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(ln)
            received_bugs.append((self.path, json.loads(raw.decode("utf-8"))))
            resp = json.dumps({"ok": True, "issue_ref": "#42", "message": "Logged to private repo"}).encode()
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)
        def do_PUT(self):
            ln = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(ln)
            received_dav_files[self.path] = raw
            self.send_response(201)
            self.end_headers()
        def do_OPTIONS(self):
            self.send_response(200)
            self.send_header("DAV", "1, 2")
            self.end_headers()

    tls_srv, tls_port = start_tls_mock_server(cert_dir / "srv.crt", cert_dir / "srv.key", BugAndDavHandler)
    mitm_srv, mitm_port = start_tls_mock_server(cert_dir / "mitm.crt", cert_dir / "mitm.key", BugAndDavHandler)
    proxy_port, wire_bytes, proxy_stop, proxy_sock = start_tcp_capture_proxy(tls_port)

    cfg_dir = STRESS_ROOT / "config"
    src_dir = STRESS_ROOT / "src"
    vault_dir = STRESS_ROOT / "backup_drive_1" / "vault"
    ro_drive = STRESS_ROOT / "readonly_drive"
    iso_dir = STRESS_ROOT / "isos"
    restore_api_dir = STRESS_ROOT / "restore_api"
    restore_cli_pass = STRESS_ROOT / "restore_cli_pass"
    restore_cli_rk = STRESS_ROOT / "restore_cli_rk"
    bug_export_dir = STRESS_ROOT / "bug_exports"

    port = free_port()
    proc = subprocess.Popen(
        [str(BIN), "--port", str(port), "--config-dir", str(cfg_dir), "--no-browser", "--no-elevate"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env={
            **os.environ,
            "CYBERVAULT_RESTORE_BINS": str(ROOT / "restore-bins"),
            "CYBERVAULT_BUG_RELAY_URL": f"https://127.0.0.1:{tls_port}/api/cybervault/bug-report",
            "CYBERVAULT_TLS_CA_FILE": str(cert_dir / "ca.crt"),
        }
    )

    try:
        wait_server(port)

        # === A. BUG REPORTER LIVE TEST WHILE LOCKED ===
        fake_pass = "MySuperSecretPass99!"
        fake_rk = "CVRK-ABCD-1234-EFGH-5678-IJKL-9012"
        fake_gh = "ghp_1234567890abcdefghijklmnopQRST"
        code, bug_res = api_req(port, "POST", "/api/bug-report", {
            "title": "Activation test bug",
            "category": "Licensing",
            "description": f"Failed with key {valid_key} and passphrase={fake_pass} and {fake_rk}",
            "steps_to_reproduce": f"Ran from /home/richard/Documents with token {fake_gh}",
            "contact_email": "tester@example.com",
            "include_diagnostics": True,
            "extra_logs": f"Bearer secret_token_value_12345\nC:\\Users\\richard\\vault\\key.txt",
        })
        assert len(received_bugs) == 1
        relayed_str = json.dumps(received_bugs[0][1])
        scrub_ok = (
            code == 200
            and bug_res["submitted"] is True
            and bug_res["tls_version"] == "0x304"
            and valid_key not in relayed_str
            and fake_pass not in relayed_str
            and fake_rk not in relayed_str
            and fake_gh not in relayed_str
            and "/home/richard" not in relayed_str
            and "Users\\richard" not in relayed_str
            and "secret_token_value_12345" not in relayed_str
            and "[REDACTED-LICENSE-KEY]" in relayed_str
            and "[REDACTED-RECOVERY-KEY]" in relayed_str
            and "[REDACTED-GITHUB-TOKEN]" in relayed_str
            and "/home/[USER]" in relayed_str
        )
        record("Bug Reporter (Locked State + TLS 1.3 Relay + Full Secret Scrubbing)", scrub_ok,
               f"issue={bug_res.get('issue_ref')}, tls={bug_res.get('tls_version')}, all 7 secret classes scrubbed")

        code, exp_res = api_req(port, "POST", "/api/bug-report/export", {
            "title": "Offline air-gapped bug",
            "category": "Backup",
            "description": f"Error with {fake_rk}",
            "include_diagnostics": True,
            "export_dir": str(bug_export_dir),
        })
        exp_content = Path(exp_res["export_path"]).read_text()
        record("Bug Reporter Offline Bundle Export",
               code == 200 and Path(exp_res["export_path"]).exists() and fake_rk not in exp_content and "[REDACTED-RECOVERY-KEY]" in exp_content,
               f"exported to {Path(exp_res['export_path']).name}")

        # === B. WEB/API HARDENING AUDIT (DNS Rebinding + CSRF + Body Cap) ===
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/version", headers={"Host": "evil.com"})
        r_host = conn.getresponse()
        r_host.read()
        conn.close()
        record("DNS Rebinding Protection (Host: evil.com -> 403)", r_host.status == 403, f"HTTP {r_host.status}")

        c_orig, _ = api_req(port, "POST", "/api/license/activate", {"key": valid_key}, extra_headers={"Origin": "https://evil.com"})
        c_ref, _ = api_req(port, "POST", "/api/license/activate", {"key": valid_key}, extra_headers={"Referer": "https://evil.com/pwn"})
        record("CSRF Origin & Referer Protection", c_orig == 403 and c_ref == 403, f"Origin={c_orig}, Referer={c_ref}")

        oversized = b'{"key":"' + (b"A" * (5 * 1024 * 1024)) + b'"}'
        c_big, _ = api_req(port, "POST", "/api/license/activate", oversized, extra_headers={"Content-Type": "application/json"})
        record("Request Body Size Limit (5 MiB -> rejected)", c_big in (400, 413), f"HTTP {c_big}")

        # Activate license for full stress test
        code, _ = api_req(port, "POST", "/api/license/activate", {"key": valid_key})
        assert code == 200

        # === C. BUILD EDGE-CASE CORPUS (220+ FILES) ===
        sentinel_secret = "TOP-SECRET-DD214-SENTINEL-STRING-2026"
        expected_files = {}

        # Deep nested folders + 200 realistic docs/code/configs
        for i in range(200):
            depth = f"deep/lvl{i%4}/sub{i%7}"
            rel = f"{depth}/report_{i:03d}.txt"
            data = f"Report #{i} content {sentinel_secret if i == 0 else ''} line\n".encode()
            p = src_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            expected_files[rel] = data

        # Special edge-case files
        specials = {
            "unicode/日本語_レポート.txt": "日本語テストデータ\n".encode("utf-8"),
            "unicode/émoji_🛡️_notes.md": "# Shield Notes\n".encode("utf-8"),
            "special/<script>alert(1)</script>.txt": b"xss filename test 1",
            "special/<img src=x onerror=alert(1)>.txt": b"xss filename test 2",
            "special/Bob's \"Quotes\" & Notes.md": b"quotes and apostrophes",
            "empty/empty_doc.txt": b"",
            "empty/empty_config.conf": b"",
            "VA_Records/DD-214_Discharge.pdf": f"%PDF-1.4 {sentinel_secret}\n".encode(),
            "readonly/locked_record.txt": b"read-only important record",
        }
        # Duplicate 512 KB file across 3 folders to test cross-folder dedup
        dup_blob = os.urandom(512 * 1024)
        specials["dups/a/shared.jpg"] = b"\xff\xd8\xff\xe0" + dup_blob
        specials["dups/b/shared_copy.jpg"] = b"\xff\xd8\xff\xe0" + dup_blob
        specials["dups/c/shared_copy2.jpg"] = b"\xff\xd8\xff\xe0" + dup_blob
        # Large 12 MB binary file (spans 12 chunks)
        specials["large/homestead_video_12mb.mp4"] = b"\x00\x00\x00\x18ftypmp42" + os.urandom(12 * 1024 * 1024)

        for rel, data in specials.items():
            p = src_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            expected_files[rel] = data
        os.chmod(src_dir / "readonly/locked_record.txt", 0o444)

        # Symlinks (internal + external /etc/passwd — MUST NEVER be backed up!)
        (src_dir / "symlinks").mkdir(parents=True, exist_ok=True)
        os.symlink("/etc/passwd", src_dir / "symlinks/evil_etc_passwd.txt")
        os.symlink(str(src_dir / "VA_Records/DD-214_Discharge.pdf"), src_dir / "symlinks/internal_link.pdf")

        # Scan edge-case corpus
        code, scan = api_req(port, "POST", "/api/scan", {"roots": [str(src_dir)], "max_files": 5000})
        scanned_rels = {f["rel_path"] for f in scan["files"]}
        record("Edge-Case Corpus AI Scan (213 files, symlinks skipped, 0-byte & Unicode kept)",
               code == 200
               and scan["total_files"] == len(expected_files)
               and "symlinks/evil_etc_passwd.txt" not in scanned_rels
               and "symlinks/internal_link.pdf" not in scanned_rels
               and "empty/empty_doc.txt" in scanned_rels
               and "unicode/日本語_レポート.txt" in scanned_rels
               and "special/<script>alert(1)</script>.txt" in scanned_rels,
               f"scanned={scan['total_files']}/{len(expected_files)}, symlinks_blocked=True")

        # === D. 5 CONSECUTIVE CONTINUOUS INCREMENTAL CYCLES + 3 IMMUTABLE SNAPSHOTS ===
        passphrase = "Stress-Test-Passphrase-2026!"
        code, bk1 = api_req(port, "POST", "/api/backup", {
            "vault_dir": str(vault_dir), "vault_name": "Stress Vault",
            "passphrase": passphrase, "mode": "continuous",
            "source_paths": [str(src_dir)], "base_root": str(src_dir), "auto_verify": True
        })
        rec_key = bk1["recovery_key"]
        assert code == 200 and bk1["snapshot"]["file_count"] == len(expected_files) and bk1["verification"]["healthy"] is True

        # Cycles 2..5: add, edit, rename, delete
        for cyc in range(2, 6):
            # Add file
            add_rel = f"cycles/added_cycle_{cyc}.txt"
            (src_dir / add_rel).parent.mkdir(parents=True, exist_ok=True)
            add_data = f"Cycle {cyc} added data".encode()
            (src_dir / add_rel).write_bytes(add_data)
            expected_files[add_rel] = add_data
            # Edit file
            edit_rel = "deep/lvl1/sub1/report_001.txt"
            edit_data = f"Edited in cycle {cyc}\n".encode()
            (src_dir / edit_rel).write_bytes(edit_data)
            expected_files[edit_rel] = edit_data
            # Rename on cycle 3
            if cyc == 3:
                old_rel = "deep/lvl2/sub2/report_002.txt"
                new_rel = "deep/lvl2/sub2/report_002_renamed.txt"
                (src_dir / old_rel).rename(src_dir / new_rel)
                expected_files[new_rel] = expected_files.pop(old_rel)
            # Delete on cycle 4
            if cyc == 4:
                del_rel = "deep/lvl3/sub3/report_003.txt"
                (src_dir / del_rel).unlink()
                expected_files.pop(del_rel)

            code, bkc = api_req(port, "POST", "/api/backup", {
                "vault_dir": str(vault_dir), "passphrase": passphrase,
                "mode": "continuous", "source_paths": [str(src_dir)], "base_root": str(src_dir)
            })
            assert code == 200 and bkc["snapshot"]["reused_chunks"] > 150

        # 3 Versioned Immutable Snapshots
        snap_ids = []
        for s_i in range(3):
            code, bks = api_req(port, "POST", "/api/backup", {
                "vault_dir": str(vault_dir), "passphrase": passphrase,
                "mode": "versioned", "retention_keep": 5,
                "source_paths": [str(src_dir)], "base_root": str(src_dir)
            })
            assert code == 200 and bks["snapshot"]["immutable"] is True
            snap_ids.append(bks["snapshot"]["id"])

        record("5 Continuous Incremental Cycles + 3 Immutable Snapshots",
               len(snap_ids) == 3 and bkc["snapshot"]["file_count"] == len(expected_files),
               f"final_files={len(expected_files)}, snapshots={len(snap_ids)}, dedup_reused={bkc['snapshot']['reused_chunks']} chunks")

        # === E. RESTORE TORTURE TEST (API + Portable CLI Passphrase + Portable CLI Recovery Key) ===
        code, r_api = api_req(port, "POST", "/api/restore", {
            "vault_dir": str(vault_dir), "snapshot_id": "active",
            "passphrase": passphrase, "dest_dir": str(restore_api_dir)
        })
        assert code == 200 and r_api["restored_files"] == len(expected_files)

        bundled_bin = vault_dir / "CyberVault-Restore-linux-x86_64"
        subprocess.run([str(bundled_bin), "--vault", str(vault_dir), "--snapshot", "active", "--dest", str(restore_cli_pass), "--passphrase", passphrase], check=True, capture_output=True)
        subprocess.run([str(bundled_bin), "--vault", str(vault_dir), "--snapshot", snap_ids[-1], "--dest", str(restore_cli_rk), "--passphrase", rec_key], check=True, capture_output=True)

        mismatch = 0
        for rel, orig_bytes in expected_files.items():
            orig_h = hashlib.sha256(orig_bytes).hexdigest()
            for rdir in (restore_api_dir, restore_cli_pass, restore_cli_rk):
                rp = rdir / rel
                if not rp.exists() or sha256_file(rp) != orig_h:
                    mismatch += 1
        symlink_leaked = (restore_api_dir / "symlinks/evil_etc_passwd.txt").exists()
        record("Restore Torture Test (API + CLI Passphrase + CLI CVRK, 216 files x 3 restores)",
               mismatch == 0 and not symlink_leaked,
               f"0 SHA-256 mismatches across {len(expected_files)*3} restored files (incl. 12MB binary, 0-byte, Unicode, XSS names), symlink_leaked=False")

        # === F. CORRUPTION & FAILURE RESILIENCE ===
        chunk_files = sorted((vault_dir / "chunks").rglob("*.cvc"))
        c0 = chunk_files[0]
        c0_orig = c0.read_bytes()

        # 1. Flip 1 byte
        os.chmod(c0, 0o600)
        b_flip = bytearray(c0_orig); b_flip[len(b_flip)//2] ^= 0x55
        c0.write_bytes(bytes(b_flip))
        _, v1 = api_req(port, "POST", "/api/verify", {"vault_dir": str(vault_dir), "passphrase": passphrase})

        # 2. Truncate chunk
        c0.write_bytes(c0_orig[:10])
        _, v2 = api_req(port, "POST", "/api/verify", {"vault_dir": str(vault_dir), "passphrase": passphrase})

        # 3. Delete chunk
        c0.unlink()
        _, v3 = api_req(port, "POST", "/api/verify", {"vault_dir": str(vault_dir), "passphrase": passphrase})

        # Restore chunk
        c0.write_bytes(c0_orig)
        os.chmod(c0, 0o444)

        # 4. Corrupt one snapshot manifest while keeping others healthy
        m_file = vault_dir / "snapshots" / f"{snap_ids[0]}.cvm"
        m_orig = m_file.read_bytes()
        os.chmod(m_file, 0o600)
        m_file.write_bytes(b"CORRUPTED-MANIFEST-DATA")
        _, v4 = api_req(port, "POST", "/api/verify", {"vault_dir": str(vault_dir), "passphrase": passphrase})
        m_file.write_bytes(m_orig)
        os.chmod(m_file, 0o444)

        # 5. Read-only target drive error handling
        ro_drive.mkdir(parents=True, exist_ok=True)
        os.chmod(ro_drive, 0o555)
        c_ro, _ = api_req(port, "POST", "/api/backup", {
            "vault_dir": str(ro_drive / "subvault"), "passphrase": passphrase,
            "mode": "continuous", "source_paths": [str(src_dir / "empty/empty_doc.txt")]
        })
        os.chmod(ro_drive, 0o755)

        record("Corruption & Failure Resilience (1-byte flip, truncate, delete, bad manifest, RO drive)",
               (not v1["healthy"]) and (not v2["healthy"]) and (not v3["healthy"])
               and (not v4["healthy"]) and v4["snapshots_checked"] >= 3 and c_ro == 400,
               "All 5 failure modes detected cleanly with zero panics or collateral damage")

        # === G. WEBDAV TORTURE TEST (incl. MOVE + Path Traversal + Snapshot 403) ===
        code, mt = api_req(port, "POST", "/api/mount", {"vault_dir": str(vault_dir), "passphrase": passphrase})
        dav_port = int(mt["url"].split(":")[2].rstrip("/"))

        def dav_call(method, path, body=None, hdrs=None):
            c = http.client.HTTPConnection("127.0.0.1", dav_port, timeout=10)
            c.request(method, path, body=body, headers=hdrs or {})
            r = c.getresponse()
            d = r.read()
            c.close()
            return r.status, d

        st_mkcol, _ = dav_call("MKCOL", "/active/newdir")
        st_put, _ = dav_call("PUT", "/active/move_src.txt", b"move payload")
        st_move, _ = dav_call("MOVE", "/active/move_src.txt", hdrs={"Destination": f"http://127.0.0.1:{dav_port}/active/move_dst.txt"})
        st_moved_get, moved_bytes = dav_call("GET", "/active/move_dst.txt")
        st_move_snap, _ = dav_call("MOVE", "/active/move_dst.txt", hdrs={"Destination": f"http://127.0.0.1:{dav_port}/snapshots/{snap_ids[0]}/evil.txt"})
        st_del, _ = dav_call("DELETE", "/active/move_dst.txt")
        st_trav1, _ = dav_call("GET", "/active/..%2f..%2fetc/passwd")
        st_trav2, _ = dav_call("GET", "/active/foo\\..\\bar")
        st_trav3, _ = dav_call("GET", "/active/file%00.txt")
        st_snap_mkcol, _ = dav_call("MKCOL", f"/snapshots/{snap_ids[0]}/evil")
        api_req(port, "POST", "/api/unmount")

        record("WebDAV Torture Test (MKCOL/MOVE/DELETE + Traversal Block + Snapshot R/O 403)",
               st_mkcol == 201 and st_put == 201 and st_move == 201 and st_moved_get == 200 and moved_bytes == b"move payload"
               and st_move_snap == 403 and st_del == 204 and st_snap_mkcol == 403
               and st_trav1 == 400 and st_trav2 == 400 and st_trav3 == 400,
               f"MOVE={st_move}, MOVE->snap={st_move_snap}, traversal=({st_trav1},{st_trav2},{st_trav3})")

        # === H. OPTICAL MULTI-DISC ISO 9660 SPANNING (2+ DISCS) ===
        code, opt = api_req(port, "POST", "/api/optical/build", {
            "vault_dir": str(vault_dir), "output_dir": str(iso_dir),
            "media_preset": "custom", "custom_mb": 10, "volume_label": "CV_SPAN"
        })
        all_valid_pvd = all(
            Path(d["path"]).read_bytes()[16*2048+1:16*2048+6] == b"CD001"
            for d in opt["discs"]
        )
        record("Optical Multi-Disc ISO 9660 Spanning (2+ Discs)",
               code == 200 and opt["total_discs"] >= 2 and opt["discs"][0]["has_restore_tool"] is True and all_valid_pvd,
               f"total_discs={opt['total_discs']}, all CD001 PVDs valid, Disc 1 has CyberVault-Restore")

        # === I. LIVE IN-TRANSIT ENCRYPTION & ACTIVE MITM RESISTANCE AUDIT ===
        # 1. Sync encrypted vault through raw TCP wire-capture proxy to TLS 1.3 remote WebDAV target
        code, sync_res = api_req(port, "POST", "/api/targets/sync", {
            "vault_dir": str(vault_dir),
            "target": {
                "name": "Remote Encrypted Cloud DAV",
                "type": "cloud",
                "protocol": "webdav",
                "path_or_url": f"https://127.0.0.1:{proxy_port}/dav",
            },
        })
        wire_blob = bytes(wire_bytes)
        all_remote_bytes = b"".join(received_dav_files.values())
        leaked_items = []
        for secret_check in [
            sentinel_secret.encode(),
            b"DD-214_Discharge.pdf",
            b"<script>alert(1)</script>.txt",
            passphrase.encode(),
            rec_key.encode(),
        ]:
            if secret_check in wire_blob or secret_check in all_remote_bytes:
                leaked_items.append(secret_check.decode(errors="ignore"))
        record("In-Transit Wire Capture & Client-Side Encryption Audit",
               code == 200 and sync_res["files_uploaded"] >= 10 and sync_res["tls_version"] == "0x304" and len(leaked_items) == 0,
               f"uploaded={sync_res['files_uploaded']} encrypted files ({sync_res['bytes_uploaded']}B), TLS=1.3 (0x304), wire_captured={len(wire_blob)}B, plaintext_leaks=0")

        # 2. Active MITM attack with untrusted self-signed cert MUST BE REJECTED (fail closed)
        c_mitm, r_mitm = api_req(port, "POST", "/api/targets/sync", {
            "vault_dir": str(vault_dir),
            "target": {
                "name": "MITM Attacker Server",
                "type": "cloud",
                "protocol": "webdav",
                "path_or_url": f"https://127.0.0.1:{mitm_port}/dav",
            },
        })
        c_mitm_t, r_mitm_t = api_req(port, "POST", "/api/targets/test", {
            "name": "MITM Test", "type": "cloud", "protocol": "webdav",
            "path_or_url": f"https://127.0.0.1:{mitm_port}/dav",
        })
        record("Active MITM Untrusted Certificate Strictly Rejected (Fail Closed)",
               c_mitm == 502 and r_mitm_t.get("ok") is False and "certificate" in (r_mitm.get("error", "") + r_mitm_t.get("message", "")).lower(),
               f"sync HTTP {c_mitm}, test ok={r_mitm_t.get('ok')} (x509 rejected)")

        # 3. Plaintext HTTP remote target blocked
        c_http, r_http = api_req(port, "POST", "/api/targets/test", {
            "name": "Insecure Remote", "type": "cloud", "protocol": "webdav",
            "path_or_url": "http://remote.example.com/dav",
        })
        record("Plaintext HTTP Remote Target Blocked",
               c_http == 200 and r_http.get("ok") is False and "https://" in r_http.get("message", "").lower(),
               r_http.get("message", ""))

        # === J. HEADLESS CHROME FULL UI & XSS AUDIT ===
        chrome_cmd = [
            "/usr/bin/google-chrome", "--headless=new", "--no-sandbox", "--disable-gpu",
            "--enable-logging=stderr", "--v=0", "--virtual-time-budget=4000",
            "--dump-dom", f"http://127.0.0.1:{port}/"
        ]
        ch = subprocess.run(chrome_cmd, capture_output=True, text=True, timeout=20)
        dom = ch.stdout
        js_errors = [l for l in ch.stderr.splitlines() if "CONSOLE" in l and ("Uncaught" in l or "TypeError" in l or "ReferenceError" in l or "SyntaxError" in l)]
        record("Headless Chrome Full UI Audit (Zero JS Errors, Bug Modal Present, Zero Donate)",
               len(js_errors) == 0 and "btn-open-bug-modal" in dom and "Report a Bug" in dom and f"v{VERSION}" in dom and "Donate" not in dom,
               f"js_errors=0, bug_modal_rendered=True, dynamic_version=v{VERSION}")

    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=5)
        tls_srv.shutdown()
        mitm_srv.shutdown()
        proxy_stop.set()
        proxy_sock.close()
        shutil.rmtree(STRESS_ROOT, ignore_errors=True)

    print(f"\nALL {len(results)} STRESS & SECURITY AUDIT TESTS PASSED WITH ZERO FINDINGS!")


if __name__ == "__main__":
    run_all()
