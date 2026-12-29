(() => {
  let appVersion = {};
  let lastScanFiles = [];
  const $ = (id) => document.getElementById(id);

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }

  function escapeHTML(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }
  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB";
    return (n / 1073741824).toFixed(2) + " GB";
  }
  function lines(id) { return $(id).value.split("\n").map((s) => s.trim()).filter(Boolean); }
  function show(el, text) { el.classList.remove("hidden"); el.textContent = text; }

  // Theme: system (default), light, dark
  const themeBtn = $("theme-toggle");
  function currentTheme() {
    const attr = document.documentElement.getAttribute("data-theme");
    if (attr === "light" || attr === "dark") return attr;
    return (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) ? "dark" : "light";
  }
  function syncThemeBtn() {
    if (!themeBtn) return;
    const lbl = currentTheme() === "light" ? "Dark Mode" : "Light Mode";
    themeBtn.textContent = lbl;
    themeBtn.setAttribute("aria-label", "Switch to " + lbl);
    themeBtn.title = "Switch to " + lbl;
  }
  function applyTheme(t) {
    const mode = (t === "light" || t === "dark") ? t : currentTheme();
    document.documentElement.setAttribute("data-theme", mode);
    try { localStorage.setItem("cybervault-theme", mode); } catch (e) {}
    syncThemeBtn();
  }
  applyTheme((() => { try { return localStorage.getItem("cybervault-theme"); } catch (e) { return null; } })());
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const next = currentTheme() === "light" ? "dark" : "light";
      applyTheme(next);
      api("/api/prefs", { method: "POST", body: JSON.stringify({ theme: next }) }).catch(() => {});
    });
  }

  function showTab(tabName) {
    document.querySelectorAll(".tab-panel").forEach((el) => el.classList.add("hidden"));
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.remove("active");
      b.removeAttribute("aria-current");
    });
    const target = $("tab-" + tabName) || $("tab-backup");
    target.classList.remove("hidden");
    const btn = document.querySelector('.nav-btn[data-tab="' + tabName + '"]');
    if (btn) { btn.classList.add("active"); btn.setAttribute("aria-current", "page"); }
    document.body.dataset.activeTab = target.id.replace("tab-", "");
    if (tabName === "dashboard") loadHealth();
    if (tabName === "targets") loadTargets();
    if (tabName === "schedules") loadSchedules();
    if (tabName === "bookmarks") detectBookmarks();
    if (tabName === "about") renderAbout();
  }
  document.querySelectorAll(".nav-btn").forEach((btn) => btn.addEventListener("click", () => showTab(btn.dataset.tab)));
  $("btn-about-continue").addEventListener("click", () => showTab("backup"));

  async function boot() {
    appVersion = await api("/api/version");
    $("hdr-version").textContent = "v" + appVersion.version;
    $("about-version").textContent = "v" + appVersion.version;
    const privPill = $("pill-priv");
    if (appVersion.elevated) { privPill.textContent = "Administrator access"; privPill.className = "pill pill-ok"; }
    else { privPill.textContent = "Standard user"; privPill.className = "pill pill-muted"; }
    try {
      const p = await api("/api/prefs");
      let local = null;
      try { local = localStorage.getItem("cybervault-theme"); } catch (e) {}
      if (!local && p.theme) applyTheme(p.theme);
    } catch (e) {}
    // First run opens About only; every later launch opens Backup & Restore.
    showTab(appVersion.start_tab === "about" ? "about" : "backup");
    loadFolders();
  }

  async function loadFolders() {
    try {
      const f = await api("/api/folders");
      const box = $("bk-folder-chips");
      box.innerHTML = "";
      [["documents", "Documents"], ["pictures", "Pictures"], ["music", "Music"], ["videos", "Videos"], ["desktop", "Desktop"], ["downloads", "Downloads"]].forEach(([k, label]) => {
        const lab = document.createElement("label");
        lab.className = "chip";
        lab.title = f[k] || "";
        lab.innerHTML = '<input type="checkbox" data-path="' + escapeHTML(f[k] || "") + '"> <span>' + label + "</span>";
        lab.querySelector("input").addEventListener("change", (ev) => {
          const p = ev.target.dataset.path;
          if (!p) return;
          const cur = lines("bk-sources");
          if (ev.target.checked && !cur.includes(p)) cur.push(p);
          if (!ev.target.checked) { const i = cur.indexOf(p); if (i >= 0) cur.splice(i, 1); }
          $("bk-sources").value = cur.join("\n");
        });
        box.appendChild(lab);
      });
    } catch (e) {}
  }

  function renderAbout() {
    $("about-details").innerHTML =
      "<p><strong>Version:</strong> " + escapeHTML(appVersion.version) + " &middot; <strong>Edition:</strong> " + escapeHTML(appVersion.edition || "Free Edition") +
      " &middot; <strong>Build:</strong> " + escapeHTML(appVersion.target) + "</p>";
  }

  // Backup
  $("btn-run-backup").addEventListener("click", async () => {
    const out = $("bk-output");
    const sources = lines("bk-sources");
    const withBookmarks = $("bk-bookmarks").checked;
    if (!requirePassConfirm(out)) return;
    if (!sources.length && !withBookmarks) { show(out, "Add at least one source path, or tick browser bookmarks."); return; }
    show(out, "Running encrypted backup…");
    const vaultDir = $("bk-vault-dir").value.trim();
    const pass = $("bk-passphrase").value;
    const mode = $("bk-mode").value;
    const msgs = [];
    try {
      if (sources.length) {
        const res = await api("/api/backup", {
          method: "POST",
          body: JSON.stringify({
            vault_dir: vaultDir,
            vault_name: $("bk-vault-name").value.trim(),
            passphrase: pass,
            mode,
            target_id: $("bk-target") ? $("bk-target").value : "",
            source_paths: sources,
            auto_verify: $("bk-autoverify").checked,
          }),
        });
        const s = res.snapshot || {};
        msgs.push("✅ Backup complete: snapshot " + s.id + " holds " + s.file_count + " file(s), " + fmtBytes(s.total_bytes) + ".");
        if (res.mode_note) msgs.push("ℹ️ " + res.mode_note);
        if (res.verification) msgs.push(res.verification.healthy ? "✅ Integrity check: healthy." : "⚠️ Integrity check finds problems.");
        if (res.recovery_key) msgs.push("🔑 Emergency Recovery Key: " + res.recovery_key);
      }
      if (withBookmarks) {
        const bm = await api("/api/bookmarks/backup", {
          method: "POST",
          body: JSON.stringify({ vault_dir: vaultDir, passphrase: pass, mode }),
        });
        msgs.push("🔖 Bookmarks: " + (bm.profiles || []).length + " browser profile(s) in the vault.");
        if (!sources.length && bm.backup && bm.backup.recovery_key) msgs.push("🔑 Emergency Recovery Key: " + bm.backup.recovery_key);
      }
      out.textContent = msgs.join("\n");
    } catch (e) {
      out.textContent = msgs.concat("❌ " + e.message).join("\n");
    }
  });

  $("btn-list-snaps").addEventListener("click", async () => {
    const out = $("rs-output");
    try {
      const res = await api("/api/snapshots", { method: "POST", body: JSON.stringify({ vault_dir: $("rs-vault-dir").value.trim(), passphrase: $("rs-passphrase").value }) });
      applyOriginalRoot(res.restore_root || "");
      const sel = $("rs-snap-id");
      sel.innerHTML = '<option value="">Latest snapshot</option>';
      (res.snapshots || []).forEach((s) => {
        const o = document.createElement("option");
        o.value = s.id;
        o.textContent = s.id + " — " + s.file_count + " files — " + s.created_at;
        sel.appendChild(o);
      });
      show(out, (res.snapshots || []).length + " snapshot(s) in this vault.");
    } catch (e) { show(out, "❌ " + e.message); }
  });

  $("btn-verify-vault").addEventListener("click", async () => {
    const out = $("rs-output");
    show(out, "Verifying all chunks (SHA-256 + AES-256-GCM decrypt)…");
    try {
      const res = await api("/api/verify", { method: "POST", body: JSON.stringify({ vault_dir: $("rs-vault-dir").value.trim(), passphrase: $("rs-passphrase").value }) });
      out.textContent = res.healthy
        ? "✅ Healthy: " + res.chunks_checked + " chunk(s) across " + res.snapshots_checked + " snapshot(s) pass."
        : "⚠️ Corruption: " + (res.corrupted_chunks || []).length + " chunk(s).\n" + (res.errors || []).join("\n");
    } catch (e) { out.textContent = "❌ " + e.message; }
  });

  function renderItems(box, items, cols) {
    box.classList.remove("hidden");
    if (!items || !items.length) { box.innerHTML = '<p class="muted" style="padding:12px">Nothing to restore from this snapshot.</p>'; return; }
    let h = '<table class="data-table"><thead><tr>' + cols.map((c) => "<th>" + c[0] + "</th>").join("") + "</tr></thead><tbody>";
    items.slice(0, 500).forEach((it) => {
      h += "<tr>" + cols.map((c) => {
        const v = it[c[1]];
        if (c[1] === "action") return '<td><span class="tag tag-' + escapeHTML(v) + '">' + escapeHTML(v) + "</span></td>";
        return "<td>" + escapeHTML(v) + "</td>";
      }).join("") + "</tr>";
    });
    h += "</tbody></table>";
    if (items.length > 500) h += '<p class="muted" style="padding:8px 12px">Showing the first 500 of ' + items.length + " files.</p>";
    box.innerHTML = h;
  }

  async function doRestore(preview) {
    const out = $("rs-output");
    const box = $("rs-preview");
    show(out, preview ? "Building restore preview…" : "Decrypting and restoring files…");
    try {
      const res = await api("/api/restore", {
        method: "POST",
        body: JSON.stringify({
          vault_dir: $("rs-vault-dir").value.trim(),
          snapshot_id: $("rs-snap-id").value,
          passphrase: $("rs-passphrase").value,
          dest_dir: $("rs-dest-dir").value.trim(),
          conflict: $("rs-conflict").value,
          preview,
        }),
      });
      const rep = preview ? res : res.report;
      out.textContent = (preview ? "Preview (nothing changes yet): " : "✅ Restore complete: ") +
        rep.written + " new, " + rep.kept_both + " kept both, " + rep.overwritten + " replaced, " + rep.skipped + " skipped, " + rep.blocked + " blocked.";
      renderItems(box, rep.items, [["File", "rel_path"], ["Destination", "out_path"], ["Action", "action"], ["Note", "note"]]);
    } catch (e) { out.textContent = "❌ " + e.message; box.classList.add("hidden"); }
  }
  $("btn-preview-restore").addEventListener("click", () => doRestore(true));
  $("btn-restore-vault").addEventListener("click", () => doRestore(false));

  // Bookmarks
  async function detectBookmarks() {
    const box = $("bm-profiles");
    try {
      const res = await api("/api/bookmarks/detect");
      const ps = res.profiles || [];
      if (!ps.length) { box.innerHTML = '<p class="muted">CyberVault finds no browser bookmark files on this computer yet. Open your browser once, then detect again.</p>'; return; }
      box.innerHTML = "";
      ps.forEach((p) => {
        const lab = document.createElement("label");
        lab.className = "profile-row";
        lab.innerHTML = '<input type="checkbox" checked data-id="' + escapeHTML(p.id) + '"> <span><strong>' + escapeHTML(p.browser) + "</strong> — " + escapeHTML(p.name) + '<span class="profile-path">' + escapeHTML(p.dir) + "</span></span>";
        box.appendChild(lab);
      });
    } catch (e) { box.innerHTML = '<p class="muted">❌ ' + escapeHTML(e.message) + "</p>"; }
  }
  $("btn-bm-detect").addEventListener("click", detectBookmarks);

  $("btn-bm-backup").addEventListener("click", async () => {
    const out = $("bm-backup-output");
    const ids = Array.from(document.querySelectorAll("#bm-profiles input:checked")).map((c) => c.dataset.id);
    if (!ids.length) { show(out, "Select at least one browser profile."); return; }
    show(out, "Backing up bookmarks…");
    try {
      const res = await api("/api/bookmarks/backup", { method: "POST", body: JSON.stringify({ vault_dir: $("bm-vault-dir").value.trim(), passphrase: $("bm-passphrase").value, profile_ids: ids }) });
      out.textContent = "✅ Bookmarks are in the vault for " + (res.profiles || []).map((p) => p.browser + "/" + p.name).join(", ") + "." +
        (res.backup && res.backup.verification ? (res.backup.verification.healthy ? "\n✅ Integrity check: healthy." : "\n⚠️ Integrity check finds problems.") : "");
    } catch (e) { out.textContent = "❌ " + e.message; }
  });

  async function bmRestore(preview) {
    const out = $("bm-restore-output");
    show(out, preview ? "Building preview…" : "Restoring bookmarks…");
    try {
      const rep = await api("/api/bookmarks/restore", {
        method: "POST",
        body: JSON.stringify({
          vault_dir: $("bmr-vault-dir").value.trim(),
          passphrase: $("bmr-passphrase").value,
          mode: $("bmr-mode").value,
          dest_dir: $("bmr-dest").value.trim(),
          conflict: $("bmr-conflict").value,
          preview,
        }),
      });
      const head = (preview ? "Preview (nothing changes yet): " : "✅ Bookmark restore complete: ") + rep.written + " file(s) to write, " + rep.skipped + " skipped.";
      out.textContent = [head].concat(rep.notes || []).concat((rep.items || []).map((i) => "• [" + i.action + "] " + i.browser + "/" + i.profile + " " + i.file + " → " + i.target + (i.note ? " (" + i.note + ")" : ""))).join("\n");
    } catch (e) { out.textContent = "❌ " + e.message; }
  }
  $("btn-bm-preview").addEventListener("click", () => bmRestore(true));
  $("btn-bm-restore").addEventListener("click", () => bmRestore(false));

  // Switch to Cyberdeck OS
  async function swRestore(preview) {
    const out = $("sw-output");
    const box = $("sw-preview");
    show(out, preview ? "Building preview…" : "Restoring into your home folders…");
    try {
      const rep = await api("/api/migrate/restore", {
        method: "POST",
        body: JSON.stringify({
          vault_dir: $("sw-vault-dir").value.trim(),
          snapshot_id: $("sw-snap").value.trim(),
          passphrase: $("sw-passphrase").value,
          home_dir: $("sw-home").value.trim(),
          conflict: $("sw-conflict").value,
          bookmarks: $("sw-bookmarks").value,
          preview,
        }),
      });
      let t = (preview ? "Preview (nothing changes yet): " : "✅ Switch restore complete: ") +
        rep.written + " new, " + rep.kept_both + " kept both, " + rep.overwritten + " replaced, " + rep.skipped + " skipped, " + rep.blocked + " blocked. Backup source: " + rep.source_os + ".";
      if (rep.bookmarks) t += "\n🔖 Bookmarks: " + rep.bookmarks.written + " file(s), " + rep.bookmarks.skipped + " skipped.";
      out.textContent = t;
      const items = (rep.items || []).slice();
      if (rep.bookmarks) (rep.bookmarks.items || []).forEach((b) => items.push({ category: "Bookmarks", target: b.target, action: b.action, note: b.note || "" }));
      renderItems(box, items, [["Folder", "category"], ["Destination", "target"], ["Action", "action"], ["Note", "note"]]);
    } catch (e) { out.textContent = "❌ " + e.message; box.classList.add("hidden"); }
  }
  $("btn-sw-preview").addEventListener("click", () => swRestore(true));
  $("btn-sw-restore").addEventListener("click", () => swRestore(false));

  // Health
  async function loadHealth() {
    try {
      const h = await api("/api/health");
      $("health-banner").className = "health-banner health-" + h.status;
      $("health-status-text").textContent = String(h.status || "").toUpperCase() + " — 3-2-1 HEALTH";
      $("health-score-badge").textContent = h.score;
      $("rule3-val").textContent = h.copies_count + " Copies " + (h.rule_3_copies_met ? "(OK)" : "(Need 3+)");
      $("rule2-val").textContent = (h.media_types || []).length + " Types " + (h.rule_2_media_met ? "(OK)" : "(Need 2+)");
      $("rule1-val").textContent = h.rule_1_offsite_met ? "Protected (OK)" : "Missing Offsite";
      const ul = $("health-alerts");
      ul.innerHTML = "";
      (h.stale_alerts || []).forEach((a) => { const li = document.createElement("li"); li.textContent = "[" + a.severity.toUpperCase() + "] " + a.message; ul.appendChild(li); });
      (h.recommendations || []).forEach((r) => { const li = document.createElement("li"); li.textContent = "Recommendation: " + r; ul.appendChild(li); });
      if (!ul.children.length) { const li = document.createElement("li"); li.textContent = "All 3-2-1 rules are met and all drives are up to date."; ul.appendChild(li); }
      const tbody = $("history-tbody");
      tbody.innerHTML = "";
      const jobs = h.recent_jobs || [];
      if (!jobs.length) tbody.innerHTML = '<tr><td colspan="5" class="muted">No jobs yet. Run a backup to see it here.</td></tr>';
      jobs.forEach((j) => {
        const tr = document.createElement("tr");
        tr.innerHTML = "<td>" + escapeHTML(j.timestamp) + "</td><td>" + escapeHTML(j.type) + "</td><td>" + escapeHTML(j.status) + "</td><td>" + escapeHTML(j.summary) + "</td><td>" + escapeHTML(String(j.duration_ms)) + " ms</td>";
        tbody.appendChild(tr);
      });
    } catch (e) { console.error(e); }
  }
  $("btn-refresh-health").addEventListener("click", loadHealth);

  // Scanner
  $("btn-run-scan").addEventListener("click", async () => {
    const res = await api("/api/scan", { method: "POST", body: JSON.stringify({ roots: lines("scan-roots"), use_ollama: $("scan-ollama").checked }) });
    lastScanFiles = res.files || [];
    const sum = $("scan-summary");
    sum.innerHTML = "";
    (res.categories || []).forEach((c) => {
      const div = document.createElement("div");
      div.className = "card";
      div.innerHTML = '<div class="card-kicker">' + escapeHTML(String(c.priority || "").toUpperCase()) + '</div><div class="card-val">' + escapeHTML(c.count) + '</div><div class="card-note">' + escapeHTML(c.category) + " (" + fmtBytes(c.bytes) + ")</div>";
      sum.appendChild(div);
    });
    sum.classList.remove("hidden");
    $("scan-count").textContent = res.total_files;
    $("scan-skipped").textContent = res.skipped_junk;
    const tbody = $("scan-tbody");
    tbody.innerHTML = "";
    lastScanFiles.slice(0, 300).forEach((f, idx) => {
      const tr = document.createElement("tr");
      tr.innerHTML = '<td><input type="checkbox" data-idx="' + idx + '" checked aria-label="Use file"></td><td>' + escapeHTML(f.category) + "</td><td>" + escapeHTML(f.priority) + "</td><td>" + escapeHTML(f.rel_path) + "</td><td>" + fmtBytes(f.size) + "</td><td>" + escapeHTML(f.reason) + "</td>";
      tbody.appendChild(tr);
    });
    $("scan-results-card").classList.remove("hidden");
  });
  $("btn-send-to-backup").addEventListener("click", () => {
    const selected = [];
    document.querySelectorAll("#scan-tbody input[type=checkbox]:checked").forEach((cb) => {
      const f = lastScanFiles[Number(cb.dataset.idx)];
      if (f) selected.push(f.path);
    });
    $("bk-sources").value = selected.join("\n");
    showTab("backup");
  });

  // Targets
  async function loadTargets() {
    try {
      const [d, t] = await Promise.all([api("/api/drives"), api("/api/targets")]);
      $("detected-drives").textContent = "Detected drives: " + ((d.local_drives || []).map((x) => x.name + " (" + x.path + ")").join(", ") || "none");
      const ul = $("targets-list");
      ul.innerHTML = "";
      const list = t.targets || [];
      if (!list.length) ul.innerHTML = '<li class="muted">No targets yet. Add one on the left.</li>';
      list.forEach((x) => {
        const li = document.createElement("li");
        li.textContent = "[" + String(x.type).toUpperCase() + "/" + x.protocol + "] " + x.name + " — " + (x.path_or_url || x.host || "");
        ul.appendChild(li);
      });
    } catch (e) { console.error(e); }
  }
  $("btn-refresh-targets").addEventListener("click", loadTargets);
  function readTargetForm() {
    return { name: $("tg-name").value.trim(), type: $("tg-type").value, protocol: $("tg-proto").value, path_or_url: $("tg-path").value.trim(), host: $("tg-host").value.trim() };
  }
  $("btn-test-target").addEventListener("click", async () => {
    const out = $("tg-output");
    try { show(out, JSON.stringify(await api("/api/targets/test", { method: "POST", body: JSON.stringify(readTargetForm()) }), null, 2)); }
    catch (e) { show(out, "❌ " + e.message); }
  });
  $("btn-save-target").addEventListener("click", async () => {
    await api("/api/targets", { method: "POST", body: JSON.stringify(readTargetForm()) });
    await loadTargets();
  });

  // Optical
  $("btn-build-iso").addEventListener("click", async () => {
    const out = $("opt-output");
    show(out, "Building ISO 9660 disc image(s)…");
    try {
      const res = await api("/api/optical/build", { method: "POST", body: JSON.stringify({ vault_dir: $("opt-vault-dir").value.trim(), output_dir: $("opt-out-dir").value.trim(), media_preset: $("opt-preset").value, volume_label: $("opt-label").value.trim() }) });
      out.textContent = JSON.stringify(res, null, 2);
    } catch (e) { out.textContent = "❌ " + e.message; }
  });

  // Mount
  $("btn-mount").addEventListener("click", async () => {
    const out = $("mt-output");
    try { show(out, JSON.stringify(await api("/api/mount", { method: "POST", body: JSON.stringify({ vault_dir: $("mt-vault-dir").value.trim(), passphrase: $("mt-passphrase").value }) }), null, 2)); }
    catch (e) { show(out, "❌ " + e.message); }
  });
  $("btn-unmount").addEventListener("click", async () => {
    show($("mt-output"), JSON.stringify(await api("/api/unmount", { method: "POST" }), null, 2));
  });

  // Recovery sheet
  $("btn-gen-sheet").addEventListener("click", async () => {
    const prev = $("rc-preview");
    prev.classList.remove("hidden");
    try {
      const res = await api("/api/recovery-sheet", { method: "POST", body: JSON.stringify({ vault_dir: $("rc-vault-dir").value.trim(), passphrase: $("rc-passphrase").value }) });
      prev.innerHTML = "";
      const frame = document.createElement("iframe");
      frame.className = "recovery-iframe";
      frame.title = "Emergency Recovery Sheet";
      frame.setAttribute("sandbox", "");
      frame.srcdoc = res.html;
      prev.appendChild(frame);
    } catch (e) { prev.textContent = "❌ " + e.message; }
  });

  // Schedules
  async function loadSchedules() {
    try {
      const res = await api("/api/schedules");
      const ul = $("sched-list");
      ul.innerHTML = "";
      const list = res.schedules || [];
      if (!list.length) ul.innerHTML = '<li class="muted">No schedules yet.</li>';
      list.forEach((s) => {
        const li = document.createElement("li");
        li.textContent = s.name + " [" + s.job_type + "/" + s.mode + "] every " + s.interval_minutes + " min — next: " + s.next_run_at;
        ul.appendChild(li);
      });
    } catch (e) { console.error(e); }
  }
  $("btn-save-sched").addEventListener("click", async () => {
    await api("/api/schedules", { method: "POST", body: JSON.stringify({ name: $("sc-name").value.trim(), vault_dir: $("sc-vault").value.trim(), job_type: $("sc-type").value, mode: $("sc-mode").value, interval_minutes: Number($("sc-interval").value), enabled: true }) });
    await loadSchedules();
  });

  // Bug report modal
  const bugModal = $("bug-modal");
  $("btn-open-bug-modal").addEventListener("click", () => { bugModal.classList.remove("hidden"); $("bug-title").focus(); });
  $("btn-close-bug-modal").addEventListener("click", () => { bugModal.classList.add("hidden"); $("btn-open-bug-modal").focus(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !bugModal.classList.contains("hidden")) { bugModal.classList.add("hidden"); $("btn-open-bug-modal").focus(); } });
  function readBugForm() {
    return { title: $("bug-title").value.trim(), category: $("bug-category").value, description: $("bug-desc").value.trim(), steps_to_reproduce: $("bug-steps").value.trim(), contact_email: $("bug-email").value.trim(), include_diagnostics: $("bug-diag").checked };
  }
  $("btn-submit-bug").addEventListener("click", async () => {
    const out = $("bug-output");
    show(out, "Scrubbing secrets and submitting over TLS 1.3…");
    try { const res = await api("/api/bug-report", { method: "POST", body: JSON.stringify(readBugForm()) }); out.textContent = res.message + (res.issue_ref ? " (" + res.issue_ref + ")" : ""); }
    catch (e) { out.textContent = "Relay error: " + e.message + "\nTip: use 'Export Sanitized Bug Bundle' for offline reporting."; }
  });
  $("btn-export-bug").addEventListener("click", async () => {
    const out = $("bug-output");
    try { const res = await api("/api/bug-report/export", { method: "POST", body: JSON.stringify(readBugForm()) }); out.textContent = "Exported sanitized bundle to: " + res.export_path + "\n\n" + JSON.stringify(res.bundle, null, 2); }
    catch (e) { out.textContent = "Export error: " + e.message; }
  });

  // ---- Passphrase show/hide toggles ----
  document.querySelectorAll(".pw-toggle").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = $(btn.dataset.pwFor);
      if (!input) return;
      const showIt = input.type === "password";
      input.type = showIt ? "text" : "password";
      btn.setAttribute("aria-pressed", showIt ? "true" : "false");
      const what = btn.dataset.pwFor.endsWith("confirm") ? "confirm passphrase" : "passphrase";
      btn.setAttribute("aria-label", (showIt ? "Hide " : "Show ") + what);
      btn.querySelector(".pw-toggle-text").textContent = showIt ? "Hide" : "Show";
      input.focus();
    });
  });

  // ---- Confirm passphrase (only when setting the encryption passphrase) ----
  function checkPassConfirm(live) {
    const a = $("bk-passphrase").value;
    const b = $("bk-passphrase-confirm").value;
    const msg = $("bk-passphrase-match");
    const conf = $("bk-passphrase-confirm");
    msg.classList.remove("ok", "bad");
    conf.classList.remove("mismatch");
    conf.removeAttribute("aria-invalid");
    if (!b && live) { msg.textContent = ""; return a !== "" && false; }
    if (!a && !b) { msg.textContent = ""; return false; }
    if (a === b) { msg.textContent = "✓ Both passphrases match."; msg.classList.add("ok"); return true; }
    if (live && !b) { msg.textContent = ""; return false; }
    msg.textContent = "✗ The passphrases do not match. Type the same passphrase in both boxes.";
    msg.classList.add("bad");
    conf.classList.add("mismatch");
    conf.setAttribute("aria-invalid", "true");
    return false;
  }
  $("bk-passphrase").addEventListener("input", () => checkPassConfirm(true));
  $("bk-passphrase-confirm").addEventListener("input", () => checkPassConfirm(true));
  function requirePassConfirm(out) {
    const a = $("bk-passphrase").value;
    if (!a) { show(out, "Enter an encryption passphrase."); $("bk-passphrase").focus(); return false; }
    if (!checkPassConfirm(false)) {
      show(out, $("bk-passphrase-confirm").value ? "The passphrases do not match. Type the same passphrase in both boxes." : "Type the passphrase again in Confirm passphrase.");
      $("bk-passphrase-confirm").focus();
      return false;
    }
    return true;
  }

  // ---- Folder picker (Browse…) ----
  let folderTarget = null;
  let folderVault = false;
  let folderReturnFocus = null;
  async function resolveVaultPath(path) {
    try {
      const res = await api("/api/resolve-vault", { method: "POST", body: JSON.stringify({ path }) });
      return res.path || path;
    } catch (e) { return path; }
  }
  const vaultFieldIds = ["bk-vault-dir", "rs-vault-dir", "bm-vault-dir", "bmr-vault-dir", "sw-vault-dir", "opt-vault-dir", "mt-vault-dir", "rc-vault-dir", "sc-vault"];
  function rememberVault(path) {
    if (!path) return;
    try { localStorage.setItem("cybervault-last-vault", path); } catch (e) {}
  }
  function prefillVaultFields() {
    let last = "";
    try { last = localStorage.getItem("cybervault-last-vault") || ""; } catch (e) {}
    const active = ($("bk-vault-dir") && $("bk-vault-dir").value.trim()) || last;
    if (!active) return;
    vaultFieldIds.forEach((id) => {
      const el = $(id);
      if (el && !el.value.trim()) el.value = active;
    });
  }
  vaultFieldIds.forEach((id) => {
    const el = $(id);
    if (!el) return;
    el.addEventListener("change", async () => {
      const v = el.value.trim();
      if (!v) return;
      const r = await resolveVaultPath(v);
      if (r && r !== v) el.value = r;
      rememberVault(el.value.trim());
      if (id === "bk-vault-dir") prefillVaultFields();
      if (id === "rs-vault-dir") refreshRestoreRoot();
    });
  });

  async function applyPickedFolder(id, path) {
    const el = $(id);
    if (!el) return;
    if (vaultFieldIds.includes(id)) {
      path = await resolveVaultPath(path);
      rememberVault(path);
    }
    if (el.tagName === "TEXTAREA") {
      const cur = el.value.split("\n").map((s) => s.trim()).filter(Boolean);
      if (!cur.includes(path)) cur.push(path);
      el.value = cur.join("\n");
    } else {
      el.value = path;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }
  function renderFolderListing(res) {
    $("folder-current").value = res.path || "";
    $("folder-up").disabled = !res.parent;
    $("folder-up").dataset.parent = res.parent || "";
    const places = $("folder-places");
    places.innerHTML = "";
    (res.places || []).forEach((p) => {
      const b = document.createElement("button");
      b.type = "button"; b.className = "btn btn-secondary"; b.textContent = p.name; b.title = p.path;
      b.addEventListener("click", () => loadFolderListing(p.path));
      places.appendChild(b);
    });
    const ul = $("folder-list");
    ul.innerHTML = "";
    if (!(res.dirs || []).length) ul.innerHTML = '<li class="muted">No folders inside this folder.</li>';
    (res.dirs || []).forEach((d) => {
      const li = document.createElement("li");
      const b = document.createElement("button");
      b.type = "button";
      b.innerHTML = '<span aria-hidden="true">&#128193;</span> ' + escapeHTML(d.name);
      b.addEventListener("click", () => {
        if (/vault\.json/.test(d.path) && !d.path.endsWith("/")) {
          if (folderTarget) applyPickedFolder(folderTarget, d.path);
          closeFolderModal();
          return;
        }
        loadFolderListing(d.path);
      });
      li.appendChild(b);
      ul.appendChild(li);
    });
  }
  async function loadFolderListing(path) {
    try {
      const res = await api("/api/pick-folder", { method: "POST", body: JSON.stringify({ initial: path || "", list_only: true, vault: folderVault }) });
      renderFolderListing(res);
    } catch (e) { $("folder-list").innerHTML = '<li class="muted">' + escapeHTML(e.message) + "</li>"; }
  }
  function closeFolderModal() {
    $("folder-modal").classList.add("hidden");
    if (folderReturnFocus) folderReturnFocus.focus();
  }
  document.querySelectorAll(".btn-browse").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.browseFor;
      const el = $(id);
      let initial = el ? el.value.trim() : "";
      if (el && el.tagName === "TEXTAREA") initial = "";
      btn.disabled = true;
      try {
        const res = await api("/api/pick-folder", { method: "POST", body: JSON.stringify({ initial, title: btn.dataset.vault ? "Choose the vault folder or vault.json" : "Choose a folder", vault: !!btn.dataset.vault }) });
        if (res.native) {
          if (res.path) applyPickedFolder(id, res.path);
          return;
        }
        folderTarget = id;
        folderVault = !!btn.dataset.vault;
        folderReturnFocus = btn;
        renderFolderListing(res);
        const depBox = $("folder-dep");
        if (depBox) {
          depBox.classList.add("hidden");
          depBox.textContent = "";
          const deps = await loadDependencies();
          const zen = deps && (deps.dependencies || []).find((d) => d.key === "zenity");
          if (deps && deps.os === "linux" && zen && !zen.installed) {
            depBox.classList.remove("hidden");
            depBox.textContent = "The desktop folder dialog tool (Zenity) is not installed, so CyberVault uses this built-in picker. You can install Zenity to get the desktop dialog.";
            renderDependencyInstall(depBox, "zenity", deps, async () => { depBox.textContent = "✅ Zenity is installed. Click Browse again to use the desktop folder dialog."; });
          }
        }
        $("folder-modal").classList.remove("hidden");
        $("folder-choose").focus();
      } catch (e) {
        alert("Could not open the folder picker: " + e.message);
      } finally { btn.disabled = false; }
    });
  });
  $("folder-up").addEventListener("click", () => loadFolderListing($("folder-up").dataset.parent));
  $("folder-go").addEventListener("click", () => loadFolderListing($("folder-current").value.trim()));
  $("folder-current").addEventListener("keydown", (ev) => { if (ev.key === "Enter") { ev.preventDefault(); loadFolderListing($("folder-current").value.trim()); } });
  $("folder-choose").addEventListener("click", () => {
    const p = $("folder-current").value.trim();
    if (folderTarget && p) applyPickedFolder(folderTarget, p);
    closeFolderModal();
  });
  $("folder-cancel").addEventListener("click", closeFolderModal);
  $("folder-modal").addEventListener("keydown", (ev) => { if (ev.key === "Escape") closeFolderModal(); });

  // ---- Restore destination: auto-detect original location ----
  let rsOriginalRoot = "";
  let rsDestCustom = false;
  let rsDestAutoValue = "";
  function markDestCustom() {
    const v = $("rs-dest-dir").value.trim();
    rsDestCustom = v !== "" && v !== rsDestAutoValue;
    updateDestHint();
  }
  $("rs-dest-dir").addEventListener("input", markDestCustom);
  function updateDestHint() {
    const hint = $("rs-dest-hint");
    const txt = $("rs-dest-hint-text");
    const btn = $("btn-use-original");
    if (!rsOriginalRoot) { hint.classList.add("hidden"); return; }
    hint.classList.remove("hidden");
    const cur = $("rs-dest-dir").value.trim();
    if (cur === rsOriginalRoot) {
      txt.textContent = "Filled in with the original location this snapshot was backed up from: " + rsOriginalRoot;
      btn.classList.add("hidden");
    } else {
      txt.textContent = "Original location: " + rsOriginalRoot + ".";
      btn.classList.remove("hidden");
    }
  }
  function applyOriginalRoot(root) {
    rsOriginalRoot = root || "";
    const cur = $("rs-dest-dir").value.trim();
    if (rsOriginalRoot && (!rsDestCustom || cur === "" || cur === rsDestAutoValue)) {
      $("rs-dest-dir").value = rsOriginalRoot;
      rsDestAutoValue = rsOriginalRoot;
      rsDestCustom = false;
    }
    updateDestHint();
  }
  $("btn-use-original").addEventListener("click", () => {
    if (!rsOriginalRoot) return;
    $("rs-dest-dir").value = rsOriginalRoot;
    rsDestAutoValue = rsOriginalRoot;
    rsDestCustom = false;
    updateDestHint();
  });
  async function refreshRestoreRoot() {
    const vault = $("rs-vault-dir").value.trim();
    if (!vault) return;
    try {
      const res = await api("/api/snapshots", { method: "POST", body: JSON.stringify({ vault_dir: vault, snapshot_id: $("rs-snap-id").value, passphrase: $("rs-passphrase").value }) });
      applyOriginalRoot(res.restore_root || "");
      return res;
    } catch (e) { return null; }
  }
  $("rs-snap-id").addEventListener("change", refreshRestoreRoot);
  $("rs-passphrase").addEventListener("change", refreshRestoreRoot);
  $("rs-vault-dir").addEventListener("change", refreshRestoreRoot);

  // ---- Cloud target auto-setup ----
  let cloudServices = [];
  let cloudSession = null;
  let cloudPoll = null;
  const cloudProtoIds = () => cloudServices.map((s) => s.id);
  function isCloudChoice() {
    return $("tg-type").value === "cloud" || cloudProtoIds().includes($("tg-proto").value) || ["gdrive", "onedrive", "dropbox", "s3", "b2"].includes($("tg-proto").value);
  }
  function setCloudStatus(state, text, url) {
    const box = $("cloud-status");
    box.classList.remove("hidden", "starting", "waiting_login", "waiting", "testing", "connected", "failed", "cancelled");
    box.classList.add(state === "waiting_login" ? "waiting" : state);
    $("cloud-status-text").textContent = text || "";
    const link = $("cloud-signin-link");
    if (url) { link.href = url; link.classList.remove("hidden"); } else { link.classList.add("hidden"); link.href = "#"; }
    $("btn-cloud-cancel").classList.toggle("hidden", !(state === "starting" || state === "waiting_login" || state === "testing"));
  }
  function currentCloudService() { return cloudServices.find((s) => s.id === $("cloud-service").value); }
  async function loadCloudServices() {
    try {
      const res = await api("/api/cloud/services");
      cloudServices = res.services || [];
      const sel = $("cloud-service");
      const keep = sel.value;
      sel.innerHTML = '<option value="">Choose a cloud service…</option>';
      [["oauth", "Sign in with your browser"], ["credentials", "Sign in with keys or a password"]].forEach(([auth, label]) => {
        const g = document.createElement("optgroup");
        g.label = label;
        cloudServices.filter((s) => s.auth === auth).forEach((s) => {
          const o = document.createElement("option");
          o.value = s.id; o.textContent = s.label;
          g.appendChild(o);
        });
        sel.appendChild(g);
      });
      sel.value = keep;
      const rc = res.rclone || {};
      const box = $("cloud-rclone");
      if (!rc.available) {
        box.classList.remove("hidden");
        box.textContent = (rc.message || "rclone is not installed.") + " " + (rc.install_hint || "");
        renderDependencyInstall(box, "rclone", await loadDependencies(), async () => { await loadCloudServices(); });
      } else box.classList.add("hidden");
      return rc;
    } catch (e) { return {}; }
  }
  function renderCredFields(svc) {
    const box = $("cloud-creds");
    box.innerHTML = "";
    if (!svc || svc.auth !== "credentials") { box.classList.add("hidden"); return; }
    (svc.fields || []).filter((f) => f.key !== "folder").forEach((f) => {
      const lab = document.createElement("label");
      lab.className = "field-label";
      lab.htmlFor = "cloud-f-" + f.key;
      lab.textContent = f.label + (f.required ? "" : " (optional)");
      const inp = document.createElement("input");
      inp.id = "cloud-f-" + f.key;
      inp.type = f.secret ? "password" : "text";
      inp.autocomplete = "off";
      inp.dataset.cloudField = f.key;
      if (f.placeholder) inp.placeholder = f.placeholder;
      box.appendChild(lab);
      if (f.secret) {
        const row = document.createElement("div");
        row.className = "pw-row";
        row.appendChild(inp);
        const t = document.createElement("button");
        t.type = "button"; t.className = "btn btn-secondary pw-toggle";
        t.setAttribute("aria-pressed", "false");
        t.setAttribute("aria-label", "Show " + f.label.toLowerCase());
        t.innerHTML = '<span class="pw-eye" aria-hidden="true">&#128065;</span> <span class="pw-toggle-text">Show</span>';
        t.addEventListener("click", () => {
          const sh = inp.type === "password";
          inp.type = sh ? "text" : "password";
          t.setAttribute("aria-pressed", sh ? "true" : "false");
          t.setAttribute("aria-label", (sh ? "Hide " : "Show ") + f.label.toLowerCase());
          t.querySelector(".pw-toggle-text").textContent = sh ? "Hide" : "Show";
        });
        row.appendChild(t);
        box.appendChild(row);
      } else box.appendChild(inp);
      if (f.help) {
        const h = document.createElement("p");
        h.className = "helper"; h.textContent = f.help;
        box.appendChild(h);
      }
    });
    box.classList.remove("hidden");
  }
  function stopCloudPoll() { if (cloudPoll) { clearInterval(cloudPoll); cloudPoll = null; } }
  function watchCloud(sess) {
    cloudSession = sess;
    const apply = (s) => {
      cloudSession = s;
      setCloudStatus(s.state, s.message, s.state === "waiting_login" ? s.auth_url : "");
      if (["connected", "failed", "cancelled"].includes(s.state)) {
        stopCloudPoll();
        if (s.state === "connected") {
          if (s.target) { $("tg-path").value = s.target.path_or_url || ""; if (!$("tg-name").value.trim()) $("tg-name").value = s.target.name; }
          loadTargets();
        }
      }
    };
    apply(sess);
    if (!["connected", "failed", "cancelled"].includes(sess.state)) {
      stopCloudPoll();
      cloudPoll = setInterval(async () => {
        try { apply(await api("/api/cloud/status?id=" + encodeURIComponent(sess.id))); } catch (e) { stopCloudPoll(); setCloudStatus("failed", e.message); }
      }, 1200);
    }
  }
  async function startCloud(remote) {
    const svc = currentCloudService();
    if (!svc) return;
    const fields = {};
    document.querySelectorAll("#cloud-creds [data-cloud-field]").forEach((i) => { fields[i.dataset.cloudField] = i.value; });
    setCloudStatus("starting", "Setting up " + svc.label + "…");
    try {
      const sess = await api("/api/cloud/start", { method: "POST", body: JSON.stringify({
        service: svc.id, target_name: $("tg-name").value.trim(), folder: $("cloud-folder").value.trim(),
        remote: remote || "", fields, open_browser: !remote && svc.auth === "oauth",
      }) });
      if (sess.id) watchCloud(sess); else setCloudStatus(sess.state, sess.message);
    } catch (e) { setCloudStatus("failed", e.message); }
  }
  async function onCloudServiceChosen(autoStart) {
    const svc = currentCloudService();
    stopCloudPoll();
    $("cloud-existing").classList.add("hidden");
    $("cloud-status").classList.add("hidden");
    $("btn-cloud-cancel").classList.add("hidden");
    $("btn-cloud-connect").classList.add("hidden");
    renderCredFields(svc);
    if (!svc) return;
    $("tg-proto").value = svc.id;
    const rc = await loadCloudServices();
    if (!rc.available) return;
    let remotes = [];
    try { remotes = (await api("/api/cloud/remotes?service=" + encodeURIComponent(svc.id))).remotes || []; } catch (e) {}
    remotes = remotes.filter((r) => r.signed_in);
    if (remotes.length) {
      const list = $("cloud-existing-list");
      list.innerHTML = "";
      remotes.forEach((r) => {
        const row = document.createElement("div");
        row.className = "cloud-remote";
        const name = document.createElement("span");
        name.textContent = r.name;
        const b = document.createElement("button");
        b.type = "button"; b.className = "btn btn-secondary"; b.textContent = "Use this account";
        b.addEventListener("click", () => startCloud(r.name));
        row.appendChild(name); row.appendChild(b);
        list.appendChild(row);
      });
      $("cloud-existing").classList.remove("hidden");
      $("btn-cloud-connect").textContent = svc.auth === "oauth" ? "Sign in with a different account" : "Add a different account";
      $("btn-cloud-connect").classList.remove("hidden");
      return;
    }
    if (svc.auth === "credentials") {
      $("btn-cloud-connect").textContent = "Connect and save";
      $("btn-cloud-connect").classList.remove("hidden");
      const first = $("cloud-creds").querySelector("input");
      if (first) first.focus();
      return;
    }
    if (autoStart) startCloud("");
  }
  async function updateTargetMode() {
    const cloud = isCloudChoice();
    $("cloud-setup").classList.toggle("hidden", !cloud);
    const protoLabel = document.querySelector('label[for="tg-proto"]');
    if (protoLabel) protoLabel.classList.toggle("hidden", $("tg-type").value === "cloud");
    $("tg-proto").classList.toggle("hidden", $("tg-type").value === "cloud");
    if (!cloud) return;
    await loadCloudServices();
    const p = $("tg-proto").value;
    if (cloudProtoIds().includes(p) && $("cloud-service").value !== p) {
      $("cloud-service").value = p;
      onCloudServiceChosen(true);
    }
  }
  $("tg-type").addEventListener("change", () => {
    if ($("tg-type").value === "cloud" && !cloudProtoIds().includes($("tg-proto").value) && !["gdrive", "onedrive", "dropbox", "s3", "b2"].includes($("tg-proto").value)) {
      // keep protocol as is; user chooses the service below
    }
    updateTargetMode();
  });
  $("tg-proto").addEventListener("change", () => {
    const p = $("tg-proto").value;
    if (["gdrive", "onedrive", "dropbox", "s3", "b2", "box", "pcloud"].includes(p) && $("tg-type").value !== "cloud") $("tg-type").value = "cloud";
    if (cloudProtoIds().includes(p)) { $("cloud-service").value = p; updateTargetMode().then(() => onCloudServiceChosen(true)); return; }
    updateTargetMode();
  });
  $("cloud-service").addEventListener("change", () => onCloudServiceChosen(true));
  $("btn-cloud-connect").addEventListener("click", () => startCloud(""));
  $("btn-cloud-cancel").addEventListener("click", async () => {
    if (!cloudSession) return;
    stopCloudPoll();
    try { const s = await api("/api/cloud/cancel", { method: "POST", body: JSON.stringify({ id: cloudSession.id }) }); setCloudStatus(s.state, s.message); } catch (e) { setCloudStatus("failed", e.message); }
  });

  prefillVaultFields();

  // Backup target selection: optical (DVD/Blu-ray) targets cannot use Continuous Incremental.
  async function loadBackupTargets() {
    const sel = $("bk-target");
    if (!sel) return;
    try {
      const t = await api("/api/targets");
      const keep = sel.value;
      sel.innerHTML = '<option value="">Vault destination folder above</option>';
      (t.targets || []).forEach((x) => {
        const o = document.createElement("option");
        o.value = x.id;
        o.dataset.type = x.type;
        o.textContent = x.name + " (" + String(x.type).toUpperCase() + ")";
        sel.appendChild(o);
      });
      sel.value = keep;
    } catch (e) {}
    applyOpticalModeRule();
  }
  function applyOpticalModeRule() {
    const sel = $("bk-target");
    const mode = $("bk-mode");
    const opt = sel && sel.selectedOptions[0];
    const optical = !!(opt && opt.dataset.type === "optical");
    const cont = Array.from(mode.options).find((o) => o.value === "continuous");
    if (cont) { cont.disabled = optical; cont.hidden = optical; }
    if (optical) {
      mode.value = "versioned";
      $("bk-mode-note").textContent = "DVD / Blu-ray targets always use full archival snapshots. Continuous Incremental is not available for optical media.";
    } else {
      $("bk-mode-note").textContent = mode.value === "continuous"
        ? "Continuous Incremental starts after 3 full backups: the first run makes full backup 1 of 3 (Slot A), the second makes full backup 2 of 3 (Slot B), and the third makes full backup 3 of 3 (Slot C). After that, each incremental pass cycles through Slot A, Slot B, and Slot C in turn, so two slots always stay untouched as clean rollback copies."
        : "Versioned snapshots keeps each backup as its own immutable snapshot.";
    }
  }
  if ($("bk-target")) $("bk-target").addEventListener("change", applyOpticalModeRule);
  $("bk-mode").addEventListener("change", applyOpticalModeRule);
  loadBackupTargets();


  // ---- Top banner: Restart / Shutdown ----
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  async function systemStatus() {
    const res = await fetch("/api/system/status", { cache: "no-store" });
    if (!res.ok) throw new Error("HTTP " + res.status);
    return res.json();
  }
  function showOverlay(kind, title, text, showReload) {
    const ov = $("system-overlay");
    ov.classList.remove("hidden");
    ov.classList.toggle("stopped", kind === "stopped");
    $("system-overlay-icon").innerHTML = kind === "stopped" ? "&#9211;" : "&#8635;";
    $("system-overlay-title").textContent = title;
    $("system-overlay-text").textContent = text;
    $("system-overlay-actions").classList.toggle("hidden", !showReload);
    document.title = title.replace(/…$/, "") + " — CyberVault";
  }
  async function confirmIfBusy(action) {
    let jobs = [];
    try { jobs = (await systemStatus()).active_jobs || []; } catch (e) {}
    if (!jobs.length) return { proceed: true, force: false };
    const verb = action === "restart" ? "Restarting" : "Shutting down";
    const ok = window.confirm(verb + " CyberVault stops a job that is still running (" + jobs.join(", ") + ").\n\nContinue anyway?");
    return { proceed: ok, force: ok };
  }
  async function postSystem(path, force) {
    const res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CyberVault-Control": "1" },
      body: JSON.stringify({ force: !!force }),
    });
    const data = await res.json().catch(() => ({}));
    return { status: res.status, data };
  }
  async function runSystemAction(action) {
    const c = await confirmIfBusy(action);
    if (!c.proceed) return;
    let before = "";
    try { before = (await systemStatus()).boot_id || ""; } catch (e) {}
    const path = action === "restart" ? "/api/system/restart" : "/api/system/shutdown";
    let r;
    try { r = await postSystem(path, c.force); } catch (e) { alert("CyberVault does not respond: " + e.message); return; }
    if (r.status === 409 && r.data.busy) {
      const verb = action === "restart" ? "Restarting" : "Shutting down";
      if (!window.confirm(verb + " CyberVault stops a job that is still running (" + (r.data.active_jobs || []).join(", ") + ").\n\nContinue anyway?")) return;
      try { r = await postSystem(path, true); } catch (e) { alert("CyberVault does not respond: " + e.message); return; }
    }
    if (r.status !== 200 || !r.data.ok) { alert((r.data && r.data.error) || ("Could not " + action + " CyberVault.")); return; }
    $("btn-restart").disabled = true;
    $("btn-shutdown").disabled = true;
    if (action === "shutdown") {
      showOverlay("stopped", "CyberVault is shut down.", "You can close this tab. To use CyberVault again, open it from your app menu.", false);
      try { window.close(); } catch (e) {}
      try { window.open("", "_self"); window.close(); } catch (e) {}
      return;
    }
    showOverlay("restart", "Restarting CyberVault…", "CyberVault is restarting. This page reloads by itself in a moment.", false);
    await sleep(500);
    const deadline = Date.now() + 30000;
    while (Date.now() < deadline) {
      try {
        const st = await systemStatus();
        if (st.boot_id && st.boot_id !== before) { window.location.reload(); return; }
      } catch (e) {}
      await sleep(400);
    }
    showOverlay("restart", "CyberVault is taking longer than usual to restart.", "Reload the page to check, or open CyberVault from your app menu.", true);
  }
  if ($("btn-restart")) $("btn-restart").addEventListener("click", () => runSystemAction("restart"));
  if ($("btn-shutdown")) $("btn-shutdown").addEventListener("click", () => runSystemAction("shutdown"));
  if ($("btn-overlay-reload")) $("btn-overlay-reload").addEventListener("click", () => window.location.reload());

  // ---- Missing dependency installer (allowlisted; asks for the sudo password via pkexec) ----
  async function loadDependencies() {
    try { return await api("/api/system/dependencies"); } catch (e) { return null; }
  }
  function renderDependencyInstall(box, depKey, deps, onInstalled) {
    if (!box || !deps) return;
    box.querySelectorAll(".dep-install").forEach((n) => n.remove());
    const dep = (deps.dependencies || []).find((d) => d.key === depKey);
    if (!dep || dep.installed) return;
    const row = document.createElement("div");
    row.className = "dep-install";
    const status = document.createElement("span");
    status.className = "dep-status";
    status.setAttribute("role", "status");
    if (deps.can_install) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-primary btn-dep-install";
      btn.dataset.dep = depKey;
      btn.textContent = "Install " + dep.name + " (requires sudo password)";
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        status.className = "dep-status";
        status.textContent = "Waiting for the administrator password…";
        try {
          const start = await api("/api/system/install-dependency", { method: "POST", headers: { "X-CyberVault-Control": "1" }, body: JSON.stringify({ key: depKey }) });
          if (start.state === "done") { status.className = "dep-status ok"; status.textContent = start.message; if (onInstalled) await onInstalled(); return; }
          for (;;) {
            await sleep(1000);
            const st = await api("/api/system/install-status?id=" + encodeURIComponent(start.id));
            status.textContent = st.message || "Installing…";
            if (st.state === "running") continue;
            if (st.state === "done" && st.installed) {
              status.className = "dep-status ok";
              status.textContent = "✅ " + dep.name + " is installed.";
              if (onInstalled) await onInstalled();
            } else {
              status.className = "dep-status bad";
              status.textContent = st.message || "The install does not finish.";
              btn.disabled = false;
            }
            return;
          }
        } catch (e) {
          status.className = "dep-status bad";
          status.textContent = e.message;
          btn.disabled = false;
        }
      });
      row.appendChild(btn);
    } else {
      status.textContent = deps.os === "linux" ? "Automatic install needs pkexec and a supported package manager (apt, dnf, pacman, or zypper)." : "";
    }
    row.appendChild(status);
    box.appendChild(row);
  }

  boot();
})();
