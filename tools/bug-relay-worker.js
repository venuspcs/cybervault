/**
 * CyberVault Private-Repo Bug Report Relay — Cloudflare Worker
 *
 * SECURITY ARCHITECTURE:
 *   - CyberVault binaries NEVER contain a GitHub PAT or secret.
 *   - Users submit sanitized JSON to https://bugs.veteranprepper.org/api/cybervault/bug-report
 *   - This Worker validates payload shape, enforces size & IP rate limits, and creates
 *     a GitHub Issue in Richard's private repo (e.g. venuspcs/cybervault-bugs) using
 *     Cloudflare Worker secret GITHUB_TOKEN.
 *
 * DEPLOY STEPS:
 *   1. Create private repo: venuspcs/cybervault-bugs
 *   2. Create fine-grained GitHub PAT scoped ONLY to Issues: Read & Write on venuspcs/cybervault-bugs
 *   3. wrangler secret put GITHUB_TOKEN
 *   4. wrangler deploy
 */

const MAX_BODY_BYTES = 64 * 1024; // 64 KB cap
const RATE_WINDOW_MS = 60 * 60 * 1000; // 1 hour
const RATE_MAX_PER_IP = 5;
const ipHits = new Map();

const ALLOWED_CATEGORIES = new Set([
  "Backup", "Restore", "Scanner", "Virtual Drive",
  "Optical", "Licensing", "UI", "Other"
]);

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method !== "POST" || url.pathname !== "/api/cybervault/bug-report") {
      return json({ ok: false, error: "Not found" }, 404);
    }

    // Per-IP rate limit (in-isolate; pair with Cloudflare WAF Rate Limiting rule in production)
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const now = Date.now();
    const rec = ipHits.get(ip) || { count: 0, resetAt: now + RATE_WINDOW_MS };
    if (now > rec.resetAt) {
      rec.count = 0;
      rec.resetAt = now + RATE_WINDOW_MS;
    }
    if (rec.count >= RATE_MAX_PER_IP) {
      return json({ ok: false, error: "Rate limit exceeded. Try again later." }, 429);
    }
    rec.count += 1;
    ipHits.set(ip, rec);

    const contentLen = Number(request.headers.get("Content-Length") || "0");
    if (contentLen > MAX_BODY_BYTES) {
      return json({ ok: false, error: "Payload too large" }, 413);
    }

    const rawText = await request.text();
    if (rawText.length > MAX_BODY_BYTES) {
      return json({ ok: false, error: "Payload too large" }, 413);
    }

    let payload;
    try {
      payload = JSON.parse(rawText);
    } catch {
      return json({ ok: false, error: "Invalid JSON" }, 400);
    }

    const title = String(payload.title || "").trim().slice(0, 180);
    const category = ALLOWED_CATEGORIES.has(payload.category) ? payload.category : "Other";
    const description = String(payload.description || "").trim().slice(0, 8000);
    const steps = String(payload.steps_to_reproduce || "").trim().slice(0, 4000);
    const email = String(payload.contact_email || "").trim().slice(0, 160);

    if (!title || !description) {
      return json({ ok: false, error: "title and description are required" }, 400);
    }

    const diag = payload.diagnostics || null;
    const bodyLines = [
      "### CyberVault Bug Report",
      `- **Category:** ${category}`,
      `- **Submitted:** ${new Date().toISOString()}`,
      email ? `- **Contact:** ${email}` : "- **Contact:** (not provided)",
      "",
      "### Description",
      description,
      "",
      "### Steps to Reproduce",
      steps || "(not provided)",
    ];

    if (diag) {
      bodyLines.push(
        "",
        "### Sanitized Diagnostics",
        `- **App Version:** ${String(diag.app_version || "unknown").slice(0, 32)}`,
        `- **Target:** ${String(diag.build_target || "").slice(0, 48)} (${String(diag.os || "")}/${String(diag.arch || "")})`,
        `- **Go Runtime:** ${String(diag.go_version || "").slice(0, 32)}`,
        `- **Store Edition:** ${Boolean(diag.store_edition)}`
      );
      if (Array.isArray(diag.recent_logs) && diag.recent_logs.length > 0) {
        const clipped = diag.recent_logs.slice(-40).map((l) => String(l).slice(0, 300)).join("\n");
        bodyLines.push("", "<details><summary>Recent Sanitized Logs</summary>", "", "```", clipped, "```", "</details>");
      }
    }

    const repo = env.GITHUB_REPO || "venuspcs/cybervault-bugs";
    const ghResp = await fetch(`https://api.github.com/repos/${repo}/issues`, {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${env.GITHUB_TOKEN}`,
        "Accept": "application/vnd.github+json",
        "User-Agent": "CyberVault-Bug-Relay/1.0",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        title: `[${category}] ${title}`,
        body: bodyLines.join("\n"),
        labels: ["bug", category.toLowerCase().replace(/[^a-z0-9]+/g, "-")],
      }),
    });

    if (!ghResp.ok) {
      return json({ ok: false, error: "Upstream GitHub relay error" }, 502);
    }

    const issue = await ghResp.json();
    return json({
      ok: true,
      issue_ref: `#${issue.number}`,
      message: `Bug report logged as ${repo}#${issue.number}`,
    }, 201);
  },
};

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}
