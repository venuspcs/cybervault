# Work Order: CyberVault Design Playbook Redesign

## 1. Objective & Scope
Complete Design Playbook compliance for CyberVault (`venuspcs/cybervault`, Go + embedded HTML/CSS/JS Web UI) per Apple HIG, Material 3, Fluent 2, Carbon, Atlassian, and Ant Design.
- **Leading system:** Atlassian & Carbon for web-app forms, spacing, and tables; Material 3 responsive breakpoints.
- **Preserved functionality:** All existing features stay intact — encrypted Backup & Restore, Browser Bookmarks backup/restore, Switch to Cyberdeck OS, Cloud/WebDAV/Optical targets, Smart Scanner, Scheduler, Recovery Sheet/QR, Bug Reporter, and Browse… folder pickers on every path field.
- **Free app CTA:** Keep the prominent `"Help me keep this free - Sponsor Now"` CTA linking to `https://github.com/sponsors/venuspcs` in `README.md`.
- **Delivery:** Commit to branch `design-playbook-redesign` and open a Pull Request. Do not merge, tag, or publish.

## 2. Design System & Requirements
- **Theme Toggle:** Replace the theme dropdown with an accessible header Theme Toggle button (`#theme-toggle`) whose label shows the mode the user switches TO (`"Dark Mode"` while in Light, `"Light Mode"` while in Dark), defaulting to system `prefers-color-scheme` and saving to `localStorage` + `/api/prefs`.
- **Responsive & Accessibility Gate (Playbook §3–13):**
  - Zero horizontal page scrolling at 320 px (400% zoom), 375 px, 768 px, 1280 px, 1440 px, and 200% text scaling.
  - Visible `:focus-visible` ring (`2px solid var(--focus)`), >= 40–44 px touch targets, tabular numbers in tables, and `prefers-reduced-motion` support.
  - Verified `Browse…` button on every path field.

## 3. Implementation Plan
1. Update `web/index.html` and `web/app.js` to replace `#theme-select` with `#theme-toggle` showing `"Dark Mode"` / `"Light Mode"`.
2. Ensure `web/styles.css` enforces `overflow-x: clip`, responsive header wrapping at 320 px, `:focus-visible`, and `prefers-reduced-motion`.
3. Verify `go test ./...` and `go build ./cmd/cybervault`.

## 4. Verification & 14-Point Design Playbook Gate
- Run `go test ./...` and build `cybervault`.
- Launch `cybervault` on a local test port and capture Light & Dark screenshots via headless Chrome CDP at 320 px (400% zoom), 375 px, 768 px, 1280 px, 1440 px, 200% text scaling, and keyboard focus check, verifying `scrollWidth <= clientWidth`.
- Visually inspect screenshots and save them in `docs/screenshots/design-playbook-gate/`.
- Run secrets scan & `tools/security-audit.sh` (if runnable).

## 5. Rollback & Release Gate
- Changes live solely on branch `design-playbook-redesign` in `venuspcs/cybervault`.
- Open a PR for Richard's review; do not merge or publish.
