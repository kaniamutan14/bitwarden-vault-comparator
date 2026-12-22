# Bitwarden Vault Studio v2

> **100% local-first, offline-capable PWA** to **explore, sort by latest modification, audit vault health, and compare** Bitwarden JSON exports — zero server uploads, mobile-first, redacted by default.

![Version 2.0.0](https://img.shields.io/badge/version-2.0.0-blue)
![Offline PWA](https://img.shields.io/badge/PWA-offline--first-emerald)
![Zero Uploads](https://img.shields.io/badge/privacy-100%25%20local-green)
![License MIT](https://img.shields.io/badge/license-MIT-green)

---

## What's New in v2

Version 2 combines the three previously separate Python scripts (`compare_bw_exports.py`, `sort_bitwarden.py`, and `bitwarden_vault_report.py`) into **one unified, responsive web app** that adapts automatically to how many backups you open:

- **Drop 1 JSON file → Explore & Audit** (sorted newest modified first, with recency windows, folder/type/2FA/passkey/Trash filters, instant search, and offline vault health checks)
- **Drop 2 JSON files → Compare & Diff** (auto-ordered chronologically with 1-tap `Swap A/B`, 3-phase ID + fuzzy + cross-type matching, folder & collection diffs, line-by-line notes diff)
- **Try Demo Mode** — test Explore, Compare, and Audit instantly using bundled sample backups without loading a real vault.

### Key Improvements Over v1

| Area | v1 (Python scripts) | v2 (Vault Studio PWA) |
| :--- | :--- | :--- |
| **Workflow** | 3 disconnected CLI scripts | 1 unified smart dropzone + tabs (`Explore`, `Compare`, `Audit`) |
| **Mobile support** | Wide `980px+` desktop tables | Mobile-first adaptive cards (`@container` queries) + native bottom-sheet `<dialog>` |
| **Privacy & redaction** | `passwordHistory` & hidden custom fields leaked plaintext when `--full` was off | Strictly masked everywhere (passwords, TOTP, CVVs, notes, hidden fields, `passwordHistory`) with opt-in **60s auto-locking** Unlock toggle |
| **Encrypted export guard** | Failed silently / parsed garbage | Clearly detects `"encrypted": true` with guidance |
| **Folder & Trash handling** | Folder changes missing from HTML diff; Trash mixed into active items | Folder & collection renames/adds/removes rendered in UI & reports; Trash separated cleanly |
| **ID collision & equality bugs** | Duplicate/`null` IDs overwritten; `0`/`false` treated as empty | Non-colliding synthetic keys with warnings; strict semantic diffing (`reprompt`, `favorite`, `secureNote.type`) |
| **Cross-type matching** | Hardcoded `A→B` direction; non-exclusive matches | Greedy 1-to-1 matching with accurate direction (`Login → Secure Note` / `Secure Note → Login`) |
| **Vault Health Audit** | Split duplicate heuristics | Unified audit: 2FA coverage %, passkeys, **in-RAM SHA-256 reused password groups**, weak passwords, expired/expiring cards, dual duplicate groups, top domains |
| **Exports** | Dark-only HTML without viewport/filters | Redacted mobile-friendly HTML report, formula-safe CSV metadata ledger, and redacted JSON diff |
| **Performance** | Blocking single-thread script | Off-main-thread Web Worker + fast bigram similarity + incremental list rendering |

---

## Development & Build

Requires **Node.js `>= 22.23.4`** (see `.node-version`).

```bash
npm install
npm run dev      # Local dev server
npm test         # Vitest unit tests for parser, diff, audit & exporters
npx tsc --noEmit # Strict TypeScript check
npm run build    # Static production build + offline PWA service worker (dist/)
```

Deploy the static `dist/` folder directly to **Cloudflare Pages**, **GitHub Pages**, or **Netlify**. `public/_headers` ships strict security headers (`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, restrictive CSP).

---

## How to Export from Bitwarden

1. Open [Bitwarden Web Vault](https://vault.bitwarden.com) or the desktop app.
2. Go to **Settings → Export Vault**.
3. Choose **File format: `.json`** (unencrypted).
4. Enter your master password and save the file.
5. Open Vault Studio, inspect/compare, tap **Clear**, and delete the unencrypted export file when finished.

> ⚠️ **Security Warning:** Unencrypted JSON exports contain plaintext passwords. Never commit them to Git (`.gitignore` excludes `*.json` by default).

---

## Privacy & Security Architecture

- **100% client-side:** Files are read with `File.text()` and parsed purely in browser memory (inside a Web Worker). Zero backend, zero analytics, zero outbound network requests.
- **No `innerHTML` with vault data:** All dynamic DOM nodes are built via `document.createElement` + `textContent`.
- **Safe exports:** Redacted HTML reports escape all HTML entities; CSV exports neutralize spreadsheet formula injection (`=`, `+`, `-`, `@`).
- **Auto-locking Safe Mode:** Sensitive values stay hidden until you explicitly unlock them, and automatically re-lock after **60 seconds**. Exports remain redacted even while unlocked.

---

## Legacy v1 Python Scripts

The original zero-dependency Python CLI scripts are preserved in [`legacy/`](legacy/):

- `legacy/compare_bw_exports.py`
- `legacy/sort_bitwarden.py`
- `legacy/bitwarden_vault_report.py`

---

## License

MIT License — see [LICENSE](LICENSE).
