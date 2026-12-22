# Changelog

All notable changes to this project will be documented in this file.

## [2.0.0] - 2026-12-22

### Added
- **Unified Local-First PWA (Astro 7 + TypeScript + `@vite-pwa/astro`):** Combines sorting, vault health auditing, and 2-file comparison into a single offline-capable web app with Light / Dark / System theme support.
- **Smart Dropzone & Demo Mode:** Drop 1 backup to Explore & Sort or 2 backups to Compare; auto-orders chronologically with 1-tap `Swap A/B`. Bundled sample fixtures allow instant offline exploration.
- **Mobile-First Adaptive UI:** Uses `@container` queries to switch between stacked cards on mobile (`390×844`) and sticky-header tables on desktop, plus a native `<dialog closedby="any">` bottom-sheet inspector (with Safari light-dismiss fallback).
- **Web Worker Engine:** Runs parsing, bigram fuzzy similarity, cross-type matching, and SHA-256 reuse hashing off the main thread.
- **Offline Vault Health Audit:** 2FA coverage meter, passkey count, reused password groups (hashed purely in RAM), weak/short password counter, expired/expiring card alerts, dual duplicate heuristics, top domains, and metadata hygiene.
- **Safe Exporters:** Redacted standalone HTML report, formula-safe metadata CSV ledger, and redacted JSON diff summary.
- **Encrypted Export & Org/Trash Support:** Detects `"encrypted": true`, maps organization `collections`, and cleanly separates soft-deleted Trash (`deletedDate`) items.
- **Line-by-Line Notes Diff & Strict CSP:** Git-style LCS diff for notes (only visible when unlocked), zero `innerHTML` rendering for vault data, strict `public/_headers`, and **60-second auto-locking Safe Mode**.
- **Automated Tests:** Vitest suite (`tests/engine.test.ts`) verifying all v1 bug fixes and privacy invariants.

### Fixed (from v1)
- Fixed plaintext password leak in redacted mode for `passwordHistory` and hidden custom fields (`type === 1`).
- Fixed duplicate and missing (`null`) item IDs overwriting each other during export load.
- Fixed overly permissive equality (`_equiv`) that treated `false` and `0` as equal to `null`/`""` (hiding `reprompt`, `favorite`, and `secureNote.type` changes).
- Fixed cross-type matching direction always being hardcoded to `A→B` and allowing duplicate matches.
- Fixed folder changes never being rendered in HTML comparison reports.
- Refreshed `examples/sample_export_*.json` with realistic `revisionDate`, `creationDate`, `deletedDate`, `passwordHistory`, `fido2Credentials`, hidden custom fields, reused passwords, and duplicate domains.

### Changed
- Archived original Python CLI scripts (`compare_bw_exports.py`, `sort_bitwarden.py`, `bitwarden_vault_report.py`) under `legacy/`.

## [1.0.0] - 2026-09-03

### Added
- Initial Python CLI release with ID-based matching, fuzzy matching, cross-type detection, folder comparison, masked output, ANSI colors, and dark HTML report generation.
