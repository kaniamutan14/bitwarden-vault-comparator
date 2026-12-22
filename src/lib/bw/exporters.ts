import type { ComparisonResult, ParsedExport, VaultAudit } from './types';

function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeCsv(value: unknown): string {
  const s = String(value ?? '');
  // Guard against spreadsheet formula injection (=, +, -, @)
  const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function formatLocalDate(iso: string | null): string {
  if (!iso) return 'Unknown';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'Unknown';
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

/**
 * Generates a formula-safe, metadata-only CSV ledger (never includes passwords, TOTP, CVVs, or notes).
 */
export function buildCsvLedger(parsed: ParsedExport): string {
  const headers = [
    'Name',
    'Type',
    'Username',
    'Primary Domain',
    'Folder',
    'Favorite',
    'Has Password',
    'Password Length',
    'Has 2FA/TOTP',
    'Passkeys',
    'In Trash',
    'Modified (ISO)',
    'Created (ISO)',
  ];
  const rows = [headers.map(escapeCsv).join(',')];
  const sorted = [...parsed.items].sort((a, b) => (b.revisionMs ?? -Infinity) - (a.revisionMs ?? -Infinity));
  for (const it of sorted) {
    rows.push(
      [
        it.name,
        it.typeLabel,
        it.username,
        it.primaryDomain,
        it.folderName,
        it.favorite ? 'Yes' : 'No',
        it.hasPassword ? 'Yes' : 'No',
        it.passwordLength || '',
        it.hasTotp ? 'Yes' : 'No',
        it.passkeyCount || 0,
        it.isDeleted ? 'Yes' : 'No',
        it.revisionDateIso ?? '',
        it.creationDateIso ?? '',
      ]
        .map(escapeCsv)
        .join(',')
    );
  }
  return rows.join('\n');
}

/**
 * Generates a redacted JSON diff summary (safe to save/share — strips all raw secrets).
 */
export function buildRedactedDiffJson(result: ComparisonResult): string {
  const payload = {
    generatedAt: new Date().toISOString(),
    redacted: true,
    fileA: result.fileA,
    fileB: result.fileB,
    autoSwapped: result.autoSwapped,
    summary: result.summary,
    folderDiff: result.folderDiff,
    collectionDiff: result.collectionDiff,
    warnings: result.warnings,
    entries: result.entries.map((e) => ({
      kind: e.kind,
      name: e.name,
      type: e.typeLabel,
      folder: e.folder,
      username: e.username,
      confidence: e.confidence != null ? Number(e.confidence.toFixed(3)) : undefined,
      direction: e.directionLabel,
      categories: e.categories,
      changes: e.changes.map((c) => ({
        field: c.field,
        label: c.label,
        action: c.action,
        before: c.redactedA,
        after: c.redactedB,
      })),
    })),
  };
  return JSON.stringify(payload, null, 2);
}

/**
 * Generates a self-contained, responsive, strictly redacted HTML report.
 * Passwords, TOTP secrets, CVVs, notes text, passwordHistory, and hidden fields
 * are NEVER included in the exported file.
 */
export function buildRedactedHtmlReport(options: {
  primary?: ParsedExport | null;
  audit?: VaultAudit | null;
  comparison?: ComparisonResult | null;
}): string {
  const { primary, audit, comparison } = options;
  const generated = new Date().toLocaleString();
  const title = comparison
    ? `Bitwarden Diff Report — ${comparison.fileA} vs ${comparison.fileB}`
    : `Bitwarden Vault Report — ${primary?.fileName ?? 'Export'}`;

  let body = '';

  if (comparison) {
    const s = comparison.summary;
    const f = comparison.folderDiff;
    const folderRows = [
      ...f.renamed.map((r) => `<li><strong>Renamed:</strong> ${escapeHtml(r.from)} → ${escapeHtml(r.to)}</li>`),
      ...f.added.map((a) => `<li><strong>Added:</strong> ${escapeHtml(a.name)}</li>`),
      ...f.removed.map((r) => `<li><strong>Removed:</strong> ${escapeHtml(r.name)}</li>`),
    ].join('');

    const entryCards = comparison.entries
      .map((e) => {
        const badge = e.kind.replace('_', ' ').toUpperCase();
        const conf =
          e.confidence != null ? ` · ${Math.round(e.confidence * 100)}% match` : '';
        const changesHtml =
          e.changes.length > 0
            ? `<div class="changes">${e.changes
                .map(
                  (c) => `<div class="chg">
                    <div class="chg-label">${escapeHtml(c.label)}</div>
                    <div class="chg-pair">
                      <span class="val-a">− ${escapeHtml(c.redactedA)}</span>
                      <span class="val-b">+ ${escapeHtml(c.redactedB)}</span>
                    </div>
                  </div>`
                )
                .join('')}</div>`
            : '';
        return `<article class="card kind-${escapeHtml(e.kind)}">
          <div class="card-top">
            <span class="pill">${escapeHtml(badge)}${escapeHtml(conf)}</span>
            <span class="meta">${escapeHtml(e.typeLabel)} · ${escapeHtml(e.folder)}</span>
          </div>
          <h3>${escapeHtml(e.name)}</h3>
          ${e.username ? `<div class="meta">${escapeHtml(e.username)}</div>` : ''}
          ${changesHtml}
        </article>`;
      })
      .join('');

    body += `<section>
      <h2>Comparison Summary</h2>
      <div class="kpis">
        <div class="kpi"><div class="num">${s.added}</div><div class="lbl">Added</div></div>
        <div class="kpi"><div class="num">${s.removed}</div><div class="lbl">Removed</div></div>
        <div class="kpi"><div class="num">${s.modified}</div><div class="lbl">Modified</div></div>
        <div class="kpi"><div class="num">${s.fuzzy}</div><div class="lbl">Fuzzy</div></div>
        <div class="kpi"><div class="num">${s.crossType}</div><div class="lbl">Cross-Type</div></div>
        <div class="kpi"><div class="num">${s.unchanged}</div><div class="lbl">Unchanged</div></div>
      </div>
      ${folderRows ? `<div class="box"><h3>Folder Changes</h3><ul>${folderRows}</ul></div>` : ''}
      <div class="stack">${entryCards || '<p class="muted">No differences detected — vaults are identical.</p>'}</div>
    </section>`;
  } else if (primary) {
    const sorted = [...primary.items].sort((a, b) => (b.revisionMs ?? -Infinity) - (a.revisionMs ?? -Infinity));
    const itemCards = sorted
      .map(
        (it) => `<article class="card">
        <div class="card-top">
          <span class="pill">${escapeHtml(it.typeLabel)}</span>
          <span class="meta">${escapeHtml(it.folderName)}${it.isDeleted ? ' · TRASH' : ''}</span>
        </div>
        <h3>${escapeHtml(it.name)}</h3>
        <div class="meta">${escapeHtml(it.username || 'No username')} · Modified: ${escapeHtml(formatLocalDate(it.revisionDateIso))}</div>
      </article>`
      )
      .join('');

    const auditHtml = audit
      ? `<div class="kpis">
          <div class="kpi"><div class="num">${audit.totalActive}</div><div class="lbl">Active</div></div>
          <div class="kpi"><div class="num">${audit.totpCoveragePct}%</div><div class="lbl">2FA Coverage</div></div>
          <div class="kpi"><div class="num">${audit.reusedPasswordGroups.length}</div><div class="lbl">Reused PW Groups</div></div>
          <div class="kpi"><div class="num">${audit.weakPasswordCount}</div><div class="lbl">Weak Passwords</div></div>
          <div class="kpi"><div class="num">${audit.duplicateAccountGroups.length}</div><div class="lbl">Duplicate Accounts</div></div>
          <div class="kpi"><div class="num">${audit.totalTrashed}</div><div class="lbl">In Trash</div></div>
        </div>`
      : '';

    body += `<section>${auditHtml}<div class="stack">${itemCards}</div></section>`;
  }

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
  :root{color-scheme:light dark;--bg:#0b1120;--card:#111a2e;--border:#24324f;--text:#e2e8f0;--muted:#94a3b8;--accent:#38bdf8;--add:#34d399;--rem:#fb7185;--mod:#fbbf24}
  @media(prefers-color-scheme:light){:root{--bg:#f1f5f9;--card:#fff;--border:#cbd5e1;--text:#0f172a;--muted:#475569;--accent:#0284c7;--add:#059669;--rem:#e11d48;--mod:#d97706}}
  *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",sans-serif;line-height:1.45;padding:16px}
  main{max-width:960px;margin:0 auto}header{padding:18px;border:1px solid var(--border);background:var(--card);border-radius:16px;margin-bottom:16px}
  h1{margin:0 0 6px;font-size:clamp(20px,4vw,28px)}h2{margin:20px 0 10px;font-size:18px}h3{margin:6px 0;font-size:16px}
  .notice{margin-top:10px;font-size:13px;color:var(--muted)}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-bottom:14px}
  .kpi{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:12px}.num{font-size:22px;font-weight:750}.lbl{font-size:12px;color:var(--muted)}
  .stack{display:grid;gap:10px}.card,.box{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:14px}
  .card-top{display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;align-items:center}
  .pill{font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;border:1px solid var(--border);color:var(--accent)}
  .kind-added .pill{color:var(--add)}.kind-removed .pill{color:var(--rem)}.kind-modified .pill,.kind-fuzzy .pill{color:var(--mod)}
  .meta,.muted{font-size:12px;color:var(--muted)}.changes{margin-top:10px;display:grid;gap:8px}
  .chg{border-top:1px solid var(--border);padding-top:8px}.chg-label{font-size:12px;font-weight:650;margin-bottom:4px}
  .chg-pair{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:6px;font-family:ui-monospace,monospace;font-size:12px;white-space:pre-wrap;overflow-wrap:anywhere}
  .val-a{color:var(--rem)}.val-b{color:var(--add)}footer{margin-top:20px;text-align:center;font-size:12px;color:var(--muted)}
</style>
</head>
<body>
<main>
  <header>
    <h1>${escapeHtml(title)}</h1>
    <div class="meta">Generated ${escapeHtml(generated)}</div>
    <div class="notice">🔒 Redacted snapshot: plaintext passwords, TOTP secrets, CVVs, notes, password history, and hidden custom fields are intentionally excluded.</div>
  </header>
  ${body}
  <footer>Bitwarden Vault Studio v2 · Processed 100% locally</footer>
</main>
</body>
</html>`;
}

export function downloadTextFile(content: string, filename: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
