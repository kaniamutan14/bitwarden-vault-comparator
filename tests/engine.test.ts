import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { auditVault } from '../src/lib/bw/audit';
import { compareExports, diffNoteLines } from '../src/lib/bw/diff';
import {
  buildCsvLedger,
  buildRedactedDiffJson,
  buildRedactedHtmlReport,
} from '../src/lib/bw/exporters';
import { parseBitwardenJson } from '../src/lib/bw/parser';

const SAMPLE_OLD = readFileSync(resolve('examples/sample_export_old.json'), 'utf8');
const SAMPLE_NEW = readFileSync(resolve('examples/sample_export_new.json'), 'utf8');

describe('parseBitwardenJson', () => {
  it('rejects encrypted Bitwarden exports clearly', () => {
    const res = parseBitwardenJson(JSON.stringify({ encrypted: true, data: '2.abc|def' }), 'enc.json');
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.code).toBe('encrypted');
    }
  });

  it('rejects malformed JSON and missing items array', () => {
    const badJson = parseBitwardenJson('{oops', 'bad.json');
    expect(badJson.ok).toBe(false);
    if (!badJson.ok) expect(badJson.code).toBe('invalid_json');

    const badSchema = parseBitwardenJson(JSON.stringify({ folders: [] }), 'schema.json');
    expect(badSchema.ok).toBe(false);
    if (!badSchema.ok) expect(badSchema.code).toBe('invalid_schema');
  });

  it('preserves duplicate and missing IDs without overwriting items', () => {
    const raw = JSON.stringify({
      encrypted: false,
      items: [
        { id: 'dup-1', type: 1, name: 'First Dup', login: { username: 'a', password: 'pw1' } },
        { id: 'dup-1', type: 1, name: 'Second Dup', login: { username: 'b', password: 'pw2' } },
        { id: null, type: 2, name: 'No ID One', notes: 'x' },
        { type: 2, name: 'No ID Two', notes: 'y' },
      ],
    });
    const res = parseBitwardenJson(raw, 'dups.json');
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.data.items).toHaveLength(4);
    expect(new Set(res.data.items.map((i) => i.key)).size).toBe(4);
    expect(res.data.duplicateIdWarnings).toHaveLength(2);
  });

  it('maps org collections and separates Trash items', () => {
    const raw = JSON.stringify({
      encrypted: false,
      collections: [{ id: 'col-1', name: 'Engineering' }],
      items: [
        {
          id: '1',
          type: 1,
          name: 'Prod DB',
          collectionIds: ['col-1'],
          revisionDate: '2026-12-01T00:00:00Z',
        },
        {
          id: '2',
          type: 1,
          name: 'Deleted One',
          deletedDate: '2026-12-10T00:00:00Z',
        },
      ],
    });
    const res = parseBitwardenJson(raw, 'org.json');
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.data.activeCount).toBe(1);
    expect(res.data.trashedCount).toBe(1);
    expect(res.data.items[0].collections).toEqual(['Engineering']);
    expect(res.data.items[1].isDeleted).toBe(true);
  });
});

describe('compareExports', () => {
  it('detects ID edits, fuzzy match, cross-type match, and folder changes on bundled fixtures', () => {
    const pOld = parseBitwardenJson(SAMPLE_OLD, 'old.json');
    const pNew = parseBitwardenJson(SAMPLE_NEW, 'new.json');
    expect(pOld.ok && pNew.ok).toBe(true);
    if (!pOld.ok || !pNew.ok) return;

    const diff = compareExports(pOld.data, pNew.data);
    expect(diff.folderDiff.renamed).toEqual([
      { id: 'f1a2b3c4-0000-0000-0000-000000000002', from: 'Social Media', to: 'Social' },
    ]);
    expect(diff.folderDiff.added.map((f) => f.name)).toEqual(['Streaming']);
    expect(diff.folderDiff.removed.map((f) => f.name)).toEqual(['Legacy Apps']);

    const netflix = diff.entries.find((e) => e.kind === 'fuzzy');
    expect(netflix).toBeDefined();
    expect(netflix?.nameB).toBe('Netflix');
    expect((netflix?.confidence ?? 0)).toBeGreaterThanOrEqual(0.55);

    expect(diff.summary.unchanged).toBe(1); // Bank of America
    expect(diff.summary.removed).toBe(1); // Old Forum Account
  });

  it('never leaks plaintext passwordHistory, hidden custom fields, or passwords in redacted fields/exports', () => {
    const pOld = parseBitwardenJson(SAMPLE_OLD, 'old.json');
    const pNew = parseBitwardenJson(SAMPLE_NEW, 'new.json');
    if (!pOld.ok || !pNew.ok) throw new Error('parse failed');

    const diff = compareExports(pOld.data, pNew.data);
    const gmail = diff.entries.find((e) => e.nameB === 'Google Mail');
    expect(gmail).toBeDefined();

    const pwChange = gmail?.changes.find((c) => c.field === 'login.password');
    expect(pwChange?.redactedA).not.toContain('MyGm@ilP4ss2024!');
    expect(pwChange?.redactedB).not.toContain('N3w$tronG_Gm@il2026!');

    const histChange = gmail?.changes.find((c) => c.field === 'passwordHistory');
    expect(histChange).toBeDefined();
    expect(histChange?.redactedA).not.toContain('OldGm@ilPass2022!');
    expect(histChange?.redactedB).not.toContain('MyGm@ilP4ss2024!');
    expect(histChange?.redactedB).not.toContain('OldGm@ilPass2022!');

    const fieldsChange = gmail?.changes.find((c) => c.field === 'fields');
    expect(fieldsChange?.redactedA).not.toContain('948271');
    expect(fieldsChange?.redactedB).not.toContain('619384');

    const notesChange = gmail?.changes.find((c) => c.field === 'notes');
    expect(notesChange?.redactedB).not.toContain('Passkey enabled');

    const html = buildRedactedHtmlReport({ comparison: diff });
    const json = buildRedactedDiffJson(diff);
    for (const secret of [
      'MyGm@ilP4ss2024!',
      'N3w$tronG_Gm@il2026!',
      'OldGm@ilPass2022!',
      '948271',
      '619384',
      'NEWTOTP3PXP',
      '4222222222222222',
    ]) {
      expect(html).not.toContain(secret);
      expect(json).not.toContain(secret);
    }
  });

  it('tracks strict changes to reprompt (0 vs 1) and secureNote.type (0 vs null)', () => {
    const a = parseBitwardenJson(
      JSON.stringify({
        encrypted: false,
        items: [{ id: 'x', type: 2, name: 'Note', reprompt: 0, secureNote: { type: 0 } }],
      })
    );
    const b = parseBitwardenJson(
      JSON.stringify({
        encrypted: false,
        items: [{ id: 'x', type: 2, name: 'Note', reprompt: 1, secureNote: { type: null } }],
      })
    );
    if (!a.ok || !b.ok) throw new Error('parse failed');
    const diff = compareExports(a.data, b.data);
    expect(diff.entries).toHaveLength(1);
    const fields = diff.entries[0].changes.map((c) => c.field);
    expect(fields).toContain('reprompt');
    expect(fields).toContain('secureNote.type');
  });

  it('performs 1-to-1 cross-type matching with accurate direction', () => {
    const a = parseBitwardenJson(
      JSON.stringify({
        encrypted: false,
        items: [
          { id: 'sn1', type: 2, name: 'Router Codes', notes: 'wifi-alpha-beta-gamma-delta\nbackup-99887766' },
        ],
      })
    );
    const b = parseBitwardenJson(
      JSON.stringify({
        encrypted: false,
        items: [
          {
            id: 'lg1',
            type: 1,
            name: 'Home Router',
            notes: 'wifi-alpha-beta-gamma-delta\nbackup-99887766',
            login: { username: 'admin', password: 'secret' },
          },
        ],
      })
    );
    if (!a.ok || !b.ok) throw new Error('parse failed');
    const diff = compareExports(a.data, b.data, { fuzzyThreshold: 0.9 });
    const ct = diff.entries.find((e) => e.kind === 'cross_type');
    expect(ct).toBeDefined();
    expect(ct?.directionLabel).toBe('Secure Note → Login');
  });

  it('auto-swaps baseline and compare when files are supplied newest-first', () => {
    const pOld = parseBitwardenJson(SAMPLE_OLD, 'old.json');
    const pNew = parseBitwardenJson(SAMPLE_NEW, 'new.json');
    if (!pOld.ok || !pNew.ok) throw new Error('parse failed');
    const diff = compareExports(pNew.data, pOld.data, { autoSwapChronology: true });
    expect(diff.autoSwapped).toBe(true);
    expect(diff.fileA).toBe('old.json');
    expect(diff.fileB).toBe('new.json');
  });

  it('computes accurate line-by-line notes diffs', () => {
    const lines = diffNoteLines('line1\nline2\nline3', 'line1\nline2-edited\nline3\nline4');
    expect(lines.some((l) => l.kind === 'remove' && l.text === 'line2')).toBe(true);
    expect(lines.some((l) => l.kind === 'add' && l.text === 'line2-edited')).toBe(true);
    expect(lines.some((l) => l.kind === 'add' && l.text === 'line4')).toBe(true);
  });
});

describe('auditVault & exporters', () => {
  it('audits 2FA, passkeys, reused passwords, duplicates, and excludes Trash from active metrics', async () => {
    const pNew = parseBitwardenJson(SAMPLE_NEW, 'new.json', new Date('2026-12-22T00:00:00Z'));
    if (!pNew.ok) throw new Error('parse failed');
    const audit = await auditVault(pNew.data, new Date('2026-12-22T00:00:00Z'));

    expect(audit.totalActive).toBe(11);
    expect(audit.totalTrashed).toBe(1);
    expect(audit.passkeyCount).toBe(1);
    expect(audit.reusedPasswordGroups).toHaveLength(1);
    expect(audit.reusedPasswordGroups[0].count).toBe(2); // Disney Plus, GitHub
    expect(audit.duplicateAccountGroups).toHaveLength(1); // johndoe-dev @ github.com
  });

  it('escapes HTML XSS payloads and neutralizes CSV formula injection', () => {
    const evil = parseBitwardenJson(
      JSON.stringify({
        encrypted: false,
        items: [
          {
            id: 'evil-1',
            type: 1,
            name: '=CMD|"/c calc"!A0 <script>alert(1)</script>',
            login: { username: '@admin', password: 'SuperSecretPassword!' },
          },
        ],
      }),
      'evil.json'
    );
    if (!evil.ok) throw new Error('parse failed');
    const html = buildRedactedHtmlReport({ primary: evil.data });
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).not.toContain('SuperSecretPassword!');

    const csv = buildCsvLedger(evil.data);
    expect(csv).toContain(`"'=CMD|`);
    expect(csv).toContain(`"'@admin"`);
    expect(csv).not.toContain('SuperSecretPassword!');
  });
});
