import type {
  BitwardenRawExport,
  BitwardenRawItem,
  NormalizedItem,
  ParsedExport,
  ParseResult,
} from './types';

export const TYPE_LABELS: Record<number, string> = {
  1: 'Login',
  2: 'Secure Note',
  3: 'Card',
  4: 'Identity',
};

export function getTypeLabel(typeCode: unknown): string {
  const num = Number(typeCode);
  return TYPE_LABELS[num] ?? `Unknown (${String(typeCode ?? '?')})`;
}

export function parseIsoDate(value: unknown): { iso: string | null; ms: number | null } {
  if (typeof value !== 'string' || !value.trim()) {
    return { iso: null, ms: null };
  }
  const text = value.trim();
  const parsed = Date.parse(text);
  if (Number.isNaN(parsed)) {
    return { iso: null, ms: null };
  }
  return { iso: new Date(parsed).toISOString(), ms: parsed };
}

export function extractDomain(rawUri: string): string {
  const trimmed = rawUri.trim();
  if (!trimmed) return '';
  if (trimmed.startsWith('androidapp://')) {
    return trimmed.slice('androidapp://'.length).split('/')[0]?.toLowerCase() ?? '';
  }
  try {
    const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)
      ? trimmed
      : `https://${trimmed}`;
    const url = new URL(candidate);
    return url.hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return '';
  }
}

export function safeExternalHref(rawUri: string): string | null {
  try {
    const url = new URL(rawUri);
    if (url.protocol === 'http:' || url.protocol === 'https:') {
      return url.href;
    }
  } catch {
    // non-URL or relative string
  }
  return null;
}

export function maskSecret(value: string | null | undefined): string {
  if (value == null || value === '') return '<empty>';
  if (value.length <= 4) return '••••';
  const head = value.slice(0, 2);
  const tail = value.slice(-2);
  const stars = '•'.repeat(Math.min(10, Math.max(4, value.length - 4)));
  return `${head}${stars}${tail}`;
}

export function evaluateCardExpiry(
  expMonth: string | null | undefined,
  expYear: string | null | undefined,
  now = new Date()
): 'ok' | 'expiring' | 'expired' | 'unknown' {
  const month = Number.parseInt(String(expMonth ?? ''), 10);
  let year = Number.parseInt(String(expYear ?? ''), 10);
  if (!Number.isFinite(month) || month < 1 || month > 12 || !Number.isFinite(year)) {
    return 'unknown';
  }
  if (year < 100) year += 2000;
  const currentYear = now.getFullYear();
  const currentMonth = now.getMonth() + 1;
  const monthsRemaining = (year - currentYear) * 12 + (month - currentMonth);
  if (monthsRemaining < 0) return 'expired';
  if (monthsRemaining <= 2) return 'expiring';
  return 'ok';
}

function getMedian(nums: number[]): number | null {
  if (nums.length === 0) return null;
  const sorted = [...nums].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 0) {
    return Math.round((sorted[mid - 1] + sorted[mid]) / 2);
  }
  return sorted[mid];
}

function normalizeUris(item: BitwardenRawItem): string[] {
  const rawUris = item.login?.uris;
  if (!Array.isArray(rawUris)) return [];
  const out: string[] = [];
  for (const entry of rawUris) {
    if (entry && typeof entry.uri === 'string' && entry.uri.trim()) {
      out.push(entry.uri.trim());
    }
  }
  return out;
}

export function parseBitwardenJson(
  rawText: string,
  fileName = 'export.json',
  now = new Date()
): ParseResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      code: 'invalid_json',
      message: `This file is not valid JSON (${msg}).`,
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      ok: false,
      code: 'invalid_schema',
      message: 'Expected a Bitwarden JSON export object.',
    };
  }

  const data = parsed as BitwardenRawExport;

  if (data.encrypted === true) {
    return {
      ok: false,
      code: 'encrypted',
      message:
        'This export is password-protected/encrypted. Export your vault as unencrypted JSON (.json) from Bitwarden Settings → Export Vault to inspect or compare it locally.',
    };
  }

  if (!Array.isArray(data.items)) {
    return {
      ok: false,
      code: 'invalid_schema',
      message:
        'Missing top-level "items" array. Make sure you selected a Bitwarden JSON export file.',
    };
  }

  const folders = new Map<string, string>();
  if (Array.isArray(data.folders)) {
    for (const f of data.folders) {
      if (f && typeof f.id === 'string' && f.id.trim()) {
        folders.set(f.id, typeof f.name === 'string' && f.name.trim() ? f.name : '(Unnamed folder)');
      }
    }
  }

  const collections = new Map<string, string>();
  if (Array.isArray(data.collections)) {
    for (const c of data.collections) {
      if (c && typeof c.id === 'string' && c.id.trim()) {
        collections.set(
          c.id,
          typeof c.name === 'string' && c.name.trim() ? c.name : '(Unnamed collection)'
        );
      }
    }
  }

  // Track ID counts first so duplicate/missing IDs never collide or overwrite data.
  const idCounts = new Map<string, number>();
  const idNames = new Map<string, string[]>();
  let missingIdCount = 0;
  const missingIdNames: string[] = [];

  for (const raw of data.items) {
    if (!raw || typeof raw !== 'object') continue;
    const rawId = typeof raw.id === 'string' && raw.id.trim() ? raw.id.trim() : null;
    const nm = typeof raw.name === 'string' && raw.name.trim() ? raw.name.trim() : '(Unnamed)';
    if (!rawId) {
      missingIdCount++;
      missingIdNames.push(nm);
    } else {
      idCounts.set(rawId, (idCounts.get(rawId) ?? 0) + 1);
      const list = idNames.get(rawId) ?? [];
      list.push(nm);
      idNames.set(rawId, list);
    }
  }

  const duplicateIdWarnings: ParsedExport['duplicateIdWarnings'] = [];
  if (missingIdCount > 0) {
    duplicateIdWarnings.push({ id: null, count: missingIdCount, names: missingIdNames });
  }
  for (const [id, count] of idCounts.entries()) {
    if (count > 1) {
      duplicateIdWarnings.push({ id, count, names: idNames.get(id) ?? [] });
    }
  }

  const seenIdIndex = new Map<string, number>();
  const items: NormalizedItem[] = [];
  const revTimes: number[] = [];
  let maxRevisionMs: number | null = null;
  let activeCount = 0;
  let trashedCount = 0;

  for (let i = 0; i < data.items.length; i++) {
    const raw = data.items[i];
    if (!raw || typeof raw !== 'object') continue;

    const rawId = typeof raw.id === 'string' && raw.id.trim() ? raw.id.trim() : null;
    let key: string;
    let idIssue: NormalizedItem['idIssue'] = null;

    if (!rawId) {
      key = `__missing_${i}`;
      idIssue = 'missing';
    } else if ((idCounts.get(rawId) ?? 0) > 1) {
      const occ = (seenIdIndex.get(rawId) ?? 0) + 1;
      seenIdIndex.set(rawId, occ);
      key = occ === 1 ? rawId : `${rawId}__dup_${occ}`;
      idIssue = 'duplicate';
    } else {
      key = rawId;
    }

    const name = typeof raw.name === 'string' && raw.name.trim() ? raw.name.trim() : '(Unnamed)';
    const typeCode = Number(raw.type ?? 0);
    const typeLabel = getTypeLabel(typeCode);
    const folderId = typeof raw.folderId === 'string' && raw.folderId.trim() ? raw.folderId : null;
    const folderName = folderId ? (folders.get(folderId) ?? '(Unknown folder)') : '(No folder)';

    const collectionNames = Array.isArray(raw.collectionIds)
      ? raw.collectionIds
          .filter((cid): cid is string => typeof cid === 'string' && cid.trim().length > 0)
          .map((cid) => collections.get(cid) ?? cid)
      : [];

    const username = typeof raw.login?.username === 'string' ? raw.login.username : '';
    const uris = normalizeUris(raw);
    const primaryDomain = uris.length > 0 ? extractDomain(uris[0]) : '';
    const password = typeof raw.login?.password === 'string' ? raw.login.password : '';
    const hasTotp = Boolean(typeof raw.login?.totp === 'string' && raw.login.totp.trim());
    const passkeyCount = Array.isArray(raw.login?.fido2Credentials)
      ? raw.login.fido2Credentials.length
      : 0;
    const notesStr = typeof raw.notes === 'string' ? raw.notes : '';
    const fields = Array.isArray(raw.fields) ? raw.fields : [];
    const hiddenFieldCount = fields.filter((f) => f && f.type === 1).length;
    const passwordHistoryCount = Array.isArray(raw.passwordHistory)
      ? raw.passwordHistory.length
      : 0;

    const creation = parseIsoDate(raw.creationDate);
    const revision = parseIsoDate(raw.revisionDate);
    const deleted = parseIsoDate(raw.deletedDate);

    if (revision.ms !== null) {
      revTimes.push(revision.ms);
      if (maxRevisionMs === null || revision.ms > maxRevisionMs) {
        maxRevisionMs = revision.ms;
      }
    }

    const isDeleted = deleted.ms !== null;
    if (isDeleted) trashedCount++;
    else activeCount++;

    let cardBrand: string | null = null;
    let cardLast4: string | null = null;
    let cardExpMonth: string | null = null;
    let cardExpYear: string | null = null;
    let cardStatus: NormalizedItem['cardStatus'] = null;

    if (raw.card && typeof raw.card === 'object') {
      cardBrand = raw.card.brand ? String(raw.card.brand) : null;
      const digits = String(raw.card.number ?? '').replace(/\D+/g, '');
      cardLast4 = digits.length >= 4 ? digits.slice(-4) : null;
      cardExpMonth = raw.card.expMonth ? String(raw.card.expMonth) : null;
      cardExpYear = raw.card.expYear ? String(raw.card.expYear) : null;
      cardStatus = evaluateCardExpiry(cardExpMonth, cardExpYear, now);
    }

    const searchText = [
      name,
      typeLabel,
      username,
      folderName,
      ...collectionNames,
      ...uris,
      primaryDomain,
      cardBrand ?? '',
      rawId ?? '',
    ]
      .join(' ')
      .toLowerCase();

    items.push({
      key,
      rawId,
      idIssue,
      name,
      typeCode,
      typeLabel,
      folderId,
      folderName,
      collections: collectionNames,
      favorite: Boolean(raw.favorite),
      reprompt: Number(raw.reprompt ?? 0),
      username,
      uris,
      primaryDomain,
      hasPassword: password.length > 0,
      passwordLength: password.length,
      hasTotp,
      hasPasskey: passkeyCount > 0,
      passkeyCount,
      hasNotes: notesStr.trim().length > 0,
      noteLineCount: notesStr.trim() ? notesStr.split(/\r?\n/).length : 0,
      customFieldCount: fields.length,
      hiddenFieldCount,
      passwordHistoryCount,
      isDeleted,
      creationDateIso: creation.iso,
      creationMs: creation.ms,
      revisionDateIso: revision.iso,
      revisionMs: revision.ms,
      deletedDateIso: deleted.iso,
      deletedMs: deleted.ms,
      cardBrand,
      cardLast4,
      cardExpMonth,
      cardExpYear,
      cardStatus,
      raw,
      searchText,
    });
  }

  return {
    ok: true,
    data: {
      fileName,
      items,
      folders,
      collections,
      duplicateIdWarnings,
      activeCount,
      trashedCount,
      medianRevisionMs: getMedian(revTimes),
      maxRevisionMs,
    },
  };
}
