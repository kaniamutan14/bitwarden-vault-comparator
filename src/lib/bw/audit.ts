import type { DuplicateGroup, NormalizedItem, ParsedExport, VaultAudit } from './types';

function normText(v: string): string {
  return v.replace(/\s+/g, ' ').trim().toLowerCase();
}

/**
 * Simple offline password weakness heuristic (returns boolean only — never exposes value).
 */
export function isWeakPassword(password: string): boolean {
  if (!password) return false;
  if (password.length < 10) return true;
  let classes = 0;
  if (/[a-z]/.test(password)) classes++;
  if (/[A-Z]/.test(password)) classes++;
  if (/[0-9]/.test(password)) classes++;
  if (/[^a-zA-Z0-9]/.test(password)) classes++;
  // Very short variety (e.g., 10-11 chars of only lowercase/digits)
  if (password.length < 14 && classes < 3) return true;
  return false;
}

/**
 * Hash password purely in memory so we can group reused passwords without
 * retaining or outputting plaintext keys anywhere in audit results.
 */
async function hashInMemory(value: string): Promise<string> {
  if (typeof globalThis.crypto?.subtle?.digest === 'function') {
    const bytes = new TextEncoder().encode(value);
    const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
    const arr = new Uint8Array(digest);
    let hex = '';
    for (let i = 0; i < arr.length; i++) {
      hex += arr[i].toString(16).padStart(2, '0');
    }
    return hex;
  }
  // Fallback non-cryptographic fingerprint only if SubtleCrypto is unavailable (e.g. non-HTTPS dev).
  let h1 = 0xdeadbeef ^ value.length;
  let h2 = 0x41c6ce57 ^ value.length;
  for (let i = 0; i < value.length; i++) {
    const ch = value.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  return `fb-${(h1 >>> 0).toString(16)}-${(h2 >>> 0).toString(16)}-${value.length}`;
}

export async function auditVault(parsed: ParsedExport, now = new Date()): Promise<VaultAudit> {
  const active = parsed.items.filter((i) => !i.isDeleted);
  const trashed = parsed.items.filter((i) => i.isDeleted);

  const byType: Record<string, number> = {};
  const domainCounts = new Map<string, number>();
  const accountDupMap = new Map<string, NormalizedItem[]>();
  const nameDupMap = new Map<string, NormalizedItem[]>();
  const pwHashMap = new Map<string, NormalizedItem[]>();

  let favorites = 0;
  let modified7d = 0;
  let modified30d = 0;
  let modified90d = 0;
  let noRevisionDate = 0;
  let noUsername = 0;
  let noUrl = 0;
  let noFolder = 0;
  let totalLogins = 0;
  let totpCount = 0;
  let passkeyCount = 0;
  const weakPasswordKeys: string[] = [];
  const expiredCards: NormalizedItem[] = [];
  const expiringCards: NormalizedItem[] = [];

  const nowMs = now.getTime();
  const ms7 = nowMs - 7 * 86_400_000;
  const ms30 = nowMs - 30 * 86_400_000;
  const ms90 = nowMs - 90 * 86_400_000;

  for (const item of active) {
    byType[item.typeLabel] = (byType[item.typeLabel] ?? 0) + 1;
    if (item.favorite) favorites++;
    if (!item.folderId) noFolder++;
    if (item.revisionMs === null) {
      noRevisionDate++;
    } else {
      if (item.revisionMs >= ms7) modified7d++;
      if (item.revisionMs >= ms30) modified30d++;
      if (item.revisionMs >= ms90) modified90d++;
    }

    if (item.typeCode === 1) {
      totalLogins++;
      if (!item.username) noUsername++;
      if (item.uris.length === 0) noUrl++;
      if (item.hasTotp) totpCount++;
      if (item.hasPasskey) passkeyCount += item.passkeyCount;

      const pw = item.raw.login?.password;
      if (typeof pw === 'string' && pw.length > 0) {
        if (isWeakPassword(pw)) {
          weakPasswordKeys.push(item.key);
        }
        const h = await hashInMemory(pw);
        const list = pwHashMap.get(h) ?? [];
        list.push(item);
        pwHashMap.set(h, list);
      }
    }

    if (item.typeCode === 3) {
      if (item.cardStatus === 'expired') expiredCards.push(item);
      else if (item.cardStatus === 'expiring') expiringCards.push(item);
    }

    if (item.primaryDomain) {
      domainCounts.set(item.primaryDomain, (domainCounts.get(item.primaryDomain) ?? 0) + 1);
    }

    // Heuristic 1: same username + domain (from v1 bitwarden_vault_report.py)
    const uNorm = normText(item.username);
    const dNorm = normText(item.primaryDomain);
    if (uNorm && dNorm) {
      const k = `${uNorm}|${dNorm}`;
      const list = accountDupMap.get(k) ?? [];
      list.push(item);
      accountDupMap.set(k, list);
    }

    // Heuristic 2: same name + username + type (from v1 compare_bw_exports.py)
    const nNorm = normText(item.name);
    if (nNorm) {
      const k = `${nNorm}|${uNorm}|${item.typeCode}`;
      const list = nameDupMap.get(k) ?? [];
      list.push(item);
      nameDupMap.set(k, list);
    }
  }

  const duplicateAccountGroups: DuplicateGroup[] = [];
  for (const [, items] of accountDupMap.entries()) {
    if (items.length > 1) {
      duplicateAccountGroups.push({
        kind: 'account',
        label: `${items[0].username} @ ${items[0].primaryDomain}`,
        items: items.sort((a, b) => (b.revisionMs ?? 0) - (a.revisionMs ?? 0)),
      });
    }
  }
  duplicateAccountGroups.sort((a, b) => b.items.length - a.items.length);

  const duplicateNameGroups: DuplicateGroup[] = [];
  for (const [, items] of nameDupMap.entries()) {
    if (items.length > 1) {
      const userLabel = items[0].username || 'no username';
      duplicateNameGroups.push({
        kind: 'exact_name',
        label: `${items[0].name} (${userLabel})`,
        items: items.sort((a, b) => (b.revisionMs ?? 0) - (a.revisionMs ?? 0)),
      });
    }
  }
  duplicateNameGroups.sort((a, b) => b.items.length - a.items.length);

  const reusedPasswordGroups: VaultAudit['reusedPasswordGroups'] = [];
  let reusedPasswordCount = 0;
  for (const [, items] of pwHashMap.entries()) {
    if (items.length > 1) {
      reusedPasswordCount += items.length;
      reusedPasswordGroups.push({
        count: items.length,
        items: items.sort((a, b) => a.name.localeCompare(b.name)),
      });
    }
  }
  reusedPasswordGroups.sort((a, b) => b.count - a.count);

  const topDomains = [...domainCounts.entries()]
    .map(([domain, count]) => ({ domain, count }))
    .sort((a, b) => b.count - a.count || a.domain.localeCompare(b.domain))
    .slice(0, 16);

  return {
    totalActive: active.length,
    totalTrashed: trashed.length,
    totalLogins,
    byType,
    favorites,
    modified7d,
    modified30d,
    modified90d,
    noRevisionDate,
    noUsername,
    noUrl,
    noFolder,
    totpCount,
    totpCoveragePct: totalLogins > 0 ? Math.round((totpCount / totalLogins) * 100) : 0,
    passkeyCount,
    weakPasswordCount: weakPasswordKeys.length,
    weakPasswordKeys,
    reusedPasswordGroups,
    reusedPasswordCount,
    expiredCards,
    expiringCards,
    duplicateAccountGroups,
    duplicateNameGroups,
    topDomains,
    uniqueDomains: domainCounts.size,
  };
}
