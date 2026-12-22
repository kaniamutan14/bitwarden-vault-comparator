import { auditVault } from '../lib/bw/audit';
import { compareExports, type CompareOptions } from '../lib/bw/diff';
import { DEMO_NEW_NAME, DEMO_OLD_NAME, getDemoNewJson, getDemoOldJson } from '../lib/bw/demoData';
import {
  buildCsvLedger,
  buildRedactedDiffJson,
  buildRedactedHtmlReport,
  downloadTextFile,
  formatLocalDate,
} from '../lib/bw/exporters';
import { maskSecret, parseBitwardenJson, safeExternalHref } from '../lib/bw/parser';
import type {
  ComparisonResult,
  DiffEntry,
  FieldChange,
  NormalizedItem,
  ParsedExport,
  VaultAudit,
} from '../lib/bw/types';
import type { WorkerRequest, WorkerResponse } from '../lib/bw/worker';

// ──────────────────────────────────────────────────────────────────────
// Safe DOM helpers (zero innerHTML with untrusted vault data!)
// ──────────────────────────────────────────────────────────────────────

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string | number | boolean | undefined>,
  children?: Array<Node | string | null | undefined>
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === false) continue;
      if (v === true) node.setAttribute(k, '');
      else node.setAttribute(k, String(v));
    }
  }
  if (children) {
    for (const child of children) {
      if (child === null || child === undefined) continue;
      node.append(typeof child === 'string' ? document.createTextNode(child) : child);
    }
  }
  return node;
}

function clear(node: Element): void {
  node.replaceChildren();
}

function byId<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing element #${id}`);
  return node as T;
}

function formatRelativeDate(ms: number | null): string {
  if (ms === null) return 'Unknown';
  const diffSec = Math.round((Date.now() - ms) / 1000);
  const abs = Math.abs(diffSec);
  if (abs < 60) return 'just now';
  const rtf = typeof Intl !== 'undefined' && Intl.RelativeTimeFormat
    ? new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' })
    : null;
  const units: Array<[Intl.RelativeTimeFormatUnit, number]> = [
    ['year', 31_536_000],
    ['month', 2_592_000],
    ['day', 86_400],
    ['hour', 3_600],
    ['minute', 60],
  ];
  for (const [unit, size] of units) {
    if (abs >= size) {
      const val = Math.round(-diffSec / size);
      return rtf ? rtf.format(val, unit) : `${Math.abs(val)} ${unit}${Math.abs(val) === 1 ? '' : 's'} ago`;
    }
  }
  return 'Unknown';
}

// ──────────────────────────────────────────────────────────────────────
// State & Worker management
// ──────────────────────────────────────────────────────────────────────

type TabName = 'explore' | 'compare' | 'audit';
type QuickFilter = 'all' | 'login' | 'note' | 'card' | 'identity' | 'totp' | 'passkey' | 'favorite' | 'trash';

const state = {
  rawA: null as { text: string; name: string } | null,
  rawB: null as { text: string; name: string } | null,
  parsedA: null as ParsedExport | null,
  parsedB: null as ParsedExport | null,
  audit: null as VaultAudit | null,
  comparison: null as ComparisonResult | null,
  activeTab: 'explore' as TabName,
  fuzzyThreshold: 0.55,
  // Explore filters
  exploreFilter: 'all' as QuickFilter,
  exploreLimit: 50,
  // Compare filters
  compareKindFilter: 'all' as 'all' | DiffEntry['kind'],
  compareLimit: 40,
  // Privacy reveal toggle (auto-locks after 60s)
  revealUnlocked: false,
  revealCountdown: 0,
  revealTimerId: null as number | null,
  // Active detail context for re-rendering on unlock/lock
  activeDetail: null as
    | { kind: 'item'; item: NormalizedItem }
    | { kind: 'diff'; entry: DiffEntry }
    | null,
};

let worker: Worker | null = null;
let workerSeq = 0;
const pendingWorker = new Map<
  number,
  { resolve: (res: WorkerResponse) => void; reject: (err: Error) => void }
>();

function getWorker(): Worker | null {
  if (typeof Worker === 'undefined') return null;
  if (!worker) {
    try {
      worker = new Worker(new URL('../lib/bw/worker.ts', import.meta.url), { type: 'module' });
      worker.addEventListener('message', (event: MessageEvent<WorkerResponse>) => {
        const entry = pendingWorker.get(event.data.id);
        if (!entry) return;
        pendingWorker.delete(event.data.id);
        entry.resolve(event.data);
      });
      worker.addEventListener('error', (err) => {
        for (const entry of pendingWorker.values()) {
          entry.reject(new Error(err.message || 'Worker error'));
        }
        pendingWorker.clear();
        worker?.terminate();
        worker = null;
      });
    } catch {
      return null;
    }
  }
  return worker;
}

type AnalysisRequest =
  | { type: 'analyze_single'; text: string; fileName: string }
  | {
      type: 'compare';
      textA: string;
      fileNameA: string;
      textB: string;
      fileNameB: string;
      options?: CompareOptions;
    };

async function runAnalysis(req: AnalysisRequest): Promise<WorkerResponse> {
  const w = getWorker();
  if (w) {
    const id = ++workerSeq;
    try {
      return await new Promise<WorkerResponse>((resolve, reject) => {
        pendingWorker.set(id, { resolve, reject });
        w.postMessage({ ...req, id } as WorkerRequest);
      });
    } catch {
      // Fallback to main thread if worker failed to load
    }
  }
  const id = ++workerSeq;
  if (req.type === 'analyze_single') {
    const res = parseBitwardenJson(req.text, req.fileName);
    if (!res.ok) return { id, ok: false, code: res.code, message: res.message };
    const audit = await auditVault(res.data);
    return { id, ok: true, kind: 'single', parsed: res.data, audit };
  }
  const resA = parseBitwardenJson(req.textA, req.fileNameA);
  if (!resA.ok) {
    return { id, ok: false, code: resA.code, message: `Baseline (${req.fileNameA}): ${resA.message}` };
  }
  const resB = parseBitwardenJson(req.textB, req.fileNameB);
  if (!resB.ok) {
    return { id, ok: false, code: resB.code, message: `Compare (${req.fileNameB}): ${resB.message}` };
  }
  const comparison = compareExports(resA.data, resB.data, req.options);
  const newer = comparison.autoSwapped ? resA.data : resB.data;
  const auditB = await auditVault(newer);
  return {
    id,
    ok: true,
    kind: 'compare',
    parsedA: comparison.autoSwapped ? resB.data : resA.data,
    parsedB: newer,
    auditB,
    comparison,
  };
}

// ──────────────────────────────────────────────────────────────────────
// DOM references
// ──────────────────────────────────────────────────────────────────────

const errorBanner = byId('errorBanner');
const errorBannerText = byId('errorBannerText');
const loadingBanner = byId('loadingBanner');
const loadingText = byId('loadingText');
const welcomeView = byId('welcomeView');
const workspaceView = byId('workspaceView');
const fileInputSmart = byId<HTMLInputElement>('fileInputSmart');
const fileInputSecond = byId<HTMLInputElement>('fileInputSecond');
const privacyToggleBtn = byId<HTMLButtonElement>('privacyToggleBtn');
const privacyToggleLabel = byId('privacyToggleLabel');
const clearSessionBtn = byId<HTMLButtonElement>('clearSessionBtn');
const themeToggleBtn = byId<HTMLButtonElement>('themeToggleBtn');
const themeIcon = byId('themeIcon');
const detailDialog = byId<HTMLDialogElement>('detailDialog');
const detailDialogBadges = byId('detailDialogBadges');
const detailDialogTitle = byId('detailDialogTitle');
const detailDialogBody = byId('detailDialogBody');

// ──────────────────────────────────────────────────────────────────────
// UI Helpers: Errors, Loading, Theme, Privacy Lock
// ──────────────────────────────────────────────────────────────────────

function showError(msg: string): void {
  errorBannerText.textContent = msg;
  errorBanner.classList.remove('hidden');
}

function hideError(): void {
  errorBanner.classList.add('hidden');
}

function setLoading(active: boolean, text = 'Analyzing backup locally…'): void {
  loadingText.textContent = text;
  loadingBanner.classList.toggle('hidden', !active);
}

function updateThemeButton(): void {
  const mode = document.documentElement.dataset.theme ?? 'system';
  if (mode === 'light') {
    themeIcon.textContent = '☀';
    themeToggleBtn.title = 'Theme: Light (tap to switch)';
  } else if (mode === 'dark') {
    themeIcon.textContent = '☾';
    themeToggleBtn.title = 'Theme: Dark (tap to switch)';
  } else {
    themeIcon.textContent = '◐';
    themeToggleBtn.title = 'Theme: System (tap to switch)';
  }
}

function cycleTheme(): void {
  const cur = document.documentElement.dataset.theme ?? 'system';
  const next = cur === 'system' ? 'dark' : cur === 'dark' ? 'light' : 'system';
  if (next === 'system') {
    delete document.documentElement.dataset.theme;
  } else {
    document.documentElement.dataset.theme = next;
  }
  try {
    localStorage.setItem('vs-theme', next);
  } catch {
    // ignore storage errors
  }
  updateThemeButton();
}

function lockSensitiveValues(): void {
  state.revealUnlocked = false;
  state.revealCountdown = 0;
  if (state.revealTimerId !== null) {
    window.clearInterval(state.revealTimerId);
    state.revealTimerId = null;
  }
  privacyToggleBtn.classList.remove('btn-unlocked');
  privacyToggleBtn.querySelector('span')?.replaceWith(document.createTextNode('🔒'));
  privacyToggleLabel.textContent = 'Safe Mode';
  if (state.comparison) renderCompareList();
  if (detailDialog.open && state.activeDetail) {
    openActiveDetail();
  }
}

function togglePrivacyMode(): void {
  if (state.revealUnlocked) {
    lockSensitiveValues();
    return;
  }
  const ok = window.confirm(
    'Unlock sensitive values (passwords, TOTP secrets, CVVs, notes, hidden fields, password history) in this browser tab?\n\nSafe Mode will automatically re-lock after 60 seconds. Exported reports always stay redacted.'
  );
  if (!ok) return;
  state.revealUnlocked = true;
  state.revealCountdown = 60;
  privacyToggleBtn.classList.add('btn-unlocked');
  privacyToggleBtn.querySelector('span')?.replaceWith(document.createTextNode('🔓'));
  privacyToggleLabel.textContent = `Unlocked (${state.revealCountdown}s)`;

  state.revealTimerId = window.setInterval(() => {
    state.revealCountdown--;
    if (state.revealCountdown <= 0) {
      lockSensitiveValues();
    } else {
      privacyToggleLabel.textContent = `Unlocked (${state.revealCountdown}s)`;
    }
  }, 1000);

  if (state.comparison) renderCompareList();
  if (detailDialog.open && state.activeDetail) {
    openActiveDetail();
  }
}

function clearSession(): void {
  lockSensitiveValues();
  state.rawA = null;
  state.rawB = null;
  state.parsedA = null;
  state.parsedB = null;
  state.audit = null;
  state.comparison = null;
  state.activeDetail = null;
  state.exploreFilter = 'all';
  state.compareKindFilter = 'all';
  fileInputSmart.value = '';
  fileInputSecond.value = '';
  if (detailDialog.open) detailDialog.close();
  hideError();
  welcomeView.classList.remove('hidden');
  workspaceView.classList.add('hidden');
  privacyToggleBtn.classList.add('hidden');
  clearSessionBtn.classList.add('hidden');
}

// ──────────────────────────────────────────────────────────────────────
// Loading flows
// ──────────────────────────────────────────────────────────────────────

async function loadSingle(text: string, name: string): Promise<void> {
  hideError();
  setLoading(true, `Reading ${name}…`);
  const res = await runAnalysis({ type: 'analyze_single', text, fileName: name });
  setLoading(false);
  if (!res.ok) {
    showError(res.message);
    return;
  }
  if (res.kind !== 'single') return;

  lockSensitiveValues();
  state.rawA = { text, name };
  state.rawB = null;
  state.parsedA = null;
  state.parsedB = res.parsed;
  state.audit = res.audit;
  state.comparison = null;
  state.exploreFilter = 'all';
  state.exploreLimit = 50;
  state.activeTab = 'explore';
  renderWorkspace();
}

async function loadPair(
  textA: string,
  nameA: string,
  textB: string,
  nameB: string,
  autoSwapChronology = true
): Promise<void> {
  hideError();
  setLoading(true, `Comparing ${nameA} and ${nameB}…`);
  const res = await runAnalysis({
    type: 'compare',
    textA,
    fileNameA: nameA,
    textB,
    fileNameB: nameB,
    options: {
      fuzzyThreshold: state.fuzzyThreshold,
      autoSwapChronology,
      includeTrash: true,
    },
  });
  setLoading(false);
  if (!res.ok) {
    showError(res.message);
    return;
  }
  if (res.kind !== 'compare') return;

  lockSensitiveValues();
  if (res.comparison.autoSwapped) {
    state.rawA = { text: textB, name: nameB };
    state.rawB = { text: textA, name: nameA };
  } else {
    state.rawA = { text: textA, name: nameA };
    state.rawB = { text: textB, name: nameB };
  }
  state.parsedA = res.parsedA;
  state.parsedB = res.parsedB;
  state.audit = res.auditB;
  state.comparison = res.comparison;
  state.compareKindFilter = 'all';
  state.compareLimit = 40;
  state.exploreLimit = 50;
  state.activeTab = 'compare';
  renderWorkspace();
}

async function handleFiles(fileList: FileList | File[]): Promise<void> {
  const files = Array.from(fileList).filter((f) => f.size >= 0);
  if (files.length === 0) return;

  try {
    if (files.length >= 2) {
      const [tA, tB] = await Promise.all([files[0].text(), files[1].text()]);
      await loadPair(tA, files[0].name, tB, files[1].name, true);
    } else if (state.rawB && !state.rawA) {
      // Single file dropped while already exploring one -> transition to Compare
      const t = await files[0].text();
      await loadPair(state.rawB.text, state.rawB.name, t, files[0].name, true);
    } else {
      const t = await files[0].text();
      await loadSingle(t, files[0].name);
    }
  } catch (err) {
    setLoading(false);
    showError(`Could not read file: ${err instanceof Error ? err.message : String(err)}`);
  }
}

async function handleSecondFile(fileList: FileList | null): Promise<void> {
  if (!fileList || fileList.length === 0) return;
  const f = fileList[0];
  try {
    const t = await f.text();
    if (state.rawB) {
      await loadPair(state.rawB.text, state.rawB.name, t, f.name, true);
    } else {
      await loadSingle(t, f.name);
    }
  } catch (err) {
    showError(`Could not read file: ${err instanceof Error ? err.message : String(err)}`);
  }
}

// ──────────────────────────────────────────────────────────────────────
// Rendering: Workspace Shell & Tabs
// ──────────────────────────────────────────────────────────────────────

function setActiveTab(tab: TabName): void {
  state.activeTab = tab;
  const map: Array<[TabName, string, string]> = [
    ['explore', 'tabExplore', 'panelExplore'],
    ['compare', 'tabCompare', 'panelCompare'],
    ['audit', 'tabAudit', 'panelAudit'],
  ];
  for (const [name, btnId, panelId] of map) {
    const isActive = name === tab;
    byId(btnId).setAttribute('aria-selected', String(isActive));
    byId(panelId).classList.toggle('hidden', !isActive);
  }
}

function renderWorkspace(): void {
  welcomeView.classList.add('hidden');
  workspaceView.classList.remove('hidden');
  privacyToggleBtn.classList.remove('hidden');
  clearSessionBtn.classList.remove('hidden');

  // File chips
  const fileBadges = byId('fileBadges');
  clear(fileBadges);
  if (state.parsedA && state.parsedB) {
    fileBadges.append(
      el('span', { class: 'file-chip' }, [
        el('span', { class: 'pill pill-rem' }, ['A']),
        el('span', { class: 'file-chip-name', title: state.parsedA.fileName }, [state.parsedA.fileName]),
        el('span', { class: 'file-chip-meta' }, [`(${state.parsedA.items.length})`]),
      ]),
      el('span', { 'aria-hidden': 'true', style: 'color:var(--muted);font-weight:700;' }, ['→']),
      el('span', { class: 'file-chip' }, [
        el('span', { class: 'pill pill-add' }, ['B']),
        el('span', { class: 'file-chip-name', title: state.parsedB.fileName }, [state.parsedB.fileName]),
        el('span', { class: 'file-chip-meta' }, [`(${state.parsedB.items.length})`]),
      ])
    );
  } else if (state.parsedB) {
    fileBadges.append(
      el('span', { class: 'file-chip' }, [
        el('span', { class: 'file-chip-name', title: state.parsedB.fileName }, [state.parsedB.fileName]),
        el('span', { class: 'file-chip-meta' }, [`${state.parsedB.items.length} items`]),
      ])
    );
  }

  byId('swapFilesBtn').classList.toggle('hidden', !state.comparison);
  byId('exportJsonBtn').classList.toggle('hidden', !state.comparison);
  byId('addSecondFileBtn').textContent = state.comparison ? '＋ New 2nd file' : '＋ Compare 2nd file';

  // Tab counts
  byId('exploreTabCount').textContent = String(state.parsedB?.items.length ?? 0);
  byId('compareTabCount').textContent = state.comparison
    ? String(state.comparison.summary.totalDiffs)
    : '—';
  const issueCount = state.audit
    ? state.audit.reusedPasswordGroups.length +
      state.audit.weakPasswordCount +
      state.audit.expiredCards.length +
      state.audit.duplicateAccountGroups.length
    : 0;
  byId('auditTabCount').textContent = String(issueCount);

  // Warnings
  const warningsContainer = byId('warningsContainer');
  clear(warningsContainer);
  if (state.comparison?.autoSwapped) {
    warningsContainer.append(
      el('div', { class: 'banner banner-info' }, [
        'Auto-ordered chronologically: older backup placed as Baseline A and newer backup as Compare B. Tap Swap A/B to reverse.',
      ])
    );
  }
  const allWarnings = state.comparison
    ? state.comparison.warnings
    : (state.parsedB?.duplicateIdWarnings ?? []).map((w) =>
        w.id
          ? `Backup has ${w.count} items sharing ID "${w.id}" (${w.names.join(', ')}). Preserved safely.`
          : `Backup has ${w.count} item(s) missing an ID (${w.names.join(', ')}). Preserved safely.`
      );
  for (const w of allWarnings.slice(0, 4)) {
    warningsContainer.append(el('div', { class: 'banner banner-warn' }, [w]));
  }

  populateExploreFolders();
  renderExploreChips();
  renderExploreList();
  renderCompareSection();
  renderAuditSection();
  setActiveTab(state.activeTab);
}

// ──────────────────────────────────────────────────────────────────────
// Rendering: Explore & Sort Tab
// ──────────────────────────────────────────────────────────────────────

function populateExploreFolders(): void {
  const select = byId<HTMLSelectElement>('exploreFolder');
  const prev = select.value;
  clear(select);
  select.append(el('option', { value: '' }, ['All folders']));
  if (!state.parsedB) return;
  const folders = [...new Set(state.parsedB.items.map((i) => i.folderName))].sort((a, b) =>
    a.localeCompare(b)
  );
  for (const f of folders) {
    select.append(el('option', { value: f }, [f]));
  }
  if (folders.includes(prev)) select.value = prev;
}

function renderExploreChips(): void {
  const container = byId('exploreChips');
  clear(container);
  const items = state.parsedB?.items ?? [];
  const defs: Array<{ key: QuickFilter; label: string; count: number }> = [
    { key: 'all', label: 'Active', count: items.filter((i) => !i.isDeleted).length },
    { key: 'login', label: 'Logins', count: items.filter((i) => !i.isDeleted && i.typeCode === 1).length },
    { key: 'note', label: 'Notes', count: items.filter((i) => !i.isDeleted && i.typeCode === 2).length },
    { key: 'card', label: 'Cards', count: items.filter((i) => !i.isDeleted && i.typeCode === 3).length },
    { key: 'identity', label: 'IDs', count: items.filter((i) => !i.isDeleted && i.typeCode === 4).length },
    { key: 'totp', label: '🔐 2FA', count: items.filter((i) => !i.isDeleted && i.hasTotp).length },
    { key: 'passkey', label: '🪪 Passkeys', count: items.filter((i) => !i.isDeleted && i.hasPasskey).length },
    { key: 'favorite', label: '★ Favorites', count: items.filter((i) => !i.isDeleted && i.favorite).length },
    { key: 'trash', label: '🗑 Trash', count: items.filter((i) => i.isDeleted).length },
  ];
  for (const d of defs) {
    if (d.key !== 'all' && d.count === 0) continue;
    const btn = el(
      'button',
      {
        type: 'button',
        class: `filter-chip${state.exploreFilter === d.key ? ' is-active' : ''}`,
      },
      [`${d.label} (${d.count})`]
    );
    btn.addEventListener('click', () => {
      state.exploreFilter = d.key;
      state.exploreLimit = 50;
      renderExploreChips();
      renderExploreList();
    });
    container.append(btn);
  }
}

function getFilteredExploreItems(): NormalizedItem[] {
  if (!state.parsedB) return [];
  const q = byId<HTMLInputElement>('exploreSearch').value.trim().toLowerCase();
  const folder = byId<HTMLSelectElement>('exploreFolder').value;
  const recentVal = Number(byId<HTMLSelectElement>('exploreRecent').value);
  const sortMode = byId<HTMLSelectElement>('exploreSort').value;

  const cutoff = recentVal > 0 ? Date.now() - recentVal * 86_400_000 : null;

  const filtered = state.parsedB.items.filter((it) => {
    if (state.exploreFilter === 'trash') {
      if (!it.isDeleted) return false;
    } else {
      if (it.isDeleted) return false;
      if (state.exploreFilter === 'login' && it.typeCode !== 1) return false;
      if (state.exploreFilter === 'note' && it.typeCode !== 2) return false;
      if (state.exploreFilter === 'card' && it.typeCode !== 3) return false;
      if (state.exploreFilter === 'identity' && it.typeCode !== 4) return false;
      if (state.exploreFilter === 'totp' && !it.hasTotp) return false;
      if (state.exploreFilter === 'passkey' && !it.hasPasskey) return false;
      if (state.exploreFilter === 'favorite' && !it.favorite) return false;
    }

    if (folder && it.folderName !== folder) return false;
    if (recentVal === -1 && it.revisionMs !== null) return false;
    if (cutoff !== null && (it.revisionMs === null || it.revisionMs < cutoff)) return false;
    if (q && !it.searchText.includes(q)) return false;
    return true;
  });

  filtered.sort((a, b) => {
    switch (sortMode) {
      case 'modified_asc':
        return (a.revisionMs ?? Infinity) - (b.revisionMs ?? Infinity);
      case 'created_desc':
        return (b.creationMs ?? -Infinity) - (a.creationMs ?? -Infinity);
      case 'name_asc':
        return a.name.localeCompare(b.name, undefined, { numeric: true });
      case 'name_desc':
        return b.name.localeCompare(a.name, undefined, { numeric: true });
      case 'username_asc':
        return (a.username || '~~~').localeCompare(b.username || '~~~', undefined, { numeric: true });
      case 'modified_desc':
      default:
        return (b.revisionMs ?? -Infinity) - (a.revisionMs ?? -Infinity);
    }
  });

  return filtered;
}

function renderExploreList(): void {
  const tbody = byId('exploreTableBody');
  const empty = byId('exploreEmpty');
  const moreWrap = byId('exploreMoreWrap');
  const countText = byId('exploreCountText');
  clear(tbody);

  const items = getFilteredExploreItems();
  const visible = items.slice(0, state.exploreLimit);
  countText.textContent = `Showing ${visible.length.toLocaleString()} of ${items.length.toLocaleString()} items`;

  empty.classList.toggle('hidden', items.length > 0);
  moreWrap.classList.toggle('hidden', items.length <= state.exploreLimit);

  const frag = document.createDocumentFragment();
  for (const it of visible) {
    const securityBadges = el('div', { class: 'badge-group' });
    if (it.hasTotp) securityBadges.append(el('span', { class: 'pill pill-add' }, ['2FA']));
    if (it.hasPasskey) securityBadges.append(el('span', { class: 'pill pill-accent' }, ['Passkey']));
    if (it.cardStatus === 'expired') securityBadges.append(el('span', { class: 'pill pill-rem' }, ['Expired']));
    if (it.cardStatus === 'expiring') securityBadges.append(el('span', { class: 'pill pill-mod' }, ['Expiring']));
    if (it.reprompt > 0) securityBadges.append(el('span', { class: 'pill pill-mod' }, ['Reprompt']));
    if (it.isDeleted) securityBadges.append(el('span', { class: 'pill pill-rem' }, ['Trash']));
    if (it.favorite) securityBadges.append(el('span', { class: 'pill pill-mod' }, ['★']));
    if (securityBadges.childElementCount === 0) {
      securityBadges.append(el('span', { class: 'cell-sub' }, ['—']));
    }

    const row = el('tr', { tabindex: 0 }, [
      el('th', { scope: 'row' }, [
        el('div', undefined, [it.name]),
        it.username ? el('div', { class: 'cell-sub' }, [it.username]) : null,
        it.primaryDomain ? el('div', { class: 'cell-sub' }, [it.primaryDomain]) : null,
      ]),
      el('td', { 'data-label': 'Type' }, [el('span', { class: 'pill' }, [it.typeLabel])]),
      el('td', { 'data-label': 'Folder' }, [it.folderName]),
      el('td', { 'data-label': 'Security' }, [securityBadges]),
      el('td', { 'data-label': 'Modified' }, [
        el('div', { class: 'cell-mono' }, [formatRelativeDate(it.revisionMs)]),
        el('div', { class: 'cell-sub cell-mono' }, [
          it.revisionDateIso ? formatLocalDate(it.revisionDateIso) : 'No date',
        ]),
      ]),
    ]);

    const open = () => {
      state.activeDetail = { kind: 'item', item: it };
      openActiveDetail();
    };
    row.addEventListener('click', open);
    row.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        open();
      }
    });
    frag.append(row);
  }
  tbody.append(frag);
}

// ──────────────────────────────────────────────────────────────────────
// Rendering: Compare & Diff Tab
// ──────────────────────────────────────────────────────────────────────

const CATEGORY_LABEL: Record<string, string> = {
  password: '🔑 Password',
  totp: '🔐 2FA',
  name: '📝 Name',
  username: '👤 Username',
  uri: '🔗 URIs',
  notes: '📋 Notes',
  folder: '📁 Folder',
  card: '💳 Card',
  identity: '🪪 Identity',
  fields: '🔧 Custom Fields',
  history: '📜 History',
  passkey: '🗝 Passkey',
  trash: '🗑 Trash',
  meta: '⚙ Meta',
  type: '🔄 Type',
};

function renderCompareSection(): void {
  const emptyPrompt = byId('compareEmptyPrompt');
  const content = byId('compareContent');

  if (!state.comparison) {
    emptyPrompt.classList.remove('hidden');
    content.classList.add('hidden');
    return;
  }
  emptyPrompt.classList.add('hidden');
  content.classList.remove('hidden');

  const cmp = state.comparison;
  const s = cmp.summary;

  // Interactive KPI cards (click to filter by diff kind)
  const kpiWrap = byId('compareKpis');
  clear(kpiWrap);
  const kpis: Array<{
    kind: 'all' | DiffEntry['kind'];
    num: number;
    label: string;
    cls: string;
  }> = [
    { kind: 'all', num: s.totalDiffs, label: `All Diffs (${cmp.durationMs}ms)`, cls: 'kpi-accent' },
    { kind: 'added', num: s.added, label: 'Added in B', cls: 'kpi-add' },
    { kind: 'removed', num: s.removed, label: 'Removed from A', cls: 'kpi-rem' },
    { kind: 'modified', num: s.modified, label: 'Modified (ID)', cls: 'kpi-mod' },
    { kind: 'fuzzy', num: s.fuzzy, label: 'Fuzzy Matches', cls: 'kpi-accent' },
    { kind: 'cross_type', num: s.crossType, label: 'Cross-Type', cls: 'kpi-ct' },
  ];
  for (const k of kpis) {
    const btn = el(
      'button',
      {
        type: 'button',
        class: `kpi-card ${k.cls}${state.compareKindFilter === k.kind ? ' is-active' : ''}`,
      },
      [
        el('div', { class: 'kpi-num' }, [k.num.toLocaleString()]),
        el('div', { class: 'kpi-label' }, [k.label]),
      ]
    );
    btn.addEventListener('click', () => {
      state.compareKindFilter = k.kind;
      state.compareLimit = 40;
      renderCompareSection();
    });
    kpiWrap.append(btn);
  }

  // Folder & Collection Changes (fixes v1 HTML omission bug!)
  const folderPanel = byId('folderChangesPanel');
  const folderBody = byId('folderChangesBody');
  clear(folderBody);
  const fTotal = cmp.summary.folderChanges;
  if (fTotal === 0) {
    folderPanel.classList.add('hidden');
  } else {
    folderPanel.classList.remove('hidden');
    byId('folderChangesCount').textContent = String(fTotal);
    const list = el('div', { class: 'badge-group' });
    for (const r of cmp.folderDiff.renamed) {
      list.append(el('span', { class: 'pill pill-mod' }, [`Folder renamed: ${r.from} → ${r.to}`]));
    }
    for (const a of cmp.folderDiff.added) {
      list.append(el('span', { class: 'pill pill-add' }, [`+ Folder: ${a.name}`]));
    }
    for (const r of cmp.folderDiff.removed) {
      list.append(el('span', { class: 'pill pill-rem' }, [`− Folder: ${r.name}`]));
    }
    for (const r of cmp.collectionDiff.renamed) {
      list.append(el('span', { class: 'pill pill-mod' }, [`Collection renamed: ${r.from} → ${r.to}`]));
    }
    for (const a of cmp.collectionDiff.added) {
      list.append(el('span', { class: 'pill pill-add' }, [`+ Collection: ${a.name}`]));
    }
    for (const r of cmp.collectionDiff.removed) {
      list.append(el('span', { class: 'pill pill-rem' }, [`− Collection: ${r.name}`]));
    }
    folderBody.append(list);
  }

  renderCompareList();
}

function getFilteredDiffEntries(): DiffEntry[] {
  if (!state.comparison) return [];
  const q = byId<HTMLInputElement>('compareSearch').value.trim().toLowerCase();
  const cat = byId<HTMLSelectElement>('compareCategory').value;
  const sortMode = byId<HTMLSelectElement>('compareSort').value;

  const filtered = state.comparison.entries.filter((e) => {
    if (state.compareKindFilter !== 'all' && e.kind !== state.compareKindFilter) return false;
    if (cat && !e.categories.includes(cat as FieldChange['category'])) return false;
    if (q) {
      const hay = [
        e.name,
        e.nameA ?? '',
        e.nameB ?? '',
        e.username,
        e.folder,
        e.typeLabel,
        ...e.changes.map((c) => `${c.field} ${c.label}`),
      ]
        .join(' ')
        .toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const kindRank: Record<DiffEntry['kind'], number> = {
    cross_type: 0,
    fuzzy: 1,
    modified: 2,
    removed: 3,
    added: 4,
  };

  filtered.sort((a, b) => {
    switch (sortMode) {
      case 'modified_desc':
        return (b.revisionMs ?? -Infinity) - (a.revisionMs ?? -Infinity);
      case 'confidence_desc':
        return (b.confidence ?? -1) - (a.confidence ?? -1);
      case 'name_asc':
        return a.name.localeCompare(b.name, undefined, { numeric: true });
      case 'kind':
      default:
        return kindRank[a.kind] - kindRank[b.kind] || a.name.localeCompare(b.name);
    }
  });
  return filtered;
}

function renderFieldChangeRow(c: FieldChange, showRaw: boolean): HTMLElement {
  const valA = showRaw && c.rawA !== null ? c.rawA : c.redactedA;
  const valB = showRaw && c.rawB !== null ? c.rawB : c.redactedB;

  const row = el('div', { class: 'change-row' }, [
    el('div', { class: 'change-label' }, [
      el('span', undefined, [c.label]),
      c.sensitive
        ? el('span', { class: showRaw ? 'pill pill-mod' : 'pill' }, [showRaw ? 'Unlocked' : 'Masked'])
        : null,
    ]),
  ]);

  if (c.field === 'notes' && showRaw && c.noteDiff && c.noteDiff.length > 0) {
    const diffBox = el('div', { class: 'note-diff' });
    for (const line of c.noteDiff) {
      const prefix = line.kind === 'add' ? '+ ' : line.kind === 'remove' ? '− ' : '  ';
      diffBox.append(el('div', { class: `note-line ${line.kind}` }, [`${prefix}${line.text}`]));
    }
    row.append(diffBox);
  } else {
    row.append(
      el('div', { class: 'change-pair' }, [
        el('div', { class: 'val-box val-a' }, [`A: ${valA}`]),
        el('div', { class: 'val-box val-b' }, [`B: ${valB}`]),
      ])
    );
  }
  return row;
}

function renderCompareList(): void {
  const list = byId('compareList');
  const empty = byId('compareEmpty');
  const moreWrap = byId('compareMoreWrap');
  const countText = byId('compareCountText');
  clear(list);

  const entries = getFilteredDiffEntries();
  const visible = entries.slice(0, state.compareLimit);
  countText.textContent = `Showing ${visible.length} of ${entries.length} differences · ${state.comparison?.summary.unchanged ?? 0} unchanged`;

  empty.classList.toggle('hidden', entries.length > 0);
  moreWrap.classList.toggle('hidden', entries.length <= state.compareLimit);

  const kindPillMeta: Record<DiffEntry['kind'], { label: string; cls: string }> = {
    added: { label: '＋ ADDED', cls: 'pill-add' },
    removed: { label: '− REMOVED', cls: 'pill-rem' },
    modified: { label: '✎ MODIFIED', cls: 'pill-mod' },
    fuzzy: { label: '≈ FUZZY MATCH', cls: 'pill-accent' },
    cross_type: { label: '⇄ CROSS-TYPE', cls: 'pill-ct' },
  };

  const frag = document.createDocumentFragment();
  for (const e of visible) {
    const meta = kindPillMeta[e.kind];
    const badges = el('div', { class: 'badge-group' }, [
      el('span', { class: `pill ${meta.cls}` }, [meta.label]),
      el('span', { class: 'pill' }, [e.typeLabel]),
    ]);
    if (e.confidence !== undefined) {
      badges.append(el('span', { class: 'pill pill-accent' }, [`${Math.round(e.confidence * 100)}% match`]));
    }
    for (const cat of e.categories.slice(0, 4)) {
      badges.append(el('span', { class: 'pill' }, [CATEGORY_LABEL[cat] ?? cat]));
    }
    if (e.categories.length > 4) {
      badges.append(el('span', { class: 'pill' }, [`+${e.categories.length - 4}`]));
    }

    const inspectBtn = el('button', { type: 'button', class: 'btn btn-sm' }, ['Inspect']);
    inspectBtn.addEventListener('click', () => {
      state.activeDetail = { kind: 'diff', entry: e };
      openActiveDetail();
    });

    const card = el('article', { class: `diff-card kind-${e.kind}` }, [
      el('div', { class: 'diff-card-head' }, [
        el('div', { style: 'min-inline-size:0;' }, [
          badges,
          el('h3', { class: 'diff-title' }, [
            e.nameA && e.nameB && e.nameA !== e.nameB && e.kind !== 'cross_type'
              ? `${e.nameA} → ${e.nameB}`
              : e.name,
          ]),
          el('div', { class: 'diff-sub' }, [
            [e.username || null, e.folder, e.revisionMs ? `Modified ${formatRelativeDate(e.revisionMs)}` : null]
              .filter(Boolean)
              .join(' · '),
          ]),
        ]),
        inspectBtn,
      ]),
    ]);

    if (e.changes.length > 0) {
      const chgWrap = el('div', { class: 'diff-changes' });
      for (const c of e.changes.slice(0, 4)) {
        chgWrap.append(renderFieldChangeRow(c, state.revealUnlocked));
      }
      if (e.changes.length > 4) {
        chgWrap.append(
          el('div', { class: 'cell-sub' }, [`+${e.changes.length - 4} more changed field(s) — tap Inspect.`])
        );
      }
      card.append(chgWrap);
    }

    frag.append(card);
  }
  list.append(frag);
}

// ──────────────────────────────────────────────────────────────────────
// Rendering: Vault Health Audit Tab
// ──────────────────────────────────────────────────────────────────────

function renderAuditSection(): void {
  const container = byId('auditContent');
  clear(container);
  const a = state.audit;
  if (!a) return;

  // 2FA Coverage banner
  const covPanel = el('div', { class: 'panel' }, [
    el('div', { class: 'panel-head' }, [
      el('h2', undefined, ['2FA / TOTP Coverage']),
      el('span', { class: `pill ${a.totpCoveragePct >= 70 ? 'pill-add' : a.totpCoveragePct >= 40 ? 'pill-mod' : 'pill-rem'}` }, [
        `${a.totpCoveragePct}% of logins`,
      ]),
    ]),
    el('div', { class: 'panel-body' }, [
      el('div', { class: 'coverage-track', role: 'progressbar', 'aria-valuenow': a.totpCoveragePct, 'aria-valuemin': 0, 'aria-valuemax': 100 }, [
        el('div', { class: 'coverage-fill', style: `width:${a.totpCoveragePct}%` }),
      ]),
      el('div', { class: 'cell-sub' }, [
        `${a.totpCount} of ${a.totalLogins} active logins have TOTP configured · ${a.passkeyCount} passkey(s) stored · ${a.modified30d} modified in last 30 days.`,
      ]),
    ]),
  ]);
  container.append(covPanel);

  // KPI cards
  const kpiGrid = el('div', { class: 'kpi-grid kpi-grid-4' }, [
    el('div', { class: 'kpi-card kpi-accent' }, [
      el('div', { class: 'kpi-num' }, [a.totalActive.toLocaleString()]),
      el('div', { class: 'kpi-label' }, [`Active items (${a.totalTrashed} in Trash)`]),
    ]),
    el('div', { class: `kpi-card ${a.reusedPasswordGroups.length > 0 ? 'kpi-rem' : 'kpi-add'}` }, [
      el('div', { class: 'kpi-num' }, [a.reusedPasswordGroups.length.toLocaleString()]),
      el('div', { class: 'kpi-label' }, [`Reused PW groups (${a.reusedPasswordCount} items)`]),
    ]),
    el('div', { class: `kpi-card ${a.weakPasswordCount > 0 ? 'kpi-mod' : 'kpi-add'}` }, [
      el('div', { class: 'kpi-num' }, [a.weakPasswordCount.toLocaleString()]),
      el('div', { class: 'kpi-label' }, ['Weak / short passwords']),
    ]),
    el('div', { class: `kpi-card ${a.expiredCards.length > 0 ? 'kpi-rem' : 'kpi-add'}` }, [
      el('div', { class: 'kpi-num' }, [(a.expiredCards.length + a.expiringCards.length).toLocaleString()]),
      el('div', { class: 'kpi-label' }, [`Cards expired (${a.expiredCards.length}) / soon (${a.expiringCards.length})`]),
    ]),
  ]);
  container.append(kpiGrid);

  const grid = el('div', { class: 'audit-grid' });

  // Reused password groups (zero plaintext!)
  const reusedPanel = el('div', { class: 'panel' }, [
    el('div', { class: 'panel-head' }, [
      el('h3', undefined, ['Reused Passwords (hashed in RAM)']),
      el('span', { class: `pill ${a.reusedPasswordGroups.length ? 'pill-rem' : 'pill-add'}` }, [
        String(a.reusedPasswordGroups.length),
      ]),
    ]),
    el('div', { class: 'panel-body' }, [
      a.reusedPasswordGroups.length === 0
        ? el('div', { class: 'cell-sub' }, ['No reused passwords detected across active logins.'])
        : el(
            'div',
            { class: 'group-list' },
            a.reusedPasswordGroups.map((g, idx) =>
              el('div', { class: 'group-card' }, [
                el('div', { class: 'group-title' }, [`Shared Group #${idx + 1} · ${g.count} logins`]),
                el(
                  'ul',
                  { class: 'group-members' },
                  g.items.map((it) =>
                    el('li', undefined, [`${it.name}${it.username ? ` (${it.username})` : ''}`])
                  )
                ),
              ])
            )
          ),
    ]),
  ]);

  // Duplicate accounts & names
  const dupPanel = el('div', { class: 'panel' }, [
    el('div', { class: 'panel-head' }, [
      el('h3', undefined, ['Possible Duplicates']),
      el('span', { class: 'pill' }, [String(a.duplicateAccountGroups.length + a.duplicateNameGroups.length)]),
    ]),
    el('div', { class: 'panel-body' }, [
      a.duplicateAccountGroups.length === 0 && a.duplicateNameGroups.length === 0
        ? el('div', { class: 'cell-sub' }, ['No likely duplicate entries detected.'])
        : el('div', { class: 'group-list' }, [
            ...a.duplicateAccountGroups.map((g) =>
              el('div', { class: 'group-card' }, [
                el('div', { class: 'group-title' }, [`Account: ${g.label}`]),
                el(
                  'ul',
                  { class: 'group-members' },
                  g.items.map((it) => el('li', undefined, [`${it.name} · ${formatRelativeDate(it.revisionMs)}`]))
                ),
              ])
            ),
            ...a.duplicateNameGroups.map((g) =>
              el('div', { class: 'group-card' }, [
                el('div', { class: 'group-title' }, [`Exact name: ${g.label}`]),
                el(
                  'ul',
                  { class: 'group-members' },
                  g.items.map((it) => el('li', undefined, [`${it.folderName} · ${formatRelativeDate(it.revisionMs)}`]))
                ),
              ])
            ),
          ]),
    ]),
  ]);

  // Top domains
  const maxDom = a.topDomains[0]?.count ?? 1;
  const domPanel = el('div', { class: 'panel' }, [
    el('div', { class: 'panel-head' }, [
      el('h3', undefined, ['Top Domains']),
      el('span', { class: 'pill' }, [`${a.uniqueDomains} unique`]),
    ]),
    el('div', { class: 'panel-body' }, [
      a.topDomains.length === 0
        ? el('div', { class: 'cell-sub' }, ['No website domains found.'])
        : el(
            'div',
            { class: 'domain-bars' },
            a.topDomains.map((d) =>
              el('div', { class: 'domain-row' }, [
                el('span', { style: 'overflow-wrap:anywhere;' }, [d.domain]),
                el('strong', { class: 'cell-mono' }, [String(d.count)]),
                el('div', { class: 'domain-bar' }, [
                  el('span', { style: `width:${Math.max(4, Math.round((d.count / maxDom) * 100))}%` }),
                ]),
              ])
            )
          ),
    ]),
  ]);

  // Hygiene summary
  const hygienePanel = el('div', { class: 'panel' }, [
    el('div', { class: 'panel-head' }, [el('h3', undefined, ['Metadata Hygiene'])]),
    el('div', { class: 'panel-body' }, [
      el('div', { class: 'kv-list' }, [
        el('div', { class: 'kv-row' }, [
          el('div', { class: 'kv-label' }, ['Missing username (logins)']),
          el('div', { class: 'kv-val mono' }, [String(a.noUsername)]),
        ]),
        el('div', { class: 'kv-row' }, [
          el('div', { class: 'kv-label' }, ['Missing URL (logins)']),
          el('div', { class: 'kv-val mono' }, [String(a.noUrl)]),
        ]),
        el('div', { class: 'kv-row' }, [
          el('div', { class: 'kv-label' }, ['Without a folder']),
          el('div', { class: 'kv-val mono' }, [String(a.noFolder)]),
        ]),
        el('div', { class: 'kv-row' }, [
          el('div', { class: 'kv-label' }, ['Missing modification date']),
          el('div', { class: 'kv-val mono' }, [String(a.noRevisionDate)]),
        ]),
      ]),
    ]),
  ]);

  grid.append(reusedPanel, dupPanel, domPanel, hygienePanel);
  container.append(grid);
}

// ──────────────────────────────────────────────────────────────────────
// Native Detail Dialog (Bottom Sheet on Mobile, Modal on Desktop)
// ──────────────────────────────────────────────────────────────────────

function makeKvRow(label: string, value: Node | string, opts?: { mono?: boolean; badge?: string }): HTMLElement {
  return el('div', { class: 'kv-row' }, [
    el('div', { class: 'kv-label' }, [
      el('span', undefined, [label]),
      opts?.badge ? el('span', { class: 'pill' }, [opts.badge]) : null,
    ]),
    el('div', { class: `kv-val${opts?.mono ? ' mono' : ''}` }, [value]),
  ]);
}

function openActiveDetail(): void {
  const ctx = state.activeDetail;
  if (!ctx) return;

  clear(detailDialogBadges);
  clear(detailDialogBody);
  const showRaw = state.revealUnlocked;

  if (ctx.kind === 'item') {
    const it = ctx.item;
    detailDialogTitle.textContent = it.name;
    detailDialogBadges.append(el('span', { class: 'pill pill-accent' }, [it.typeLabel]));
    if (it.folderId) detailDialogBadges.append(el('span', { class: 'pill' }, [it.folderName]));
    if (it.hasTotp) detailDialogBadges.append(el('span', { class: 'pill pill-add' }, ['2FA']));
    if (it.hasPasskey) detailDialogBadges.append(el('span', { class: 'pill pill-accent' }, [`${it.passkeyCount} Passkey`]));
    if (it.isDeleted) detailDialogBadges.append(el('span', { class: 'pill pill-rem' }, ['Trash']));

    const kvs = el('div', { class: 'kv-list' });
    if (it.username) kvs.append(makeKvRow('Username', it.username));

    if (it.hasPassword) {
      const rawPw = it.raw.login?.password ?? '';
      kvs.append(
        makeKvRow(
          'Password',
          showRaw ? rawPw : `${maskSecret(rawPw)} (${it.passwordLength} chars)`,
          { mono: true, badge: showRaw ? 'Unlocked' : 'Masked' }
        )
      );
    }

    if (it.hasTotp) {
      const rawTotp = it.raw.login?.totp ?? '';
      kvs.append(
        makeKvRow('2FA / TOTP', showRaw ? rawTotp : `Configured (${maskSecret(rawTotp)})`, {
          mono: true,
          badge: showRaw ? 'Unlocked' : 'Masked',
        })
      );
    }

    if (it.uris.length > 0) {
      const uriList = el('div', { style: 'display:grid;gap:4px;' });
      for (const u of it.uris) {
        const href = safeExternalHref(u);
        if (href) {
          uriList.append(
            el('a', { href, target: '_blank', rel: 'noopener noreferrer' }, [u])
          );
        } else {
          uriList.append(el('span', undefined, [u]));
        }
      }
      kvs.append(makeKvRow('URLs / URIs', uriList));
    }

    if (it.cardBrand || it.cardLast4) {
      kvs.append(
        makeKvRow(
          'Card',
          `${it.cardBrand ?? 'Card'} •••• ${it.cardLast4 ?? '????'}  Exp: ${it.cardExpMonth ?? '??'}/${it.cardExpYear ?? '????'} (${it.cardStatus ?? 'unknown'})`,
          { mono: true }
        )
      );
    }

    if (it.hasNotes) {
      kvs.append(
        makeKvRow(
          'Notes',
          showRaw ? (it.raw.notes ?? '') : `${it.noteLineCount} line(s) hidden in Safe Mode`,
          { mono: showRaw, badge: showRaw ? 'Unlocked' : 'Masked' }
        )
      );
    }

    if (it.customFieldCount > 0) {
      const fieldsText = (it.raw.fields ?? [])
        .map((f) => {
          const isHidden = f.type === 1;
          const v = String(f.value ?? '');
          const shown = isHidden && !showRaw ? `${maskSecret(v)} (hidden)` : v || '<empty>';
          return `${f.name ?? '(unnamed)'}: ${shown}`;
        })
        .join('\n');
      kvs.append(makeKvRow('Custom Fields', fieldsText, { mono: true }));
    }

    if (it.passwordHistoryCount > 0) {
      const histText = (it.raw.passwordHistory ?? [])
        .map((h) => {
          const dt = (h.lastUsedDate ?? '').slice(0, 10) || 'unknown';
          const pw = String(h.password ?? '');
          return showRaw ? `• ${dt}: ${pw}` : `• ${dt} (${pw.length} chars, hidden)`;
        })
        .join('\n');
      kvs.append(
        makeKvRow(`Password History (${it.passwordHistoryCount})`, histText, {
          mono: true,
          badge: showRaw ? 'Unlocked' : 'Masked',
        })
      );
    }

    kvs.append(
      makeKvRow(
        'Timestamps',
        `Modified: ${formatLocalDate(it.revisionDateIso)} (${formatRelativeDate(it.revisionMs)})\nCreated:  ${formatLocalDate(it.creationDateIso)}${
          it.deletedDateIso ? `\nTrashed:  ${formatLocalDate(it.deletedDateIso)}` : ''
        }`,
        { mono: true }
      )
    );

    if (it.rawId) kvs.append(makeKvRow('Bitwarden ID', it.rawId, { mono: true }));

    detailDialogBody.append(kvs);
  } else {
    const e = ctx.entry;
    detailDialogTitle.textContent = e.name;
    detailDialogBadges.append(
      el('span', { class: 'pill pill-accent' }, [e.kind.replace('_', ' ').toUpperCase()]),
      el('span', { class: 'pill' }, [e.typeLabel])
    );
    if (e.confidence !== undefined) {
      detailDialogBadges.append(
        el('span', { class: 'pill pill-accent' }, [`${Math.round(e.confidence * 100)}% match`])
      );
    }
    if (e.directionLabel) {
      detailDialogBadges.append(el('span', { class: 'pill pill-ct' }, [e.directionLabel]));
    }

    if (e.changes.length === 0) {
      detailDialogBody.append(
        el('div', { class: 'banner banner-info' }, [
          e.kind === 'added'
            ? 'This item exists only in Backup B (newly added).'
            : 'This item exists only in Backup A (removed or missing in B).',
        ])
      );
      const item = e.itemB ?? e.itemA;
      if (item) {
        detailDialogBody.append(
          el('div', { class: 'kv-list' }, [
            item.username ? makeKvRow('Username', item.username) : null,
            makeKvRow('Folder', item.folderName),
            makeKvRow('Modified', formatLocalDate(item.revisionDateIso), { mono: true }),
          ])
        );
      }
    } else {
      const wrap = el('div', { class: 'diff-changes', style: 'margin-top:0;' });
      for (const c of e.changes) {
        wrap.append(renderFieldChangeRow(c, showRaw));
      }
      detailDialogBody.append(wrap);
    }

    if (e.changes.some((c) => c.sensitive) && !showRaw) {
      const unlockBtn = el('button', { type: 'button', class: 'btn btn-sm' }, [
        '🔓 Unlock sensitive values (60s auto-lock)',
      ]);
      unlockBtn.addEventListener('click', togglePrivacyMode);
      detailDialogBody.append(unlockBtn);
    }
  }

  if (!detailDialog.open) {
    detailDialog.showModal();
  }
}

// ──────────────────────────────────────────────────────────────────────
// Event Wiring
// ──────────────────────────────────────────────────────────────────────

function wireEvents(): void {
  updateThemeButton();
  themeToggleBtn.addEventListener('click', cycleTheme);
  privacyToggleBtn.addEventListener('click', togglePrivacyMode);
  clearSessionBtn.addEventListener('click', clearSession);
  byId('dismissErrorBtn').addEventListener('click', hideError);

  // Dialog close & light-dismiss fallback for Safari
  byId('detailDialogClose').addEventListener('click', () => detailDialog.close());
  if (!('closedBy' in HTMLDialogElement.prototype)) {
    detailDialog.addEventListener('click', (event) => {
      if (event.target !== detailDialog) return;
      const rect = detailDialog.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) detailDialog.close();
    });
  }

  // File pickers
  byId('pickFilesBtn').addEventListener('click', () => fileInputSmart.click());
  byId('addSecondFileBtn').addEventListener('click', () => fileInputSecond.click());
  byId('comparePickBtn').addEventListener('click', () => fileInputSecond.click());
  fileInputSmart.addEventListener('change', () => {
    if (fileInputSmart.files) void handleFiles(fileInputSmart.files);
  });
  fileInputSecond.addEventListener('change', () => {
    void handleSecondFile(fileInputSecond.files);
  });

  // Demo Mode
  byId('demoExploreBtn').addEventListener('click', () => {
    void loadSingle(getDemoNewJson(), DEMO_NEW_NAME);
  });
  byId('demoCompareBtn').addEventListener('click', () => {
    void loadPair(getDemoOldJson(), DEMO_OLD_NAME, getDemoNewJson(), DEMO_NEW_NAME, true);
  });
  byId('compareDemoBtn').addEventListener('click', () => {
    void loadPair(getDemoOldJson(), DEMO_OLD_NAME, getDemoNewJson(), DEMO_NEW_NAME, true);
  });

  // Drag & drop (on dropzone and whole window for convenience)
  const dropzone = byId('dropzone');
  for (const evt of ['dragenter', 'dragover']) {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.add('is-dragover');
    });
  }
  for (const evt of ['dragleave', 'drop']) {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.remove('is-dragover');
    });
  }
  dropzone.addEventListener('drop', (e) => {
    const dt = (e as DragEvent).dataTransfer;
    if (dt?.files?.length) void handleFiles(dt.files);
  });

  // Swap A <-> B
  byId('swapFilesBtn').addEventListener('click', () => {
    if (!state.rawA || !state.rawB) return;
    void loadPair(state.rawB.text, state.rawB.name, state.rawA.text, state.rawA.name, false);
  });

  // Tabs
  byId('tabExplore').addEventListener('click', () => setActiveTab('explore'));
  byId('tabCompare').addEventListener('click', () => setActiveTab('compare'));
  byId('tabAudit').addEventListener('click', () => setActiveTab('audit'));

  // Explore controls
  for (const id of ['exploreSearch', 'exploreFolder', 'exploreSort', 'exploreRecent']) {
    byId(id).addEventListener('input', () => {
      state.exploreLimit = 50;
      renderExploreList();
    });
    byId(id).addEventListener('change', () => {
      state.exploreLimit = 50;
      renderExploreList();
    });
  }
  byId('exploreResetBtn').addEventListener('click', () => {
    byId<HTMLInputElement>('exploreSearch').value = '';
    byId<HTMLSelectElement>('exploreFolder').value = '';
    byId<HTMLSelectElement>('exploreSort').value = 'modified_desc';
    byId<HTMLSelectElement>('exploreRecent').value = '0';
    state.exploreFilter = 'all';
    state.exploreLimit = 50;
    renderExploreChips();
    renderExploreList();
  });
  byId('exploreMoreBtn').addEventListener('click', () => {
    state.exploreLimit += 50;
    renderExploreList();
  });

  // Compare controls
  for (const id of ['compareSearch', 'compareCategory', 'compareSort']) {
    byId(id).addEventListener('input', () => {
      state.compareLimit = 40;
      renderCompareList();
    });
    byId(id).addEventListener('change', () => {
      state.compareLimit = 40;
      renderCompareList();
    });
  }
  byId('compareThreshold').addEventListener('change', () => {
    state.fuzzyThreshold = Number(byId<HTMLSelectElement>('compareThreshold').value) || 0.55;
    if (state.rawA && state.rawB) {
      void loadPair(state.rawA.text, state.rawA.name, state.rawB.text, state.rawB.name, false);
    }
  });
  byId('compareResetBtn').addEventListener('click', () => {
    byId<HTMLInputElement>('compareSearch').value = '';
    byId<HTMLSelectElement>('compareCategory').value = '';
    byId<HTMLSelectElement>('compareSort').value = 'kind';
    state.compareKindFilter = 'all';
    state.compareLimit = 40;
    renderCompareSection();
  });
  byId('compareMoreBtn').addEventListener('click', () => {
    state.compareLimit += 40;
    renderCompareList();
  });

  // Exports (always redacted!)
  const exportMenu = byId<HTMLDetailsElement>('exportMenu');
  byId('exportHtmlBtn').addEventListener('click', () => {
    exportMenu.open = false;
    const html = buildRedactedHtmlReport({
      primary: state.parsedB,
      audit: state.audit,
      comparison: state.comparison,
    });
    const stamp = new Date().toISOString().slice(0, 10);
    downloadTextFile(
      html,
      state.comparison ? `bitwarden_diff_${stamp}.html` : `bitwarden_report_${stamp}.html`,
      'text/html;charset=utf-8'
    );
  });
  byId('exportCsvBtn').addEventListener('click', () => {
    exportMenu.open = false;
    if (!state.parsedB) return;
    const stamp = new Date().toISOString().slice(0, 10);
    downloadTextFile(
      buildCsvLedger(state.parsedB),
      `bitwarden_metadata_${stamp}.csv`,
      'text/csv;charset=utf-8'
    );
  });
  byId('exportJsonBtn').addEventListener('click', () => {
    exportMenu.open = false;
    if (!state.comparison) return;
    const stamp = new Date().toISOString().slice(0, 10);
    downloadTextFile(
      buildRedactedDiffJson(state.comparison),
      `bitwarden_diff_${stamp}.json`,
      'application/json;charset=utf-8'
    );
  });

  // Close export popover on outside click
  document.addEventListener('click', (e) => {
    if (exportMenu.open && !exportMenu.contains(e.target as Node)) {
      exportMenu.open = false;
    }
  });

  // Register offline PWA service worker in production
  if ('serviceWorker' in navigator && import.meta.env.PROD) {
    window.addEventListener('load', () => {
      void navigator.serviceWorker.register('/sw.js').catch(() => {
        // SW optional on unsupported origins
      });
    });
  }
}

wireEvents();
