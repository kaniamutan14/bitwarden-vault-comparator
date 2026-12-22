export type BitwardenItemType = 1 | 2 | 3 | 4;

export interface BitwardenUri {
  uri?: string | null;
  match?: number | null;
}

export interface BitwardenField {
  name?: string | null;
  value?: string | null;
  type?: number | null;
  linkedId?: number | null;
}

export interface BitwardenPasswordHistory {
  password?: string | null;
  lastUsedDate?: string | null;
}

export interface BitwardenFido2Credential {
  credentialId?: string | null;
  keyType?: string | null;
  rpId?: string | null;
  userDisplayName?: string | null;
  userName?: string | null;
  creationDate?: string | null;
}

export interface BitwardenLogin {
  username?: string | null;
  password?: string | null;
  totp?: string | null;
  uris?: BitwardenUri[] | null;
  fido2Credentials?: BitwardenFido2Credential[] | null;
  passwordRevisionDate?: string | null;
}

export interface BitwardenCard {
  cardholderName?: string | null;
  brand?: string | null;
  number?: string | null;
  expMonth?: string | null;
  expYear?: string | null;
  code?: string | null;
}

export interface BitwardenIdentity {
  title?: string | null;
  firstName?: string | null;
  middleName?: string | null;
  lastName?: string | null;
  address1?: string | null;
  address2?: string | null;
  address3?: string | null;
  city?: string | null;
  state?: string | null;
  postalCode?: string | null;
  country?: string | null;
  company?: string | null;
  email?: string | null;
  phone?: string | null;
  ssn?: string | null;
  username?: string | null;
  passportNumber?: string | null;
  licenseNumber?: string | null;
}

export interface BitwardenRawItem {
  id?: string | null;
  organizationId?: string | null;
  folderId?: string | null;
  collectionIds?: string[] | null;
  type?: number | null;
  reprompt?: number | null;
  name?: string | null;
  notes?: string | null;
  favorite?: boolean | null;
  fields?: BitwardenField[] | null;
  login?: BitwardenLogin | null;
  secureNote?: { type?: number | null } | null;
  card?: BitwardenCard | null;
  identity?: BitwardenIdentity | null;
  passwordHistory?: BitwardenPasswordHistory[] | null;
  creationDate?: string | null;
  revisionDate?: string | null;
  deletedDate?: string | null;
}

export interface BitwardenFolder {
  id?: string | null;
  name?: string | null;
}

export interface BitwardenCollection {
  id?: string | null;
  name?: string | null;
  organizationId?: string | null;
}

export interface BitwardenRawExport {
  encrypted?: boolean;
  folders?: BitwardenFolder[];
  collections?: BitwardenCollection[];
  items?: BitwardenRawItem[];
}

export interface NormalizedSecretField {
  label: string;
  key: string;
  value: string;
  sensitive: boolean;
  maskedPreview: string;
}

export interface NormalizedItem {
  /** Stable internal key (real ID when unique, synthetic key for duplicates/missing IDs). */
  key: string;
  /** Original Bitwarden GUID, or null when missing. */
  rawId: string | null;
  /** Whether this item had a duplicate or missing ID in its export. */
  idIssue: 'missing' | 'duplicate' | null;
  name: string;
  typeCode: number;
  typeLabel: string;
  folderId: string | null;
  folderName: string;
  collections: string[];
  favorite: boolean;
  reprompt: number;
  username: string;
  uris: string[];
  primaryDomain: string;
  hasPassword: boolean;
  passwordLength: number;
  hasTotp: boolean;
  hasPasskey: boolean;
  passkeyCount: number;
  hasNotes: boolean;
  noteLineCount: number;
  customFieldCount: number;
  hiddenFieldCount: number;
  passwordHistoryCount: number;
  isDeleted: boolean;
  creationDateIso: string | null;
  creationMs: number | null;
  revisionDateIso: string | null;
  revisionMs: number | null;
  deletedDateIso: string | null;
  deletedMs: number | null;
  cardBrand: string | null;
  cardLast4: string | null;
  cardExpMonth: string | null;
  cardExpYear: string | null;
  cardStatus: 'ok' | 'expiring' | 'expired' | 'unknown' | null;
  /** Kept purely in memory for optional per-field reveal & diffing; never rendered unless explicitly unlocked. */
  raw: BitwardenRawItem;
  /** Precomputed lowercase search blob (metadata only — no secrets). */
  searchText: string;
}

export interface ParsedExport {
  fileName: string;
  items: NormalizedItem[];
  folders: Map<string, string>;
  collections: Map<string, string>;
  duplicateIdWarnings: Array<{ id: string | null; count: number; names: string[] }>;
  activeCount: number;
  trashedCount: number;
  medianRevisionMs: number | null;
  maxRevisionMs: number | null;
}

export type ParseResult =
  | { ok: true; data: ParsedExport }
  | { ok: false; code: 'encrypted' | 'invalid_json' | 'invalid_schema'; message: string };

export interface NotesDiffLine {
  kind: 'same' | 'add' | 'remove';
  text: string;
}

export interface FieldChange {
  field: string;
  label: string;
  category:
    | 'password'
    | 'totp'
    | 'name'
    | 'username'
    | 'uri'
    | 'notes'
    | 'folder'
    | 'card'
    | 'identity'
    | 'fields'
    | 'history'
    | 'passkey'
    | 'trash'
    | 'meta'
    | 'type';
  sensitive: boolean;
  /** Safe summary text shown in redacted mode (never leaks plaintext secrets). */
  redactedA: string;
  redactedB: string;
  /** Optional raw values kept strictly in RAM for opt-in Reveal mode. */
  rawA: string | null;
  rawB: string | null;
  /** Line-by-line diff when field === 'notes' and user chooses to view note diff. */
  noteDiff?: NotesDiffLine[];
  /** Human status tag for quick pills. */
  action: 'added' | 'removed' | 'changed';
}

export interface DiffEntry {
  kind: 'added' | 'removed' | 'modified' | 'fuzzy' | 'cross_type';
  key: string;
  name: string;
  nameA?: string;
  nameB?: string;
  typeLabel: string;
  typeLabelA?: string;
  typeLabelB?: string;
  folder: string;
  username: string;
  revisionMs: number | null;
  revisionDateIso: string | null;
  itemA?: NormalizedItem;
  itemB?: NormalizedItem;
  changes: FieldChange[];
  categories: FieldChange['category'][];
  /** 0..1 similarity score for fuzzy and cross-type matches. */
  confidence?: number;
  /** For cross-type matches: e.g. 'Login → SecureNote' */
  directionLabel?: string;
  nameSim?: number;
  notesSim?: number;
}

export interface FolderDiff {
  renamed: Array<{ id: string; from: string; to: string }>;
  added: Array<{ id: string; name: string }>;
  removed: Array<{ id: string; name: string }>;
}

export interface ComparisonSummary {
  totalA: number;
  totalB: number;
  netChange: number;
  added: number;
  removed: number;
  modified: number;
  fuzzy: number;
  crossType: number;
  unchanged: number;
  totalDiffs: number;
  categoryCounts: Record<string, number>;
  folderChanges: number;
}

export interface ComparisonResult {
  fileA: string;
  fileB: string;
  summary: ComparisonSummary;
  entries: DiffEntry[];
  folderDiff: FolderDiff;
  collectionDiff: FolderDiff;
  warnings: string[];
  autoSwapped: boolean;
  /** Metadata about chronological ordering. */
  maxRevisionA: number | null;
  maxRevisionB: number | null;
  durationMs: number;
}

export interface DuplicateGroup {
  kind: 'account' | 'exact_name';
  label: string;
  items: NormalizedItem[];
}

export interface VaultAudit {
  totalActive: number;
  totalTrashed: number;
  totalLogins: number;
  byType: Record<string, number>;
  favorites: number;
  modified7d: number;
  modified30d: number;
  modified90d: number;
  noRevisionDate: number;
  noUsername: number;
  noUrl: number;
  noFolder: number;
  totpCount: number;
  totpCoveragePct: number;
  passkeyCount: number;
  weakPasswordCount: number;
  weakPasswordKeys: string[];
  reusedPasswordGroups: Array<{ count: number; items: NormalizedItem[] }>;
  reusedPasswordCount: number;
  expiredCards: NormalizedItem[];
  expiringCards: NormalizedItem[];
  duplicateAccountGroups: DuplicateGroup[];
  duplicateNameGroups: DuplicateGroup[];
  topDomains: Array<{ domain: string; count: number }>;
  uniqueDomains: number;
}
