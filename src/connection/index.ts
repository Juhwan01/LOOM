// credential-index.json: what LOOM knows about each connection, never a secret (CPS/04: only the
// storage reference, validity, verification state and auth mode). One entry per
// (organization_id, connection_id). Entries of other organizations are kept as they are and never
// used for the active pack (CPS/07: organization boundary, no automatic reuse). The file is strict:
// an invalid index is reported and treated as "no entries"; only `connections reset --confirm`
// removes it, nothing repairs or overwrites it.
import { isPlainObject } from '../pack/types.ts';
import { idProblem, keysProblem, textProblem } from '../profile/profile.ts';
import { readDataFile, writeDataFile, type DataFile, type Parsed, type WriteOutcome } from '../profile/files.ts';
import { MAX_STORE_REF, parseStoreRef } from '../secret/store.ts';
import { AUTH_MODES, CAPABILITIES, capabilityProvider, channelOf, CHANNELS, PROVIDERS, type AuthMode, type Capability, type Channel, type Provider } from './policy.ts';

export const CREDENTIAL_INDEX_FILE = 'credential-index.json';
export const INDEX_FORMAT = '1';
// Implementation limits (not from the design documents).
export const MAX_INDEX_ENTRIES = 256;
export const MAX_INDEX_TEXT = 200;
export const MAX_INDEX_LIST = 16;
export const MAX_INDEX_BYTES = 1024 * 1024;
/** A limitation is a short code, never free text. */
export const LIMITATION_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;

export const RESULTS = ['verified', 'needs_consent', 'pending_issuance', 'expired', 'revoked', 'invalid'] as const;
export type VerificationResult = (typeof RESULTS)[number];
/** Figma seats (architecture 21). */
export const SEATS = ['view', 'collab', 'dev', 'full'] as const;
export type Seat = (typeof SEATS)[number];
export const VERIFIERS = ['host', 'core'] as const;
export type Verifier = (typeof VERIFIERS)[number];

export interface IndexEntry {
  organization_id: string;
  connection_id: string;
  provider: Provider;
  /** The pack's `resource` the result was recorded for. */
  resource: string;
  auth_mode: AuthMode;
  channel: Channel;
  /**
   * Where the credential is: always null for channel host (Core holds nothing); for channel local
   * `keychain:<org>/<conn>` or `secret-service:<org>/<conn>` naming this entry's own ids, or
   * `gh-cli:github.com` (a github personal_auth credential borrowed from the GitHub CLI login); for
   * channel credential_pack only the entry's own keychain or secret-service slot.
   */
  store_ref: string | null;
  /** Set when the credential came from a Credential Pack (loom credential-pack import): the entry's credential_ref. */
  credential_ref?: string;
  /** The Credential Pack it came from and that pack's issued_at (only with credential_ref, and together): an older pack never replaces it. */
  pack_id?: string;
  pack_issued_at?: string;
  result: VerificationResult;
  granted_capabilities: Capability[];
  limitations: string[];
  account?: string;
  seat?: Seat;
  verified_at: string;
  verified_by: Verifier;
  expires_at?: string;
}

export interface CredentialIndex {
  format: typeof INDEX_FORMAT;
  connections: IndexEntry[];
}

const ENTRY_REQUIRED = ['organization_id', 'connection_id', 'provider', 'resource', 'auth_mode', 'channel', 'store_ref', 'result', 'granted_capabilities', 'limitations', 'verified_at', 'verified_by'];
const ENTRY_OPTIONAL = ['credential_ref', 'pack_id', 'pack_issued_at', 'account', 'seat', 'expires_at'];
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;

const oneOf = <T extends string>(list: readonly T[], value: unknown): value is T => typeof value === 'string' && (list as readonly string[]).includes(value);

/** An RFC 3339 UTC timestamp that names a real instant (no month 13, no February 30). */
export function timestampProblem(value: unknown, label: string): string | undefined {
  if (typeof value !== 'string' || !TIMESTAMP.test(value)) return `${label} must be an RFC 3339 UTC timestamp`;
  const d = new Date(value);
  const canonical = value.length === 20 ? value.replace('Z', '.000Z') : value;
  return !Number.isNaN(d.getTime()) && d.toISOString() === canonical ? undefined : `${label} is not a real date and time`;
}

function listProblem(value: unknown, label: string, valid: (item: unknown) => boolean, what: string): string | undefined {
  if (!Array.isArray(value)) return `${label} must be a list`;
  if (value.length > MAX_INDEX_LIST) return `${label} has more than ${MAX_INDEX_LIST} entries`;
  if (!value.every(valid)) return `${label} entries must be ${what}`;
  return new Set(value).size === value.length ? undefined : `${label} lists a value more than once`;
}

function entryProblem(e: unknown, at: string): string | undefined {
  if (!isPlainObject(e)) return `${at} must be an object`;
  const keys = keysProblem(e, ENTRY_REQUIRED, ENTRY_OPTIONAL, at);
  if (keys !== undefined) return keys;
  const field = (name: string): string => `${at}.${name}`;
  const p =
    idProblem(e['organization_id'], field('organization_id')) ??
    idProblem(e['connection_id'], field('connection_id')) ??
    (oneOf(PROVIDERS, e['provider']) ? undefined : `${field('provider')} must be one of ${PROVIDERS.join(', ')}`) ??
    textProblem(e['resource'], field('resource'), MAX_INDEX_TEXT) ??
    (oneOf(AUTH_MODES, e['auth_mode']) ? undefined : `${field('auth_mode')} must be one of ${AUTH_MODES.join(', ')}`) ??
    (oneOf(CHANNELS, e['channel']) ? undefined : `${field('channel')} must be one of ${CHANNELS.join(', ')}`) ??
    (e['store_ref'] === null ? undefined : textProblem(e['store_ref'], field('store_ref'), MAX_STORE_REF)) ??
    (e['credential_ref'] === undefined ? undefined : idProblem(e['credential_ref'], field('credential_ref'))) ??
    (e['pack_id'] === undefined ? undefined : idProblem(e['pack_id'], field('pack_id'))) ??
    (e['pack_issued_at'] === undefined ? undefined : timestampProblem(e['pack_issued_at'], field('pack_issued_at'))) ??
    (oneOf(RESULTS, e['result']) ? undefined : `${field('result')} must be one of ${RESULTS.join(', ')}`) ??
    listProblem(e['granted_capabilities'], field('granted_capabilities'), (c) => oneOf(CAPABILITIES, c), 'capability ids') ??
    listProblem(e['limitations'], field('limitations'), (l) => typeof l === 'string' && LIMITATION_PATTERN.test(l), 'short codes (a-z, 0-9, _)') ??
    (e['account'] === undefined ? undefined : textProblem(e['account'], field('account'), MAX_INDEX_TEXT)) ??
    (e['seat'] === undefined || oneOf(SEATS, e['seat']) ? undefined : `${field('seat')} must be one of ${SEATS.join(', ')}`) ??
    timestampProblem(e['verified_at'], field('verified_at')) ??
    (oneOf(VERIFIERS, e['verified_by']) ? undefined : `${field('verified_by')} must be host or core`) ??
    (e['expires_at'] === undefined ? undefined : timestampProblem(e['expires_at'], field('expires_at')));
  if (p !== undefined) return p;
  // Consistency: the channel follows from the mode; only Core verifies what it holds; Host-verified
  // connections hold nothing; only a verified result grants anything, and only capabilities of the
  // entry's own provider; Figma writes need a Full seat.
  const entry = e as unknown as IndexEntry;
  if (entry.channel !== channelOf(entry.auth_mode)) return `${field('channel')} must be ${channelOf(entry.auth_mode)} for auth_mode ${entry.auth_mode}`;
  if (entry.verified_by !== (entry.channel === 'host' ? 'host' : 'core')) return `${field('verified_by')} must be ${entry.channel === 'host' ? 'host' : 'core'} for channel ${entry.channel}`;
  if (entry.channel === 'host' && entry.store_ref !== null) return `${field('store_ref')} must be null for channel host`;
  if (entry.channel === 'local') {
    // A reference names this entry's own secret only: forget and reset delete what it names.
    const ref = entry.store_ref === null ? undefined : parseStoreRef(entry.store_ref);
    if (ref === undefined) return `${field('store_ref')} must be keychain:<organization_id>/<connection_id>, secret-service:<organization_id>/<connection_id> or gh-cli:github.com for channel local`;
    if (ref.kind === 'gh-cli' && (entry.provider !== 'github' || entry.auth_mode !== 'personal_auth')) return `${field('store_ref')} gh-cli:github.com is only valid for a github personal_auth entry`;
    if (ref.kind === 'secure' && (ref.ref.organization_id !== entry.organization_id || ref.ref.connection_id !== entry.connection_id)) return `${field('store_ref')} must name the entry's own organization_id and connection_id`;
  }
  if ((entry.pack_id === undefined) !== (entry.pack_issued_at === undefined)) return `${field('pack_id')} and ${field('pack_issued_at')} are recorded together`;
  if (entry.pack_id !== undefined && entry.credential_ref === undefined) return `${field('pack_id')} is only valid with credential_ref`;
  if (entry.channel === 'credential_pack') {
    if (entry.credential_ref === undefined) return `${field('credential_ref')} is required for channel credential_pack`;
    // A Credential Pack credential is always kept in the entry's own secure slot (never a borrowed login).
    const ref = entry.store_ref === null ? undefined : parseStoreRef(entry.store_ref);
    if (ref?.kind !== 'secure' || ref.ref.organization_id !== entry.organization_id || ref.ref.connection_id !== entry.connection_id) {
      return `${field('store_ref')} must be keychain:<organization_id>/<connection_id> or secret-service:<organization_id>/<connection_id> naming the entry itself for channel credential_pack`;
    }
  }
  if (entry.result !== 'verified' && entry.granted_capabilities.length > 0) return `${field('granted_capabilities')} must be empty unless result is verified`;
  const foreign = entry.granted_capabilities.find((c) => capabilityProvider(c) !== entry.provider);
  if (foreign !== undefined) return `${field('granted_capabilities')} lists ${foreign}, a capability of another provider than ${entry.provider}`;
  if (entry.seat !== undefined && entry.provider !== 'figma') return `${field('seat')} is only valid for provider figma`;
  if (entry.provider === 'figma' && entry.granted_capabilities.includes('figma.write') && entry.seat !== 'full') return `${field('granted_capabilities')} grants figma.write only with seat full`;
  return undefined;
}

/**
 * The one test of pack origin (CPS/03, /07): an entry whose credential came from a Credential Pack.
 * It keeps its credential_ref (a credential_pack-channel entry always has one in a valid index; the
 * channel counts too, for entries that were never parsed). Its renewal, hints and expiry follow the
 * administrator, and it stays tied to that credential_ref of the pack.
 */
export const isPackOrigin = (entry: Pick<IndexEntry, 'credential_ref' | 'channel'>): boolean => entry.credential_ref !== undefined || entry.channel === 'credential_pack';

export function parseCredentialIndex(json: unknown): Parsed<CredentialIndex> {
  const fail = (message: string): Parsed<CredentialIndex> => ({ ok: false, message });
  if (!isPlainObject(json)) return fail('the credential index must be a JSON object');
  const keys = keysProblem(json, ['format', 'connections'], [], 'the credential index');
  if (keys !== undefined) return fail(keys);
  if (json['format'] !== INDEX_FORMAT) return fail(`format must be "${INDEX_FORMAT}"`);
  const list = json['connections'];
  if (!Array.isArray(list)) return fail('connections must be a list');
  if (list.length > MAX_INDEX_ENTRIES) return fail(`connections has more than ${MAX_INDEX_ENTRIES} entries`);
  const seen = new Set<string>();
  for (const [i, e] of list.entries()) {
    const p = entryProblem(e, `connections[${i}]`);
    if (p !== undefined) return fail(p);
    const key = `${(e as IndexEntry).organization_id}\u0000${(e as IndexEntry).connection_id}`;
    if (seen.has(key)) return fail(`connections[${i}] repeats an organization_id and connection_id of an earlier entry`);
    seen.add(key);
  }
  return { ok: true, value: json as unknown as CredentialIndex };
}

export const RESET_COMMAND = 'loom connections reset --confirm';

export function readCredentialIndex(dataDir: string): Promise<DataFile<CredentialIndex>> {
  return readDataFile(dataDir, CREDENTIAL_INDEX_FILE, parseCredentialIndex, { maxBytes: MAX_INDEX_BYTES, removedBy: RESET_COMMAND });
}

/** Atomic 0600 write of a valid index (an invalid one is refused, never written); see writeDataFile. */
export async function writeCredentialIndex(dataDir: string, index: CredentialIndex, syncDir?: (path: string) => Promise<void>): Promise<WriteOutcome> {
  const parsed = parseCredentialIndex(index);
  if (!parsed.ok) throw new Error(`refusing to write an invalid credential index: ${parsed.message}`);
  return writeDataFile(dataDir, CREDENTIAL_INDEX_FILE, index, MAX_INDEX_BYTES, syncDir);
}

/** The entries of one organization by connection id; none for a missing or invalid index. */
export function entriesFor(index: DataFile<CredentialIndex>, organizationId: string): Map<string, IndexEntry> {
  if (index.kind !== 'ok') return new Map();
  return new Map(index.value.connections.filter((e) => e.organization_id === organizationId).map((e) => [e.connection_id, e]));
}
