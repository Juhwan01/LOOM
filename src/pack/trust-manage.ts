// Registering signing keys in the trust store (loom trust list|inspect|add|remove); the only code
// that writes trusted-keys.json. A key arrives in a key file outside the pack directory (manifest.sig
// names a key but carries none, and the pack directory rejects unregistered files). It is registered
// only for the pack's organization, only when the pack's signature verifies with it, and only with
// the fingerprint the user confirmed against one their administrator gave them through another
// channel; a key id or organization id that looks like a fingerprint is refused, so neither can be
// confused with it.
// Nothing from an earlier call is trusted: every call re-reads the pack, key file and store.
import { createHash, verify, type KeyObject } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { access, realpath } from 'node:fs/promises';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { DataLockError, withDataLock, writeDataFile, type LockOptions, type Problem, type WriteOutcome } from '../profile/files.ts';
import { PACKS_DIR, readActivePointer, releaseRuleError } from './activate.ts';
import { clip } from './errors.ts';
import { decodeJson, loadPackDir, MAX_SIGNATURE_BYTES, readRegularFile, safeLstat, sha256Hex, SIGNATURE_FILE } from './load.ts';
import {
  MAX_TRUST_STORE_BYTES,
  parseSignature,
  parseTrustEntry,
  readTrustStore,
  readTrustStoreFile,
  TRUST_STORE_FILE,
  verifyManifestSignature,
  type ManifestSignature,
  type TrustEntry,
  type TrustStoreFile,
} from './trust.ts';
import type { LoadedPack } from './types.ts';
import { evaluateLoaded, type EvaluationStatus } from './validate.ts';

/** Default key file name; looked up next to the pack directory, never inside it. */
export const KEY_FILE = 'loom-signing-key.json';
/** Implementation limit (not from the protocol); a key file is about 150 bytes. */
export const MAX_KEY_FILE_BYTES = 16 * 1024;
/** Implementation limit: `trust add` registers no key into a store that already holds this many. */
export const MAX_TRUSTED_KEYS = 64;
/** Key ids `trust add` registers (a provisioned store may hold others). */
const KEY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
/** Report text limits: the longest key id KEY_ID_PATTERN accepts (also used for organization ids), and a pack title. */
const MAX_KEY_ID_CHARS = 128;
const MAX_TITLE_CHARS = 200;
/** Names listed in one warning before "and N more". */
const MAX_LISTED = 10;

// Fingerprint: the first FINGERPRINT_BITS of SHA-256(raw 32-byte public key) in Crockford base32,
// shown as five groups of four. 100 bits are short enough to compare by eye and far beyond
// brute-force matching; do not shorten them.
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const FINGERPRINT_BITS = 100;
const FINGERPRINT_CHARS = FINGERPRINT_BITS / 5;
/** Implementation limit for a user-supplied fingerprint (20 characters plus separators). */
const MAX_FINGERPRINT_INPUT = 64;

const grouped = (chars: string): string => (chars.match(/.{4}/g) as string[]).join('-');

/** SHA-256 of the raw public key bytes, lowercase hex. */
export function publicKeySha256(raw: Uint8Array): string {
  return sha256Hex(raw);
}

/** The fingerprint users compare: `XXXX-XXXX-XXXX-XXXX-XXXX`. */
export function keyFingerprint(raw: Uint8Array): string {
  const hash = createHash('sha256').update(raw).digest();
  let chars = '';
  for (let i = 0; i < FINGERPRINT_CHARS; i += 1) {
    let value = 0;
    for (let bit = i * 5; bit < i * 5 + 5; bit += 1) value = (value << 1) | (((hash[bit >> 3] as number) >> (7 - (bit & 7))) & 1);
    chars += CROCKFORD[value];
  }
  return grouped(chars);
}

/**
 * A user-supplied fingerprint in the form keyFingerprint prints, or undefined when malformed: ASCII
 * only; case, spaces and hyphens are ignored; I and L read as 1, O as 0; then exactly 20 characters
 * of the alphabet.
 */
export function parseFingerprint(text: string): string | undefined {
  if (text.length > MAX_FINGERPRINT_INPUT || !/^[0-9A-Za-z -]*$/.test(text)) return undefined;
  const chars = text.toUpperCase().replace(/[ -]/g, '').replace(/[IL]/g, '1').replace(/O/g, '0');
  if (chars.length !== FINGERPRINT_CHARS || ![...chars].every((c) => CROCKFORD.includes(c))) return undefined;
  return grouped(chars);
}

/** Anywhere in a text: four or more groups of exactly four ASCII letters or digits, not part of a longer word. */
const GROUP_RUN = /(?<![0-9A-Za-z])[0-9A-Za-z]{4}(?:[-._: ]+[0-9A-Za-z]{4}){3,}(?![0-9A-Za-z])/;
const GROUP_SEPARATORS = /[-._: ]+/g;

/**
 * Text an eye could take for a fingerprint (an attacker may choose the administrator's published
 * one as key id or organization id): anything parseFingerprint accepts; anywhere in the text, four
 * or more consecutive groups of exactly four ASCII letters or digits separated by "-", ".", "_",
 * ":" or spaces, the run not directly preceded or followed by another letter or digit; or, with
 * those separators removed, a whole text of 19-21 characters of the fingerprint alphabet (I, L
 * and O read as 1, 1 and 0) containing at least one digit and one letter. Only the whole text is
 * checked for that last form, so ordinary long names are not refused.
 */
export function fingerprintLike(text: string): boolean {
  if (parseFingerprint(text) !== undefined || GROUP_RUN.test(text)) return true;
  const chars = text.replace(GROUP_SEPARATORS, '');
  if (chars.length < FINGERPRINT_CHARS - 1 || chars.length > FINGERPRINT_CHARS + 1 || !/[0-9]/.test(chars) || !/[A-Za-z]/.test(chars)) return false;
  return [...chars.toUpperCase().replace(/[IL]/g, '1').replace(/O/g, '0')].every((c) => CROCKFORD.includes(c));
}

export function defaultKeyFile(packDir: string): string {
  return join(dirname(resolve(packDir)), KEY_FILE);
}

export interface KeyView {
  key_id: string;
  /** inspect/add: the organization the key is (or would be) bound to; null = any organization. */
  organization_id: string | null;
  fingerprint: string;
  public_key_sha256: string;
}

export interface PackView {
  pack_id: string;
  organization_id: string;
  title: string;
  release_sequence: number;
}

export interface TrustReport {
  status: 'already_trusted' | 'needs_confirmation' | 'added' | 'unchanged' | 'refused';
  key: KeyView | null;
  /** The key file that was read (null when none was needed or the pack failed first). */
  key_file: string | null;
  pack: PackView | null;
  /** The full evaluation against the current store plus this key (already_trusted: the current store). */
  pack_status_if_trusted: EvaluationStatus | null;
  active_organization_id: string | null;
  /** True when an active pack exists and belongs to another organization. */
  organization_change: boolean;
  /** A release rule pack import would refuse this pack for, against the active pack (organization changes aside). */
  release_problem: { rule: string; message: string } | null;
  warnings: string[];
  problems: Problem[];
}

const clipId = (id: string): string => clip(id, MAX_KEY_ID_CHARS);

function keyView(keyId: string, organizationId: string | null, raw: Uint8Array): KeyView {
  return {
    key_id: clipId(keyId),
    organization_id: organizationId === null ? null : clipId(organizationId),
    fingerprint: keyFingerprint(raw),
    public_key_sha256: publicKeySha256(raw),
  };
}

const quoted = (text: string): string => `"${clip(text)}"`;

function listed(items: string[]): string {
  const shown = items.slice(0, MAX_LISTED).map(quoted).join(', ');
  return items.length > MAX_LISTED ? `${shown} and ${items.length - MAX_LISTED} more` : shown;
}

type KeyFileResult = { ok: true; entry: TrustEntry; raw: Buffer; key: KeyObject } | { ok: false; problem: Problem };

/** Reads a key file as untrusted input: regular file only, size limit, strict UTF-8 JSON, one trust-store entry. */
async function readKeyFile(path: string): Promise<KeyFileResult> {
  const fail = (rule: string, message: string): KeyFileResult => ({ ok: false, problem: { rule, message, path } });
  const st = await safeLstat(path, path);
  if (!st.ok) return fail('key_file_unreadable', st.error.message);
  if (st.stat === undefined) {
    return fail('key_file_missing', `no signing-key file at ${path}; ask your administrator for the key file delivered with the pack and pass it with --key-file`);
  }
  const read = await readRegularFile(path, path, MAX_KEY_FILE_BYTES);
  if (!read.ok) {
    const rule = read.error.rule === 'symlink' || read.error.rule === 'not_a_file' ? 'key_file_not_regular' : read.error.rule === 'file_too_large' ? 'key_file_too_large' : 'key_file_unreadable';
    return fail(rule, read.error.message);
  }
  const decoded = decodeJson(read.bytes, path);
  if (!decoded.ok) return fail('key_file_invalid_json', decoded.error.message);
  const parsed = parseTrustEntry(decoded.json);
  if (!parsed.ok) return fail(parsed.problem === 'shape' ? 'key_file_shape' : 'key_file_public_key_invalid', `${path} ${parsed.detail}`);
  return { ok: true, entry: parsed.entry, raw: parsed.raw, key: parsed.key };
}

interface Examined {
  report: TrustReport;
  /** needs_confirmation: the entry add would append, and what it must verify afterwards. */
  candidate?: { entry: TrustEntry; storeFile: TrustStoreFile; loaded: LoadedPack; signature: ManifestSignature };
}

function warningsFor(storeFile: TrustStoreFile, entry: TrustEntry, activeSigner: string | undefined): string[] {
  const warnings: string[] = [];
  const org = entry.organization_id as string;
  const sameKey = storeFile.entries.filter((e) => e.public_key === entry.public_key && e.key_id !== entry.key_id).map((e) => e.key_id);
  if (sameKey.length > 0) warnings.push(`the same public key is already trusted under another key id: ${listed(sameKey)}`);
  // Other keys that already sign this organization's packs, so a second key is never added silently.
  const usable = storeFile.entries
    .filter((e) => e.public_key !== entry.public_key && e.key_id !== entry.key_id && (e.organization_id === undefined || e.organization_id === org))
    .map((e) => e.key_id);
  if (usable.length > 0) {
    const active = activeSigner !== undefined && usable.includes(activeSigner) ? `; the active pack is signed with ${quoted(activeSigner)}` : '';
    warnings.push(
      `other keys are already trusted for organization ${quoted(org)} (bound to it or to any organization): ${listed(usable)}${active}; registering this key adds another one for the organization`,
    );
  }
  const others = [...new Set(storeFile.entries.flatMap((e) => (e.organization_id !== undefined && e.organization_id !== entry.organization_id ? [e.organization_id] : [])))];
  if (others.length > 0) warnings.push(`the trust store already holds keys bound to other organizations: ${listed(others)}`);
  return warnings;
}

/** Everything inspect reports, read from scratch; never writes. */
async function examine(packDir: string, keyFileArg: string | undefined, dataDir: string): Promise<Examined> {
  const report: TrustReport = {
    status: 'refused',
    key: null,
    key_file: null,
    pack: null,
    pack_status_if_trusted: null,
    active_organization_id: null,
    organization_change: false,
    release_problem: null,
    warnings: [],
    problems: [],
  };
  const refuse = (...problems: Problem[]): Examined => ({ report: { ...report, status: 'refused', problems } });

  const load = await loadPackDir(packDir);
  if (!load.ok) {
    const first = load.errors[0];
    const count = `${load.errors.length} error${load.errors.length === 1 ? '' : 's'}`;
    const detail = first !== undefined ? `; first: ${first.rule}: ${first.message}` : '';
    return refuse({ rule: 'pack_not_loadable', message: `${packDir} cannot be loaded as a Process Pack (${count}${detail}); loom pack validate shows the full report`, path: packDir });
  }
  const loaded = load.pack;
  const { manifest } = loaded;
  const org = manifest.organization_id;
  report.pack = { pack_id: manifest.pack_id, organization_id: clipId(org), title: clip(manifest.title, MAX_TITLE_CHARS), release_sequence: manifest.release_sequence };
  if (loaded.signatureBytes === undefined) {
    return refuse({ rule: 'pack_unsigned', message: 'the pack has no manifest.sig; an unsigned pack is preview-only, so there is no signing key to register', path: SIGNATURE_FILE });
  }
  const sig = parseSignature(loaded.signatureBytes);
  if (!sig.ok) return refuse({ rule: 'signature_malformed', message: sig.error.message, path: SIGNATURE_FILE });
  const signature = sig.signature;

  const storeRead = await readTrustStoreFile(dataDir);
  if (!storeRead.ok) {
    return refuse({ rule: 'trust_store_invalid', message: `${storeRead.error.message}; it is never repaired or overwritten here, ask your administrator`, path: join(dataDir, TRUST_STORE_FILE) });
  }
  const storeFile = storeRead.file;
  const pointer = await readActivePointer(dataDir);
  if (!pointer.ok) return refuse({ rule: 'active_pointer_invalid', message: pointer.error.message, ...(pointer.error.path !== undefined ? { path: pointer.error.path } : {}) });
  report.active_organization_id = pointer.pointer !== undefined ? clipId(pointer.pointer.organization_id) : null;
  report.organization_change = pointer.pointer !== undefined && pointer.pointer.organization_id !== org;
  // The release-number rules pack import applies; an organization change is reported above instead.
  const next = { pack_id: manifest.pack_id, organization_id: org, digest: sha256Hex(loaded.manifestBytes), release_sequence: manifest.release_sequence, activated_at: '' };
  const release = releaseRuleError(pointer.pointer, next, true);
  report.release_problem = release === undefined || release === 'same_release' ? null : { rule: release.rule, message: release.message };

  if (verifyManifestSignature(loaded.manifestBytes, signature, storeFile.store, org) === undefined) {
    const trusted = storeFile.entries.find((e) => e.key_id === signature.key_id) as TrustEntry;
    report.key = keyView(trusted.key_id, trusted.organization_id ?? null, Buffer.from(trusted.public_key, 'base64'));
    report.pack_status_if_trusted = evaluateLoaded(loaded, { kind: 'store', store: storeFile.store }).status;
    return { report: { ...report, status: 'already_trusted' } };
  }
  // The user is told which organization the key would be trusted for, right before comparing the
  // fingerprint, so an organization id that looks like one is refused before any key file is asked
  // for. The message does not quote it.
  if (fingerprintLike(org)) {
    return refuse({
      rule: 'organization_id_fingerprint_like',
      message:
        "the pack's organization id looks like a fingerprint, so it could be mistaken for the fingerprint to compare; this pack's signing key cannot be registered in the install conversation: the administrator must provision the trust store or rename the organization",
      path: 'manifest.json',
    });
  }

  const keyFile = keyFileArg !== undefined ? resolve(keyFileArg) : defaultKeyFile(packDir);
  report.key_file = keyFile;
  const root = resolve(packDir);
  // Lexically and by real path, so a symlinked parent or a case variant (case-insensitive filesystem) is caught too.
  const inside = (file: string, dir: string): boolean => file === dir || file.startsWith(dir.endsWith(sep) ? dir : `${dir}${sep}`);
  const real = (path: string): Promise<string> => realpath(path).catch(() => path);
  if (inside(keyFile, root) || inside(join(await real(dirname(keyFile)), basename(keyFile)), await real(root))) {
    return refuse({ rule: 'key_file_inside_pack', message: `${keyFile} is inside the pack directory; the signing key must come separately from the pack`, path: keyFile });
  }
  const read = await readKeyFile(keyFile);
  if (!read.ok) return refuse(read.problem);
  const fileEntry = read.entry;
  report.key = keyView(fileEntry.key_id, org, read.raw);

  const problems: Problem[] = [];
  const at = { path: keyFile };
  if (fileEntry.key_id !== signature.key_id) {
    problems.push({ rule: 'key_id_mismatch', message: `the key file holds key ${quoted(fileEntry.key_id)}, but manifest.sig names key ${quoted(signature.key_id)}`, ...at });
  }
  if (!KEY_ID_PATTERN.test(fileEntry.key_id)) {
    problems.push({ rule: 'key_id_unsupported', message: `key id ${quoted(fileEntry.key_id)} is not supported (1-128 letters, digits, ".", "_", ":" or "-", starting with a letter or digit); ask your administrator`, ...at });
  }
  if (fingerprintLike(fileEntry.key_id)) {
    problems.push({
      rule: 'key_id_fingerprint_like',
      message: 'the key id looks like a fingerprint (groups of four letters or digits), so it could be mistaken for the fingerprint to compare; it is never registered: the administrator must rename the key',
      ...at,
    });
  }
  if (fileEntry.organization_id !== undefined && fileEntry.organization_id !== org) {
    problems.push({ rule: 'organization_mismatch', message: `the key file is for organization ${quoted(fileEntry.organization_id)}, but the pack belongs to ${quoted(org)}`, ...at });
  }
  if (!verify(null, loaded.manifestBytes, read.key, signature.signature)) {
    problems.push({ rule: 'signature_invalid', message: `manifest.sig does not verify against manifest.json with the key in ${keyFile}`, ...at });
  }
  const existing = storeFile.entries.find((e) => e.key_id === fileEntry.key_id);
  if (existing !== undefined && (existing.public_key !== fileEntry.public_key || (existing.organization_id !== undefined && existing.organization_id !== org))) {
    problems.push({
      rule: 'key_id_conflict',
      message: `key id ${quoted(fileEntry.key_id)} is already trusted with a different public key or for another organization; it is never replaced here, ask your administrator`,
      path: join(dataDir, TRUST_STORE_FILE),
    });
  }
  if (problems.length > 0) return refuse(...problems);

  const entry: TrustEntry = { key_id: fileEntry.key_id, public_key: fileEntry.public_key, organization_id: org };
  const store = new Map(storeFile.store);
  store.set(entry.key_id, { key: read.key, organizationId: org });
  report.pack_status_if_trusted = evaluateLoaded(loaded, { kind: 'store', store }).status;
  report.warnings = warningsFor(storeFile, entry, await activeSignerKeyId(dataDir));
  return { report: { ...report, status: 'needs_confirmation' }, candidate: { entry, storeFile, loaded, signature } };
}

/** loom trust inspect: what registering the pack's signing key would mean. Read-only. */
export async function inspectTrust(packDir: string, keyFile: string | undefined, dataDir: string): Promise<TrustReport> {
  return (await examine(packDir, keyFile, dataDir)).report;
}

async function writable(path: string): Promise<boolean> {
  try {
    await access(path, fsConstants.W_OK);
    return true;
  } catch {
    return false;
  }
}

function readOnlyProblem(path: string): Problem {
  return { rule: 'trust_store_read_only', message: `${path} is not writable: it is managed by your company; ask your administrator`, path };
}

/** Writes trusted-keys.json (writeDataFile; its warnings are failures after the rename); injectable to test a failure after the rename. */
export type StoreWriter = (dataDir: string, name: string, value: unknown, maxBytes: number) => Promise<WriteOutcome | void>;

/** The store's read-modify-write runs under its data lock; a lock that cannot be taken is a refusal (`busy` or `lock_unusable`). */
async function underStoreLock<T>(dataDir: string, lock: LockOptions | undefined, busy: (problem: Problem) => T, fn: () => Promise<T>): Promise<T> {
  try {
    return await withDataLock(dataDir, TRUST_STORE_FILE, fn, lock);
  } catch (err) {
    if (err instanceof DataLockError) return busy({ rule: err.rule, message: err.message, path: join(dataDir, TRUST_STORE_FILE) });
    throw err;
  }
}

/** Used when a write threw although read back the intended change is in effect (e.g. the directory fsync failed). */
function writeErrorWarning(path: string, err: Error): string {
  return `writing ${path} reported an error after the change was saved (${err.message}); read back, the change is in effect`;
}

export interface AddOptions {
  packDir: string;
  keyFile?: string;
  dataDir: string;
  /** The fingerprint the user confirmed or typed, as given. */
  fingerprint: string;
  allowOrganizationChange?: boolean;
  write?: StoreWriter;
  lock?: LockOptions;
}

/**
 * loom trust add: re-does inspect, then appends the key bound to the pack's organization when the
 * confirmed fingerprint is the one of the key just read and the pack would then be activatable.
 * Existing entries are written back unchanged, in order. Never imports the pack. The store read
 * that decides, the write and the read-back all run under the store's data lock.
 */
export async function addTrustedKey(options: AddOptions): Promise<TrustReport> {
  const busy = (problem: Problem): TrustReport => ({
    status: 'refused',
    key: null,
    key_file: null,
    pack: null,
    pack_status_if_trusted: null,
    active_organization_id: null,
    organization_change: false,
    release_problem: null,
    warnings: [],
    problems: [problem],
  });
  return underStoreLock(options.dataDir, options.lock, busy, () => addLocked(options));
}

async function addLocked(options: AddOptions): Promise<TrustReport> {
  const { dataDir } = options;
  const examined = await examine(options.packDir, options.keyFile, dataDir);
  const report = examined.report;
  if (report.status === 'refused') return report;
  const refused = (problems: Problem[]): TrustReport => ({ ...report, status: 'refused', problems });
  const problems: Problem[] = [];
  const given = parseFingerprint(options.fingerprint);
  if (given === undefined) {
    problems.push({ rule: 'fingerprint_malformed', message: '--fingerprint must be a 20-character fingerprint (XXXX-XXXX-XXXX-XXXX-XXXX); nothing was registered' });
  } else if (given !== report.key?.fingerprint) {
    problems.push({ rule: 'fingerprint_mismatch', message: 'the fingerprint given is not the one of the signing key just read; nothing was registered. Do not retry with another fingerprint: ask your administrator' });
  }
  if (report.status === 'already_trusted') return problems.length > 0 ? refused(problems) : { ...report, status: 'unchanged' };

  const candidate = examined.candidate as NonNullable<Examined['candidate']>;
  const path = join(dataDir, TRUST_STORE_FILE);
  if (report.pack_status_if_trusted !== 'activatable') {
    problems.push({
      rule: 'pack_not_installable',
      message: `with this key trusted the pack would still be ${report.pack_status_if_trusted ?? 'unknown'}; a key is registered only when it is the one thing between the user and an installable pack (loom pack validate shows why)`,
    });
  } else if (report.release_problem !== null) {
    problems.push({
      rule: 'pack_not_installable',
      message: `pack import would refuse this pack (${report.release_problem.rule}): ${report.release_problem.message}; a key is registered only for a pack that can then be installed`,
    });
  }
  if (report.organization_change && options.allowOrganizationChange !== true) {
    problems.push({
      rule: 'organization_changed',
      message: `the active pack belongs to organization ${quoted(report.active_organization_id ?? '')}, this pack to ${quoted(candidate.entry.organization_id ?? '')}; pass --allow-organization-change only after the user confirmed switching organizations`,
    });
  }
  if (candidate.storeFile.entries.length >= MAX_TRUSTED_KEYS) {
    problems.push({ rule: 'trust_store_full', message: `${path} already holds ${candidate.storeFile.entries.length} keys; the limit for adding is ${MAX_TRUSTED_KEYS} (loom trust remove frees one)`, path });
  }
  if (candidate.storeFile.exists && !(await writable(path))) problems.push(readOnlyProblem(path));
  if (problems.length > 0) return refused(problems);

  let writeError: Error | undefined;
  let written: WriteOutcome | void = undefined;
  try {
    written = await (options.write ?? writeDataFile)(dataDir, TRUST_STORE_FILE, { keys: [...candidate.storeFile.entries, candidate.entry] }, MAX_TRUST_STORE_BYTES);
  } catch (err) {
    writeError = err as Error;
  }
  const after = await readTrustStore(dataDir);
  const failure = after.ok ? verifyManifestSignature(candidate.loaded.manifestBytes, candidate.signature, after.store, candidate.entry.organization_id as string) : after.error;
  if (writeError !== undefined) {
    if (failure !== undefined) return refused([{ rule: 'trust_store_write_failed', message: `writing ${path} failed: ${writeError.message}; loom trust list shows the current keys`, path }]);
    return { ...report, status: 'added', warnings: [...report.warnings, writeErrorWarning(path, writeError)] };
  }
  if (failure !== undefined) {
    return refused([{ rule: 'trust_not_effective', message: `${path} was written, but read back it does not verify the pack: ${failure.message}`, path }]);
  }
  return { ...report, status: 'added', warnings: [...report.warnings, ...(written?.warnings ?? [])] };
}

/** key_id named by the active snapshot's stored manifest.sig, when there is a readable one. */
async function activeSignerKeyId(dataDir: string): Promise<string | undefined> {
  const pointer = await readActivePointer(dataDir);
  if (!pointer.ok || pointer.pointer === undefined) return undefined;
  const path = join(dataDir, PACKS_DIR, pointer.pointer.pack_id, pointer.pointer.digest, SIGNATURE_FILE);
  const read = await readRegularFile(path, path, MAX_SIGNATURE_BYTES);
  if (!read.ok) return undefined;
  const parsed = parseSignature(read.bytes);
  return parsed.ok ? parsed.signature.key_id : undefined;
}

function storedKeyView(entry: TrustEntry): KeyView {
  return keyView(entry.key_id, entry.organization_id ?? null, Buffer.from(entry.public_key, 'base64'));
}

export interface ListReport {
  status: 'ok' | 'invalid';
  keys: Array<KeyView & { signs_active_pack: boolean }>;
  problems: Problem[];
}

/**
 * loom trust list: every trusted key in store order. Read-only. Key ids are listed exactly (the
 * store is size-bounded and validated), so `trust remove <key-id>` finds a provisioned long one.
 */
export async function listTrustedKeys(dataDir: string): Promise<ListReport> {
  const read = await readTrustStoreFile(dataDir);
  if (!read.ok) return { status: 'invalid', keys: [], problems: [{ rule: 'trust_store_invalid', message: read.error.message, path: join(dataDir, TRUST_STORE_FILE) }] };
  const active = await activeSignerKeyId(dataDir);
  return { status: 'ok', keys: read.file.entries.map((e) => ({ ...storedKeyView(e), key_id: e.key_id, signs_active_pack: e.key_id === active })), problems: [] };
}

export interface RemoveReport {
  status: 'removed' | 'refused';
  key: KeyView | null;
  warnings: string[];
  problems: Problem[];
}

/**
 * loom trust remove: removes exactly the entry `keyId`; the others are written back unchanged, in
 * order. The store read that decides, the write and the read-back all run under the store's data lock.
 */
export async function removeTrustedKey(dataDir: string, keyId: string, write: StoreWriter = writeDataFile, lock?: LockOptions): Promise<RemoveReport> {
  return underStoreLock(dataDir, lock, (problem): RemoveReport => ({ status: 'refused', key: null, warnings: [], problems: [problem] }), () => removeLocked(dataDir, keyId, write));
}

async function removeLocked(dataDir: string, keyId: string, write: StoreWriter): Promise<RemoveReport> {
  const path = join(dataDir, TRUST_STORE_FILE);
  const refused = (problem: Problem, key: KeyView | null = null): RemoveReport => ({ status: 'refused', key, warnings: [], problems: [problem] });
  const read = await readTrustStoreFile(dataDir);
  if (!read.ok) return refused({ rule: 'trust_store_invalid', message: `${read.error.message}; it is never repaired or overwritten here, ask your administrator`, path });
  const entry = read.file.entries.find((e) => e.key_id === keyId);
  if (entry === undefined) return refused({ rule: 'key_not_found', message: `no trusted key has the id ${quoted(keyId)}; nothing was changed`, path });
  const key = storedKeyView(entry);
  if (!(await writable(path))) return refused(readOnlyProblem(path), key);
  const warnings =
    (await activeSignerKeyId(dataDir)) === keyId
      ? ['the active pack is signed with this key: it no longer verifies (loom pack status reports it rejected) until its signing key is trusted again']
      : [];
  let writeError: Error | undefined;
  let written: WriteOutcome | void = undefined;
  try {
    written = await write(dataDir, TRUST_STORE_FILE, { keys: read.file.entries.filter((e) => e !== entry) }, MAX_TRUST_STORE_BYTES);
  } catch (err) {
    writeError = err as Error;
  }
  const after = await readTrustStore(dataDir);
  const gone = after.ok && !after.store.has(keyId);
  if (writeError !== undefined) {
    if (!gone) return refused({ rule: 'trust_store_write_failed', message: `writing ${path} failed: ${writeError.message}; loom trust list shows the current keys`, path }, key);
    return { status: 'removed', key, warnings: [...warnings, writeErrorWarning(path, writeError)], problems: [] };
  }
  if (!gone) {
    return refused({ rule: 'trust_store_write_failed', message: `${path} was written, but read back it ${after.ok ? 'still lists the key' : 'is invalid'}`, path }, key);
  }
  return { status: 'removed', key, warnings: [...warnings, ...(written?.warnings ?? [])], problems: [] };
}
