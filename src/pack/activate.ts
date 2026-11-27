// Release rules and atomic activation into the user data dir:
//   <data-dir>/process-packs/<pack_id>/<digest>/   immutable snapshot (digest = SHA-256 of manifest.json)
//   <data-dir>/active-pack.json                    pointer, replaced by temp file + rename
// The snapshot is written from the bytes verified in memory, never re-read from the source.
import { randomUUID } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { mkdir, mkdtemp, open, readdir, rename, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { decodeJson, loadPackDir, MANIFEST_FILE, MODULES_DIR, readRegularFile, reloadFromMemory, safeLstat, SIGNATURE_FILE } from './load.ts';
import { parseSignature, verifyManifestSignature, type TrustStore } from './trust.ts';
import { isPlainObject, packError, type LoadedPack, type PackError } from './types.ts';
import { evaluateLoaded, evaluatePackDir, trustContextFor, type Evaluation } from './validate.ts';

export const POINTER_FILE = 'active-pack.json';
export const PACKS_DIR = 'process-packs';
/** Prefix of temporary directories inside process-packs/<pack_id>/; leftovers are removed on import. */
export const STAGING_PREFIX = '.staging-';
/** Implementation limit (not from the protocol). */
const MAX_POINTER_BYTES = 64 * 1024;
const ID_PATTERN = /^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$/;
const DIGEST_PATTERN = /^[a-f0-9]{64}$/;
const DIR_MODE = 0o700;
const FILE_MODE = 0o600;
const POINTER_KEYS = ['pack_id', 'organization_id', 'digest', 'release_sequence', 'activated_at'];

export interface ActivePointer {
  pack_id: string;
  organization_id: string;
  digest: string;
  release_sequence: number;
  activated_at: string;
}

/** The single definition of a valid pointer, used when reading and before writing one. */
export function pointerProblem(p: unknown): string | undefined {
  if (!isPlainObject(p)) return 'is not a JSON object';
  const keys = Object.keys(p);
  if (keys.length !== POINTER_KEYS.length || !POINTER_KEYS.every((k) => Object.hasOwn(p, k))) return `must have exactly ${POINTER_KEYS.join(', ')}`;
  if (typeof p['pack_id'] !== 'string' || !ID_PATTERN.test(p['pack_id'])) return 'has an invalid pack_id';
  if (typeof p['organization_id'] !== 'string' || !ID_PATTERN.test(p['organization_id'])) return 'has an invalid organization_id';
  if (typeof p['digest'] !== 'string' || !DIGEST_PATTERN.test(p['digest'])) return 'has an invalid digest';
  if (!Number.isSafeInteger(p['release_sequence']) || (p['release_sequence'] as number) < 1) return 'has an invalid release_sequence';
  if (typeof p['activated_at'] !== 'string') return 'has an invalid activated_at';
  return undefined;
}

/** The mutating filesystem operations activation performs; injectable to test failure at each step. */
export interface ActivationFs {
  mkdir(path: string, mode: number): Promise<void>;
  mkdtemp(prefix: string): Promise<string>;
  /** Creates a new file (fails if it exists) with `mode`, writes `bytes` and fsyncs it. */
  writeNewFile(path: string, bytes: Uint8Array, mode: number): Promise<void>;
  rename(from: string, to: string): Promise<void>;
  /** fsyncs a directory so renames inside it are durable. */
  syncDir(path: string): Promise<void>;
  remove(path: string): Promise<void>;
}

export const nodeActivationFs: ActivationFs = {
  async mkdir(path, mode) {
    await mkdir(path, { recursive: true, mode });
  },
  mkdtemp: (prefix) => mkdtemp(prefix),
  async writeNewFile(path, bytes, mode) {
    const handle = await open(path, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL, mode);
    try {
      await handle.writeFile(bytes);
      await handle.sync();
    } finally {
      await handle.close();
    }
  },
  rename: (from, to) => rename(from, to),
  async syncDir(path) {
    // Windows cannot open a directory for fsync; NTFS journals the rename metadata itself.
    if (process.platform === 'win32') return;
    const handle = await open(path, fsConstants.O_RDONLY);
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  },
  remove: (path) => rm(path, { recursive: true, force: true }),
};

export type PointerResult = { ok: true; pointer: ActivePointer | undefined } | { ok: false; error: PackError };

export async function readActivePointer(dataDir: string): Promise<PointerResult> {
  const path = join(dataDir, POINTER_FILE);
  const invalid = (detail: string): PointerResult => ({
    ok: false,
    error: packError('PACK_FORMAT', 'active_pointer_invalid', `${path} ${detail}; fix or remove it before importing`, { path }),
  });
  const st = await safeLstat(path, path);
  if (!st.ok) return invalid(`cannot be used: ${st.error.message}`);
  if (st.stat === undefined) return { ok: true, pointer: undefined };
  const read = await readRegularFile(path, path, MAX_POINTER_BYTES);
  if (!read.ok) return invalid(`cannot be used (${read.error.rule}): ${read.error.message}`);
  const decoded = decodeJson(read.bytes, path);
  if (!decoded.ok) return invalid(`cannot be parsed: ${decoded.error.message}`);
  const problem = pointerProblem(decoded.json);
  if (problem !== undefined) return invalid(problem);
  return { ok: true, pointer: decoded.json as unknown as ActivePointer };
}

export interface ActivateOptions {
  allowOrganizationChange?: boolean;
  now?: Date;
  fs?: ActivationFs;
}

export type ActivationResult =
  | { status: 'activated' | 'unchanged' | 'repaired'; pointer: ActivePointer; warnings: string[] }
  | { status: 'rejected'; errors: PackError[] };

/** Release rules (protocol p.20) against the active pack of the same organization and pack_id. */
export function releaseRuleError(current: ActivePointer | undefined, next: ActivePointer, allowOrganizationChange: boolean): PackError | 'same_release' | undefined {
  if (current === undefined) return undefined;
  if (current.organization_id !== next.organization_id) {
    if (allowOrganizationChange) return undefined;
    return packError(
      'PACK_TRUST',
      'organization_changed',
      `the active pack belongs to organization "${current.organization_id}", this pack to "${next.organization_id}"; pass --allow-organization-change to switch organizations`,
    );
  }
  if (current.pack_id !== next.pack_id) return undefined;
  if (next.release_sequence === current.release_sequence) {
    if (next.digest === current.digest) return 'same_release';
    return packError(
      'PACK_TRUST',
      'release_sequence_reused',
      `release_sequence ${next.release_sequence} is already active with a different digest (${current.digest}); a new release needs a higher number`,
    );
  }
  if (next.release_sequence < current.release_sequence) {
    return packError(
      'PACK_TRUST',
      'release_sequence_regression',
      `release_sequence ${next.release_sequence} is lower than the active ${current.release_sequence}; restoring older content needs a new, higher release`,
    );
  }
  return undefined;
}

function sameBytes(a: Uint8Array | undefined, b: Uint8Array | undefined): boolean {
  return a === undefined || b === undefined ? a === b : Buffer.from(a).equals(Buffer.from(b));
}

/**
 * Snapshot identity is manifest.json + module bytes (the digest covers exactly those). The stored
 * manifest.sig may legitimately differ (re-signed release, other trusted key, whitespace):
 * `signature_differs` when it still verifies with the current trust store, `signature_invalid`
 * when it is missing, malformed or does not verify (untrusted key, wrong signature).
 */
type SnapshotState = 'missing' | 'match' | 'signature_differs' | 'signature_invalid' | 'mismatch';

async function snapshotState(snapshotDir: string, pack: LoadedPack, store: TrustStore): Promise<SnapshotState> {
  const st = await safeLstat(snapshotDir, snapshotDir);
  if (!st.ok) throw new Error(st.error.message);
  if (st.stat === undefined) return 'missing';
  const existing = await loadPackDir(snapshotDir);
  if (!existing.ok) return 'mismatch';
  const e = existing.pack;
  if (!sameBytes(e.manifestBytes, pack.manifestBytes) || e.modules.length !== pack.modules.length) return 'mismatch';
  if (!pack.modules.every((m, i) => sameBytes(m.bytes, e.modules[i]?.bytes))) return 'mismatch';
  if (sameBytes(e.signatureBytes, pack.signatureBytes)) return 'match';
  const stored = e.signatureBytes === undefined ? undefined : parseSignature(e.signatureBytes);
  const valid = stored?.ok === true && verifyManifestSignature(e.manifestBytes, stored.signature, store, e.manifest.organization_id) === undefined;
  return valid ? 'signature_differs' : 'signature_invalid';
}

async function writeSnapshot(fs: ActivationFs, stagingDir: string, pack: LoadedPack): Promise<void> {
  await fs.writeNewFile(join(stagingDir, MANIFEST_FILE), pack.manifestBytes, FILE_MODE);
  if (pack.signatureBytes !== undefined) await fs.writeNewFile(join(stagingDir, SIGNATURE_FILE), pack.signatureBytes, FILE_MODE);
  await fs.mkdir(join(stagingDir, MODULES_DIR), DIR_MODE);
  for (const m of pack.modules) await fs.writeNewFile(join(stagingDir, m.entry.path), m.bytes, FILE_MODE);
}

/** Removes staging leftovers (directories and files) an interrupted import left in process-packs/<pack_id>/. */
async function removeStaleStaging(fs: ActivationFs, packDir: string): Promise<void> {
  for (const name of await readdir(packDir)) {
    if (name.startsWith(STAGING_PREFIX)) await fs.remove(join(packDir, name));
  }
}

/**
 * process-packs/ and process-packs/<pack_id>/ must be real directories inside the data dir: a
 * symlink would make writes and staging cleanup happen elsewhere. Checked before each is created
 * and again afterwards, before any write or cleanup inside them.
 */
async function preparePackDir(fs: ActivationFs, dataDir: string, packDir: string): Promise<PackError | undefined> {
  const check = async (path: string, create: boolean): Promise<PackError | undefined> => {
    const st = await safeLstat(path, path);
    if (!st.ok) return st.error;
    if (st.stat === undefined) {
      if (!create) return packError('PACK_FORMAT', 'data_dir_not_directory', `${path} disappeared`, { path });
      await fs.mkdir(path, DIR_MODE);
      return check(path, false);
    }
    if (st.stat.isSymbolicLink()) return packError('PACK_FORMAT', 'data_dir_symlink', `${path} is a symbolic link; refusing to write through it`, { path });
    if (!st.stat.isDirectory()) return packError('PACK_FORMAT', 'data_dir_not_directory', `${path} is not a directory`, { path });
    return undefined;
  };
  return (await check(join(dataDir, PACKS_DIR), true)) ?? (await check(packDir, true));
}

/** Undo actions registered by completed steps; run in reverse when a step before the commit fails. */
class Rollback {
  step = 'start';
  private readonly undo: Array<[string, () => Promise<void>]> = [];

  add(what: string, run: () => Promise<void>): void {
    this.undo.push([what, run]);
  }

  async run(): Promise<string[]> {
    const failures: string[] = [];
    for (const [what, run] of [...this.undo].reverse()) {
      try {
        await run();
      } catch (err) {
        failures.push(`${what}: ${(err as Error).message}`);
      }
    }
    return failures;
  }
}

/** Runs post-commit steps (durability, cleanup); a failure there cannot undo the commit, so it becomes a warning. */
async function afterCommit(steps: Array<[string, () => Promise<void>]>): Promise<string[]> {
  const warnings: string[] = [];
  for (const [what, run] of steps) {
    try {
      await run();
    } catch (err) {
      warnings.push(`${what} failed after the change was committed: ${(err as Error).message}`);
    }
  }
  return warnings;
}

function failure(rule: string, step: string, err: unknown, cleanupFailures: string[]): ActivationResult {
  const leftover = cleanupFailures.length > 0 ? `; could not undo ${cleanupFailures.join(', ')}` : '';
  return {
    status: 'rejected',
    errors: [packError('PARTIAL_FAILURE', rule, `failed at "${step}": ${(err as Error).message}; the active pack pointer is unchanged${leftover}`)],
  };
}

/**
 * Writes the verified bytes to a staging directory and swaps it into `snapshotDir`, moving an
 * existing (mismatching) directory aside first. Returns the aside path to remove after the commit.
 */
async function stageAndSwap(fs: ActivationFs, tx: Rollback, packDir: string, snapshotDir: string, pack: LoadedPack, existing: boolean): Promise<string | undefined> {
  tx.step = 'create staging directory';
  const staging = await fs.mkdtemp(join(packDir, STAGING_PREFIX));
  tx.add(`remove ${staging}`, () => fs.remove(staging));
  tx.step = 'write snapshot';
  await writeSnapshot(fs, staging, pack);
  let aside: string | undefined;
  if (existing) {
    tx.step = 'move existing snapshot aside';
    const target = join(packDir, `${STAGING_PREFIX}replaced-${randomUUID()}`);
    await fs.rename(snapshotDir, target);
    aside = target;
    tx.add(`restore ${target}`, () => fs.rename(target, snapshotDir));
  }
  // Crash window: between the rename above and the one below, `snapshotDir` does not exist. When
  // the pointer names it (repairing the active release) a crash here leaves the pointer naming an
  // absent path, with the old copy at .staging-replaced-* and the rebuilt one at .staging-*:
  // status reports the snapshot missing, and re-importing the same release recovers (it rebuilds
  // the snapshot and removes stale .staging-* entries). For a non-active release nothing names it.
  tx.step = 'move snapshot into place';
  await fs.rename(staging, snapshotDir);
  return aside;
}

/** Atomically replaces the stored manifest.sig of a matching snapshot with the incoming verified one. */
async function replaceSignature(fs: ActivationFs, tx: Rollback, packDir: string, snapshotDir: string, signature: Uint8Array): Promise<void> {
  tx.step = 'stage signature';
  const staged = join(packDir, `${STAGING_PREFIX}sig-${randomUUID()}`);
  await fs.writeNewFile(staged, signature, FILE_MODE);
  tx.add(`remove ${staged}`, () => fs.remove(staged));
  tx.step = 'replace stored signature';
  await fs.rename(staged, join(snapshotDir, SIGNATURE_FILE));
}

/**
 * Activates a loaded pack into `dataDir`. Nothing parsed by the caller is trusted: the pack is
 * re-derived from (copies of) its verified bytes and re-evaluated against the trust store of
 * `dataDir` itself. Any failure before the pointer rename leaves the previous pointer and its
 * snapshot untouched and undoes everything this call did.
 */
export async function activate(loaded: LoadedPack, dataDir: string, options: ActivateOptions = {}): Promise<ActivationResult> {
  const reloaded = reloadFromMemory(loaded);
  if (!reloaded.ok) return { status: 'rejected', errors: reloaded.errors };
  const pack = reloaded.pack;
  const trust = await trustContextFor(dataDir);
  const evaluation = evaluateLoaded(pack, trust);
  // An activatable evaluation implies a usable trust store; the check narrows `trust`.
  if (evaluation.status !== 'activatable' || evaluation.pack === undefined || trust.kind !== 'store') {
    return {
      status: 'rejected',
      errors: [
        packError('PACK_TRUST', 'not_activatable', `against the trust store of ${dataDir} the pack is ${evaluation.status}; only an activatable pack can be activated`),
        ...evaluation.errors,
        ...evaluation.blocking,
      ],
    };
  }
  const fs = options.fs ?? nodeActivationFs;
  const next: ActivePointer = {
    pack_id: pack.manifest.pack_id,
    organization_id: pack.manifest.organization_id,
    digest: evaluation.pack.digest,
    release_sequence: pack.manifest.release_sequence,
    activated_at: (options.now ?? new Date()).toISOString(),
  };

  const current = await readActivePointer(dataDir);
  if (!current.ok) return { status: 'rejected', errors: [current.error] };
  const rule = releaseRuleError(current.pointer, next, options.allowOrganizationChange === true);
  if (rule !== undefined && rule !== 'same_release') return { status: 'rejected', errors: [rule] };

  const packDir = join(dataDir, PACKS_DIR, next.pack_id);
  const snapshotDir = join(packDir, next.digest);
  if (rule === 'same_release') return reimportActive(fs, dataDir, packDir, snapshotDir, pack, current.pointer as ActivePointer, trust.store);

  const pointerTemp = join(dataDir, `.${POINTER_FILE}.${randomUUID()}.tmp`);
  const tx = new Rollback();
  let aside: string | undefined;
  try {
    tx.step = 'prepare data directories';
    const unsafe = await preparePackDir(fs, dataDir, packDir);
    if (unsafe !== undefined) return { status: 'rejected', errors: [unsafe] };
    tx.step = 'remove stale staging entries';
    await removeStaleStaging(fs, packDir);
    tx.step = 'inspect existing snapshot';
    const state = await snapshotState(snapshotDir, pack, trust.store);
    if (state === 'signature_differs' || state === 'signature_invalid') {
      await replaceSignature(fs, tx, packDir, snapshotDir, pack.signatureBytes as Uint8Array);
      tx.step = 'sync snapshot directory';
      await fs.syncDir(snapshotDir);
    } else if (state === 'missing' || state === 'mismatch') {
      // A non-active snapshot that does not hold its digest's bytes is replaced: the pointer does not name it.
      aside = await stageAndSwap(fs, tx, packDir, snapshotDir, pack, state === 'mismatch');
      tx.add(`remove new ${snapshotDir}`, () => fs.remove(snapshotDir));
      tx.step = 'sync pack directory';
      await fs.syncDir(packDir);
    }
    tx.step = 'write pointer';
    const problem = pointerProblem(next);
    if (problem !== undefined) throw new Error(`the new pointer ${problem}`);
    await fs.writeNewFile(pointerTemp, Buffer.from(`${JSON.stringify(next, null, 2)}\n`, 'utf8'), FILE_MODE);
    tx.add(`remove ${pointerTemp}`, () => fs.remove(pointerTemp));
    tx.step = 'replace pointer';
    await fs.rename(pointerTemp, join(dataDir, POINTER_FILE));
  } catch (err) {
    return failure('activation_failed', tx.step, err, await tx.run());
  }
  // Committed: the pointer now names the new snapshot.
  const replaced = aside;
  const warnings = await afterCommit([
    ['sync data directory', () => fs.syncDir(dataDir)],
    ...(replaced !== undefined ? ([[`remove replaced snapshot ${replaced}`, () => fs.remove(replaced)]] as Array<[string, () => Promise<void>]>) : []),
  ]);
  return { status: 'activated', pointer: next, warnings };
}

/**
 * The active release is imported again. A matching snapshot is left alone (`unchanged`). If only
 * manifest.sig differs, the stored one is replaced by the incoming verified one: `unchanged` when
 * the stored one still verified with the current trust store (e.g. signed with another trusted
 * key), `repaired` when it did not (missing, corrupt, untrusted or wrong). A missing or damaged
 * snapshot is rebuilt from the verified bytes (`repaired`). The pointer is never written here: the
 * snapshot swap or signature rename is the commit point.
 */
async function reimportActive(
  fs: ActivationFs,
  dataDir: string,
  packDir: string,
  snapshotDir: string,
  pack: LoadedPack,
  active: ActivePointer,
  store: TrustStore,
): Promise<ActivationResult> {
  const tx = new Rollback();
  let state: SnapshotState;
  try {
    state = await snapshotState(snapshotDir, pack, store);
  } catch (err) {
    return failure('snapshot_repair_failed', 'inspect existing snapshot', err, []);
  }
  if (state === 'match') return { status: 'unchanged', pointer: active, warnings: [] };
  const signatureOnly = state === 'signature_differs' || state === 'signature_invalid';
  let aside: string | undefined;
  try {
    tx.step = 'prepare data directories';
    const unsafe = await preparePackDir(fs, dataDir, packDir);
    if (unsafe !== undefined) return { status: 'rejected', errors: [unsafe] };
    tx.step = 'remove stale staging entries';
    await removeStaleStaging(fs, packDir);
    if (signatureOnly) await replaceSignature(fs, tx, packDir, snapshotDir, pack.signatureBytes as Uint8Array);
    else aside = await stageAndSwap(fs, tx, packDir, snapshotDir, pack, state === 'mismatch');
  } catch (err) {
    return failure(signatureOnly ? 'signature_update_failed' : 'snapshot_repair_failed', tx.step, err, await tx.run());
  }
  // Committed. A copy that cannot be removed now is a .staging-* entry, removed by the next writing import.
  const replaced = aside;
  const warnings = await afterCommit([
    signatureOnly ? ['sync snapshot directory', () => fs.syncDir(snapshotDir)] : ['sync pack directory', () => fs.syncDir(packDir)],
    ...(replaced !== undefined ? ([[`remove damaged snapshot copy ${replaced}`, () => fs.remove(replaced)]] as Array<[string, () => Promise<void>]>) : []),
  ]);
  return { status: state === 'signature_differs' ? 'unchanged' : 'repaired', pointer: active, warnings };
}

export interface StatusResult {
  status: 'activated' | 'none' | 'rejected';
  pointer?: ActivePointer;
  evaluation?: Evaluation;
  errors: PackError[];
}

/** Re-verifies the active snapshot (layout, hashes, digest, schema/semantics, signature). */
export async function activeStatus(dataDir: string): Promise<StatusResult> {
  const current = await readActivePointer(dataDir);
  if (!current.ok) return { status: 'rejected', errors: [current.error] };
  const pointer = current.pointer;
  if (pointer === undefined) return { status: 'none', errors: [] };
  const snapshotDir = join(dataDir, PACKS_DIR, pointer.pack_id, pointer.digest);
  const evaluation = await evaluatePackDir(snapshotDir, await trustContextFor(dataDir));
  const errors = [...evaluation.errors, ...evaluation.blocking];
  const summary = evaluation.pack;
  if (summary !== undefined) {
    if (summary.digest !== pointer.digest) {
      errors.push(packError('PACK_TRUST', 'snapshot_digest_mismatch', `snapshot manifest digest ${summary.digest} differs from the pointer's ${pointer.digest}`, { path: snapshotDir }));
    }
    if (summary.pack_id !== pointer.pack_id || summary.organization_id !== pointer.organization_id || summary.release_sequence !== pointer.release_sequence) {
      errors.push(packError('PACK_TRUST', 'pointer_mismatch', 'the snapshot manifest does not match the active pointer (pack_id, organization_id or release_sequence)', { path: snapshotDir }));
    }
  }
  return { status: errors.length === 0 ? 'activated' : 'rejected', pointer, evaluation, errors };
}
