// User data files next to active-pack.json (profile.json, setup-state.json, credential-index.json).
// They are user-editable, so every read is treated as untrusted: regular file only (no symlinks),
// size limit, strict UTF-8 JSON and a strict parser. Writes are atomic (temp file + rename in the
// same directory); a read-modify-write that other LOOM processes may race runs under withDataLock.
import { randomUUID } from 'node:crypto';
import { constants as fsConstants, type Stats } from 'node:fs';
import { lstat, mkdir, open, readdir, rename, rm, rmdir, unlink, type FileHandle } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { nodeActivationFs } from '../pack/activate.ts';
import { decodeJson, errnoCode, readRegularFile, safeLstat } from '../pack/load.ts';

export const PROFILE_FILE = 'profile.json';
export const SETUP_STATE_FILE = 'setup-state.json';
/** Implementation limit (not from the protocol); real files are a few KiB. */
export const MAX_DATA_FILE_BYTES = 64 * 1024;
const DIR_MODE = 0o700;
const FILE_MODE = 0o600;
/** A temp file older than this is a crash leftover (a concurrent writer renames its own within milliseconds). */
const STALE_TEMP_MS = 60_000;
const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';

/** A problem with user data or a user selection (not a Process Pack error). */
export interface Problem {
  rule: string;
  message: string;
  /** Profile/setup field the problem concerns. */
  field?: string;
  /** File the problem concerns. */
  path?: string;
}

export type Parsed<T> = { ok: true; value: T } | { ok: false; message: string };

export type DataFile<T> = { kind: 'missing' } | { kind: 'ok'; value: T } | { kind: 'invalid'; problem: Problem };

/**
 * Reads `<dataDir>/<name>`; a missing file is `missing`, anything unusable is `invalid` (never repaired here).
 * `maxBytes` is the file's size limit; `removedBy` names the command that removes a damaged file.
 */
export async function readDataFile<T>(
  dataDir: string,
  name: string,
  parse: (json: unknown) => Parsed<T>,
  options: { maxBytes?: number; removedBy?: string } = {},
): Promise<DataFile<T>> {
  const path = join(dataDir, name);
  const invalid = (detail: string): DataFile<T> => ({
    kind: 'invalid',
    problem: { rule: 'data_file_invalid', message: `${path} ${detail}; nothing was changed (${options.removedBy ?? 'loom setup reset --confirm'} removes it)`, path },
  });
  const st = await safeLstat(path, path);
  if (!st.ok) return invalid(`cannot be used: ${st.error.message}`);
  if (st.stat === undefined) return { kind: 'missing' };
  const read = await readRegularFile(path, path, options.maxBytes ?? MAX_DATA_FILE_BYTES);
  if (!read.ok) return invalid(`cannot be used (${read.error.rule}): ${read.error.message}`);
  const decoded = decodeJson(read.bytes, path);
  if (!decoded.ok) return invalid(`cannot be parsed: ${decoded.error.message}`);
  const parsed = parse(decoded.json);
  return parsed.ok ? { kind: 'ok', value: parsed.value } : invalid(`is not valid: ${parsed.message}`);
}

/** Exactly the temp names writeDataFile creates for `name`. */
function tempPattern(name: string): RegExp {
  return new RegExp(['^\\.', name.replace(/[.]/g, '\\.'), '\\.', UUID, '\\.tmp$'].join(''));
}

/** Removes crash leftovers of `name`'s temp files (regular files or symlinks, never followed); best effort. */
async function removeStaleTemps(dataDir: string, name: string): Promise<void> {
  const pattern = tempPattern(name);
  for (const entry of await readdir(dataDir).catch(() => [] as string[])) {
    if (!pattern.test(entry)) continue;
    const path = join(dataDir, entry);
    const st = await lstat(path).catch(() => undefined);
    if (st === undefined || !(st.isFile() || st.isSymbolicLink()) || Date.now() - st.mtimeMs < STALE_TEMP_MS) continue;
    await unlink(path).catch(() => undefined);
  }
}

export interface WriteOutcome {
  /** Steps after the rename that failed: the change is in effect, but e.g. not yet durable. */
  warnings: string[];
}

/**
 * Atomically replaces `<dataDir>/<name>` with `value` as JSON (mode 0600; the data dir is created
 * with 0700 when missing). The rename replaces a symlink itself, never its target. Throws only
 * when nothing was changed (before or at the rename). After the rename the change is committed:
 * the directory fsync and the removal of temp files an interrupted earlier write left behind cannot
 * undo it, so their failures are returned as warnings. `maxBytes` is the limit the file's reader
 * enforces; `syncDir` is injectable to test a failure after the rename.
 */
export async function writeDataFile(
  dataDir: string,
  name: string,
  value: unknown,
  maxBytes = MAX_DATA_FILE_BYTES,
  syncDir: (path: string) => Promise<void> = nodeActivationFs.syncDir,
): Promise<WriteOutcome> {
  const bytes = Buffer.from(`${JSON.stringify(value, null, 2)}\n`, 'utf8');
  if (bytes.length > maxBytes) throw new Error(`${name} would be ${bytes.length} bytes; the limit is ${maxBytes}`);
  await mkdir(dataDir, { recursive: true, mode: DIR_MODE });
  const temp = join(dataDir, `.${name}.${randomUUID()}.tmp`);
  try {
    await nodeActivationFs.writeNewFile(temp, bytes, FILE_MODE);
    await rename(temp, join(dataDir, name));
  } catch (err) {
    await rm(temp, { force: true });
    throw err;
  }
  const warnings: string[] = [];
  for (const [what, step] of [
    ['syncing the data directory', () => syncDir(dataDir)],
    ['removing leftover temp files', () => removeStaleTemps(dataDir, name)],
  ] as const) {
    try {
      await step();
    } catch (err) {
      warnings.push(`${name} was saved, but ${what} failed afterwards: ${(err as Error).message}`);
    }
  }
  return { warnings };
}

/** Implementation limits of withDataLock (not from the design documents). */
export const LOCK_TIMEOUT_MS = 5000;
export const STALE_LOCK_MS = 30_000;
/** A lock dated further than this in the future cannot be one a running command just made: stale. */
export const LOCK_FUTURE_SKEW_MS = 10_000;
const LOCK_RETRY_MS = 20;
const MAX_LOCK_BYTES = 4096;

/**
 * withDataLock could not take the lock; callers report it as a refusal with `rule`: `busy` (another
 * command holds it) or `lock_unusable` (something that is not a lock file sits at the lock path).
 */
export class DataLockError extends Error {
  readonly rule: 'busy' | 'lock_unusable';
  /** The lock path. */
  readonly path: string;
  constructor(rule: 'busy' | 'lock_unusable', path: string, message: string) {
    super(message);
    this.rule = rule;
    this.path = path;
  }
}

export interface LockOptions {
  /** How long to wait for another command's lock (tests shorten it). */
  timeoutMs?: number;
}

/** Nothing can be created there by this user (ENOTDIR: the data dir path is not a directory). */
const unwritable = (code: string | undefined): boolean => code === 'EACCES' || code === 'EPERM' || code === 'EROFS' || code === 'ENOTDIR';
const isStale = (mtimeMs: number, now: number): boolean => now - mtimeMs > STALE_LOCK_MS || mtimeMs - now > LOCK_FUTURE_SKEW_MS;

/** What a lock path held when it was looked at: identity, mtime and content (null: not readable). */
export interface LockSeen {
  dev: number;
  ino: number;
  mtimeMs: number;
  content: string | null;
}

/** A regular file's content, never following a symlink or blocking on a FIFO; null unless it is still the file `st` describes. */
async function lockContent(path: string, st: Stats): Promise<string | null> {
  let handle: FileHandle | undefined;
  try {
    handle = await open(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK);
    const now = await handle.stat();
    if (!now.isFile() || now.dev !== st.dev || now.ino !== st.ino || now.size > MAX_LOCK_BYTES) return null;
    return (await handle.readFile()).toString('latin1');
  } catch {
    return null;
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

/**
 * What sits at `path` now (undefined: nothing). Anything but a regular file is never followed,
 * read or removed: it is a DataLockError `lock_unusable` at once. Exported for tests.
 */
export async function inspectLock(path: string, name: string): Promise<LockSeen | undefined> {
  let st: Stats;
  try {
    st = await lstat(path);
  } catch (err) {
    if (errnoCode(err) === 'ENOENT') return undefined;
    throw err;
  }
  if (!st.isFile()) {
    const what = st.isDirectory() ? 'a directory' : st.isSymbolicLink() ? 'a symbolic link' : st.isFIFO() ? 'a FIFO' : 'not a regular file';
    throw new DataLockError(
      'lock_unusable',
      path,
      `${path} is ${what}, not a lock file LOOM made, so ${name} cannot be updated safely; nothing was changed. LOOM never follows or removes it: remove it yourself and try again`,
    );
  }
  return { dev: st.dev, ino: st.ino, mtimeMs: st.mtimeMs, content: await lockContent(path, st) };
}

const sameLock = (a: LockSeen, b: LockSeen): boolean => a.dev === b.dev && a.ino === b.ino && a.mtimeMs === b.mtimeMs && a.content === b.content;

/**
 * Removes the stale lock `seen`. Only the contender that creates `<lock>.takeover` (O_EXCL) may, and
 * it removes the lock only if it is still exactly `seen` (identity, mtime, content): a fresh lock
 * another contender took meanwhile is never removed. Everyone then goes back to the O_EXCL create.
 * A takeover file left by a crash ages out like a lock. Exported for tests.
 */
export async function removeStaleLock(path: string, name: string, seen: LockSeen): Promise<'removed' | 'not_removed' | 'unwritable'> {
  const takeover = `${path}.takeover`;
  let handle: FileHandle;
  try {
    handle = await open(takeover, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL, FILE_MODE);
  } catch (err) {
    const code = errnoCode(err);
    if (unwritable(code)) return 'unwritable';
    if (code !== 'EEXIST') throw err;
    const other = await inspectLock(takeover, name);
    if (other !== undefined && isStale(other.mtimeMs, Date.now())) await unlink(takeover).catch(() => undefined);
    return 'not_removed';
  }
  try {
    await handle.close();
    const now = await inspectLock(path, name);
    if (now === undefined || !sameLock(now, seen)) return 'not_removed';
    await unlink(path).catch(() => undefined);
    return 'removed';
  } finally {
    await unlink(takeover).catch(() => undefined);
  }
}

/**
 * Runs `fn` while holding `<dataDir>/.<name>.lock`, created with O_CREAT|O_EXCL (0600; content: a
 * random token, the pid and the time) so only one LOOM process at a time runs a read-modify-write of
 * `name`. Waits up to `timeoutMs`, then throws DataLockError `busy`. A lock whose own mtime is older
 * than STALE_LOCK_MS or more than LOCK_FUTURE_SKEW_MS in the future is a leftover (a command holds
 * it for milliseconds), whatever its content: it is removed through removeStaleLock. Anything but a
 * regular file at the lock path is `lock_unusable` at once. Afterwards the lock is removed only if
 * it still holds this call's token, and so is a data dir this call had to create when nothing else
 * was put in it.
 */
export async function withDataLock<T>(dataDir: string, name: string, fn: () => Promise<T>, options: LockOptions = {}): Promise<T> {
  const path = join(dataDir, `.${name}.lock`);
  const deadline = Date.now() + (options.timeoutMs ?? LOCK_TIMEOUT_MS);
  const content = `${randomUUID()} ${process.pid} ${new Date().toISOString()}\n`;
  let created: string | undefined;
  for (;;) {
    let handle: FileHandle | undefined;
    try {
      handle = await open(path, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL, FILE_MODE);
    } catch (err) {
      let code = errnoCode(err);
      if (code === 'ENOENT' && Date.now() < deadline) {
        try {
          const made = await mkdir(dataDir, { recursive: true, mode: DIR_MODE });
          created ??= made;
          continue;
        } catch (mkdirErr) {
          code = errnoCode(mkdirErr);
          err = mkdirErr;
        }
      }
      // A data dir this user cannot create or write to (or that is not a directory): no LOOM command
      // of theirs can change a file in it either, so there is nothing to serialize; `fn` reports its
      // own failure as before.
      if (unwritable(code)) return fn();
      if (code !== 'EEXIST') throw err;
    }
    if (handle !== undefined) {
      try {
        await handle.writeFile(content);
      } catch (err) {
        await unlink(path).catch(() => undefined);
        throw err;
      } finally {
        await handle.close();
      }
      break;
    }
    const seen = await inspectLock(path, name);
    if (seen === undefined) continue;
    if (isStale(seen.mtimeMs, Date.now())) {
      const removed = await removeStaleLock(path, name, seen);
      if (removed === 'unwritable') return fn();
      if (removed === 'removed') continue;
    }
    if (Date.now() >= deadline) {
      throw new DataLockError('busy', path, `another LOOM command is updating ${name}; try again. If no LOOM command is running, its lock ${path} is a leftover and can be removed`);
    }
    await sleep(LOCK_RETRY_MS + Math.floor(Math.random() * LOCK_RETRY_MS));
  }
  try {
    return await fn();
  } finally {
    // Only this call's own lock: one another command took over (after it went stale) stays.
    const now = await inspectLock(path, name).catch(() => undefined);
    if (now !== undefined && now.content === content) await unlink(path).catch(() => undefined);
    // Leaves no empty directory behind that only the lock needed (rmdir never removes a non-empty one).
    if (created !== undefined) {
      for (let dir = dataDir; ; dir = dirname(dir)) {
        if ((await rmdir(dir).then(() => true, () => false)) === false || dir === created) break;
      }
    }
  }
}

/**
 * Removes `<dataDir>/<name>` (a symlink is removed itself, not followed): `removed`, `missing`, or a
 * problem when it cannot be removed (e.g. a directory in its place, which is never deleted recursively).
 */
export async function removeDataFile(dataDir: string, name: string): Promise<'removed' | 'missing' | Problem> {
  const path = join(dataDir, name);
  try {
    await unlink(path);
    return 'removed';
  } catch (err) {
    const code = errnoCode(err);
    if (code === 'ENOENT') return 'missing';
    const st = await lstat(path).catch(() => undefined);
    const what = st?.isDirectory() === true ? 'it is a directory, not a LOOM file' : 'it could not be deleted';
    return { rule: 'remove_failed', message: `${path} was not removed (${code ?? String(err)}): ${what}; remove or rename it yourself`, path };
  }
}
