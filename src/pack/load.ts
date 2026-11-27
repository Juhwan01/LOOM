// Safe directory loader: layout, symlinks, size limits, strict UTF-8 JSON, manifest and hashes.
// Everything later stages need is kept in memory as the exact bytes verified here.
import { createHash } from 'node:crypto';
import { constants as fsConstants, type Stats } from 'node:fs';
import { lstat, open, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { clip, ErrorList } from './errors.ts';
import { checkProtocol, validateManifestSchema } from './schema.ts';
import { isPlainObject, packError, type LoadedModuleFile, type LoadedPack, type Manifest, type PackError } from './types.ts';

// Implementation limits of this Core. They are NOT defined by the Process Pack Protocol;
// they bound memory use and parser work for untrusted input.
export const MAX_MANIFEST_BYTES = 1024 * 1024;
export const MAX_SIGNATURE_BYTES = 64 * 1024;
export const MAX_MODULE_BYTES = 1024 * 1024;
export const MAX_MODULES = 2000;
export const MAX_PACK_BYTES = 64 * 1024 * 1024;
/** Maximum nesting of arrays/objects in any JSON file (the schemas need far less). */
export const MAX_JSON_DEPTH = 64;

export const MANIFEST_FILE = 'manifest.json';
export const SIGNATURE_FILE = 'manifest.sig';
export const MODULES_DIR = 'modules';

export type LoadResult = { ok: true; pack: LoadedPack } | { ok: false; errors: PackError[] };

export type ReadResult = { ok: true; bytes: Uint8Array } | { ok: false; error: PackError };

const O_NOFOLLOW: number = fsConstants.O_NOFOLLOW ?? 0;
// Opening a FIFO without O_NONBLOCK blocks until a writer appears; regular files are unaffected.
const O_NONBLOCK: number = fsConstants.O_NONBLOCK ?? 0;

export function errnoCode(err: unknown): string | undefined {
  return typeof err === 'object' && err !== null && 'code' in err ? String((err as { code: unknown }).code) : undefined;
}

function unreadable(relPath: string, err: unknown): PackError {
  return packError('PACK_FORMAT', 'file_unreadable', `${relPath} cannot be read: ${errnoCode(err) ?? String(err)}`, { path: relPath });
}

export type LstatResult = { ok: true; stat: Stats | undefined } | { ok: false; error: PackError };

/** lstat that reports a missing path as `undefined` and any other failure as file_unreadable. */
export async function safeLstat(absPath: string, relPath: string): Promise<LstatResult> {
  try {
    return { ok: true, stat: await lstat(absPath) };
  } catch (err) {
    if (errnoCode(err) === 'ENOENT') return { ok: true, stat: undefined };
    return { ok: false, error: unreadable(relPath, err) };
  }
}

/**
 * Reads a regular file, enforcing a size limit. The path must not be a symlink, FIFO, device or
 * directory: it is lstat-ed first and opened with O_NOFOLLOW | O_NONBLOCK, then fstat-ed again.
 */
export async function readRegularFile(absPath: string, relPath: string, limit: number): Promise<ReadResult> {
  const pre = await safeLstat(absPath, relPath);
  if (!pre.ok) return { ok: false, error: pre.error };
  if (pre.stat === undefined) return { ok: false, error: packError('PACK_FORMAT', 'file_unreadable', `${relPath} does not exist`, { path: relPath }) };
  if (pre.stat.isSymbolicLink()) return { ok: false, error: packError('PACK_FORMAT', 'symlink', `${relPath} is a symbolic link`, { path: relPath }) };
  if (!pre.stat.isFile()) return { ok: false, error: packError('PACK_FORMAT', 'not_a_file', `${relPath} is not a regular file`, { path: relPath }) };
  let handle;
  try {
    handle = await open(absPath, fsConstants.O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  } catch (err) {
    if (errnoCode(err) === 'ELOOP') {
      return { ok: false, error: packError('PACK_FORMAT', 'symlink', `${relPath} is a symbolic link`, { path: relPath }) };
    }
    return { ok: false, error: unreadable(relPath, err) };
  }
  try {
    const st = await handle.stat();
    if (!st.isFile()) {
      return { ok: false, error: packError('PACK_FORMAT', 'not_a_file', `${relPath} is not a regular file`, { path: relPath }) };
    }
    if (st.size > limit) {
      return {
        ok: false,
        error: packError('PACK_FORMAT', 'file_too_large', `${relPath} is ${st.size} bytes; the limit is ${limit}`, { path: relPath }),
      };
    }
    // Read at most limit + 1 bytes so a file that grows after fstat is still caught.
    const buffer = Buffer.alloc(limit + 1);
    let total = 0;
    for (;;) {
      const { bytesRead } = await handle.read(buffer, total, buffer.length - total, total);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > limit) {
        return {
          ok: false,
          error: packError('PACK_FORMAT', 'file_too_large', `${relPath} exceeds the limit of ${limit} bytes`, { path: relPath }),
        };
      }
    }
    return { ok: true, bytes: new Uint8Array(buffer.subarray(0, total)) };
  } catch (err) {
    return { ok: false, error: unreadable(relPath, err) };
  } finally {
    await handle.close();
  }
}

function jsonDepthExceeds(value: unknown, maxDepth: number): boolean {
  const stack: Array<{ value: unknown; depth: number }> = [{ value, depth: 1 }];
  while (stack.length > 0) {
    const item = stack.pop() as { value: unknown; depth: number };
    if (typeof item.value !== 'object' || item.value === null) continue;
    if (item.depth > maxDepth) return true;
    const children = Array.isArray(item.value) ? item.value : Object.values(item.value);
    for (const child of children) stack.push({ value: child, depth: item.depth + 1 });
  }
  return false;
}

export type DecodeResult = { ok: true; json: unknown } | { ok: false; error: PackError };

/** Strict UTF-8 (fatal on invalid bytes, BOM rejected) followed by JSON.parse and a depth limit. */
export function decodeJson(bytes: Uint8Array, relPath: string, module?: string): DecodeResult {
  const extra = { path: relPath, ...(module !== undefined ? { module } : {}) };
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return { ok: false, error: packError('PACK_FORMAT', 'utf8_bom', `${relPath} starts with a UTF-8 byte order mark`, extra) };
  }
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return { ok: false, error: packError('PACK_FORMAT', 'utf8_invalid', `${relPath} is not valid UTF-8`, extra) };
  }
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch (err) {
    return { ok: false, error: packError('PACK_FORMAT', 'json_invalid', `${relPath} is not valid JSON: ${(err as Error).message}`, extra) };
  }
  if (jsonDepthExceeds(json, MAX_JSON_DEPTH)) {
    return { ok: false, error: packError('PACK_FORMAT', 'json_too_deep', `${relPath} nests deeper than ${MAX_JSON_DEPTH} levels`, extra) };
  }
  return { ok: true, json };
}

export function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

/** Returns the reason a manifest module path is unsafe or not `modules/<id>.json`. */
function checkEntryPath(path: string, id: string | undefined): { rule: string; message: string } | undefined {
  // Manifest strings are unbounded (up to the manifest size), so they are clipped in messages.
  const quoted = clip(path);
  if (path.startsWith('/') || path.startsWith('\\') || /^[A-Za-z]:/.test(path)) {
    return { rule: 'path_absolute', message: `module path "${quoted}" is absolute` };
  }
  if (path.includes('\\')) return { rule: 'path_backslash', message: `module path "${quoted}" contains a backslash` };
  const segments = path.split('/');
  if (segments.some((s) => s === '..' || s === '.' || s === '')) {
    return { rule: 'path_traversal', message: `module path "${quoted}" contains ".", ".." or an empty segment` };
  }
  if (segments.length !== 2 || segments[0] !== MODULES_DIR || !path.endsWith('.json')) {
    return { rule: 'path_outside_modules', message: `module path "${quoted}" is not of the form modules/<id>.json` };
  }
  if (id !== undefined && path !== `${MODULES_DIR}/${id}.json`) {
    return { rule: 'path_id_mismatch', message: `module path "${quoted}" must be exactly "modules/${clip(id)}.json"` };
  }
  return undefined;
}

/** Layout, path and duplicate checks on the raw manifest, then schema validation. */
function checkManifest(manifestJson: unknown): PackError[] {
  const errors: PackError[] = [];
  const flaggedPaths = new Set<string>();
  const rawEntries = isPlainObject(manifestJson) && Array.isArray(manifestJson['modules']) ? manifestJson['modules'] : [];
  if (rawEntries.length > MAX_MODULES) {
    return [
      packError('PACK_FORMAT', 'too_many_modules', `manifest lists ${rawEntries.length} modules; the limit is ${MAX_MODULES}`, {
        path: 'manifest.json#/modules',
      }),
    ];
  }
  const ids = new Map<string, number>();
  const paths = new Map<string, number>();
  rawEntries.forEach((entry: unknown, index: number) => {
    if (!isPlainObject(entry)) return;
    const id = typeof entry['id'] === 'string' ? entry['id'] : undefined;
    const path = typeof entry['path'] === 'string' ? entry['path'] : undefined;
    const pointer = `manifest.json#/modules/${index}`;
    if (path !== undefined) {
      const problem = checkEntryPath(path, id);
      if (problem !== undefined) {
        flaggedPaths.add(`${pointer}/path`);
        errors.push(packError('PACK_FORMAT', problem.rule, problem.message, { path: `${pointer}/path`, ...(id ? { module: id } : {}) }));
      }
      const firstPath = paths.get(path);
      if (firstPath !== undefined) {
        errors.push(
          packError('PACK_FORMAT', 'duplicate_path', `module path "${clip(path)}" is listed at /modules/${firstPath} and /modules/${index}`, {
            path: `${pointer}/path`,
            ...(id ? { module: id } : {}),
          }),
        );
      } else {
        paths.set(path, index);
      }
    }
    if (id !== undefined) {
      const firstId = ids.get(id);
      if (firstId !== undefined) {
        errors.push(
          packError('PACK_FORMAT', 'duplicate_id', `module id "${clip(id)}" is listed at /modules/${firstId} and /modules/${index}`, {
            path: `${pointer}/id`,
            module: id,
          }),
        );
      } else {
        ids.set(id, index);
      }
    }
  });
  const schemaErrors = validateManifestSchema(manifestJson);
  for (const err of schemaErrors) {
    if (err.path !== undefined && flaggedPaths.has(err.path)) continue;
    errors.push(err);
  }
  // The schema's "integer" admits values such as 1e300 that JavaScript cannot represent exactly;
  // the active pointer stores release_sequence, so only safe integers are accepted.
  const sequence = isPlainObject(manifestJson) ? manifestJson['release_sequence'] : undefined;
  if (schemaErrors.length === 0 && !Number.isSafeInteger(sequence)) {
    errors.push(
      packError('SCHEMA_INVALID', 'release_sequence_unsafe', `release_sequence ${String(sequence)} is not a safe integer (max ${Number.MAX_SAFE_INTEGER})`, {
        path: 'manifest.json#/release_sequence',
      }),
    );
  }
  return errors;
}

export type ManifestResult = { ok: true; manifest: Manifest } | { ok: false; errors: PackError[] };

/** manifest.json bytes -> strict JSON -> protocol -> paths/duplicates/schema/release_sequence. */
export function parseManifest(bytes: Uint8Array): ManifestResult {
  const decoded = decodeJson(bytes, MANIFEST_FILE);
  if (!decoded.ok) return { ok: false, errors: [decoded.error] };
  const protocolError = checkProtocol(decoded.json);
  if (protocolError !== undefined) return { ok: false, errors: [protocolError] };
  const errors = checkManifest(decoded.json);
  return errors.length > 0 ? { ok: false, errors } : { ok: true, manifest: decoded.json as Manifest };
}

/** Hash, strict JSON and id checks of module bytes against their manifest entries. */
function assembleModules(manifest: Manifest, bytesByPath: ReadonlyMap<string, Uint8Array>): { modules: LoadedModuleFile[]; errors: PackError[] } {
  const modules: LoadedModuleFile[] = [];
  const errors: PackError[] = [];
  for (const entry of manifest.modules) {
    const bytes = bytesByPath.get(entry.path);
    if (bytes === undefined) continue;
    const actual = sha256Hex(bytes);
    if (actual !== entry.sha256) {
      errors.push(
        packError('PACK_TRUST', 'hash_mismatch', `${entry.path} has SHA-256 ${actual} but manifest.json declares ${entry.sha256}`, {
          module: entry.id,
          path: entry.path,
        }),
      );
      continue;
    }
    const decoded = decodeJson(bytes, entry.path, entry.id);
    if (!decoded.ok) {
      errors.push(decoded.error);
      continue;
    }
    const json = decoded.json;
    if (isPlainObject(json) && Object.hasOwn(json, 'id') && json['id'] !== entry.id) {
      errors.push(
        packError('PACK_FORMAT', 'module_id_mismatch', `${entry.path} declares id ${clip(JSON.stringify(json['id']))}, expected "${entry.id}"`, {
          module: entry.id,
          path: entry.path,
        }),
      );
      continue;
    }
    modules.push({ entry, bytes, json });
  }
  return { modules, errors };
}

/**
 * Re-derives a LoadedPack from its in-memory bytes only (manifest re-parsed, every module re-hashed
 * and re-decoded), so code that receives a LoadedPack does not have to trust its parsed fields.
 * Every buffer is copied first: the caller's buffers can be mutated later without affecting what
 * was verified here and what is written from the result.
 */
export function reloadFromMemory(pack: LoadedPack): LoadResult {
  const manifestBytes = new Uint8Array(pack.manifestBytes);
  const signatureBytes = pack.signatureBytes !== undefined ? new Uint8Array(pack.signatureBytes) : undefined;
  const parsed = parseManifest(manifestBytes);
  if (!parsed.ok) return parsed;
  const manifest = parsed.manifest;
  const bytesByPath = new Map(pack.modules.map((m) => [m.entry.path, new Uint8Array(m.bytes)]));
  const listed = new Set(manifest.modules.map((e) => e.path));
  const errors: PackError[] = [];
  for (const entry of manifest.modules) {
    if (!bytesByPath.has(entry.path)) {
      errors.push(packError('PACK_FORMAT', 'module_file_missing', `${entry.path} is listed in manifest.json but missing`, { module: entry.id, path: entry.path }));
    }
  }
  for (const path of bytesByPath.keys()) {
    if (!listed.has(path)) errors.push(packError('PACK_FORMAT', 'unregistered_file', `${path} is not registered in manifest.json`, { path }));
  }
  const assembled = assembleModules(manifest, bytesByPath);
  errors.push(...assembled.errors);
  if (errors.length > 0) return { ok: false, errors };
  return {
    ok: true,
    pack: {
      source: pack.source,
      manifestBytes,
      manifest,
      ...(signatureBytes !== undefined ? { signatureBytes } : {}),
      modules: assembled.modules,
    },
  };
}

class LoadAbort extends Error {
  readonly error: PackError;
  constructor(error: PackError) {
    super(error.message);
    this.error = error;
  }
}

async function listDir(absPath: string, relPath: string): Promise<string[]> {
  try {
    return (await readdir(absPath)).sort();
  } catch (err) {
    throw new LoadAbort(unreadable(relPath, err));
  }
}

async function lstatEntry(absPath: string, relPath: string): Promise<Stats> {
  const result = await safeLstat(absPath, relPath);
  if (!result.ok) throw new LoadAbort(result.error);
  if (result.stat === undefined) throw new LoadAbort(packError('PACK_FORMAT', 'file_unreadable', `${relPath} disappeared while loading`, { path: relPath }));
  return result.stat;
}

/**
 * Loads a directory pack. Never follows symlinks; rejects any unregistered entry. Filesystem
 * failures while loading are reported as PACK_FORMAT/file_unreadable.
 * ZIP packs are not supported in this version.
 */
export async function loadPackDir(dir: string): Promise<LoadResult> {
  try {
    return await loadPackDirUnchecked(dir);
  } catch (err) {
    if (err instanceof LoadAbort) return { ok: false, errors: [err.error] };
    throw err;
  }
}

async function loadPackDirUnchecked(dir: string): Promise<LoadResult> {
  const root = await safeLstat(dir, dir);
  if (!root.ok) return { ok: false, errors: [root.error] };
  const rootStat = root.stat;
  if (rootStat === undefined) {
    return { ok: false, errors: [packError('PACK_FORMAT', 'pack_not_found', `pack directory not found: ${dir}`, { path: dir })] };
  }
  if (rootStat.isSymbolicLink()) {
    return { ok: false, errors: [packError('PACK_FORMAT', 'symlink', `pack root ${dir} is a symbolic link`, { path: dir })] };
  }
  if (rootStat.isFile() && dir.toLowerCase().endsWith('.zip')) {
    return {
      ok: false,
      errors: [
        packError('PACK_FORMAT', 'zip_unsupported', 'ZIP packs are not supported yet; this version imports a pack directory (manifest.json + modules/)', {
          path: dir,
        }),
      ],
    };
  }
  if (!rootStat.isDirectory()) {
    return { ok: false, errors: [packError('PACK_FORMAT', 'not_a_directory', `${dir} is not a directory`, { path: dir })] };
  }

  // Directory entries are not bounded by the pack size (empty files), so errors are a bounded list.
  const errors = new ErrorList();
  let hasManifest = false;
  let hasSignature = false;
  let hasModulesDir = false;
  for (const name of await listDir(dir, '.')) {
    const st = await lstatEntry(join(dir, name), name);
    if (st.isSymbolicLink()) {
      errors.add(packError('PACK_FORMAT', 'symlink', `${name} is a symbolic link`, { path: name }));
    } else if (name === MANIFEST_FILE && st.isFile()) {
      hasManifest = true;
    } else if (name === SIGNATURE_FILE && st.isFile()) {
      hasSignature = true;
    } else if (name === MODULES_DIR && st.isDirectory()) {
      hasModulesDir = true;
    } else {
      errors.add(packError('PACK_FORMAT', 'unexpected_entry', `unexpected entry "${name}" in the pack root`, { path: name }));
    }
  }
  if (!hasManifest) errors.add(packError('PACK_FORMAT', 'manifest_missing', 'manifest.json is missing', { path: MANIFEST_FILE }));
  if (!hasModulesDir) errors.add(packError('PACK_FORMAT', 'modules_missing', 'modules/ directory is missing', { path: MODULES_DIR }));
  if (!hasManifest) return { ok: false, errors: errors.list() };

  const manifestRead = await readRegularFile(join(dir, MANIFEST_FILE), MANIFEST_FILE, MAX_MANIFEST_BYTES);
  if (!manifestRead.ok) {
    errors.add(manifestRead.error);
    return { ok: false, errors: errors.list() };
  }
  const parsed = parseManifest(manifestRead.bytes);
  if (!parsed.ok) {
    errors.addAll(parsed.errors);
    return { ok: false, errors: errors.list() };
  }
  const manifest = parsed.manifest;

  const registered = new Map(manifest.modules.map((entry) => [entry.path.slice(MODULES_DIR.length + 1), entry]));
  const present = new Set<string>();
  // modules/ entries already reported as a symlink or not a regular file (no module_file_missing then)
  const flagged = new Set<string>();
  if (hasModulesDir) {
    const modulesPath = join(dir, MODULES_DIR);
    for (const name of await listDir(modulesPath, MODULES_DIR)) {
      const rel = `${MODULES_DIR}/${name}`;
      const st = await lstatEntry(join(modulesPath, name), rel);
      if (st.isSymbolicLink()) {
        flagged.add(rel);
        errors.add(packError('PACK_FORMAT', 'symlink', `${rel} is a symbolic link`, { path: rel }));
      } else if (!st.isFile()) {
        flagged.add(rel);
        errors.add(packError('PACK_FORMAT', 'unexpected_entry', `${rel} is not a regular file`, { path: rel }));
      } else if (!registered.has(name)) {
        errors.add(packError('PACK_FORMAT', 'unregistered_file', `${rel} is not registered in manifest.json`, { path: rel }));
      } else {
        present.add(name);
      }
    }
  }

  const bytesByPath = new Map<string, Uint8Array>();
  let totalBytes = manifestRead.bytes.length;
  for (const [name, entry] of registered) {
    if (!present.has(name)) {
      if (hasModulesDir && !flagged.has(entry.path)) {
        errors.add(packError('PACK_FORMAT', 'module_file_missing', `${entry.path} is listed in manifest.json but missing`, { module: entry.id, path: entry.path }));
      }
      continue;
    }
    const read = await readRegularFile(join(dir, MODULES_DIR, name), entry.path, MAX_MODULE_BYTES);
    if (!read.ok) {
      errors.add(packError(read.error.code, read.error.rule, read.error.message, { module: entry.id, path: entry.path }));
      continue;
    }
    totalBytes += read.bytes.length;
    if (totalBytes > MAX_PACK_BYTES) {
      errors.add(packError('PACK_FORMAT', 'pack_too_large', `pack exceeds the limit of ${MAX_PACK_BYTES} bytes`, { path: entry.path }));
      return { ok: false, errors: errors.list() };
    }
    bytesByPath.set(entry.path, read.bytes);
  }
  const assembled = assembleModules(manifest, bytesByPath);
  errors.addAll(assembled.errors);

  let signatureBytes: Uint8Array | undefined;
  if (hasSignature) {
    const sigRead = await readRegularFile(join(dir, SIGNATURE_FILE), SIGNATURE_FILE, MAX_SIGNATURE_BYTES);
    if (sigRead.ok) signatureBytes = sigRead.bytes;
    else errors.add(sigRead.error);
  }

  if (errors.size > 0) return { ok: false, errors: errors.list() };
  return {
    ok: true,
    pack: {
      source: dir,
      manifestBytes: manifestRead.bytes,
      manifest,
      ...(signatureBytes !== undefined ? { signatureBytes } : {}),
      modules: assembled.modules,
    },
  };
}
