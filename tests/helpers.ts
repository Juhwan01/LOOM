// Test helpers: every mutated pack is built in a fresh temp directory; spec/ is never written.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { cp, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { activate } from '../src/pack/activate.ts';
import { sha256Hex } from '../src/pack/load.ts';
import type { Manifest, PackError, PackModule } from '../src/pack/types.ts';
import { evaluatePackDir, trustContextFor } from '../src/pack/validate.ts';
import { GUARD_MARKER } from './guard.ts';

/** `node --import GUARD …`: preloads tests/guard.ts into a CLI subprocess. */
export const GUARD = new URL('./guard.ts', import.meta.url).href;
export { GUARD_MARKER };

export const FIXTURE = fileURLToPath(new URL('../spec/examples/company-pack', import.meta.url));

export async function tempDir(t: TestContext, label: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), `loom-${label}-`));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

/** Copies the fixture into `<temp>/pack` and returns that path. */
export async function copyFixture(t: TestContext): Promise<string> {
  const dir = join(await tempDir(t, 'pack'), 'pack');
  await cp(FIXTURE, dir, { recursive: true });
  return dir;
}

export async function readJson<T = unknown>(path: string): Promise<T> {
  return JSON.parse(await readFile(path, 'utf8')) as T;
}

export async function readManifest(packDir: string): Promise<Manifest> {
  return readJson<Manifest>(join(packDir, 'manifest.json'));
}

export async function writeManifest(packDir: string, manifest: Manifest): Promise<void> {
  await writeFile(join(packDir, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
}

export async function mutateManifest(packDir: string, fn: (m: Manifest) => void): Promise<void> {
  const manifest = await readManifest(packDir);
  fn(manifest);
  await writeManifest(packDir, manifest);
}

/** Writes a module file and registers / re-hashes it in the manifest. */
export async function writeModule(packDir: string, module: Record<string, unknown>): Promise<void> {
  const id = module['id'] as string;
  const bytes = Buffer.from(`${JSON.stringify(module, null, 2)}\n`, 'utf8');
  await writeFile(join(packDir, 'modules', `${id}.json`), bytes);
  await mutateManifest(packDir, (m) => {
    const entry = m.modules.find((e) => e.id === id);
    if (entry) entry.sha256 = sha256Hex(bytes);
    else m.modules.push({ id, path: `modules/${id}.json`, sha256: sha256Hex(bytes) });
  });
}

export async function readModule(packDir: string, id: string): Promise<PackModule> {
  return readJson<PackModule>(join(packDir, 'modules', `${id}.json`));
}

export async function mutateModule(packDir: string, id: string, fn: (m: PackModule) => void): Promise<void> {
  const module = await readModule(packDir, id);
  fn(module);
  await writeModule(packDir, module as unknown as Record<string, unknown>);
}

export async function removeModule(packDir: string, id: string): Promise<void> {
  await rm(join(packDir, 'modules', `${id}.json`));
  await mutateManifest(packDir, (m) => {
    m.modules = m.modules.filter((e) => e.id !== id);
  });
}

/** Fixture modules in manifest order, as fresh objects (for in-memory validation). */
export async function fixtureModules(): Promise<PackModule[]> {
  const manifest = await readManifest(FIXTURE);
  return Promise.all(manifest.modules.map((e) => readJson<PackModule>(join(FIXTURE, e.path))));
}

export function byId(modules: PackModule[], id: string): PackModule {
  const m = modules.find((x) => x.id === id);
  if (m === undefined) throw new Error(`fixture has no module ${id}`);
  return m;
}

export interface Signer {
  keyId: string;
  privateKey: KeyObject;
  publicKeyBase64: string;
}

export function newSigner(keyId: string): Signer {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' });
  return { keyId, privateKey, publicKeyBase64: Buffer.from(jwk.x as string, 'base64url').toString('base64') };
}

export async function signPack(packDir: string, signer: Signer, keyId = signer.keyId): Promise<void> {
  const manifestBytes = await readFile(join(packDir, 'manifest.json'));
  const signature = sign(null, manifestBytes, signer.privateKey).toString('base64');
  await writeFile(join(packDir, 'manifest.sig'), JSON.stringify({ key_id: keyId, signature }));
}

/** `organizations` optionally binds a key id to an organization_id. */
export async function writeTrustStore(dataDir: string, signers: Signer[], organizations: Record<string, string> = {}): Promise<void> {
  await mkdir(dataDir, { recursive: true });
  const keys = signers.map((s) => ({
    key_id: s.keyId,
    public_key: s.publicKeyBase64,
    ...(organizations[s.keyId] !== undefined ? { organization_id: organizations[s.keyId] } : {}),
  }));
  await writeFile(join(dataDir, 'trusted-keys.json'), JSON.stringify({ keys }));
}

/** Writes a signing-key file (the shape of one trust-store entry) for `signer`; `extra` adds or overrides fields. */
export async function writeKeyFile(path: string, signer: Signer, extra: Record<string, unknown> = {}): Promise<void> {
  await writeFile(path, JSON.stringify({ key_id: signer.keyId, public_key: signer.publicKeyBase64, ...extra }));
}

/** Fixture copy with no blocking unresolved items, the given release_sequence, signed. */
export async function activatablePack(t: TestContext, signer: Signer, releaseSequence = 1, title?: string): Promise<string> {
  const dir = await copyFixture(t);
  await mutateManifest(dir, (m) => {
    m.unresolved = m.unresolved.filter((u) => !u.blocking);
    m.release_sequence = releaseSequence;
    if (title !== undefined) m.title = title;
  });
  await signPack(dir, signer);
  return dir;
}

export function rules(errors: PackError[]): string[] {
  return errors.map((e) => `${e.code}/${e.rule}`);
}

/** Recursive listing of a directory: relative path -> sha256 of the file (or "dir"). */
export async function treeDigest(root: string): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  const walk = async (dir: string, rel: string): Promise<void> => {
    for (const entry of (await readdir(dir, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name))) {
      const path = join(dir, entry.name);
      const key = rel === '' ? entry.name : `${rel}/${entry.name}`;
      if (entry.isDirectory()) {
        out[key] = 'dir';
        await walk(path, key);
      } else {
        out[key] = sha256Hex(await readFile(path));
      }
    }
  };
  await walk(root, '');
  return out;
}

export function mkfifo(path: string): void {
  execFileSync('mkfifo', [path]);
}

/** Asserts a rejected result and returns its "CODE/rule" list. */
export function rejectedRules(result: { status: string; errors?: PackError[] }): string[] {
  assert.equal(result.status, 'rejected', JSON.stringify(result));
  return rules(result.errors ?? []);
}

export function hasError(errors: PackError[], code: string, rule: string, module?: string): boolean {
  return errors.some((e) => e.code === code && e.rule === rule && (module === undefined || e.module === module));
}

/** Fixture copy with no blocking unresolved items, changed by `mutate` (modules/manifest), then signed. */
export async function activatableVariant(t: TestContext, signer: Signer, releaseSequence: number, mutate: (dir: string) => Promise<void>): Promise<string> {
  const dir = await copyFixture(t);
  await mutateManifest(dir, (m) => {
    m.unresolved = m.unresolved.filter((u) => !u.blocking);
    m.release_sequence = releaseSequence;
  });
  await mutate(dir);
  await signPack(dir, signer);
  return dir;
}

/** A fresh data dir (inside a temp dir) whose trust store holds `signers`. */
export async function trustedDataDir(t: TestContext, signers: Signer[]): Promise<string> {
  const dir = join(await tempDir(t, 'data'), 'data');
  await writeTrustStore(dir, signers);
  return dir;
}

/** Evaluates and activates `packDir` into `dataDir`; fails the test unless it is activated. */
export async function installPack(packDir: string, dataDir: string, options: { allowOrganizationChange?: boolean } = {}): Promise<void> {
  const evaluation = await evaluatePackDir(packDir, await trustContextFor(dataDir));
  assert.ok(evaluation.loaded !== undefined && evaluation.status === 'activatable', JSON.stringify([evaluation.status, evaluation.errors, evaluation.blocking]));
  const result = await activate(evaluation.loaded, dataDir, options);
  assert.equal(result.status, 'activated', JSON.stringify(result));
}

export const CLI_SOURCE = fileURLToPath(new URL('../src/cli.ts', import.meta.url));

export interface LoomRun {
  code: number;
  stdout: string;
  stderr: string;
  json: any;
}

/**
 * Runs a loom CLI script (source or bundle) with `args`; `input` is written to stdin, which is then
 * closed, unless `keepStdinOpen` keeps it open until the process exits. CLAUDE_PLUGIN_DATA is removed
 * from the environment unless `env` sets it. The process runs with tests/guard.ts preloaded: if it
 * tried to run the real secure store, dialog or gh, or to reach the network, the run fails.
 */
export function runLoom(script: string, args: string[], options: { input?: string; env?: Record<string, string>; keepStdinOpen?: boolean } = {}): Promise<LoomRun> {
  const env: Record<string, string | undefined> = { ...process.env };
  delete env['CLAUDE_PLUGIN_DATA'];
  Object.assign(env, options.env ?? {});
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', GUARD, script, ...args], { env, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', (c: string) => (stdout += c));
    child.stderr.setEncoding('utf8').on('data', (c: string) => (stderr += c));
    child.on('error', reject);
    child.on('close', (code) => {
      if (stderr.includes(GUARD_MARKER)) {
        reject(new Error(`the CLI tried to reach a real secure store, dialog, gh or the network: ${stderr.split('\n').find((l) => l.includes(GUARD_MARKER))}`));
        return;
      }
      let json: unknown;
      try {
        json = JSON.parse(stdout);
      } catch {
        json = undefined;
      }
      resolve({ code: code ?? -1, stdout, stderr, json });
    });
    child.stdin.on('error', () => {});
    if (options.keepStdinOpen === true) {
      child.stdin.write(options.input ?? '');
      child.on('exit', () => child.stdin.destroy());
    }
    else child.stdin.end(options.input ?? '');
  });
}
