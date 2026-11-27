// Disk-level G1 cases: layout, paths, symlinks, extra files, digests, encoding, limits.
import assert from 'node:assert/strict';
import { chmod, cp, mkdir, readFile, symlink, writeFile, rename } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { loadPackDir, MAX_MODULE_BYTES, MAX_MODULES, MAX_PACK_BYTES, readRegularFile, reloadFromMemory, sha256Hex } from '../src/pack/load.ts';
import { evaluatePackDir, type Evaluation } from '../src/pack/validate.ts';
import { copyFixture, FIXTURE, hasError, mkfifo, mutateManifest, mutateModule, readModule, removeModule, rules, tempDir } from './helpers.ts';

const UNKNOWN_TRUST = { kind: 'unknown' } as const;

function expectRejected(ev: Evaluation, code: string, rule: string): void {
  assert.equal(ev.status, 'rejected');
  assert.ok(hasError(ev.errors, code, rule), `expected ${code}/${rule}, got ${JSON.stringify(rules(ev.errors))}`);
}

test('fixture: structurally valid candidate, blocked by unresolved items and missing signature', async () => {
  const ev = await evaluatePackDir(FIXTURE, UNKNOWN_TRUST);
  assert.equal(ev.status, 'candidate');
  assert.equal(ev.pack?.signature, 'absent');
  assert.deepEqual(ev.errors, []);
  assert.deepEqual(rules(ev.blocking), ['UNRESOLVED_BLOCKING/unresolved_blocking', 'UNRESOLVED_BLOCKING/unresolved_blocking', 'PACK_TRUST/unsigned']);
  assert.equal(ev.pack?.module_count, 27);
  assert.equal(ev.pack?.modules_by_kind['role'], 6);
});

test('duplicate id in the manifest is rejected', async (t) => {
  const dir = await copyFixture(t);
  await mutateManifest(dir, (m) => void m.modules.push(structuredClone(m.modules[0]!)));
  const ev = await evaluatePackDir(dir, UNKNOWN_TRUST);
  expectRejected(ev, 'PACK_FORMAT', 'duplicate_id');
  expectRejected(ev, 'PACK_FORMAT', 'duplicate_path');
});

test('absent required ref is rejected', async (t) => {
  const dir = await copyFixture(t);
  await removeModule(dir, 'skill.handoff');
  expectRejected(await evaluatePackDir(dir, UNKNOWN_TRUST), 'REF_MISSING', 'required_missing');
});

test('missing optional ref is accepted unless a data field references it', async (t) => {
  const dir = await copyFixture(t);
  await removeModule(dir, 'connection.figma');
  assert.equal((await evaluatePackDir(dir, UNKNOWN_TRUST)).status, 'candidate');

  const dir2 = await copyFixture(t);
  await mutateModule(dir2, 'process.handoff', (p) => {
    p.required = p.required.filter((r) => r !== 'mapping.jira');
    p.optional.push('mapping.jira');
  });
  expectRejected(await evaluatePackDir(dir2, UNKNOWN_TRUST), 'REF_MISSING', 'ref_not_required');
  await removeModule(dir2, 'mapping.jira');
  expectRejected(await evaluatePackDir(dir2, UNKNOWN_TRUST), 'REF_MISSING', 'ref_not_required');
});

test('cycle among present modules via an optional edge is rejected with its path', async (t) => {
  const dir = await copyFixture(t);
  await mutateModule(dir, 'skill.handoff', (s) => void s.optional.push('process.handoff'));
  const ev = await evaluatePackDir(dir, UNKNOWN_TRUST);
  expectRejected(ev, 'DEP_CYCLE', 'dependency_cycle');
  const cycle = ev.errors.find((e) => e.rule === 'dependency_cycle')?.cycle;
  assert.deepEqual(cycle, ['skill.handoff', 'process.handoff', 'skill.handoff']);
});

test('an optional edge to an absent module creates no cycle and no error', async (t) => {
  const dir = await copyFixture(t);
  await mutateModule(dir, 'skill.handoff', (s) => void s.optional.push('process.absent'));
  assert.equal((await evaluatePackDir(dir, UNKNOWN_TRUST)).status, 'candidate');
});

test('required and optional overlap is rejected', async (t) => {
  const dir = await copyFixture(t);
  await mutateModule(dir, 'skill.handoff', (s) => void s.optional.push('policy.common'));
  expectRejected(await evaluatePackDir(dir, UNKNOWN_TRUST), 'SCHEMA_INVALID', 'required_optional_overlap');
});

test('unknown kind, unknown field and unknown capability are rejected', async (t) => {
  const kind = await copyFixture(t);
  await mutateModule(kind, 'guide.start', (g) => void ((g as { kind: string }).kind = 'executable'));
  expectRejected(await evaluatePackDir(kind, UNKNOWN_TRUST), 'SCHEMA_INVALID', 'schema_enum');
  const field = await copyFixture(t);
  await mutateModule(field, 'guide.start', (g) => void ((g as unknown as Record<string, unknown>)['hooks'] = {}));
  expectRejected(await evaluatePackDir(field, UNKNOWN_TRUST), 'SCHEMA_INVALID', 'schema_additionalProperties');
  const cap = await copyFixture(t);
  await mutateModule(cap, 'connection.github', (c) => void (c.data['capabilities'] as string[]).push('shell.exec'));
  expectRejected(await evaluatePackDir(cap, UNKNOWN_TRUST), 'SCHEMA_INVALID', 'schema_enum');
});

test('path traversal, absolute, backslash and mismatched paths are rejected', async (t) => {
  const cases: Array<[string, string]> = [
    ['../modules/role.qa.json', 'path_traversal'],
    ['modules/../role.qa.json', 'path_traversal'],
    ['/etc/role.qa.json', 'path_absolute'],
    ['C:/modules/role.qa.json', 'path_absolute'],
    ['modules\\role.qa.json', 'path_backslash'],
    ['modules/role.designer.json', 'path_id_mismatch'],
    ['other/role.qa.json', 'path_outside_modules'],
  ];
  for (const [path, rule] of cases) {
    const dir = await copyFixture(t);
    await mutateManifest(dir, (m) => void (m.modules.find((e) => e.id === 'role.qa')!.path = path));
    expectRejected(await evaluatePackDir(dir, UNKNOWN_TRUST), 'PACK_FORMAT', rule);
  }
});

test('symlinks are rejected: module file, modules dir, manifest, pack root', async (t) => {
  const file = await copyFixture(t);
  const target = join(file, 'modules', 'role.qa.json');
  await rename(target, join(file, '..', 'role.qa.json'));
  await symlink(join(file, '..', 'role.qa.json'), target);
  expectRejected(await evaluatePackDir(file, UNKNOWN_TRUST), 'PACK_FORMAT', 'symlink');

  const modulesDir = await copyFixture(t);
  await rename(join(modulesDir, 'modules'), join(modulesDir, '..', 'real-modules'));
  await symlink(join(modulesDir, '..', 'real-modules'), join(modulesDir, 'modules'));
  expectRejected(await evaluatePackDir(modulesDir, UNKNOWN_TRUST), 'PACK_FORMAT', 'symlink');

  const manifest = await copyFixture(t);
  await rename(join(manifest, 'manifest.json'), join(manifest, '..', 'manifest.json'));
  await symlink(join(manifest, '..', 'manifest.json'), join(manifest, 'manifest.json'));
  expectRejected(await evaluatePackDir(manifest, UNKNOWN_TRUST), 'PACK_FORMAT', 'symlink');

  const root = await copyFixture(t);
  const link = join(root, '..', 'link');
  await symlink(root, link);
  expectRejected(await evaluatePackDir(link, UNKNOWN_TRUST), 'PACK_FORMAT', 'symlink');
});

test('extra files and directories are rejected', async (t) => {
  const unregistered = await copyFixture(t);
  await writeFile(join(unregistered, 'modules', 'extra.json'), '{}');
  expectRejected(await evaluatePackDir(unregistered, UNKNOWN_TRUST), 'PACK_FORMAT', 'unregistered_file');
  const rootFile = await copyFixture(t);
  await writeFile(join(rootFile, 'README.md'), 'hello');
  expectRejected(await evaluatePackDir(rootFile, UNKNOWN_TRUST), 'PACK_FORMAT', 'unexpected_entry');
  const nested = await copyFixture(t);
  await mkdir(join(nested, 'modules', 'nested'));
  expectRejected(await evaluatePackDir(nested, UNKNOWN_TRUST), 'PACK_FORMAT', 'unexpected_entry');
  const hooks = await copyFixture(t);
  await mkdir(join(hooks, 'hooks'));
  expectRejected(await evaluatePackDir(hooks, UNKNOWN_TRUST), 'PACK_FORMAT', 'unexpected_entry');
});

test('registered but missing module file, missing manifest, missing modules dir', async (t) => {
  const missing = await copyFixture(t);
  await mutateManifest(missing, (m) => void m.modules.push({ id: 'guide.extra', path: 'modules/guide.extra.json', sha256: '0'.repeat(64) }));
  expectRejected(await evaluatePackDir(missing, UNKNOWN_TRUST), 'PACK_FORMAT', 'module_file_missing');
  const empty = await tempDir(t, 'empty');
  const ev = await evaluatePackDir(empty, UNKNOWN_TRUST);
  expectRejected(ev, 'PACK_FORMAT', 'manifest_missing');
  expectRejected(ev, 'PACK_FORMAT', 'modules_missing');
});

test('changed digest (module bytes edited after hashing) is a PACK_TRUST rejection', async (t) => {
  const dir = await copyFixture(t);
  const path = join(dir, 'modules', 'policy.common.json');
  await writeFile(path, (await readFile(path, 'utf8')).replace('"mandatory": true', '"mandatory": false'));
  expectRejected(await evaluatePackDir(dir, UNKNOWN_TRUST), 'PACK_TRUST', 'hash_mismatch');
});

/** Replaces guide.start.json with raw bytes and re-hashes its manifest entry. */
async function setGuideBytes(dir: string, bytes: Buffer): Promise<void> {
  await writeFile(join(dir, 'modules', 'guide.start.json'), bytes);
  await mutateManifest(dir, (m) => void (m.modules.find((e) => e.id === 'guide.start')!.sha256 = sha256Hex(bytes)));
}

test('module id must equal the manifest entry id', async (t) => {
  const dir = await copyFixture(t);
  const module = await readModule(dir, 'guide.start');
  module.id = 'guide.other';
  await setGuideBytes(dir, Buffer.from(JSON.stringify(module)));
  expectRejected(await evaluatePackDir(dir, UNKNOWN_TRUST), 'PACK_FORMAT', 'module_id_mismatch');
});

test('strict UTF-8, BOM, JSON syntax, nesting depth and size limits', async (t) => {
  const original = await readFile(join(FIXTURE, 'modules', 'guide.start.json'));
  const cases: Array<[Buffer, string]> = [
    [Buffer.concat([original.subarray(0, 20), Buffer.from([0xc3, 0x28]), original.subarray(20)]), 'utf8_invalid'],
    [Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), original]), 'utf8_bom'],
    [Buffer.from('{"id": "guide.start",'), 'json_invalid'],
    [Buffer.from(`${'['.repeat(100)}${']'.repeat(100)}`), 'json_too_deep'],
    [Buffer.alloc(MAX_MODULE_BYTES + 1, 0x20), 'file_too_large'],
  ];
  for (const [bytes, rule] of cases) {
    const dir = await copyFixture(t);
    await setGuideBytes(dir, bytes);
    expectRejected(await evaluatePackDir(dir, UNKNOWN_TRUST), 'PACK_FORMAT', rule);
  }
});

test('unsupported protocol is PROTOCOL_UNSUPPORTED, checked before the schema', async (t) => {
  const dir = await copyFixture(t);
  await mutateManifest(dir, (m) => {
    (m as { protocol: string }).protocol = '2';
    (m as unknown as Record<string, unknown>)['legacy'] = true;
  });
  const ev = await evaluatePackDir(dir, UNKNOWN_TRUST);
  assert.equal(ev.status, 'rejected');
  assert.deepEqual(rules(ev.errors), ['PROTOCOL_UNSUPPORTED/protocol_unsupported']);
});

test('manifest schema violations are SCHEMA_INVALID', async (t) => {
  const dir = await copyFixture(t);
  await mutateManifest(dir, (m) => void delete (m as Partial<typeof m>).release_sequence);
  expectRejected(await evaluatePackDir(dir, UNKNOWN_TRUST), 'SCHEMA_INVALID', 'schema_required');
});

test('a .zip file is rejected as not supported yet; a directory named *.zip is a pack directory', async (t) => {
  const base = await tempDir(t, 'zip');
  await writeFile(join(base, 'company-pack.zip'), 'PK\u0003\u0004');
  const ev = await evaluatePackDir(join(base, 'company-pack.zip'), UNKNOWN_TRUST);
  assert.deepEqual(rules(ev.errors), ['PACK_FORMAT/zip_unsupported']);
  assert.match(ev.errors[0]!.message, /not supported yet/);
  assert.deepEqual(rules((await evaluatePackDir(join(base, 'missing.zip'), UNKNOWN_TRUST)).errors), ['PACK_FORMAT/pack_not_found']);
  await cp(FIXTURE, join(base, 'unpacked.zip'), { recursive: true });
  assert.equal((await evaluatePackDir(join(base, 'unpacked.zip'), UNKNOWN_TRUST)).status, 'candidate');
  await writeFile(join(base, 'plain-file'), 'x');
  assert.deepEqual(rules((await evaluatePackDir(join(base, 'plain-file'), UNKNOWN_TRUST)).errors), ['PACK_FORMAT/not_a_directory']);
});

test('unreadable module file or modules/ directory is PACK_FORMAT/file_unreadable, not a crash', async (t) => {
  const file = await copyFixture(t);
  const target = join(file, 'modules', 'role.qa.json');
  await chmod(target, 0o000);
  try {
    expectRejected(await evaluatePackDir(file, UNKNOWN_TRUST), 'PACK_FORMAT', 'file_unreadable');
  } finally {
    await chmod(target, 0o644);
  }
  const dir = await copyFixture(t);
  await chmod(join(dir, 'modules'), 0o000);
  try {
    const ev = await evaluatePackDir(dir, UNKNOWN_TRUST);
    assert.deepEqual(rules(ev.errors), ['PACK_FORMAT/file_unreadable']);
  } finally {
    await chmod(join(dir, 'modules'), 0o755);
  }
});

test('readRegularFile rejects directories, FIFOs and symlinks without opening them', async (t) => {
  const base = await tempDir(t, 'read');
  await mkdir(join(base, 'dir'));
  mkfifo(join(base, 'fifo'));
  await writeFile(join(base, 'real'), 'x');
  await symlink(join(base, 'real'), join(base, 'link'));
  for (const [name, rule] of [['dir', 'not_a_file'], ['fifo', 'not_a_file'], ['link', 'symlink'], ['absent', 'file_unreadable']] as const) {
    const r = await readRegularFile(join(base, name), name, 1024);
    assert.equal(r.ok, false, name);
    assert.equal((r as { error: { rule: string } }).error.rule, rule, name);
  }
  assert.equal((await readRegularFile(join(base, 'real'), 'real', 1024)).ok, true);
});

test('more than MAX_MODULES manifest entries is too_many_modules', async (t) => {
  const dir = await copyFixture(t);
  await mutateManifest(dir, (m) => {
    m.modules = Array.from({ length: MAX_MODULES + 1 }, (_, i) => ({ id: `guide.g${i}`, path: `modules/guide.g${i}.json`, sha256: '0'.repeat(64) }));
  });
  assert.deepEqual(rules((await evaluatePackDir(dir, UNKNOWN_TRUST)).errors), ['PACK_FORMAT/too_many_modules']);
});

test('a pack whose files exceed MAX_PACK_BYTES in total is pack_too_large', async (t) => {
  const dir = await copyFixture(t);
  const count = Math.ceil(MAX_PACK_BYTES / MAX_MODULE_BYTES);
  const filler = Buffer.alloc(MAX_MODULE_BYTES, 0x20);
  const entries: Array<{ id: string; path: string; sha256: string }> = [];
  for (let i = 0; i < count; i += 1) {
    await writeFile(join(dir, 'modules', `guide.big${i}.json`), filler);
    entries.push({ id: `guide.big${i}`, path: `modules/guide.big${i}.json`, sha256: sha256Hex(filler) });
  }
  await mutateManifest(dir, (m) => void m.modules.push(...entries));
  expectRejected(await evaluatePackDir(dir, UNKNOWN_TRUST), 'PACK_FORMAT', 'pack_too_large');
});

test('reloadFromMemory works on copies of the caller buffers', async () => {
  const load = await loadPackDir(FIXTURE);
  assert.ok(load.ok);
  const original = load.pack;
  const reloaded = reloadFromMemory(original);
  assert.ok(reloaded.ok);
  const before = Buffer.from(reloaded.pack.modules[0]!.bytes);
  original.modules[0]!.bytes.fill(0x20);
  original.manifestBytes.fill(0x20);
  assert.deepEqual(Buffer.from(reloaded.pack.modules[0]!.bytes), before);
  assert.notEqual(reloaded.pack.manifestBytes, original.manifestBytes);
  assert.equal(reloaded.pack.manifestBytes[0], 0x7b);
});
