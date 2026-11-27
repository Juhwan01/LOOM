// CLI contract: JSON output on every exit path, exit codes, validate never writes, import refuses
// candidates, release rules, organization change, repair, escaping of pack-derived text.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { chmod, readdir, readFile, stat, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { MAX_ERRORS } from '../src/pack/errors.ts';
import { activatablePack, copyFixture, FIXTURE, GUARD, GUARD_MARKER, mutateManifest, newSigner, runLoom, signPack, tempDir, treeDigest, writeModule, writeTrustStore } from './helpers.ts';

const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));

interface Run {
  code: number;
  stdout: string;
  stderr: string;
  json: any;
}

function loom(...args: string[]): Promise<Run> {
  const env = { ...process.env };
  delete env['CLAUDE_PLUGIN_DATA'];
  return new Promise((resolve, reject) => {
    execFile(process.execPath, ['--import', GUARD, CLI, ...args], { env, maxBuffer: 16 * 1024 * 1024 }, (error, stdout, stderr) => {
      if (stderr.includes(GUARD_MARKER)) return reject(new Error('the CLI tried to reach a real secure store, dialog, gh or the network'));
      const code = error === null ? 0 : typeof error.code === 'number' ? error.code : 1;
      let json: unknown;
      try {
        json = JSON.parse(stdout);
      } catch {
        json = undefined;
      }
      resolve({ code, stdout, stderr, json });
    });
  });
}

const codes = (items: Array<{ code: string; rule: string }>): string[] => items.map((b) => `${b.code}/${b.rule}`);

async function trustedDataDir(t: TestContext, keyId = 'cli-key') {
  const signer = newSigner(keyId);
  const dataDir = join(await tempDir(t, 'data'), 'data');
  await writeTrustStore(dataDir, [signer]);
  return { signer, dataDir };
}

test('validate on the fixture prints candidate and exits 0', async () => {
  const r = await loom('pack', 'validate', FIXTURE, '--json');
  assert.equal(r.code, 0, r.stderr);
  assert.equal(r.json.status, 'candidate');
  assert.deepEqual(r.json.errors, []);
  assert.deepEqual(codes(r.json.blocking), ['UNRESOLVED_BLOCKING/unresolved_blocking', 'UNRESOLVED_BLOCKING/unresolved_blocking', 'PACK_TRUST/unsigned']);
  assert.equal(r.json.pack.pack_id, 'example-company');
  assert.equal(r.json.pack.module_count, 27);
  assert.equal(r.json.pack.signature, 'absent');
  const human = await loom('pack', 'validate', FIXTURE);
  assert.equal(human.code, 0);
  assert.match(human.stdout, /Status: candidate/);
  assert.match(human.stdout, /signature absent/);
});

test('import of the fixture is refused (unresolved + unsigned) and creates nothing', async (t) => {
  const dataDir = await tempDir(t, 'data');
  const r = await loom('pack', 'import', FIXTURE, '--data-dir', dataDir, '--json');
  assert.equal(r.code, 1);
  assert.equal(r.json.status, 'candidate');
  const blocking = codes(r.json.blocking);
  assert.ok(blocking.includes('UNRESOLVED_BLOCKING/unresolved_blocking') && blocking.includes('PACK_TRUST/unsigned'), blocking.join());
  assert.deepEqual(await readdir(dataDir), []);
});

test('validate never writes: missing data dir stays missing, a populated data dir is byte-identical', async (t) => {
  const missing = join(await tempDir(t, 'data'), 'does-not-exist');
  assert.equal((await loom('pack', 'validate', FIXTURE, '--data-dir', missing, '--json')).code, 0);
  assert.deepEqual(await readdir(join(missing, '..')), []);

  const { signer, dataDir } = await trustedDataDir(t);
  const pack = await activatablePack(t, signer, 1);
  assert.equal((await loom('pack', 'import', pack, '--data-dir', dataDir, '--json')).json.status, 'activated');
  const before = await treeDigest(dataDir);
  for (const target of [pack, FIXTURE, await activatablePack(t, signer, 2)]) {
    const r = await loom('pack', 'validate', target, '--data-dir', dataDir, '--json');
    assert.notEqual(r.json, undefined);
    assert.deepEqual(await treeDigest(dataDir), before, target);
  }
});

test('import, idempotent re-import, repair and status of an activatable pack', async (t) => {
  const { signer, dataDir } = await trustedDataDir(t);
  const pack = await activatablePack(t, signer, 7);
  const validated = await loom('pack', 'validate', pack, '--data-dir', dataDir, '--json');
  assert.equal(validated.json.status, 'activatable');
  assert.equal(validated.json.pack.signature, 'verified');
  const imported = await loom('pack', 'import', pack, '--data-dir', dataDir, '--json');
  assert.equal(imported.code, 0, imported.stdout);
  assert.equal(imported.json.status, 'activated');
  assert.equal(imported.json.active.release_sequence, 7);
  assert.deepEqual(imported.json.warnings, []);
  const again = await loom('pack', 'import', pack, '--data-dir', dataDir, '--json');
  assert.equal(again.code, 0);
  assert.equal(again.json.status, 'unchanged');
  await writeFile(join(dataDir, 'process-packs', 'example-company', imported.json.active.digest, 'modules', 'guide.start.json'), '{}');
  const broken = await loom('pack', 'status', '--data-dir', dataDir, '--json');
  assert.equal(broken.code, 1);
  assert.equal(broken.json.status, 'rejected');
  const repaired = await loom('pack', 'import', pack, '--data-dir', dataDir);
  assert.equal(repaired.code, 0);
  assert.match(repaired.stdout, /Status: repaired/);
  const status = await loom('pack', 'status', '--data-dir', dataDir, '--json');
  assert.equal(status.code, 0);
  assert.equal(status.json.status, 'activated');
  assert.equal(status.json.active.digest, imported.json.active.digest);
});

test('release-rule rejections exit 1 with JSON; organization change needs the flag', async (t) => {
  const { signer, dataDir } = await trustedDataDir(t);
  assert.equal((await loom('pack', 'import', await activatablePack(t, signer, 3), '--data-dir', dataDir, '--json')).code, 0);
  const lower = await loom('pack', 'import', await activatablePack(t, signer, 2), '--data-dir', dataDir, '--json');
  assert.equal(lower.code, 1);
  assert.equal(lower.json.status, 'rejected');
  assert.deepEqual(codes(lower.json.errors), ['PACK_TRUST/release_sequence_regression']);
  const reused = await loom('pack', 'import', await activatablePack(t, signer, 3, 'Other content'), '--data-dir', dataDir, '--json');
  assert.equal(reused.code, 1);
  assert.deepEqual(codes(reused.json.errors), ['PACK_TRUST/release_sequence_reused']);

  const other = await copyFixture(t);
  await mutateManifest(other, (m) => {
    m.unresolved = [];
    m.organization_id = 'other-company';
  });
  await signPack(other, signer);
  const refused = await loom('pack', 'import', other, '--data-dir', dataDir, '--json');
  assert.equal(refused.code, 1);
  assert.deepEqual(codes(refused.json.errors), ['PACK_TRUST/organization_changed']);
  const allowed = await loom('pack', 'import', other, '--data-dir', dataDir, '--json', '--allow-organization-change');
  assert.equal(allowed.code, 0, allowed.stdout);
  assert.equal(allowed.json.status, 'activated');
  assert.equal(allowed.json.active.organization_id, 'other-company');
});

test('every exit path emits JSON under --json; usage errors exit 2', async (t) => {
  const dataDir = await tempDir(t, 'data');
  const none = await loom('pack', 'status', '--data-dir', dataDir, '--json');
  assert.equal(none.code, 1);
  assert.equal(none.json.status, 'none');
  await writeFile(join(dataDir, 'pack.zip'), 'PK');
  const zip = await loom('pack', 'validate', join(dataDir, 'pack.zip'), '--json');
  assert.equal(zip.code, 1);
  assert.equal(zip.json.status, 'rejected');
  assert.equal(zip.json.errors[0].rule, 'zip_unsupported');
  for (const args of [
    ['pack', 'import', FIXTURE, '--json'],
    ['pack', 'validate', FIXTURE, '--allow-organization-change', '--json'],
    ['pack', 'validate', FIXTURE, '--bogus', '--json'],
    ['pack', 'frobnicate', FIXTURE, '--json'],
  ]) {
    const r = await loom(...args);
    assert.equal(r.code, 2, args.join(' '));
    assert.equal(r.json.status, 'error', args.join(' '));
    assert.equal(r.json.error.kind, 'usage', args.join(' '));
  }
  assert.equal((await loom('pack', 'import', FIXTURE)).code, 2);

  const unreadable = await copyFixture(t);
  await chmod(join(unreadable, 'modules'), 0o000);
  try {
    const r = await loom('pack', 'validate', unreadable, '--json');
    assert.equal(r.code, 1);
    assert.deepEqual(codes(r.json.errors), ['PACK_FORMAT/file_unreadable']);
  } finally {
    await chmod(join(unreadable, 'modules'), 0o755);
  }
});

test('validate --json on a pack with more errors than the cap prints valid JSON of bounded size', async (t) => {
  const pack = await copyFixture(t);
  const guide = JSON.parse(await readFile(join(FIXTURE, 'modules', 'guide.start.json'), 'utf8'));
  // 3 x 4000 absent required modules: 12000 required_missing errors
  for (let i = 0; i < 3; i += 1) {
    await writeModule(pack, { ...guide, id: `guide.g${i}`, required: Array.from({ length: 4000 }, (_, k) => `absent.g${i}x${k}`) });
  }
  const r = await loom('pack', 'validate', pack, '--json');
  assert.equal(r.code, 1);
  assert.ok(r.json !== undefined, 'stdout is one JSON document');
  assert.equal(r.json.status, 'rejected');
  assert.equal(r.json.errors.length, MAX_ERRORS + 1);
  assert.deepEqual(r.json.errors.at(-1), {
    code: 'SCHEMA_INVALID',
    rule: 'too_many_errors',
    message: `2000 more errors not listed (required_missing); only the first ${MAX_ERRORS} are kept`,
  });
  assert.ok(r.stdout.length < 5_000_000, `${r.stdout.length} bytes`);
});

test('human and JSON output escape C0, C1, bidi and separator characters from the pack', async (t) => {
  const pack = await copyFixture(t);
  // LF, ESC, NEL, CSI (C1), RLO, LRI, LINE/PARAGRAPH SEPARATOR, LRM, RLM, ALM
  const specials = [0x0a, 0x1b, 0x85, 0x9b, 0x202e, 0x2066, 0x2028, 0x2029, 0x200e, 0x200f, 0x061c];
  const title = `Evil${String.fromCodePoint(...specials)}Status: activatable [8m`;
  await mutateManifest(pack, (m) => void (m.title = title));
  const raw = (text: string, allowed: number[]): number[] => [...text].map((c) => c.codePointAt(0) as number).filter((cp) => specials.includes(cp) && !allowed.includes(cp));

  const human = await loom('pack', 'validate', pack);
  assert.equal(human.code, 0);
  assert.deepEqual(raw(human.stdout, [0x0a]), [], 'no raw special characters except our own line breaks');
  assert.equal(human.stdout.split('\n').filter((line) => line.startsWith('Status:')).length, 1);
  for (const cp of specials) assert.ok(human.stdout.includes(`\\u${cp.toString(16).padStart(4, '0')}`), cp.toString(16));

  const json = await loom('pack', 'validate', pack, '--json');
  assert.equal(json.code, 0);
  assert.deepEqual(raw(json.stdout, [0x0a]).length, 0, 'JSON text carries escapes, not the characters');
  assert.ok(!json.stdout.split('\n').some((line) => line.startsWith('Status:')));
  assert.equal(json.json.pack.title, title);
});

test('a data dir with an unsubstituted "${" placeholder is a usage error: never used as a path, no fallback to the environment', async (t) => {
  const dataDir = join(await tempDir(t, 'data'), 'data');
  const placeholder = '${CLAUDE_PLUGIN_DATA}';
  for (const args of [
    ['trust', 'list', '--data-dir', placeholder],
    ['trust', 'inspect', '--pack', FIXTURE, '--data-dir', placeholder],
    ['pack', 'validate', FIXTURE, '--data-dir', placeholder],
    ['pack', 'status', '--data-dir', `/somewhere/${placeholder}/data`],
    ['setup', 'status', '--data-dir', placeholder],
  ]) {
    const r = await runLoom(CLI, [...args, '--json'], { env: { CLAUDE_PLUGIN_DATA: dataDir } });
    assert.equal(r.code, 2, `${args.join(' ')}: ${r.stdout}`);
    assert.equal(r.json.error.kind, 'usage', args.join(' '));
    assert.equal(r.json.error.message, "the data directory placeholder was not substituted; run this from the LOOM plugin's skill or pass the real path");
  }
  const fromEnv = await runLoom(CLI, ['trust', 'list', '--json'], { env: { CLAUDE_PLUGIN_DATA: placeholder } });
  assert.equal(fromEnv.code, 2, fromEnv.stdout);
  assert.equal(fromEnv.json.error.kind, 'usage');
  const human = await runLoom(CLI, ['pack', 'status', '--data-dir', placeholder]);
  assert.equal(human.code, 2);
  assert.match(human.stderr, /placeholder was not substituted/);
  await assert.rejects(stat(dataDir), { code: 'ENOENT' });
  await assert.rejects(stat(placeholder), { code: 'ENOENT' }, 'nothing named after the placeholder in the current directory');
});
