// Trust, activation gating, release rules, atomic activation and snapshot repair with a
// test-generated Ed25519 key.
import assert from 'node:assert/strict';
import { cp, mkdir, readdir, readFile, rename, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { activate, activeStatus, nodeActivationFs, type ActivationFs, type ActivationResult } from '../src/pack/activate.ts';
import type { LoadedPack } from '../src/pack/types.ts';
import { evaluatePackDir, trustContextFor, type Evaluation } from '../src/pack/validate.ts';
import {
  activatablePack,
  copyFixture,
  hasError,
  mkfifo,
  mutateManifest,
  newSigner,
  rejectedRules,
  rules,
  signPack,
  tempDir,
  treeDigest,
  writeTrustStore,
  type Signer,
} from './helpers.ts';

const signer = newSigner('company-release-2026');

async function evaluate(packDir: string, dataDir: string): Promise<Evaluation> {
  return evaluatePackDir(packDir, await trustContextFor(dataDir));
}

function loadedOf(ev: Evaluation): LoadedPack {
  assert.ok(ev.loaded !== undefined, JSON.stringify(ev.errors));
  return ev.loaded;
}

async function dataDirWithTrust(t: TestContext, signers: Signer[] = [signer], organizations: Record<string, string> = {}): Promise<string> {
  const dir = join(await tempDir(t, 'data'), 'data');
  await writeTrustStore(dir, signers, organizations);
  return dir;
}

async function importPack(packDir: string, dataDir: string, options: Parameters<typeof activate>[2] = {}): Promise<ActivationResult> {
  return activate(loadedOf(await evaluate(packDir, dataDir)), dataDir, options);
}

async function pointerBytes(dataDir: string): Promise<string> {
  return readFile(join(dataDir, 'active-pack.json'), 'utf8');
}

function packDirOf(dataDir: string): string {
  return join(dataDir, 'process-packs', 'example-company');
}

/**
 * Wraps the real filesystem and throws on the n-th counted call (mkdir, mkdtemp, writeNewFile,
 * rename, syncDir). `after` controls what happens once that failure fired: 'none' (later calls
 * succeed), 'renames' (every later rename fails too, e.g. a rollback restore) or 'everything'
 * (every later call, remove included, fails: emulates the process dying at that point).
 * `failRemove` makes every remove fail (post-commit cleanup).
 */
function failingFs(failAt: number, options: { after?: 'none' | 'renames' | 'everything'; failRemove?: boolean } = {}): { fs: ActivationFs; injected: () => boolean } {
  let calls = 0;
  let fired = false;
  const after = options.after ?? 'none';
  const tick = (op: string): void => {
    if (fired && (after === 'everything' || (after === 'renames' && op === 'rename'))) throw new Error(`injected ${op} failure after #${failAt}`);
    calls += 1;
    if (calls === failAt) {
      fired = true;
      throw new Error(`injected failure #${failAt}`);
    }
  };
  return {
    fs: {
      mkdir: async (p, mode) => (tick('mkdir'), nodeActivationFs.mkdir(p, mode)),
      mkdtemp: async (prefix) => (tick('mkdtemp'), nodeActivationFs.mkdtemp(prefix)),
      writeNewFile: async (p, bytes, mode) => (tick('write'), nodeActivationFs.writeNewFile(p, bytes, mode)),
      rename: async (from, to) => (tick('rename'), nodeActivationFs.rename(from, to)),
      syncDir: async (p) => (tick('sync'), nodeActivationFs.syncDir(p)),
      remove: async (p) => {
        if (options.failRemove || (fired && after === 'everything')) throw new Error(`injected remove failure`);
        return nodeActivationFs.remove(p);
      },
    },
    injected: () => fired,
  };
}

test('a signed, fully resolved fixture variant is activatable and activates atomically', async (t) => {
  const dataDir = await dataDirWithTrust(t);
  const packDir = await activatablePack(t, signer, 1);
  const ev = await evaluate(packDir, dataDir);
  assert.equal(ev.status, 'activatable', JSON.stringify([...ev.errors, ...ev.blocking]));
  assert.equal(ev.pack?.signature, 'verified');
  const result = await activate(loadedOf(ev), dataDir, { now: new Date('2026-11-27T00:00:00Z') });
  assert.equal(result.status, 'activated');
  assert.deepEqual((result as { warnings: string[] }).warnings, []);
  const digest = ev.pack?.digest as string;
  assert.deepEqual(JSON.parse(await pointerBytes(dataDir)), {
    pack_id: 'example-company',
    organization_id: 'example-company',
    digest,
    release_sequence: 1,
    activated_at: '2026-11-27T00:00:00.000Z',
  });
  const snapshot = join(packDirOf(dataDir), digest);
  assert.deepEqual(await readFile(join(snapshot, 'manifest.json')), await readFile(join(packDir, 'manifest.json')));
  assert.deepEqual(await readFile(join(snapshot, 'manifest.sig')), await readFile(join(packDir, 'manifest.sig')));
  assert.equal((await readdir(join(snapshot, 'modules'))).length, 27);
  assert.equal((await stat(join(snapshot, 'manifest.json'))).mode & 0o777, 0o600);
  assert.equal((await stat(join(snapshot, 'modules'))).mode & 0o777, 0o700);
  assert.equal((await stat(snapshot)).mode & 0o777, 0o700);
  assert.equal((await stat(join(dataDir, 'active-pack.json'))).mode & 0o777, 0o600);
  assert.deepEqual(await readdir(packDirOf(dataDir)), [digest]);
  const status = await activeStatus(dataDir);
  assert.equal(status.status, 'activated', JSON.stringify(status.errors));
});

test('the snapshot holds the verified bytes even if the source changes after validation', async (t) => {
  const dataDir = await dataDirWithTrust(t);
  const packDir = await activatablePack(t, signer, 1);
  const ev = await evaluate(packDir, dataDir);
  const original = await readFile(join(packDir, 'modules', 'policy.common.json'));
  await writeFile(join(packDir, 'modules', 'policy.common.json'), '{"tampered":true}');
  assert.equal((await activate(loadedOf(ev), dataDir)).status, 'activated');
  const digest = ev.pack?.digest as string;
  assert.deepEqual(await readFile(join(packDirOf(dataDir), digest, 'modules', 'policy.common.json')), original);
});

test('an unsigned or unresolved pack is a candidate and activate() refuses it', async (t) => {
  const dataDir = await dataDirWithTrust(t);
  const unsigned = await copyFixture(t);
  await mutateManifest(unsigned, (m) => void (m.unresolved = []));
  const ev = await evaluate(unsigned, dataDir);
  assert.equal(ev.status, 'candidate');
  assert.equal(ev.pack?.signature, 'absent');
  assert.deepEqual(rules(ev.blocking), ['PACK_TRUST/unsigned']);
  assert.deepEqual(rejectedRules(await activate(loadedOf(ev), dataDir)), ['PACK_TRUST/not_activatable', 'PACK_TRUST/unsigned']);

  const unresolved = await copyFixture(t);
  await signPack(unresolved, signer);
  const ev2 = await evaluate(unresolved, dataDir);
  assert.equal(ev2.status, 'candidate');
  assert.equal(ev2.pack?.signature, 'verified');
  assert.deepEqual(rules(ev2.blocking), ['UNRESOLVED_BLOCKING/unresolved_blocking', 'UNRESOLVED_BLOCKING/unresolved_blocking']);
  assert.deepEqual(rejectedRules(await activate(loadedOf(ev2), dataDir)), [
    'PACK_TRUST/not_activatable',
    'UNRESOLVED_BLOCKING/unresolved_blocking',
    'UNRESOLVED_BLOCKING/unresolved_blocking',
  ]);
  await assert.rejects(readFile(join(dataDir, 'active-pack.json')));
  await assert.rejects(readdir(join(dataDir, 'process-packs')));
});

test('without a data dir a signed pack stays a candidate with signature "unverified"', async (t) => {
  const packDir = await activatablePack(t, signer, 1);
  const ev = await evaluatePackDir(packDir, { kind: 'unknown' });
  assert.equal(ev.status, 'candidate');
  assert.equal(ev.pack?.signature, 'unverified');
  assert.deepEqual(rules(ev.blocking), ['PACK_TRUST/signature_unverified']);
});

test('activation re-derives trust from the target data dir, not from the evaluation it is given', async (t) => {
  const trusting = await dataDirWithTrust(t);
  const other = await dataDirWithTrust(t, [newSigner('someone-else')]);
  const ev = await evaluate(await activatablePack(t, signer, 1), trusting);
  assert.equal(ev.status, 'activatable');
  assert.deepEqual(rejectedRules(await activate(loadedOf(ev), other)), ['PACK_TRUST/not_activatable', 'PACK_TRUST/key_untrusted']);
  await assert.rejects(readFile(join(other, 'active-pack.json')));
  // a LoadedPack whose parsed fields were changed after loading is re-derived from its bytes
  const forged: LoadedPack = { ...loadedOf(ev), manifest: { ...loadedOf(ev).manifest, release_sequence: 99 } };
  const result = await activate(forged, trusting);
  assert.equal(result.status, 'activated');
  assert.equal(JSON.parse(await pointerBytes(trusting)).release_sequence, 1);
  const tamperedBytes: LoadedPack = { ...loadedOf(ev), modules: loadedOf(ev).modules.map((m, i) => (i === 0 ? { ...m, bytes: Buffer.from('{}') } : m)) };
  assert.deepEqual(rejectedRules(await activate(tamperedBytes, other)), ['PACK_TRUST/hash_mismatch']);
});

test('tampered manifest after signing is rejected and the active pack stays intact', async (t) => {
  const dataDir = await dataDirWithTrust(t);
  assert.equal((await importPack(await activatablePack(t, signer, 1), dataDir)).status, 'activated');
  const before = await pointerBytes(dataDir);
  const tampered = await activatablePack(t, signer, 2);
  await mutateManifest(tampered, (m) => void (m.title = 'Tampered after signing'));
  const ev = await evaluate(tampered, dataDir);
  assert.equal(ev.status, 'rejected');
  assert.equal(ev.pack?.signature, 'invalid');
  assert.deepEqual(rules(ev.errors), ['PACK_TRUST/signature_invalid']);
  assert.equal((await activate(loadedOf(ev), dataDir)).status, 'rejected');
  assert.equal(await pointerBytes(dataDir), before);
  assert.equal((await activeStatus(dataDir)).status, 'activated');
});

test('an untrusted key_id, a wrong key and a broken trust store are hard rejections', async (t) => {
  const dataDir = await dataDirWithTrust(t);
  const untrusted = await activatablePack(t, newSigner('unknown-key'), 1);
  assert.deepEqual(rules((await evaluate(untrusted, dataDir)).errors), ['PACK_TRUST/key_untrusted']);
  const wrongKey = await activatablePack(t, newSigner('other'), 1);
  await signPack(wrongKey, newSigner('impostor'), signer.keyId);
  assert.deepEqual(rules((await evaluate(wrongKey, dataDir)).errors), ['PACK_TRUST/signature_invalid']);
  const broken = join(await tempDir(t, 'broken'), 'data');
  await writeTrustStore(broken, [signer]);
  await writeFile(join(broken, 'trusted-keys.json'), '{"keys":[{"key_id":"k","public_key":"short"}]}');
  const ev = await evaluate(await activatablePack(t, signer, 1), broken);
  assert.deepEqual(rules(ev.errors), ['PACK_TRUST/trust_store_invalid']);
  assert.equal(ev.pack?.signature, 'unverified');
});

test('manifest.sig encoding variants: only canonical base64 in strict JSON is accepted', async (t) => {
  const dataDir = await dataDirWithTrust(t);
  const valid = await activatablePack(t, signer, 1);
  const good = JSON.parse(await readFile(join(valid, 'manifest.sig'), 'utf8')) as { key_id: string; signature: string };
  const sig = good.signature;
  // 64 bytes -> 86 data chars + "=="; the last data char carries 4 unused bits that must be zero.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const lastValue = alphabet.indexOf(sig[sig.length - 3] as string);
  const nonCanonical = `${sig.slice(0, -3)}${alphabet[lastValue | 1]}==`;
  assert.deepEqual(Buffer.from(nonCanonical, 'base64'), Buffer.from(sig, 'base64'));
  const variants: Array<[string, Buffer]> = [
    ['signature with trailing newline', Buffer.from(JSON.stringify({ key_id: good.key_id, signature: `${sig}\n` }))],
    ['base64url alphabet', Buffer.from(JSON.stringify({ key_id: good.key_id, signature: Buffer.from(sig, 'base64').toString('base64url') }))],
    ['missing padding', Buffer.from(JSON.stringify({ key_id: good.key_id, signature: sig.replace(/=+$/, '') }))],
    ['non-canonical padding bits', Buffer.from(JSON.stringify({ key_id: good.key_id, signature: nonCanonical }))],
    ['UTF-8 BOM', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(JSON.stringify(good))])],
    ['empty file', Buffer.alloc(0)],
    ['not JSON', Buffer.from('not json')],
    ['missing signature', Buffer.from(JSON.stringify({ key_id: good.key_id }))],
    ['short signature', Buffer.from(JSON.stringify({ key_id: good.key_id, signature: 'AAAA' }))],
    ['extra field', Buffer.from(JSON.stringify({ ...good, extra: 1 }))],
  ];
  for (const [label, bytes] of variants) {
    const dir = await activatablePack(t, signer, 1);
    await writeFile(join(dir, 'manifest.sig'), bytes);
    const ev = await evaluate(dir, dataDir);
    assert.equal(ev.status, 'rejected', label);
    assert.deepEqual(rules(ev.errors), ['PACK_TRUST/signature_malformed'], label);
    assert.equal(ev.pack?.signature, 'invalid', label);
  }
  // JSON whitespace around the object is still the same JSON document
  const spaced = await activatablePack(t, signer, 1);
  await writeFile(join(spaced, 'manifest.sig'), `${JSON.stringify(good)}\n`);
  assert.equal((await evaluate(spaced, dataDir)).status, 'activatable');
});

test('a trusted key bound to an organization only verifies that organization', async (t) => {
  const bound = await dataDirWithTrust(t, [signer], { [signer.keyId]: 'example-company' });
  assert.equal((await evaluate(await activatablePack(t, signer, 1), bound)).status, 'activatable');
  const otherOrg = await copyFixture(t);
  await mutateManifest(otherOrg, (m) => {
    m.unresolved = [];
    m.organization_id = 'other-company';
  });
  await signPack(otherOrg, signer);
  const ev = await evaluate(otherOrg, bound);
  assert.deepEqual(rules(ev.errors), ['PACK_TRUST/key_organization_mismatch']);
  assert.equal(ev.pack?.signature, 'invalid');
  const badBinding = await dataDirWithTrust(t, [signer], { [signer.keyId]: 'Not An Id' });
  assert.deepEqual(rules((await evaluate(await activatablePack(t, signer, 1), badBinding)).errors), ['PACK_TRUST/trust_store_invalid']);
});

test('trust store and active pointer must be regular files: symlink, FIFO and directory are rejected without hanging', async (t) => {
  const pack = await activatablePack(t, signer, 1);
  for (const kind of ['symlink', 'fifo', 'directory'] as const) {
    const make = async (path: string): Promise<void> => {
      if (kind === 'symlink') {
        const real = `${path}.real`;
        await writeFile(real, '{}');
        await symlink(real, path);
      } else if (kind === 'fifo') {
        mkfifo(path);
      } else {
        await mkdir(path);
      }
    };
    const storeDir = join(await tempDir(t, `store-${kind}`), 'data');
    await mkdir(storeDir, { recursive: true });
    await make(join(storeDir, 'trusted-keys.json'));
    assert.deepEqual(rules((await evaluate(pack, storeDir)).errors), ['PACK_TRUST/trust_store_invalid'], kind);

    const pointerDir = await dataDirWithTrust(t);
    await make(join(pointerDir, 'active-pack.json'));
    assert.deepEqual(rejectedRules(await importPack(pack, pointerDir)), ['PACK_FORMAT/active_pointer_invalid'], kind);
    const status = await activeStatus(pointerDir);
    assert.equal(status.status, 'rejected', kind);
    assert.deepEqual(rules(status.errors), ['PACK_FORMAT/active_pointer_invalid'], kind);
  }
});

test('release rules: same sequence + same digest is unchanged, same sequence + other digest and lower sequence are rejected', async (t) => {
  const dataDir = await dataDirWithTrust(t);
  const v2 = await activatablePack(t, signer, 2);
  assert.equal((await importPack(v2, dataDir)).status, 'activated');
  const before = await pointerBytes(dataDir);
  const snapshotBefore = await treeDigest(packDirOf(dataDir));

  const again = await importPack(v2, dataDir);
  assert.equal(again.status, 'unchanged');
  assert.equal(await pointerBytes(dataDir), before);
  assert.deepEqual(await treeDigest(packDirOf(dataDir)), snapshotBefore);

  assert.deepEqual(rejectedRules(await importPack(await activatablePack(t, signer, 2, 'Different content'), dataDir)), ['PACK_TRUST/release_sequence_reused']);
  assert.deepEqual(rejectedRules(await importPack(await activatablePack(t, signer, 1), dataDir)), ['PACK_TRUST/release_sequence_regression']);
  assert.equal(await pointerBytes(dataDir), before);

  const higher = await importPack(await activatablePack(t, signer, 3), dataDir);
  assert.equal(higher.status, 'activated');
  assert.equal(JSON.parse(await pointerBytes(dataDir)).release_sequence, 3);
  assert.equal((await readdir(packDirOf(dataDir))).length, 2);
});

test('release_sequence: the largest safe integer round-trips; larger values are rejected at validation', async (t) => {
  const dataDir = await dataDirWithTrust(t);
  const max = await activatablePack(t, signer, Number.MAX_SAFE_INTEGER);
  assert.equal((await importPack(max, dataDir)).status, 'activated');
  const status = await activeStatus(dataDir);
  assert.equal(status.status, 'activated');
  assert.equal(status.pointer?.release_sequence, Number.MAX_SAFE_INTEGER);
  for (const literal of ['9007199254740993', '1e300']) {
    const dir = await copyFixture(t);
    const manifest = await readFile(join(dir, 'manifest.json'), 'utf8');
    await writeFile(join(dir, 'manifest.json'), manifest.replace('"release_sequence": 1', `"release_sequence": ${literal}`));
    const ev = await evaluatePackDir(dir, { kind: 'unknown' });
    assert.equal(ev.status, 'rejected', literal);
    assert.deepEqual(rules(ev.errors), ['SCHEMA_INVALID/release_sequence_unsafe'], literal);
  }
});

test('an organization change needs allowOrganizationChange', async (t) => {
  const dataDir = await dataDirWithTrust(t);
  assert.equal((await importPack(await activatablePack(t, signer, 5), dataDir)).status, 'activated');
  const before = await pointerBytes(dataDir);
  const other = await copyFixture(t);
  await mutateManifest(other, (m) => {
    m.unresolved = [];
    m.organization_id = 'other-company';
    m.release_sequence = 1;
  });
  await signPack(other, signer);
  assert.deepEqual(rejectedRules(await importPack(other, dataDir)), ['PACK_TRUST/organization_changed']);
  assert.equal(await pointerBytes(dataDir), before);
  assert.equal((await importPack(other, dataDir, { allowOrganizationChange: true })).status, 'activated');
  assert.equal(JSON.parse(await pointerBytes(dataDir)).organization_id, 'other-company');
});

test('a failure at any activation step before the pointer rename leaves the previous pack intact and cleans up', async (t) => {
  const v1 = await activatablePack(t, signer, 1);
  const v2 = await activatablePack(t, signer, 2);
  let clean: number | undefined;
  for (let failAt = 1; failAt < 100 && clean === undefined; failAt += 1) {
    const dataDir = await dataDirWithTrust(t);
    assert.equal((await importPack(v1, dataDir)).status, 'activated');
    const before = await pointerBytes(dataDir);
    const v1Digest = JSON.parse(before).digest as string;
    const injector = failingFs(failAt);
    const result = await importPack(v2, dataDir, { fs: injector.fs });
    if (!injector.injected()) {
      assert.equal(result.status, 'activated');
      assert.deepEqual((result as { warnings: string[] }).warnings, []);
      clean = failAt;
      break;
    }
    if (result.status === 'activated') {
      // the only step after the commit is the data dir fsync: committed, reported as a warning
      assert.equal((result as { warnings: string[] }).warnings.length, 1, `failure #${failAt}`);
      assert.match((result as { warnings: string[] }).warnings[0] as string, /sync data directory/);
      assert.equal(JSON.parse(await pointerBytes(dataDir)).release_sequence, 2);
      assert.equal((await activeStatus(dataDir)).status, 'activated');
      continue;
    }
    assert.deepEqual(rejectedRules(result), ['PARTIAL_FAILURE/activation_failed'], `failure #${failAt}`);
    assert.equal(await pointerBytes(dataDir), before, `pointer changed after failure #${failAt}`);
    assert.deepEqual(await readdir(packDirOf(dataDir)), [v1Digest], `leftovers after failure #${failAt}`);
    assert.deepEqual((await readdir(dataDir)).sort(), ['active-pack.json', 'process-packs', 'trusted-keys.json'], `temp files after failure #${failAt}`);
    const status = await activeStatus(dataDir);
    assert.equal(status.status, 'activated');
    assert.equal(status.pointer?.digest, v1Digest);
  }
  // 35 pre-commit steps (mkdtemp, manifest, sig, modules dir, 27 modules, snapshot rename, pack dir
  // fsync, pointer write, pointer rename) + 1 post-commit fsync; run 37 injects nothing.
  assert.equal(clean, 37);
});

test('re-importing the active release repairs a damaged or missing snapshot', async (t) => {
  const dataDir = await dataDirWithTrust(t);
  const pack = await activatablePack(t, signer, 1);
  assert.equal((await importPack(pack, dataDir)).status, 'activated');
  const pointer = await pointerBytes(dataDir);
  const digest = JSON.parse(pointer).digest as string;
  const snapshot = join(packDirOf(dataDir), digest);
  const intact = await treeDigest(snapshot);

  await writeFile(join(snapshot, 'modules', 'guide.start.json'), '{}');
  assert.equal((await activeStatus(dataDir)).status, 'rejected');
  const repaired = await importPack(pack, dataDir);
  assert.equal(repaired.status, 'repaired');
  assert.deepEqual(await treeDigest(snapshot), intact);
  assert.equal(await pointerBytes(dataDir), pointer);
  assert.deepEqual(await readdir(packDirOf(dataDir)), [digest]);
  assert.equal((await activeStatus(dataDir)).status, 'activated');

  await rm(snapshot, { recursive: true });
  assert.equal((await importPack(pack, dataDir)).status, 'repaired');
  assert.deepEqual(await treeDigest(snapshot), intact);
  assert.equal((await importPack(pack, dataDir)).status, 'unchanged');
});

test('a failure while repairing leaves the pointer and the damaged snapshot as they were', async (t) => {
  const pack = await activatablePack(t, signer, 1);
  let clean: number | undefined;
  for (let failAt = 1; failAt < 100 && clean === undefined; failAt += 1) {
    const dataDir = await dataDirWithTrust(t);
    assert.equal((await importPack(pack, dataDir)).status, 'activated');
    const pointer = await pointerBytes(dataDir);
    const digest = JSON.parse(pointer).digest as string;
    await writeFile(join(packDirOf(dataDir), digest, 'modules', 'guide.start.json'), '{}');
    const damaged = await treeDigest(packDirOf(dataDir));
    const injector = failingFs(failAt);
    const result = await importPack(pack, dataDir, { fs: injector.fs });
    assert.equal(await pointerBytes(dataDir), pointer, `pointer changed at #${failAt}`);
    if (!injector.injected()) {
      assert.equal(result.status, 'repaired');
      clean = failAt;
      break;
    }
    if (result.status === 'repaired') {
      assert.match((result as { warnings: string[] }).warnings[0] as string, /sync pack directory/);
      continue;
    }
    assert.deepEqual(rejectedRules(result), ['PARTIAL_FAILURE/snapshot_repair_failed'], `failure #${failAt}`);
    assert.deepEqual(await treeDigest(packDirOf(dataDir)), damaged, `snapshot area changed after failure #${failAt}`);
  }
  // mkdtemp, 30 snapshot writes, move damaged aside, move rebuilt into place (the commit), then
  // the post-commit fsync; run 35 injects nothing.
  assert.equal(clean, 35);
});

/** Activated pack whose snapshot was damaged afterwards; `failAt` 33 is "move rebuilt into place". */
async function damagedActive(t: TestContext): Promise<{ pack: string; dataDir: string; pointer: string; digest: string }> {
  const pack = await activatablePack(t, signer, 1);
  const dataDir = await dataDirWithTrust(t);
  assert.equal((await importPack(pack, dataDir)).status, 'activated');
  const pointer = await pointerBytes(dataDir);
  const digest = JSON.parse(pointer).digest as string;
  await writeFile(join(packDirOf(dataDir), digest, 'modules', 'guide.start.json'), '{}');
  return { pack, dataDir, pointer, digest };
}

test('repair: when the swap and then the restore rename both fail, a re-import recovers', async (t) => {
  const { pack, dataDir, pointer, digest } = await damagedActive(t);
  const result = await importPack(pack, dataDir, { fs: failingFs(33, { after: 'renames' }).fs });
  assert.deepEqual(rejectedRules(result), ['PARTIAL_FAILURE/snapshot_repair_failed']);
  assert.match((result as { errors: Array<{ message: string }> }).errors[0]!.message, /could not undo restore .*\.staging-replaced-/);
  assert.equal(await pointerBytes(dataDir), pointer);
  const entries = await readdir(packDirOf(dataDir));
  assert.equal(entries.length, 1);
  assert.match(entries[0] as string, /^\.staging-replaced-/);
  assert.equal((await activeStatus(dataDir)).status, 'rejected');
  assert.equal((await importPack(pack, dataDir)).status, 'repaired');
  assert.deepEqual(await readdir(packDirOf(dataDir)), [digest]);
  assert.equal((await activeStatus(dataDir)).status, 'activated');
});

test('repair: a crash between the two renames leaves the documented state and a re-import recovers', async (t) => {
  const { pack, dataDir, pointer, digest } = await damagedActive(t);
  // everything fails from the second rename on, rollback included: the process "died" there
  const result = await importPack(pack, dataDir, { fs: failingFs(33, { after: 'everything' }).fs });
  assert.equal(result.status, 'rejected');
  assert.equal(await pointerBytes(dataDir), pointer);
  const entries = (await readdir(packDirOf(dataDir))).sort();
  assert.equal(entries.length, 2);
  assert.ok(!entries.includes(digest), 'the active snapshot path is briefly absent');
  assert.ok(entries.some((e) => e.startsWith('.staging-replaced-')) && entries.some((e) => /^\.staging-(?!replaced-)/.test(e)), entries.join());
  const status = await activeStatus(dataDir);
  assert.equal(status.status, 'rejected');
  assert.deepEqual(rules(status.errors), ['PACK_FORMAT/pack_not_found']);
  assert.equal((await importPack(pack, dataDir)).status, 'repaired');
  assert.deepEqual(await readdir(packDirOf(dataDir)), [digest]);
  assert.equal((await activeStatus(dataDir)).status, 'activated');
});

test('repair: a failed post-commit removal of the damaged copy is a warning; the next writing import removes it', async (t) => {
  const { pack, dataDir, digest } = await damagedActive(t);
  const result = await importPack(pack, dataDir, { fs: failingFs(1000, { failRemove: true }).fs });
  assert.equal(result.status, 'repaired');
  assert.match((result as { warnings: string[] }).warnings.join(), /remove damaged snapshot copy .*\.staging-replaced-/);
  assert.equal((await activeStatus(dataDir)).status, 'activated');
  assert.equal((await readdir(packDirOf(dataDir))).length, 2);
  assert.equal((await importPack(await activatablePack(t, signer, 2), dataDir)).status, 'activated');
  const entries = await readdir(packDirOf(dataDir));
  assert.ok(entries.includes(digest) && entries.every((e) => !e.startsWith('.staging-')), entries.join());
});

test('snapshot identity ignores manifest.sig: a re-signed active release is unchanged and its stored signature replaced', async (t) => {
  const other = newSigner('second-trusted-key');
  const dataDir = await dataDirWithTrust(t, [signer, other]);
  const pack = await activatablePack(t, signer, 1);
  assert.equal((await importPack(pack, dataDir)).status, 'activated');
  const pointer = await pointerBytes(dataDir);
  const snapshot = join(packDirOf(dataDir), JSON.parse(pointer).digest as string);
  const before = await treeDigest(snapshot);

  const newline = await activatablePack(t, signer, 1);
  await writeFile(join(newline, 'manifest.sig'), `${await readFile(join(newline, 'manifest.sig'), 'utf8')}\n`);
  const resigned = await activatablePack(t, other, 1);
  for (const variant of [newline, resigned]) {
    const result = await importPack(variant, dataDir);
    assert.equal(result.status, 'unchanged');
    assert.deepEqual(await readFile(join(snapshot, 'manifest.sig')), await readFile(join(variant, 'manifest.sig')));
    const after = await treeDigest(snapshot);
    assert.deepEqual({ ...after, 'manifest.sig': '' }, { ...before, 'manifest.sig': '' });
    assert.equal(await pointerBytes(dataDir), pointer);
    assert.deepEqual(await readdir(packDirOf(dataDir)), [JSON.parse(pointer).digest]);
    assert.equal((await activeStatus(dataDir)).status, 'activated');
  }
});

test('re-importing the active release over a stored manifest.sig that no longer verifies is repaired', async (t) => {
  const retired = newSigner('retired-key');
  const dataDir = await dataDirWithTrust(t);
  const pack = await activatablePack(t, signer, 1);
  assert.equal((await importPack(pack, dataDir)).status, 'activated');
  const pointer = await pointerBytes(dataDir);
  const stored = join(packDirOf(dataDir), JSON.parse(pointer).digest as string, 'manifest.sig');
  const incoming = await readFile(join(pack, 'manifest.sig'));
  const untrusted = await readFile(join(await activatablePack(t, retired, 1), 'manifest.sig'));
  const wrong = JSON.stringify({ key_id: signer.keyId, signature: Buffer.alloc(64).toString('base64') });
  const damage: Array<[string, () => Promise<void>]> = [
    ['garbage', () => writeFile(stored, 'garbage')],
    ['wrong signature', () => writeFile(stored, wrong)],
    ['key not in the trust store', () => writeFile(stored, untrusted)],
    ['missing', () => rm(stored)],
  ];
  for (const [label, apply] of damage) {
    await apply();
    assert.equal((await activeStatus(dataDir)).status, 'rejected', label);
    const result = await importPack(pack, dataDir);
    assert.equal(result.status, 'repaired', label);
    assert.deepEqual(await readFile(stored), incoming, label);
    assert.equal(await pointerBytes(dataDir), pointer, label);
    assert.equal((await activeStatus(dataDir)).status, 'activated', label);
    assert.equal((await importPack(pack, dataDir)).status, 'unchanged', label);
  }
});

test('an existing non-active snapshot is reused when identical, gets the new signature, and is replaced when it does not match', async (t) => {
  const dataDir = await dataDirWithTrust(t);
  const pack = await activatablePack(t, signer, 1);
  assert.equal((await importPack(pack, dataDir)).status, 'activated');
  const digest = JSON.parse(await pointerBytes(dataDir)).digest as string;
  const expected = await treeDigest(packDirOf(dataDir));
  await rm(join(dataDir, 'active-pack.json'));
  assert.equal((await importPack(pack, dataDir)).status, 'activated');
  assert.deepEqual(await treeDigest(packDirOf(dataDir)), expected);

  await rm(join(dataDir, 'active-pack.json'));
  const newline = await activatablePack(t, signer, 1);
  await writeFile(join(newline, 'manifest.sig'), `${await readFile(join(newline, 'manifest.sig'), 'utf8')}\n`);
  assert.equal((await importPack(newline, dataDir)).status, 'activated');
  assert.deepEqual(await readFile(join(packDirOf(dataDir), digest, 'manifest.sig')), await readFile(join(newline, 'manifest.sig')));

  const conflict = await dataDirWithTrust(t);
  await mkdir(join(packDirOf(conflict), digest, 'modules'), { recursive: true });
  await writeFile(join(packDirOf(conflict), digest, 'manifest.json'), '{}');
  assert.equal((await importPack(pack, conflict)).status, 'activated');
  assert.deepEqual(await treeDigest(packDirOf(conflict)), expected);
  assert.equal((await activeStatus(conflict)).status, 'activated');
});

test('activation writes the bytes it re-verified, even if the caller mutates its buffers afterwards', async (t) => {
  const dataDir = await dataDirWithTrust(t);
  const loaded = loadedOf(await evaluate(await activatablePack(t, signer, 1), dataDir));
  const original = Buffer.from(loaded.modules[0]!.bytes);
  const pending = activate(loaded, dataDir);
  loaded.modules[0]!.bytes.fill(0x20);
  loaded.manifestBytes.fill(0x20);
  assert.equal((await pending).status, 'activated');
  const digest = JSON.parse(await pointerBytes(dataDir)).digest as string;
  assert.deepEqual(await readFile(join(packDirOf(dataDir), digest, loaded.modules[0]!.entry.path)), original);
  assert.equal((await activeStatus(dataDir)).status, 'activated');
});

test('a symlinked process-packs or process-packs/<pack_id> is refused before any write or cleanup', async (t) => {
  const pack = await activatablePack(t, signer, 1);
  for (const level of ['process-packs', 'pack'] as const) {
    const dataDir = await dataDirWithTrust(t);
    const outside = join(await tempDir(t, 'outside'), 'target');
    await mkdir(join(outside, '.staging-keep'), { recursive: true });
    if (level === 'process-packs') {
      await symlink(outside, join(dataDir, 'process-packs'));
    } else {
      await mkdir(join(dataDir, 'process-packs'));
      await symlink(outside, packDirOf(dataDir));
    }
    const before = await treeDigest(outside);
    assert.deepEqual(rejectedRules(await importPack(pack, dataDir)), ['PACK_FORMAT/data_dir_symlink'], level);
    assert.deepEqual(await treeDigest(outside), before, level);
    await assert.rejects(readFile(join(dataDir, 'active-pack.json')));
  }
});

test('stale staging directories of the pack are removed at the start of an import', async (t) => {
  const dataDir = await dataDirWithTrust(t);
  await mkdir(join(packDirOf(dataDir), '.staging-left-over', 'modules'), { recursive: true });
  await writeFile(join(packDirOf(dataDir), '.staging-left-over', 'manifest.json'), '{}');
  assert.equal((await importPack(await activatablePack(t, signer, 1), dataDir)).status, 'activated');
  assert.deepEqual(await readdir(packDirOf(dataDir)), [JSON.parse(await pointerBytes(dataDir)).digest]);
});

test('status re-verifies the snapshot: tampering, pointer mismatch and digest mismatch', async (t) => {
  const dataDir = await dataDirWithTrust(t);
  assert.equal((await activeStatus(dataDir)).status, 'none');
  assert.equal((await importPack(await activatablePack(t, signer, 1), dataDir)).status, 'activated');
  const pointer = JSON.parse(await pointerBytes(dataDir));
  const snapshot = join(packDirOf(dataDir), pointer.digest);
  const guide = join(snapshot, 'modules', 'guide.start.json');
  const original = await readFile(guide);
  await writeFile(guide, '{}');
  const tampered = await activeStatus(dataDir);
  assert.equal(tampered.status, 'rejected');
  assert.ok(hasError(tampered.errors, 'PACK_TRUST', 'hash_mismatch'), JSON.stringify(rules(tampered.errors)));
  await writeFile(guide, original);

  const pointerText = await pointerBytes(dataDir);
  await writeFile(join(dataDir, 'active-pack.json'), JSON.stringify({ ...pointer, release_sequence: 7 }));
  assert.deepEqual(rules((await activeStatus(dataDir)).errors), ['PACK_TRUST/pointer_mismatch']);
  await writeFile(join(dataDir, 'active-pack.json'), pointerText);

  assert.equal((await importPack(await activatablePack(t, signer, 2), dataDir)).status, 'activated');
  const v2 = JSON.parse(await pointerBytes(dataDir));
  await rename(join(packDirOf(dataDir), v2.digest), join(packDirOf(dataDir), '..', 'v2-moved'));
  await cp(snapshot, join(packDirOf(dataDir), v2.digest), { recursive: true });
  assert.deepEqual(rules((await activeStatus(dataDir)).errors), ['PACK_TRUST/snapshot_digest_mismatch', 'PACK_TRUST/pointer_mismatch']);
});

test('a corrupt active pointer blocks import instead of bypassing release rules', async (t) => {
  const dataDir = await dataDirWithTrust(t);
  await writeFile(join(dataDir, 'active-pack.json'), '{"pack_id":"../../etc"}');
  assert.deepEqual(rejectedRules(await importPack(await activatablePack(t, signer, 1), dataDir)), ['PACK_FORMAT/active_pointer_invalid']);
  assert.equal((await activeStatus(dataDir)).status, 'rejected');
});
