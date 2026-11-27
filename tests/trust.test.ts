// loom trust: the fingerprint definition, inspect/add/remove/list and each refusal rule, that only
// add and remove write trusted-keys.json (every other entry preserved), and the CLI contract.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmod, lstat, mkdir, readdir, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { test, type TestContext } from 'node:test';
import {
  addTrustedKey,
  fingerprintLike,
  inspectTrust,
  keyFingerprint,
  listTrustedKeys,
  MAX_TRUSTED_KEYS,
  parseFingerprint,
  publicKeySha256,
  removeTrustedKey,
  type StoreWriter,
  type TrustReport,
} from '../src/pack/trust-manage.ts';
import { writeDataFile } from '../src/profile/files.ts';
import {
  activatablePack,
  activatableVariant,
  CLI_SOURCE,
  copyFixture,
  installPack,
  mkfifo,
  mutateManifest,
  mutateModule,
  newSigner,
  runLoom,
  signPack,
  tempDir,
  treeDigest,
  writeKeyFile,
  writeTrustStore,
  type Signer,
} from './helpers.ts';

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const FINGERPRINT = /^[0-9A-HJKMNP-TV-Z]{4}(?:-[0-9A-HJKMNP-TV-Z]{4}){4}$/;
const ORG = 'example-company';
const STORE = 'trusted-keys.json';

/** Independent definition: the top 100 bits (25 hex digits) of SHA-256, 5 bits per character. */
function expectedFingerprint(raw: Uint8Array): string {
  const top = BigInt(`0x${createHash('sha256').update(raw).digest('hex').slice(0, 25)}`);
  const chars = Array.from({ length: 20 }, (_, i) => ALPHABET[Number((top >> BigInt(5 * (19 - i))) & 31n)]).join('');
  return chars.replace(/(.{4})(?!$)/g, '$1-');
}

const rawOf = (s: Signer): Buffer => Buffer.from(s.publicKeyBase64, 'base64');
const sha = (s: Signer): string => createHash('sha256').update(rawOf(s)).digest('hex');
const keyFileOf = (pack: string): string => join(dirname(pack), 'loom-signing-key.json');
const problemRules = (r: { problems: Array<{ rule: string }> }): string[] => r.problems.map((p) => p.rule);
const codes = (items: Array<{ code: string; rule: string }>): string[] => items.map((e) => `${e.code}/${e.rule}`);
const loom = (...args: string[]) => runLoom(CLI_SOURCE, args);
const storeKeys = async (dataDir: string): Promise<any[]> => JSON.parse(await readFile(join(dataDir, STORE), 'utf8')).keys;

/** A data dir path that does not exist yet. */
async function newDataDir(t: TestContext): Promise<string> {
  return join(await tempDir(t, 'data'), 'data');
}

/** An activatable pack signed by `signer`, with its key file next to the pack directory. */
async function packWithKey(t: TestContext, signer: Signer, releaseSequence = 1): Promise<string> {
  const pack = await activatablePack(t, signer, releaseSequence);
  await writeKeyFile(keyFileOf(pack), signer);
  return pack;
}

function refused(r: TrustReport, expected: string[]): TrustReport {
  assert.equal(r.status, 'refused', JSON.stringify(r));
  assert.deepEqual(problemRules(r), expected, JSON.stringify(r.problems));
  return r;
}

test('fingerprint: known vectors, the independent definition, format and public_key_sha256', () => {
  assert.equal(keyFingerprint(Buffer.alloc(32)), 'CSM7-NBFR-CAYQ-EV4F-R65R');
  assert.equal(keyFingerprint(Buffer.alloc(32, 0xff)), 'NYB1-6XGF-E9HN-ZFDM-99D0');
  assert.equal(expectedFingerprint(Buffer.alloc(32)), 'CSM7-NBFR-CAYQ-EV4F-R65R');
  assert.equal(publicKeySha256(Buffer.alloc(32)), '66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925');
  const seen = new Set<string>();
  for (let i = 0; i < 50; i += 1) {
    const signer = newSigner(`k${i}`);
    const fp = keyFingerprint(rawOf(signer));
    assert.match(fp, FINGERPRINT);
    assert.equal(fp, expectedFingerprint(rawOf(signer)));
    assert.equal(publicKeySha256(rawOf(signer)), sha(signer));
    seen.add(fp);
  }
  assert.equal(seen.size, 50);
});

test('parseFingerprint: case, spaces, hyphens and I/L/O are normalized; anything else is malformed', () => {
  const fp = 'CSM7-NBFR-CAYQ-EV4F-R65R';
  for (const input of [fp, fp.toLowerCase(), fp.replaceAll('-', ''), fp.replaceAll('-', ' '), ` ${fp.replaceAll('-', ' - ')} `, 'csm7nbfrcayqev4fr65r']) {
    assert.equal(parseFingerprint(input), fp, input);
  }
  assert.equal(parseFingerprint('oIl0-1234-5678-9abc-defg'), '0110-1234-5678-9ABC-DEFG');
  assert.equal(parseFingerprint('OOOO IIII LLLL oooo iiii'), '0000-1111-1111-0000-1111');
  const malformed = [
    '',
    'CSM7-NBFR-CAYQ-EV4F-R65',
    'CSM7-NBFR-CAYQ-EV4F-R65RX',
    'CSM7-NBFR-CAYQ-EV4F-R65U',
    'CSM7_NBFR_CAYQ_EV4F_R65R',
    'CSM7-NBFR-CAYQ-EV4F-R65R\n',
    'CSM7\tNBFR-CAYQ-EV4F-R65R',
    'ıSM7-NBFR-CAYQ-EV4F-R65R',
    'CSM7-NBFR-CAYQ-EV4F-R65５',
    `${'-'.repeat(60)}${fp}`,
  ];
  for (const bad of malformed) assert.equal(parseFingerprint(bad), undefined, JSON.stringify(bad));
});

test('inspect: an untrusted key is needs_confirmation with key, pack and evaluation; nothing is written', async (t) => {
  const signer = newSigner('acme-signing-2026');
  const pack = await packWithKey(t, signer, 4);
  const dataDir = await newDataDir(t);
  const validated = await loom('pack', 'validate', pack, '--data-dir', dataDir, '--json');
  assert.equal(validated.json.status, 'rejected');
  assert.deepEqual(codes(validated.json.errors), ['PACK_TRUST/key_untrusted'], 'the Skill trigger: the untrusted key is the only error');
  const r = await loom('trust', 'inspect', '--pack', pack, '--data-dir', dataDir, '--json');
  assert.equal(r.code, 0, r.stdout);
  assert.deepEqual(r.json, {
    status: 'needs_confirmation',
    key: { key_id: 'acme-signing-2026', organization_id: ORG, fingerprint: expectedFingerprint(rawOf(signer)), public_key_sha256: sha(signer) },
    key_file: keyFileOf(pack),
    pack: { pack_id: 'example-company', organization_id: ORG, title: 'Example Company Pack', release_sequence: 4 },
    pack_status_if_trusted: 'activatable',
    active_organization_id: null,
    organization_change: false,
    release_problem: null,
    warnings: [],
    problems: [],
  });
  const human = await loom('trust', 'inspect', '--pack', pack, '--data-dir', dataDir);
  assert.equal(human.code, 0);
  assert.match(human.stdout, /^Status: needs confirmation/m);
  assert.ok(human.stdout.includes(`Fingerprint: ${expectedFingerprint(rawOf(signer))}`), human.stdout);
  assert.ok(human.stdout.includes('Pack status with this key trusted: activatable'));
  // an explicit --key-file anywhere outside the pack
  const elsewhere = join(await tempDir(t, 'keys'), 'acme.json');
  await writeKeyFile(elsewhere, signer, { organization_id: ORG });
  await rm(keyFileOf(pack));
  const explicit = await inspectTrust(pack, elsewhere, dataDir);
  assert.equal(explicit.status, 'needs_confirmation', JSON.stringify(explicit));
  assert.equal(explicit.key_file, elsewhere);
  await assert.rejects(stat(dataDir), { code: 'ENOENT' }, 'the data dir stays missing');
});

test('inspect: a pre-provisioned key (with or without organization binding) is already_trusted, no key file needed', async (t) => {
  const signer = newSigner('provisioned');
  const pack = await activatablePack(t, signer, 1);
  const bindings: Array<Record<string, string>> = [{}, { provisioned: ORG }];
  for (const organizations of bindings) {
    const dataDir = await newDataDir(t);
    await writeTrustStore(dataDir, [signer], organizations);
    const before = await treeDigest(dataDir);
    const r = await loom('trust', 'inspect', '--pack', pack, '--data-dir', dataDir, '--json');
    assert.equal(r.code, 0, r.stdout);
    assert.equal(r.json.status, 'already_trusted');
    assert.equal(r.json.key_file, null);
    assert.deepEqual(r.json.key, { key_id: 'provisioned', organization_id: organizations['provisioned'] ?? null, fingerprint: expectedFingerprint(rawOf(signer)), public_key_sha256: sha(signer) });
    assert.equal(r.json.pack_status_if_trusted, 'activatable');
    assert.deepEqual(r.json.problems, []);
    assert.deepEqual(await treeDigest(dataDir), before);
  }
  const candidate = await copyFixture(t);
  await signPack(candidate, signer);
  const dataDir = await newDataDir(t);
  await writeTrustStore(dataDir, [signer]);
  const r = await inspectTrust(candidate, undefined, dataDir);
  assert.equal(r.status, 'already_trusted');
  assert.equal(r.pack_status_if_trusted, 'candidate');
});

test('inspect refuses: unloadable, unsigned or malformed-signature pack; invalid trust store or active pointer (never repaired)', async (t) => {
  const signer = newSigner('k1');
  const dataDir = await newDataDir(t);
  const missing = refused(await inspectTrust(join(await tempDir(t, 'x'), 'nope'), undefined, dataDir), ['pack_not_loadable']);
  assert.equal(missing.pack, null);
  const unsigned = await copyFixture(t);
  await writeKeyFile(keyFileOf(unsigned), signer);
  assert.equal(refused(await inspectTrust(unsigned, undefined, dataDir), ['pack_unsigned']).pack?.pack_id, 'example-company');
  const malformed = await packWithKey(t, signer);
  await writeFile(join(malformed, 'manifest.sig'), '{"key_id":"k1"}');
  refused(await inspectTrust(malformed, undefined, dataDir), ['signature_malformed']);
  await assert.rejects(stat(dataDir), { code: 'ENOENT' });

  const pack = await packWithKey(t, signer);
  const badStore = await newDataDir(t);
  await mkdir(badStore, { recursive: true });
  await writeFile(join(badStore, STORE), '{"keys":[{"key_id":"x"}]}');
  refused(await inspectTrust(pack, undefined, badStore), ['trust_store_invalid']);
  assert.equal(await readFile(join(badStore, STORE), 'utf8'), '{"keys":[{"key_id":"x"}]}');
  const badPointer = await newDataDir(t);
  await mkdir(badPointer, { recursive: true });
  await writeFile(join(badPointer, 'active-pack.json'), 'not json');
  refused(await inspectTrust(pack, undefined, badPointer), ['active_pointer_invalid']);
  assert.deepEqual(await readdir(badPointer), ['active-pack.json']);
});

test('inspect refuses every unusable key file without hanging: missing, not regular, too large, not strict JSON, wrong shape, bad key', async (t) => {
  const signer = newSigner('k1');
  const pack = await activatablePack(t, signer, 1);
  const keyFile = keyFileOf(pack);
  const dataDir = await newDataDir(t);
  const expectKey = async (rules: string[], setup: () => Promise<unknown>, keyFileArg?: string): Promise<TrustReport> => {
    await rm(keyFile, { recursive: true, force: true });
    await setup();
    return refused(await inspectTrust(pack, keyFileArg, dataDir), rules);
  };
  const absent = await expectKey(['key_file_missing'], async () => {});
  assert.ok(absent.problems[0]?.message.includes(keyFile), 'the message names the path it looked at');
  assert.equal(absent.key_file, keyFile);
  const elsewhere = join(await tempDir(t, 'keys'), 'acme.json');
  assert.ok((await expectKey(['key_file_missing'], async () => {}, elsewhere)).problems[0]?.message.includes(elsewhere));
  const real = join(await tempDir(t, 'real'), 'key.json');
  await writeKeyFile(real, signer);
  await expectKey(['key_file_not_regular'], () => symlink(real, keyFile));
  await expectKey(['key_file_not_regular'], async () => mkfifo(keyFile));
  await expectKey(['key_file_not_regular'], () => mkdir(keyFile));
  await expectKey(['key_file_too_large'], () => writeFile(keyFile, `${JSON.stringify({ key_id: 'k1', public_key: signer.publicKeyBase64 })}${' '.repeat(16 * 1024)}`));
  const valid = Buffer.from(JSON.stringify({ key_id: 'k1', public_key: signer.publicKeyBase64 }));
  await expectKey(['key_file_invalid_json'], () => writeFile(keyFile, '{"key_id":'));
  await expectKey(['key_file_invalid_json'], () => writeFile(keyFile, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), valid])));
  await expectKey(['key_file_invalid_json'], () => writeFile(keyFile, Buffer.from([0x7b, 0xff, 0x7d])));
  for (const extra of [{ comment: 'from the wiki' }, { key_id: 7 }, { key_id: '' }, { organization_id: 'Not An Id' }, { public_key: undefined }]) {
    await expectKey(['key_file_shape'], () => writeKeyFile(keyFile, signer, extra));
  }
  await expectKey(['key_file_shape'], () => writeFile(keyFile, '[]'));
  for (const publicKey of [Buffer.alloc(31).toString('base64'), signer.publicKeyBase64.replace(/=$/, ''), 'not base64!', 42]) {
    await expectKey(['key_file_public_key_invalid'], () => writeKeyFile(keyFile, signer, { public_key: publicKey }));
  }
  await assert.rejects(stat(dataDir), { code: 'ENOENT' });
});

test('inspect refuses a key that does not belong to the pack, conflicts with the store or has an unsupported id', async (t) => {
  const signer = newSigner('k1');
  const pack = await activatablePack(t, signer, 1);
  const keyFile = keyFileOf(pack);
  const dataDir = await newDataDir(t);
  const expectKey = async (rules: string[], extra: Record<string, unknown>, keySigner = signer, dir = dataDir): Promise<TrustReport> => {
    await writeKeyFile(keyFile, keySigner, extra);
    return refused(await inspectTrust(pack, undefined, dir), rules);
  };
  await expectKey(['key_id_mismatch'], { key_id: 'k2' });
  await expectKey(['organization_mismatch'], { organization_id: 'other-company' });
  const wrongKey = await expectKey(['signature_invalid'], {}, newSigner('k1'));
  assert.notEqual(wrongKey.key?.fingerprint, keyFingerprint(rawOf(signer)));
  await writeKeyFile(keyFile, signer, { organization_id: ORG });
  assert.equal((await inspectTrust(pack, undefined, dataDir)).status, 'needs_confirmation', 'a matching organization_id is accepted');

  const otherKey = await newDataDir(t);
  await writeTrustStore(otherKey, [newSigner('k1')]);
  await expectKey(['key_id_conflict'], {}, signer, otherKey);
  const otherBinding = await newDataDir(t);
  await writeTrustStore(otherBinding, [signer], { k1: 'other-company' });
  await expectKey(['key_id_conflict'], {}, signer, otherBinding);

  refused(await inspectTrust(await packWithKey(t, newSigner('bad id!')), undefined, dataDir), ['key_id_unsupported']);
  const long = newSigner(`k${'x'.repeat(128)}`);
  refused(await inspectTrust(await packWithKey(t, long), undefined, dataDir), ['key_id_unsupported']);
  assert.equal((await inspectTrust(await packWithKey(t, newSigner(`K${'x'.repeat(127)}`)), undefined, dataDir)).status, 'needs_confirmation');
  assert.equal((await inspectTrust(await packWithKey(t, newSigner('acme:signing_2026-01.a')), undefined, dataDir)).status, 'needs_confirmation');

  refused(await inspectTrust(pack, join(pack, 'manifest.json'), dataDir), ['key_file_inside_pack']);
  await assert.rejects(stat(dataDir), { code: 'ENOENT' });
});

test('a key file inside the pack directory makes the pack itself rejected (no special casing)', async (t) => {
  const signer = newSigner('k1');
  const dataDir = await newDataDir(t);
  const inRoot = await activatablePack(t, signer, 1);
  await writeKeyFile(join(inRoot, 'loom-signing-key.json'), signer);
  const inModules = await activatablePack(t, signer, 1);
  await writeKeyFile(join(inModules, 'modules', 'loom-signing-key.json'), signer);
  for (const [pack, rule] of [[inRoot, 'unexpected_entry'], [inModules, 'unregistered_file']] as const) {
    const validated = await loom('pack', 'validate', pack, '--json');
    assert.equal(validated.json.status, 'rejected');
    assert.deepEqual(codes(validated.json.errors), [`PACK_FORMAT/${rule}`]);
    const r = refused(await inspectTrust(pack, undefined, dataDir), ['pack_not_loadable']);
    assert.ok(r.problems[0]?.message.includes(rule), r.problems[0]?.message);
  }
});

test('inspect never writes into a populated data dir', async (t) => {
  const current = newSigner('current');
  const dataDir = await newDataDir(t);
  await writeTrustStore(dataDir, [current]);
  const active = await activatablePack(t, current, 1);
  await installPack(active, dataDir);
  const before = await treeDigest(dataDir);
  const other = newSigner('next');
  const results = [
    await inspectTrust(await packWithKey(t, other, 2), undefined, dataDir),
    await inspectTrust(active, undefined, dataDir),
    await inspectTrust(await activatablePack(t, other, 3), undefined, dataDir),
  ];
  assert.deepEqual(results.map((r) => r.status), ['needs_confirmation', 'already_trusted', 'refused']);
  assert.deepEqual(await treeDigest(dataDir), before);
});

test('add: registers the confirmed key for the pack organization (0600 file, 0700 dir); pack import then activates; a repeat is unchanged', async (t) => {
  const signer = newSigner('acme-2026');
  const pack = await packWithKey(t, signer, 2);
  const dataDir = await newDataDir(t);
  const inspected = await loom('trust', 'inspect', '--pack', pack, '--data-dir', dataDir, '--json');
  const fp: string = inspected.json.key.fingerprint;
  const added = await loom('trust', 'add', '--pack', pack, '--fingerprint', fp, '--data-dir', dataDir, '--json');
  assert.equal(added.code, 0, added.stdout);
  assert.equal(added.json.status, 'added');
  assert.deepEqual({ ...added.json, status: 'needs_confirmation' }, inspected.json, 'add reports what inspect reported');
  assert.equal((await stat(dataDir)).mode & 0o777, 0o700);
  assert.equal((await stat(join(dataDir, STORE))).mode & 0o777, 0o600);
  assert.deepEqual(await storeKeys(dataDir), [{ key_id: 'acme-2026', public_key: signer.publicKeyBase64, organization_id: ORG }]);
  assert.deepEqual(await readdir(dataDir), [STORE], 'nothing was imported and no temp file is left');

  const imported = await loom('pack', 'import', pack, '--data-dir', dataDir, '--json');
  assert.equal(imported.json.status, 'activated', imported.stdout);
  assert.equal((await loom('pack', 'status', '--data-dir', dataDir, '--json')).json.status, 'activated');

  const before = await readFile(join(dataDir, STORE));
  const again = await loom('trust', 'add', '--pack', pack, '--fingerprint', fp.toLowerCase().replaceAll('-', ''), '--data-dir', dataDir);
  assert.equal(again.code, 0, again.stdout);
  assert.match(again.stdout, /^Status: unchanged/m);
  assert.ok((await readFile(join(dataDir, STORE))).equals(before), 'byte-identical');
  const wrong = await addTrustedKey({ packDir: pack, dataDir, fingerprint: keyFingerprint(rawOf(newSigner('x'))) });
  refused(wrong, ['fingerprint_mismatch']);
  refused(await addTrustedKey({ packDir: pack, dataDir, fingerprint: 'nope' }), ['fingerprint_malformed']);
  assert.ok((await readFile(join(dataDir, STORE))).equals(before));
});

test('add: existing entries are written back unchanged and in order; the new one is appended', async (t) => {
  const a = newSigner('a.key');
  const b = newSigner('b:key');
  const signer = newSigner('new-key');
  const dataDir = await newDataDir(t);
  await mkdir(dataDir, { recursive: true });
  const original = [
    { public_key: a.publicKeyBase64, key_id: 'a.key' },
    { key_id: 'b:key', organization_id: ORG, public_key: b.publicKeyBase64 },
    { key_id: 'legacy id, provisioned', public_key: newSigner('x').publicKeyBase64, organization_id: 'other-company' },
  ];
  await writeFile(join(dataDir, STORE), JSON.stringify({ keys: original }));
  const pack = await packWithKey(t, signer);
  const inspected = await inspectTrust(pack, undefined, dataDir);
  assert.equal(inspected.status, 'needs_confirmation');
  assert.deepEqual(inspected.warnings, [
    `other keys are already trusted for organization "${ORG}" (bound to it or to any organization): "a.key", "b:key"; registering this key adds another one for the organization`,
    'the trust store already holds keys bound to other organizations: "other-company"',
  ]);
  const r = await addTrustedKey({ packDir: pack, dataDir, fingerprint: inspected.key?.fingerprint as string });
  assert.equal(r.status, 'added', JSON.stringify(r));
  const written = JSON.parse(await readFile(join(dataDir, STORE), 'utf8'));
  assert.deepEqual(Object.keys(written), ['keys']);
  assert.equal(written.keys.length, 4);
  original.forEach((entry, i) => assert.equal(JSON.stringify(written.keys[i]), JSON.stringify(entry), `entry ${i}: same fields, same order`));
  assert.deepEqual(written.keys[3], { key_id: 'new-key', public_key: signer.publicKeyBase64, organization_id: ORG });
});

test('add: a missing, malformed or different fingerprint registers nothing; so does a key swapped after inspect', async (t) => {
  const signer = newSigner('k1');
  const pack = await packWithKey(t, signer);
  const dataDir = await newDataDir(t);
  const fp = (await inspectTrust(pack, undefined, dataDir)).key?.fingerprint as string;
  const missing = await loom('trust', 'add', '--pack', pack, '--data-dir', dataDir, '--json');
  assert.equal(missing.code, 2);
  assert.equal(missing.json.error.kind, 'usage');
  const cases: Array<[string, string]> = [
    ['', 'fingerprint_malformed'],
    ['not-a-fingerprint', 'fingerprint_malformed'],
    [fp.slice(0, -1), 'fingerprint_malformed'],
    [keyFingerprint(rawOf(newSigner('x'))), 'fingerprint_mismatch'],
  ];
  for (const [value, rule] of cases) {
    const r = await loom('trust', 'add', '--pack', pack, '--fingerprint', value, '--data-dir', dataDir, '--json');
    assert.equal(r.code, 1, value);
    assert.equal(r.json.status, 'refused');
    assert.deepEqual(problemRules(r.json), [rule], value);
  }
  // Between inspect and add, the key file and the signature are replaced by another key under the same id.
  const attacker = newSigner('k1');
  await signPack(pack, attacker);
  await writeKeyFile(keyFileOf(pack), attacker);
  const swapped = refused(await addTrustedKey({ packDir: pack, dataDir, fingerprint: fp }), ['fingerprint_mismatch']);
  assert.equal(swapped.key?.fingerprint, keyFingerprint(rawOf(attacker)));
  // Only the key file replaced: the signature no longer verifies with it.
  await signPack(pack, signer);
  refused(await addTrustedKey({ packDir: pack, dataDir, fingerprint: fp }), ['signature_invalid']);
  await assert.rejects(stat(dataDir), { code: 'ENOENT' }, 'nothing was written');
});

test('add refuses and leaves the store byte-identical: key id conflict, invalid, read-only or symlinked store', async (t) => {
  const signer = newSigner('k1');
  const pack = await packWithKey(t, signer);
  const fp = keyFingerprint(rawOf(signer));
  const attempt = async (dataDir: string, rules: string[]): Promise<TrustReport> => {
    const before = await readFile(join(dataDir, STORE));
    const tree = await treeDigest(dataDir);
    const r = refused(await addTrustedKey({ packDir: pack, dataDir, fingerprint: fp }), rules);
    assert.ok((await readFile(join(dataDir, STORE))).equals(before));
    assert.deepEqual(await treeDigest(dataDir), tree);
    return r;
  };
  const otherKey = await newDataDir(t);
  await writeTrustStore(otherKey, [newSigner('k1')]);
  await attempt(otherKey, ['key_id_conflict']);
  const otherBinding = await newDataDir(t);
  await writeTrustStore(otherBinding, [signer], { k1: 'other-company' });
  await attempt(otherBinding, ['key_id_conflict']);
  const invalid = await newDataDir(t);
  await mkdir(invalid, { recursive: true });
  await writeFile(join(invalid, STORE), '{"keys":"none"}');
  await attempt(invalid, ['trust_store_invalid']);
  const readOnly = await newDataDir(t);
  await writeTrustStore(readOnly, [newSigner('company')]);
  await chmod(join(readOnly, STORE), 0o444);
  const managed = await attempt(readOnly, ['trust_store_read_only']);
  assert.match(managed.problems[0]?.message ?? '', /managed by your company; ask your administrator/);
  const linked = await newDataDir(t);
  await mkdir(linked, { recursive: true });
  const target = join(dirname(linked), 'elsewhere.json');
  await writeFile(target, '{"keys":[]}');
  await symlink(target, join(linked, STORE));
  await attempt(linked, ['trust_store_invalid']);
  assert.ok((await lstat(join(linked, STORE))).isSymbolicLink());
  assert.equal(await readFile(target, 'utf8'), '{"keys":[]}');
});

test('add: a data dir that cannot be written is reported, nothing is left behind', async (t) => {
  const signer = newSigner('k1');
  const pack = await packWithKey(t, signer);
  const dataDir = await newDataDir(t);
  await mkdir(dataDir, { recursive: true });
  await chmod(dataDir, 0o555);
  try {
    refused(await addTrustedKey({ packDir: pack, dataDir, fingerprint: keyFingerprint(rawOf(signer)) }), ['trust_store_write_failed']);
    assert.deepEqual(await readdir(dataDir), []);
  } finally {
    await chmod(dataDir, 0o755);
  }
});

test('add: only for a pack that would then be activatable (unresolved blocking item, schema-invalid module)', async (t) => {
  const signer = newSigner('k1');
  const dataDir = await newDataDir(t);
  const unresolved = await copyFixture(t);
  await signPack(unresolved, signer);
  const schemaInvalid = await activatableVariant(t, signer, 1, (dir) => mutateModule(dir, 'guide.start', (g) => void ((g as unknown as Record<string, unknown>)['hooks'] = {})));
  for (const [pack, status] of [[unresolved, 'candidate'], [schemaInvalid, 'rejected']] as const) {
    await writeKeyFile(keyFileOf(pack), signer);
    const inspected = await inspectTrust(pack, undefined, dataDir);
    assert.equal(inspected.status, 'needs_confirmation');
    assert.equal(inspected.pack_status_if_trusted, status);
    const r = refused(await addTrustedKey({ packDir: pack, dataDir, fingerprint: inspected.key?.fingerprint as string }), ['pack_not_installable']);
    assert.equal(r.pack_status_if_trusted, status);
  }
  await assert.rejects(stat(dataDir), { code: 'ENOENT' });
});

test('add: an active pack of another organization needs --allow-organization-change; import stays a separate step', async (t) => {
  const current = newSigner('current');
  const dataDir = await newDataDir(t);
  await writeTrustStore(dataDir, [current], { current: ORG });
  await installPack(await activatablePack(t, current, 1), dataDir);
  const signer = newSigner('other-key');
  const other = await copyFixture(t);
  await mutateManifest(other, (m) => {
    m.unresolved = [];
    m.organization_id = 'other-company';
  });
  await signPack(other, signer);
  await writeKeyFile(keyFileOf(other), signer);
  const inspected = await loom('trust', 'inspect', '--pack', other, '--data-dir', dataDir, '--json');
  assert.equal(inspected.json.status, 'needs_confirmation', inspected.stdout);
  assert.equal(inspected.json.active_organization_id, ORG);
  assert.equal(inspected.json.organization_change, true);
  assert.equal(inspected.json.key.organization_id, 'other-company');
  assert.deepEqual(inspected.json.warnings, [`the trust store already holds keys bound to other organizations: "${ORG}"`]);
  assert.equal(inspected.json.release_problem, null, 'release rules apply within one organization only');
  const fp: string = inspected.json.key.fingerprint;
  const before = await readFile(join(dataDir, STORE));
  const refusedRun = await loom('trust', 'add', '--pack', other, '--fingerprint', fp, '--data-dir', dataDir, '--json');
  assert.equal(refusedRun.code, 1);
  assert.deepEqual(problemRules(refusedRun.json), ['organization_changed']);
  assert.ok((await readFile(join(dataDir, STORE))).equals(before));
  const added = await loom('trust', 'add', '--pack', other, '--fingerprint', fp, '--allow-organization-change', '--data-dir', dataDir, '--json');
  assert.equal(added.code, 0, added.stdout);
  assert.equal(added.json.status, 'added');
  assert.deepEqual((await storeKeys(dataDir)).at(-1), { key_id: 'other-key', public_key: signer.publicKeyBase64, organization_id: 'other-company' });
  const imported = await loom('pack', 'import', other, '--data-dir', dataDir, '--json');
  assert.deepEqual(codes(imported.json.errors), ['PACK_TRUST/organization_changed']);
  assert.equal((await loom('pack', 'status', '--data-dir', dataDir, '--json')).json.active.organization_id, ORG);
});

test('add: the 64-key limit, and a warning when the same public key is trusted under another id', async (t) => {
  assert.equal(MAX_TRUSTED_KEYS, 64);
  const signer = newSigner('one-more');
  const pack = await packWithKey(t, signer);
  const fp = keyFingerprint(rawOf(signer));
  const full = await newDataDir(t);
  await writeTrustStore(full, Array.from({ length: 64 }, (_, i) => newSigner(`k${i}`)));
  const before = await readFile(join(full, STORE));
  refused(await addTrustedKey({ packDir: pack, dataDir: full, fingerprint: fp }), ['trust_store_full']);
  assert.ok((await readFile(join(full, STORE))).equals(before));
  const roomy = await newDataDir(t);
  await writeTrustStore(roomy, Array.from({ length: 63 }, (_, i) => newSigner(`k${i}`)));
  assert.equal((await addTrustedKey({ packDir: pack, dataDir: roomy, fingerprint: fp })).status, 'added');
  assert.equal((await storeKeys(roomy)).length, 64);

  const old = newSigner('old-id');
  const renamed = { ...old, keyId: 'new-id' };
  const dataDir = await newDataDir(t);
  await writeTrustStore(dataDir, [old]);
  const r = await inspectTrust(await packWithKey(t, renamed), undefined, dataDir);
  assert.equal(r.status, 'needs_confirmation');
  assert.deepEqual(r.warnings, ['the same public key is already trusted under another key id: "old-id"']);
});

test('remove: needs --confirm, refuses unknown ids, removes exactly one entry, warns when it signs the active pack', async (t) => {
  const [a, b, c] = [newSigner('a'), newSigner('b'), newSigner('c')];
  const dataDir = await newDataDir(t);
  await writeTrustStore(dataDir, [a, b, c], { b: ORG });
  await installPack(await activatablePack(t, b, 1), dataDir);
  const path = join(dataDir, STORE);
  const original = await storeKeys(dataDir);
  const before = await readFile(path);
  const unconfirmed = await loom('trust', 'remove', 'a', '--data-dir', dataDir, '--json');
  assert.equal(unconfirmed.code, 2);
  assert.equal(unconfirmed.json.error.kind, 'usage');
  const unknown = await loom('trust', 'remove', 'zzz', '--confirm', '--data-dir', dataDir, '--json');
  assert.equal(unknown.code, 1);
  assert.deepEqual([unknown.json.status, ...problemRules(unknown.json)], ['refused', 'key_not_found']);
  assert.ok((await readFile(path)).equals(before));

  const removedA = await loom('trust', 'remove', 'a', '--confirm', '--data-dir', dataDir, '--json');
  assert.equal(removedA.code, 0, removedA.stdout);
  assert.deepEqual([removedA.json.status, removedA.json.key.key_id, removedA.json.warnings], ['removed', 'a', []]);
  assert.deepEqual((await storeKeys(dataDir)).map((e) => JSON.stringify(e)), [original[1], original[2]].map((e) => JSON.stringify(e)));
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  assert.equal((await loom('pack', 'status', '--data-dir', dataDir, '--json')).code, 0);

  const removedB = await loom('trust', 'remove', 'b', '--confirm', '--data-dir', dataDir);
  assert.equal(removedB.code, 0, removedB.stdout);
  assert.match(removedB.stdout, /^Warning: the active pack is signed with this key/m);
  assert.deepEqual((await storeKeys(dataDir)).map((e) => JSON.stringify(e)), [JSON.stringify(original[2])]);
  const status = await loom('pack', 'status', '--data-dir', dataDir, '--json');
  assert.equal(status.code, 1);
  assert.equal(status.json.status, 'rejected');
  assert.ok(codes(status.json.errors).includes('PACK_TRUST/key_untrusted'), status.stdout);

  await chmod(path, 0o444);
  const readOnly = await loom('trust', 'remove', 'c', '--confirm', '--data-dir', dataDir, '--json');
  assert.equal(readOnly.code, 1);
  assert.deepEqual(problemRules(readOnly.json), ['trust_store_read_only']);
  const invalid = await newDataDir(t);
  await mkdir(invalid, { recursive: true });
  await writeFile(join(invalid, STORE), 'garbage');
  const r = await loom('trust', 'remove', 'c', '--confirm', '--data-dir', invalid, '--json');
  assert.deepEqual([r.code, ...problemRules(r.json)], [1, 'trust_store_invalid']);
  assert.equal(await readFile(join(invalid, STORE), 'utf8'), 'garbage');
});

test('list: every key with fingerprint and whether it signs the active pack; read-only; an invalid store is a problem', async (t) => {
  const missing = await newDataDir(t);
  const empty = await loom('trust', 'list', '--data-dir', missing, '--json');
  assert.equal(empty.code, 0);
  assert.deepEqual(empty.json, { status: 'ok', keys: [], problems: [] });
  await assert.rejects(stat(missing), { code: 'ENOENT' });

  const [a, b] = [newSigner('a'), newSigner('b')];
  const dataDir = await newDataDir(t);
  await writeTrustStore(dataDir, [a, b], { b: ORG });
  await installPack(await activatablePack(t, b, 1), dataDir);
  const tree = await treeDigest(dataDir);
  const r = await loom('trust', 'list', '--data-dir', dataDir, '--json');
  assert.equal(r.code, 0, r.stdout);
  assert.deepEqual(r.json, {
    status: 'ok',
    keys: [
      { key_id: 'a', organization_id: null, fingerprint: expectedFingerprint(rawOf(a)), public_key_sha256: sha(a), signs_active_pack: false },
      { key_id: 'b', organization_id: ORG, fingerprint: expectedFingerprint(rawOf(b)), public_key_sha256: sha(b), signs_active_pack: true },
    ],
    problems: [],
  });
  const human = await loom('trust', 'list', '--data-dir', dataDir);
  assert.equal(human.code, 0);
  assert.ok(human.stdout.includes(`Fingerprint: ${expectedFingerprint(rawOf(b))}\n`), human.stdout);
  assert.match(human.stdout, /^Key id: a \(any organization\)$/m);
  assert.match(human.stdout, /\(signs the active pack\)/);
  assert.deepEqual(await treeDigest(dataDir), tree);

  await writeFile(join(dataDir, STORE), '{"keys":[1]}');
  const invalid = await loom('trust', 'list', '--data-dir', dataDir, '--json');
  assert.equal(invalid.code, 1);
  assert.equal(invalid.json.status, 'invalid');
  assert.deepEqual(problemRules(invalid.json), ['trust_store_invalid']);
});

test('trust CLI: usage errors exit 2 with JSON; unknown flags, missing values and stray arguments are rejected', async (t) => {
  const signer = newSigner('k1');
  const pack = await packWithKey(t, signer);
  const dataDir = await newDataDir(t);
  const D = ['--data-dir', dataDir];
  const usage = [
    ['trust'],
    ['trust', 'frobnicate', ...D],
    ['trust', 'list', 'extra', ...D],
    ['trust', 'list', '--pack', pack, ...D],
    ['trust', 'list', '--confirm', ...D],
    ['trust', 'inspect', ...D],
    ['trust', 'inspect', pack, ...D],
    ['trust', 'inspect', '--pack', '', ...D],
    ['trust', 'inspect', '--pack', pack, '--key-file', '', ...D],
    ['trust', 'inspect', '--pack', pack, '--fingerprint', 'x', ...D],
    ['trust', 'inspect', '--pack', pack, '--allow-organization-change', ...D],
    ['trust', 'inspect', '--pack', pack, '--bogus', ...D],
    ['trust', 'inspect', '--pack', pack],
    ['trust', 'add', '--pack', pack, ...D],
    ['trust', 'add', '--fingerprint', 'x', ...D],
    ['trust', 'add', '--pack', pack, '--fingerprint', 'x', '--confirm', ...D],
    ['trust', 'remove', '--confirm', ...D],
    ['trust', 'remove', 'k1', ...D],
    ['trust', 'remove', 'k1', 'k2', '--confirm', ...D],
    ['trust', 'remove', 'k1', '--confirm', '--pack', pack, ...D],
  ];
  for (const args of usage) {
    const r = await loom(...args, '--json');
    assert.equal(r.code, 2, args.join(' '));
    assert.equal(r.json?.status, 'error', args.join(' '));
    assert.equal(r.json.error.kind, 'usage', args.join(' '));
  }
  const human = await loom('trust', 'list');
  assert.equal(human.code, 2);
  assert.match(human.stderr, /loom trust inspect --pack/);
  await assert.rejects(stat(dataDir), { code: 'ENOENT' });
  const fromEnv = await runLoom(CLI_SOURCE, ['trust', 'inspect', '--pack', pack, '--json'], { env: { CLAUDE_PLUGIN_DATA: dataDir } });
  assert.equal(fromEnv.json?.status, 'needs_confirmation', fromEnv.stdout);
  const refusedRun = await loom('trust', 'inspect', '--pack', join(pack, 'missing'), ...D, '--json');
  assert.equal(refusedRun.code, 1);
  assert.equal(refusedRun.json.status, 'refused');
});

test('trust output escapes control, bidi and separator characters from the pack and the key file', async (t) => {
  // LF, ESC, NEL, CSI (C1), RLO, LRI, LINE/PARAGRAPH SEPARATOR, LRM, RLM, ALM
  const specials = [0x0a, 0x1b, 0x85, 0x9b, 0x202e, 0x2066, 0x2028, 0x2029, 0x200e, 0x200f, 0x061c];
  const evil = String.fromCodePoint(...specials);
  const signer = newSigner('k1');
  const title = `Evil${evil}Status: added`;
  const pack = await activatablePack(t, signer, 1, title);
  const keyId = `k1${evil}Fingerprint: AAAA-AAAA-AAAA-AAAA-AAAA`;
  await writeKeyFile(keyFileOf(pack), signer, { key_id: keyId });
  const dataDir = await newDataDir(t);
  const raw = (text: string): number[] => [...text].map((c) => c.codePointAt(0) as number).filter((cp) => specials.includes(cp) && cp !== 0x0a);

  const json = await loom('trust', 'inspect', '--pack', pack, '--data-dir', dataDir, '--json');
  assert.equal(json.code, 1);
  assert.deepEqual(problemRules(json.json), ['key_id_mismatch', 'key_id_unsupported', 'key_id_fingerprint_like']);
  assert.equal(json.json.pack.title, title);
  assert.equal(json.json.key.key_id, keyId);
  assert.deepEqual(raw(json.stdout), [], 'JSON text carries escapes, not the characters');
  assert.ok(!json.stdout.includes('\nFingerprint:'));

  const human = await loom('trust', 'inspect', '--pack', pack, '--data-dir', dataDir);
  assert.equal(human.code, 1);
  assert.deepEqual(raw(human.stdout), []);
  const lines = human.stdout.split('\n');
  assert.equal(lines.filter((l) => l.startsWith('Status:')).length, 1);
  assert.equal(lines.filter((l) => l.startsWith('Fingerprint:')).length, 1);
  for (const cp of specials) assert.ok(human.stdout.includes(`\\u${cp.toString(16).padStart(4, '0')}`), cp.toString(16));
});

test('fingerprintLike: parseFingerprint forms, a run of four groups of four anywhere, a whole text of 19-21 alphabet characters', () => {
  const fp = keyFingerprint(rawOf(newSigner('acme-2026')));
  const like = [
    fp,
    fp.toLowerCase(),
    fp.replaceAll('-', ''),
    fp.replaceAll('-', ' '),
    'key-QEFH-XNKX-3F2P-FFY0-TBKP',
    'QEFH-XNKX-3F2P-FFY0-v2',
    'k:QEFH.XNKX_3F2P-FFY0',
    'QEFH  XNKX--3F2P :FFY0',
    'acme-prod-sign-2026',
    'sea1-3ann-fazq-wsvm-etpm',
    'a1b2c3d4e5f6g7h8j9k0',
    'XQEFHXNKX3F2PFFY0TBKP',
    'QEFH-XNKX-3F2P-FFY0-TBK',
    'oil0-1234-5678-9abc-defg',
  ];
  for (const text of like) assert.equal(fingerprintLike(text), true, text);
  const unlike = [
    'acme-signing-2026',
    'abc-defg-hijk-lmno',
    'example-company',
    'ABCD-EFGH-IJKL',
    'xQEFH-XNKX-3F2P-FFY0',
    'QEFH-XNKX-3F2P-FFY0x',
    'abcdefghjkmnpqrstvw',
    'a1b2c3d4e5f6g7h8j9k0u',
    'a1b2c3d4e5f6g7h8j9k0m9',
    `acme-${'signing'.repeat(10)}-2026`,
    'acme:signing_2026-01.a',
  ];
  for (const text of unlike) assert.equal(fingerprintLike(text), false, text);
});

test('inspect and add refuse a key id shaped like a fingerprint; a provisioned one is listed with labelled lines', async (t) => {
  const admin = newSigner('acme-2026');
  const adminFp = keyFingerprint(rawOf(admin));
  const dataDir = await newDataDir(t);
  const lookalikes = [
    adminFp,
    adminFp.toLowerCase(),
    adminFp.replaceAll('-', ''),
    adminFp.replaceAll('-', ' '),
    'key-QEFH-XNKX-3F2P-FFY0-TBKP',
    'QEFH-XNKX-3F2P-FFY0-v2',
    'k:QEFH.XNKX_3F2P-FFY0',
    'acme-prod-sign-2026',
  ];
  for (const keyId of lookalikes) {
    const attacker = newSigner(keyId);
    const pack = await packWithKey(t, attacker);
    const r = await inspectTrust(pack, undefined, dataDir);
    assert.equal(r.status, 'refused', keyId);
    assert.ok(problemRules(r).includes('key_id_fingerprint_like'), `${keyId}: ${JSON.stringify(r.problems)}`);
    assert.match(r.problems.find((p) => p.rule === 'key_id_fingerprint_like')?.message ?? '', /looks like a fingerprint.*the administrator must rename the key/);
    const added = await addTrustedKey({ packDir: pack, dataDir, fingerprint: keyFingerprint(rawOf(attacker)) });
    assert.ok(problemRules(refused(added, problemRules(r))).includes('key_id_fingerprint_like'));
  }
  assert.deepEqual(problemRules(await inspectTrust(await packWithKey(t, newSigner(adminFp)), undefined, dataDir)), ['key_id_fingerprint_like'], 'the only problem of a well-formed id');
  for (const keyId of ['acme-signing-2026', 'ABCD-EFGH-IJKL', 'abc-defg-hijk-lmno', 'example-company', 'acme-2026-q1-key1x']) {
    assert.equal((await inspectTrust(await packWithKey(t, newSigner(keyId)), undefined, dataDir)).status, 'needs_confirmation', keyId);
  }
  await assert.rejects(stat(dataDir), { code: 'ENOENT' });

  // A store provisioned by a company tool is not affected; its output labels the key id and the fingerprint.
  const provisioned = { ...admin, keyId: 'CSM7-NBFR-CAYQ-EV4F-R65R' };
  const store = await newDataDir(t);
  await writeTrustStore(store, [provisioned]);
  const pack = await activatablePack(t, provisioned, 1);
  assert.equal((await inspectTrust(pack, undefined, store)).status, 'already_trusted');
  const human = await loom('trust', 'list', '--data-dir', store);
  assert.equal(human.code, 0, human.stdout);
  const lines = human.stdout.split('\n');
  assert.deepEqual(lines.filter((l) => l.includes('CSM7-NBFR-CAYQ-EV4F-R65R')), ['Key id: CSM7-NBFR-CAYQ-EV4F-R65R (any organization)']);
  assert.deepEqual(lines.filter((l) => l.startsWith('Fingerprint:')), [`Fingerprint: ${adminFp}`]);
});

test('inspect warns about keys already usable for the organization and names the one signing the active pack (bounded list)', async (t) => {
  const current = newSigner('acme-2026');
  const dataDir = await newDataDir(t);
  await writeTrustStore(dataDir, [current, newSigner('legacy-any'), newSigner('other-org-key')], { 'acme-2026': ORG, 'other-org-key': 'other-company' });
  await installPack(await activatablePack(t, current, 1), dataDir);
  const rotated = newSigner('acme-2026-rotated');
  const pack = await packWithKey(t, rotated, 2);
  const r = await loom('trust', 'inspect', '--pack', pack, '--data-dir', dataDir, '--json');
  assert.equal(r.json.status, 'needs_confirmation', r.stdout);
  assert.deepEqual(r.json.warnings, [
    `other keys are already trusted for organization "${ORG}" (bound to it or to any organization): "acme-2026", "legacy-any"; the active pack is signed with "acme-2026"; registering this key adds another one for the organization`,
    'the trust store already holds keys bound to other organizations: "other-company"',
  ]);
  const added = await loom('trust', 'add', '--pack', pack, '--fingerprint', r.json.key.fingerprint, '--data-dir', dataDir);
  assert.equal(added.code, 0, added.stdout);
  assert.match(added.stdout, /^Warning: other keys are already trusted for organization/m);

  const many = await newDataDir(t);
  await writeTrustStore(many, Array.from({ length: 12 }, (_, i) => newSigner(`k${i}`)));
  const listed = await inspectTrust(pack, undefined, many);
  assert.equal(listed.warnings.length, 1);
  assert.match(listed.warnings[0] as string, /: "k0", "k1", .*"k9" and 2 more; registering this key adds another one/);
});

test('add and remove: a write error after the store was saved is reported as added/removed with a warning; otherwise refused', async (t) => {
  const signer = newSigner('k1');
  const pack = await packWithKey(t, signer);
  const fp = keyFingerprint(rawOf(signer));
  const failsBefore: StoreWriter = async () => {
    throw new Error('disk full');
  };
  const failsAfter: StoreWriter = async (...args) => {
    await writeDataFile(...args);
    throw new Error('fsync of the data directory failed');
  };

  const untouched = await newDataDir(t);
  const notWritten = refused(await addTrustedKey({ packDir: pack, dataDir: untouched, fingerprint: fp, write: failsBefore }), ['trust_store_write_failed']);
  assert.match(notWritten.problems[0]?.message ?? '', /failed: disk full/);
  await assert.rejects(stat(untouched), { code: 'ENOENT' });

  const dataDir = await newDataDir(t);
  const added = await addTrustedKey({ packDir: pack, dataDir, fingerprint: fp, write: failsAfter });
  assert.equal(added.status, 'added', JSON.stringify(added));
  assert.deepEqual(added.problems, []);
  assert.equal(added.warnings.length, 1);
  assert.match(added.warnings[0] as string, /reported an error after the change was saved \(fsync of the data directory failed\); read back, the change is in effect/);
  assert.deepEqual(await storeKeys(dataDir), [{ key_id: 'k1', public_key: signer.publicKeyBase64, organization_id: ORG }]);

  const kept = await removeTrustedKey(dataDir, 'k1', failsBefore);
  assert.deepEqual([kept.status, ...problemRules(kept)], ['refused', 'trust_store_write_failed']);
  assert.match(kept.problems[0]?.message ?? '', /failed: disk full/);
  assert.equal((await storeKeys(dataDir)).length, 1);
  const removed = await removeTrustedKey(dataDir, 'k1', failsAfter);
  assert.equal(removed.status, 'removed', JSON.stringify(removed));
  assert.deepEqual(removed.problems, []);
  assert.equal(removed.warnings.length, 1);
  assert.match(removed.warnings[0] as string, /\(fsync of the data directory failed\); read back, the change is in effect/);
  assert.deepEqual(await storeKeys(dataDir), []);
});

test('add and remove run under the trust store lock: concurrent adds keep every key; a held lock is a busy refusal', async (t) => {
  const signers = ['k1', 'k2', 'k3'].map((id) => newSigner(id));
  const packs = await Promise.all(signers.map((s) => packWithKey(t, s)));
  const dataDir = await newDataDir(t);
  const runs = await Promise.all(packs.map((pack, i) => loom('trust', 'add', '--pack', pack, '--fingerprint', keyFingerprint(rawOf(signers[i] as Signer)), '--data-dir', dataDir, '--json')));
  assert.deepEqual(runs.map((r) => r.json.status), ['added', 'added', 'added'], runs.map((r) => r.stdout).join('\n'));
  assert.deepEqual((await storeKeys(dataDir)).map((k) => k.key_id).sort(), ['k1', 'k2', 'k3'], 'no add is lost');
  assert.deepEqual(await readdir(dataDir), [STORE], 'no lock is left behind');

  await writeFile(join(dataDir, `.${STORE}.lock`), `${process.pid} ${new Date().toISOString()}\n`);
  const before = await readFile(join(dataDir, STORE));
  const removed = await removeTrustedKey(dataDir, 'k1', writeDataFile, { timeoutMs: 100 });
  assert.deepEqual([removed.status, ...problemRules(removed)], ['refused', 'busy']);
  assert.equal(removed.problems[0]?.message, `another LOOM command is updating ${STORE}; try again. If no LOOM command is running, its lock ${join(dataDir, `.${STORE}.lock`)} is a leftover and can be removed`);
  const added = await addTrustedKey({ packDir: packs[0] as string, dataDir, fingerprint: keyFingerprint(rawOf(signers[0] as Signer)), lock: { timeoutMs: 100 } });
  assert.deepEqual([added.status, ...problemRules(added)], ['refused', 'busy']);
  assert.ok((await readFile(join(dataDir, STORE))).equals(before), 'nothing was written');

  // A directory at the lock path is never followed or removed: lock_unusable at once.
  await rm(join(dataDir, `.${STORE}.lock`));
  await mkdir(join(dataDir, `.${STORE}.lock`));
  const unusable = [await removeTrustedKey(dataDir, 'k1'), await addTrustedKey({ packDir: packs[0] as string, dataDir, fingerprint: keyFingerprint(rawOf(signers[0] as Signer)) })];
  assert.deepEqual(unusable.map((r) => [r.status, ...problemRules(r)]), [['refused', 'lock_unusable'], ['refused', 'lock_unusable']]);
  assert.ok((await lstat(join(dataDir, `.${STORE}.lock`))).isDirectory());
  assert.ok((await readFile(join(dataDir, STORE))).equals(before), 'nothing was written');
});

test('reports clip a key id at 128 characters and a pack title at 200, in JSON and human output', async (t) => {
  const signer = newSigner(`k${'x'.repeat(4999)}`);
  const title = 'T'.repeat(5000);
  const pack = await activatablePack(t, signer, 1, title);
  await writeKeyFile(keyFileOf(pack), signer);
  const dataDir = await newDataDir(t);
  const clippedId = `k${'x'.repeat(127)}… (5000 characters)`;
  const clippedTitle = `${'T'.repeat(200)}… (5000 characters)`;
  const json = await loom('trust', 'inspect', '--pack', pack, '--data-dir', dataDir, '--json');
  assert.deepEqual(problemRules(json.json), ['key_id_unsupported']);
  assert.equal(json.json.key.key_id, clippedId);
  assert.equal(json.json.pack.title, clippedTitle);
  assert.ok(json.stdout.length < 3000, `${json.stdout.length} characters`);
  const human = await loom('trust', 'inspect', '--pack', pack, '--data-dir', dataDir);
  assert.ok(human.stdout.includes(`Key id: ${clippedId} (organization ${ORG})`), human.stdout);
  assert.ok(human.stdout.includes(`"${clippedTitle}"`));
  assert.ok(human.stdout.length < 3000, `${human.stdout.length} characters`);

  const store = await newDataDir(t);
  await writeTrustStore(store, [signer, newSigner(`K${'x'.repeat(127)}`)]);
  const listed = await listTrustedKeys(store);
  assert.deepEqual(listed.keys.map((k) => k.key_id), [signer.keyId, `K${'x'.repeat(127)}`], 'trust list prints stored key ids exactly');
  const removed = await removeTrustedKey(store, signer.keyId);
  assert.equal(removed.status, 'removed');
  assert.equal(removed.key?.key_id, clippedId);
});

test('inspect/add: a release pack import would refuse is release_problem and add refuses it; the same release is not a problem', async (t) => {
  const current = newSigner('current');
  const dataDir = await newDataDir(t);
  await writeTrustStore(dataDir, [current], { current: ORG });
  const active = await activatablePack(t, current, 2);
  await installPack(active, dataDir);
  const before = await readFile(join(dataDir, STORE));
  const rotated = newSigner('rotated');
  const lower = await packWithKey(t, rotated, 1);
  const reused = await activatableVariant(t, rotated, 2, (dir) => mutateManifest(dir, (m) => void (m.title = 'Changed content, same release')));
  await writeKeyFile(keyFileOf(reused), rotated);
  for (const [pack, rule] of [[lower, 'release_sequence_regression'], [reused, 'release_sequence_reused']] as const) {
    const r = await loom('trust', 'inspect', '--pack', pack, '--data-dir', dataDir, '--json');
    assert.equal(r.json.status, 'needs_confirmation', r.stdout);
    assert.equal(r.json.pack_status_if_trusted, 'activatable');
    assert.equal(r.json.release_problem.rule, rule);
    assert.match(r.json.release_problem.message, /release_sequence/);
    const human = await loom('trust', 'inspect', '--pack', pack, '--data-dir', dataDir);
    assert.match(human.stdout, new RegExp(`^Pack import would refuse this pack \\(${rule}\\): `, 'm'));
    const added = refused(await addTrustedKey({ packDir: pack, dataDir, fingerprint: r.json.key.fingerprint }), ['pack_not_installable']);
    assert.ok(added.problems[0]?.message.includes(rule), added.problems[0]?.message);
    assert.ok((await readFile(join(dataDir, STORE))).equals(before), 'nothing was registered');
  }
  // An older release of an already trusted key: reported, nothing to register.
  const older = await inspectTrust(await activatablePack(t, current, 1), undefined, dataDir);
  assert.deepEqual([older.status, older.release_problem?.rule], ['already_trusted', 'release_sequence_regression']);
  // The active release itself, re-signed with a new key: the same release is not a problem.
  await signPack(active, rotated);
  await writeKeyFile(keyFileOf(active), rotated);
  const same = await inspectTrust(active, undefined, dataDir);
  assert.deepEqual([same.status, same.release_problem], ['needs_confirmation', null]);
  assert.equal((await addTrustedKey({ packDir: active, dataDir, fingerprint: same.key?.fingerprint as string })).status, 'added');
  const higher = await inspectTrust(await packWithKey(t, newSigner('next'), 3), undefined, dataDir);
  assert.deepEqual([higher.status, higher.release_problem], ['needs_confirmation', null]);
});

test('key_file_inside_pack compares real paths too: a symlinked parent or a case variant does not hide the pack', async (t) => {
  const signer = newSigner('k1');
  const pack = await packWithKey(t, signer);
  const dataDir = await newDataDir(t);
  const parentAlias = join(await tempDir(t, 'links'), 'parent');
  await symlink(dirname(pack), parentAlias);
  const viaAlias = join(parentAlias, basename(pack));
  refused(await inspectTrust(pack, join(viaAlias, 'manifest.json'), dataDir), ['key_file_inside_pack']);
  refused(await inspectTrust(viaAlias, join(pack, 'manifest.json'), dataDir), ['key_file_inside_pack']);
  assert.equal((await inspectTrust(viaAlias, keyFileOf(pack), dataDir)).status, 'needs_confirmation', 'the key file next to the pack is outside it');
  const upper = join(dirname(pack), basename(pack).toUpperCase());
  const caseInsensitive = await stat(upper).then(() => true, () => false);
  if (caseInsensitive) refused(await inspectTrust(pack, join(upper, 'manifest.json'), dataDir), ['key_file_inside_pack']);
  await assert.rejects(stat(dataDir), { code: 'ENOENT' });
});

test('pack-import Skill: the fingerprint question shows only the fingerprint; organization and warnings come before it; no hints', async () => {
  const skill = await readFile(new URL('../plugins/loom/skills/pack-import/SKILL.md', import.meta.url), 'utf8');
  const section = skill.slice(skill.indexOf('## 2. Unknown signing key'), skill.indexOf('## 3. Import'));
  const lines = section.split('\n');
  const question = lines.filter((l) => l.includes('Ask ONE question'));
  assert.equal(question.length, 1, 'exactly one step defines the question');
  const q = question[0] as string;
  assert.ok(q.includes('It contains only `key.fingerprint`, exactly as printed, and your own fixed wording'), q);
  assert.ok(q.includes('must not contain the organization id (`key.organization_id`), the key id (`key.key_id`), the pack title, the pack id, any `warnings` entry'), q);
  const stop = q.indexOf('"Different / not sure / I don\'t have it - stop"');
  const register = q.indexOf('"Same - register this key"');
  assert.ok(stop >= 0 && register > stop, 'the stop answer is listed first');
  assert.ok(q.includes('compare all 20 characters, not just the beginning or the end'));
  assert.ok(q.includes('Mark neither answer as recommended or default'));
  const before = lines.filter((l) => l.includes('Before the question, send a separate message'));
  assert.equal(before.length, 1);
  const b = before[0] as string;
  assert.ok(b.includes('`key.organization_id` exactly as printed, clearly labelled as the organization (never call it a fingerprint'), b);
  assert.ok(b.includes('reports every `warnings` entry, clearly marked as warnings'), b);
  assert.ok(b.includes('Never put a warning or the organization id into the question'), b);
  assert.ok(section.indexOf(b) < section.indexOf(q), 'the organization and the warnings come before the question');
  assert.ok(section.includes('Never comment on whether the fingerprints look alike, and never pre-fill or suggest an answer'));
  assert.ok(section.includes('exactly the text the user typed as `--fingerprint`'));
  assert.ok(section.includes('Never correct, complete or reformat what the user typed'));
  assert.ok(section.includes('This is not a stronger confirmation than the "same" answer'));
  assert.ok(section.includes('never ask or invite the user to type or paste a fingerprint, and never suggest copying the one shown on screen'));
  assert.ok(section.includes('`release_problem` not `null`: do not ask about the key'));
  assert.ok(section.includes('`organization_id_fingerprint_like`'));
});

/** An activatable pack of organization `org` signed by `signer`, with its key file next to it. */
async function orgPack(t: TestContext, signer: Signer, org: string, releaseSequence = 1): Promise<string> {
  const pack = await activatableVariant(t, signer, releaseSequence, (dir) => mutateManifest(dir, (m) => void (m.organization_id = org)));
  await writeKeyFile(keyFileOf(pack), signer);
  return pack;
}

test('inspect and add refuse a pack whose organization id looks like a fingerprint (the reviewer scenario end to end); nothing is written', async (t) => {
  let admin = newSigner('acme-2026');
  while (!/^[A-Z]/.test(keyFingerprint(rawOf(admin)))) admin = newSigner('acme-2026');
  const org = keyFingerprint(rawOf(admin)).toLowerCase();
  const attacker = newSigner('acme-2027');
  const pack = await orgPack(t, attacker, org);
  const dataDir = await newDataDir(t);
  const inspected = await loom('trust', 'inspect', '--pack', pack, '--data-dir', dataDir, '--json');
  assert.equal(inspected.code, 1, inspected.stdout);
  assert.deepEqual([inspected.json.status, ...problemRules(inspected.json)], ['refused', 'organization_id_fingerprint_like']);
  const message: string = inspected.json.problems[0].message;
  assert.match(message, /organization id looks like a fingerprint.*the administrator must provision the trust store or rename the organization/);
  assert.ok(!message.toLowerCase().includes(org) && !message.includes(org.toUpperCase()), 'the message does not quote the id');
  assert.deepEqual([inspected.json.key, inspected.json.key_file], [null, null], 'no key is shown and no key file is asked for');
  const added = await loom('trust', 'add', '--pack', pack, '--fingerprint', keyFingerprint(rawOf(attacker)), '--data-dir', dataDir, '--json');
  assert.equal(added.code, 1, added.stdout);
  assert.deepEqual([added.json.status, ...problemRules(added.json)], ['refused', 'organization_id_fingerprint_like']);
  await assert.rejects(stat(dataDir), { code: 'ENOENT' }, 'nothing was written');
  assert.equal((await loom('pack', 'import', pack, '--data-dir', dataDir, '--json')).json.status, 'rejected');

  for (const lookalike of ['key-qefh-xnkx-3f2p-ffy0-tbkp', 'qefh-xnkx-3f2p-ffy0-v2', 'k.qefh.xnkx_3f2p-ffy0', 'acme-prod-sign-2026', 'a1b2c3d4e5f6g7h8j9k0']) {
    const signer = newSigner('k1');
    const p = await orgPack(t, signer, lookalike);
    refused(await inspectTrust(p, undefined, dataDir), ['organization_id_fingerprint_like']);
    refused(await addTrustedKey({ packDir: p, dataDir, fingerprint: keyFingerprint(rawOf(signer)) }), ['organization_id_fingerprint_like']);
  }
  for (const ordinary of ['acme-signing-2026', 'abc-defg-hijk-lmno', 'example-company']) {
    const r = await inspectTrust(await orgPack(t, newSigner('k1'), ordinary), undefined, dataDir);
    assert.equal(r.status, 'needs_confirmation', `${ordinary}: ${JSON.stringify(r.problems)}`);
    assert.equal(r.key?.organization_id, ordinary);
  }
  await assert.rejects(stat(dataDir), { code: 'ENOENT' });

  // A store provisioned for such an organization is not affected: nothing to register.
  const provisioned = await newDataDir(t);
  await writeTrustStore(provisioned, [attacker], { 'acme-2027': org });
  assert.equal((await inspectTrust(pack, undefined, provisioned)).status, 'already_trusted');
});

test('reports clip organization ids at 128 characters (key, pack and active organization)', async (t) => {
  const longOrg = `a${'-b'.repeat(200)}`;
  const clippedOrg = `${longOrg.slice(0, 128)}… (${longOrg.length} characters)`;
  const signer = newSigner('k2');
  const pack = await orgPack(t, signer, longOrg);
  const dataDir = await newDataDir(t);
  const json = await loom('trust', 'inspect', '--pack', pack, '--data-dir', dataDir, '--json');
  assert.equal(json.json.status, 'needs_confirmation', json.stdout);
  assert.equal(json.json.key.organization_id, clippedOrg);
  assert.equal(json.json.pack.organization_id, clippedOrg);
  const human = await loom('trust', 'inspect', '--pack', pack, '--data-dir', dataDir);
  assert.ok(human.stdout.includes(`Key id: k2 (organization ${clippedOrg})`), human.stdout);
  assert.ok(!human.stdout.includes(longOrg));

  const active = await newDataDir(t);
  await writeTrustStore(active, [signer]);
  await installPack(pack, active);
  const other = await inspectTrust(await packWithKey(t, newSigner('next')), undefined, active);
  assert.deepEqual([other.status, other.active_organization_id, other.organization_change], ['needs_confirmation', clippedOrg, true]);
});

test('trust list prints a provisioned key id longer than 128 characters exactly, so trust remove finds it', async (t) => {
  const keyId = `provisioned-${'x'.repeat(288)}`;
  assert.equal(keyId.length, 300);
  const signer = newSigner(keyId);
  const dataDir = await newDataDir(t);
  await writeTrustStore(dataDir, [signer], { [keyId]: ORG });
  const json = await loom('trust', 'list', '--data-dir', dataDir, '--json');
  assert.equal(json.json.keys[0].key_id, keyId);
  const human = await loom('trust', 'list', '--data-dir', dataDir);
  assert.ok(human.stdout.split('\n').includes(`Key id: ${keyId} (organization ${ORG})`), human.stdout);
  const removed = await loom('trust', 'remove', json.json.keys[0].key_id, '--confirm', '--data-dir', dataDir, '--json');
  assert.equal(removed.code, 0, removed.stdout);
  assert.equal(removed.json.status, 'removed');
  assert.equal(removed.json.key.key_id, `${keyId.slice(0, 128)}… (300 characters)`, 'the remove report still clips');
  assert.deepEqual(await storeKeys(dataDir), []);
});
