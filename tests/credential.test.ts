// connections add|verify|forget|reset with every external effect faked (secure store, secure prompt,
// gh, provider verifier): obtain in memory -> verify -> store -> record, every refusal before the
// prompt, nothing changed by a failed check, replace and restore, gh reuse, account changes, two
// adds at once, the CLI in-process, CLI subprocesses only on paths that end before any prompt,
// store, gh or network access, and a leak test with a recognisable fake secret.
import assert from 'node:assert/strict';
import { chmod, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { parseArgs } from 'node:util';
import { OPTIONS, type Values } from '../src/cli/args.ts';
import { runConnections } from '../src/cli/connections.ts';
import type { AppliedConnection } from '../src/connection/applied.ts';
import { addCredential, promptRequest, verifyCredentials, WRITE_BUDGET_MS, type AddRequest, type CredentialDeps } from '../src/connection/credential.ts';
import { githubVerifier } from '../src/connection/github.ts';
import { CREDENTIAL_INDEX_FILE, MAX_INDEX_ENTRIES, type IndexEntry } from '../src/connection/index.ts';
import { forgetConnection, GH_CLI_UNTOUCHED, resetIndex } from '../src/connection/manage.ts';
import type { PackModule } from '../src/pack/types.ts';
import { answerStep, finishSetup, type StepAnswer } from '../src/profile/setup.ts';
import { keychainStore, STORE_TIMEOUT_MS } from '../src/secret/store.ts';
import { FAKE_SECRET, FakeStore, fakeDeps, fakeGh, fakePrompt, fakeRunner, fakeSecurity, fakeVerifier, OTHER_SECRET, runLoomInProcess, secretForms, untouchedStore, VERIFIED, type Fakes } from './fakes.ts';
import { activatablePack, activatableVariant, CLI_SOURCE, installPack, mutateManifest, mutateModule, newSigner, readJson, readModule, runLoom, tempDir, trustedDataDir, writeModule, type LoomRun } from './helpers.ts';

const signer = newSigner('credential-key');
const ORG = 'example-company';
const NOW = new Date('2026-11-27T12:00:00.000Z');
const GITHUB = 'connection.github';
const ACCOUNT = `${ORG}/${GITHUB}`;
const DAY = 24 * 60 * 60 * 1000;

async function installed(t: TestContext, pack?: string): Promise<string> {
  const dataDir = await trustedDataDir(t, [signer]);
  await installPack(pack ?? (await activatablePack(t, signer, 1)), dataDir);
  return dataDir;
}

const indexPath = (dataDir: string): string => join(dataDir, CREDENTIAL_INDEX_FILE);
const indexBytes = (dataDir: string): Promise<Buffer | null> => readFile(indexPath(dataDir)).catch(() => null);
const writeIndex = (dataDir: string, entries: IndexEntry[]): Promise<void> => writeFile(indexPath(dataDir), JSON.stringify({ format: '1', connections: entries }));
const entries = async (dataDir: string): Promise<IndexEntry[]> => (JSON.parse(await readFile(indexPath(dataDir), 'utf8')) as { connections: IndexEntry[] }).connections;
const request = (over: Partial<AddRequest> = {}): AddRequest => ({ connection_id: GITHUB, use_gh_cli: false, replace: false, ...over });
const rules = (r: { errors: Array<{ rule: string }> }): string[] => r.errors.map((e) => e.rule);

/** A local GitHub entry the way add records it (one day old). */
const localEntry = (over: Partial<IndexEntry> = {}): IndexEntry => ({
  organization_id: ORG,
  connection_id: GITHUB,
  provider: 'github',
  resource: 'EXAMPLE_GITHUB_RESOURCE',
  auth_mode: 'personal_auth',
  channel: 'local',
  store_ref: `keychain:${ACCOUNT}`,
  result: 'verified',
  granted_capabilities: ['github.read'],
  limitations: [],
  account: 'octo-user',
  verified_at: new Date(NOW.getTime() - DAY).toISOString(),
  verified_by: 'core',
  ...over,
});
const hostEntry = (over: Partial<IndexEntry> = {}): IndexEntry => ({
  organization_id: ORG,
  connection_id: 'connection.jira',
  provider: 'jira',
  resource: 'EXAMPLE_JIRA_RESOURCE',
  auth_mode: 'user_oauth',
  channel: 'host',
  store_ref: null,
  result: 'verified',
  granted_capabilities: ['jira.read'],
  limitations: [],
  verified_at: NOW.toISOString(),
  verified_by: 'host',
  ...over,
});

/** Every regular file below `dir` with its bytes. */
async function filesBelow(dir: string): Promise<Array<[string, Buffer]>> {
  const out: Array<[string, Buffer]> = [];
  for (const e of await readdir(dir, { withFileTypes: true, recursive: true })) {
    if (e.isFile()) out.push([join(e.parentPath, e.name), await readFile(join(e.parentPath, e.name))]);
  }
  return out;
}

/** The fake secrets (and base64 of them, as an Authorization header carries them) appear in none of `values` (results, outputs, errors) and in no file of the data directory. */
const SECRET_FORMS = [...secretForms(FAKE_SECRET), ...secretForms(OTHER_SECRET)];
async function assertNoSecret(dataDir: string, values: unknown[]): Promise<void> {
  for (const v of values) {
    const text = typeof v === 'string' ? v : JSON.stringify(v);
    assert.ok(!SECRET_FORMS.some((f) => text.includes(f)), `leaked: ${text.slice(0, 300)}`);
  }
  for (const [path, bytes] of await filesBelow(dataDir)) assert.ok(!SECRET_FORMS.some((f) => bytes.includes(f)), `leaked into ${path}`);
}

/** Nothing outside the files was used: no prompt, no gh, no verification. */
function untouched(f: Fakes, name: string): void {
  assert.deepEqual([f.prompt.requests.length, f.gh.calls, f.verifier.calls.length], [0, 0, 0], `${name}: nothing asked or checked`);
}

const githubConnection = (id: string, resource: string): Record<string, unknown> => ({
  id,
  kind: 'connection',
  scope: { type: 'company' },
  owner: 'example-process-owner',
  required: [],
  optional: [],
  data: { provider: 'github', resource, auth_modes: ['personal_auth'], required: false, reuse_existing: true, allow_deferred: true, capabilities: ['github.read'] },
});
const LONG_ID = `connection.${'x'.repeat(130)}`;

/** docs takes an api_key; extra github connections with a resource LOOM cannot check, a hostile one and an over-long id. */
function variantPack(t: TestContext): Promise<string> {
  return activatableVariant(t, signer, 1, async (dir) => {
    await mutateModule(dir, 'connection.docs', (m) => void ((m.data as { auth_modes: string[] }).auth_modes = ['api_key']));
    await writeModule(dir, githubConnection('connection.github-path', 'a/b/c'));
    await writeModule(dir, githubConnection('connection.github-hostile', 'BAD\u202eORG'));
    await writeModule(dir, githubConnection(LONG_ID, 'octo-org'));
  });
}

async function addOverride(dir: string, id: string, fields: string[], data: Record<string, unknown>, scope: PackModule['scope'], suffix: string): Promise<void> {
  await mutateModule(dir, id, (m) => void (m.overridable_fields = [...new Set([...(m.overridable_fields ?? []), ...fields])]));
  const { overridable_fields: _fields, ...root } = await readModule(dir, id);
  await writeModule(dir, { ...root, id: `${id}.${suffix}`, scope, required: [...root.required, id], override_of: id, data: { ...root.data, ...data } });
}

/** A data dir whose connection.github cannot be resolved for the profile (a role override conflicts with the team's). */
async function unresolvedDataDir(t: TestContext): Promise<string> {
  const pack = await activatableVariant(t, signer, 1, async (dir) => {
    await addOverride(dir, GITHUB, ['/data/capabilities'], { capabilities: ['github.read'] }, { type: 'team', ref: 'product' }, 'product');
    await addOverride(dir, GITHUB, [], { capabilities: ['github.write'] }, { type: 'role', ref: 'role.qa' }, 'qa');
  });
  const dataDir = await installed(t, pack);
  for (const answer of [
    { step: 'team', primary_team: 'product', collaborating_teams: [] },
    { step: 'role', primary_role: 'role.qa', secondary_roles: [] },
  ] as StepAnswer[]) assert.equal((await answerStep(dataDir, answer)).status, 'saved');
  assert.equal((await finishSetup(dataDir)).status, 'finished');
  return dataDir;
}

// ---------------------------------------------------------------------------------------------
// add

test('add: prompt, then verify, then store, then record; the entry holds exactly what was verified', async (t) => {
  const dataDir = await installed(t);
  const events: string[] = [];
  const f = fakeDeps({
    prompt: fakePrompt(undefined, () => void events.push('prompt')),
    verifier: fakeVerifier(async () => {
      events.push('verify');
      assert.equal(f.store.secrets.size, 0, 'nothing is stored before the check');
      assert.equal(await indexBytes(dataDir), null);
      return { status: 'verified', account: 'octo-user', granted: ['github.read', 'github.write', 'jira.read'], limitations: ['github_excess_scope'], expires_at: '2027-01-31T00:00:00.000Z' };
    }),
  });
  f.store.onSet = async () => {
    events.push('store');
    assert.equal(await indexBytes(dataDir), null, 'stored before the index is written');
  };
  const r = await addCredential(dataDir, request(), f.deps);
  assert.equal(r.status, 'added', JSON.stringify(r.errors));
  assert.deepEqual(events, ['prompt', 'verify', 'store']);
  assert.deepEqual(f.store.ops(), ['available', `get ${ACCOUNT}`, `get ${ACCOUNT}`, `set ${ACCOUNT}`], 'a look before the prompt, the previous value under the lock');
  assert.equal(f.store.secrets.get(ACCOUNT), FAKE_SECRET);
  assert.deepEqual(f.verifier.calls, [{ secret: FAKE_SECRET, target: { resource: 'EXAMPLE_GITHUB_RESOURCE', capabilities: ['github.read', 'github.write'] } }]);
  assert.deepEqual(f.prompt.requests.map((q) => q.title), ['LOOM']);
  assert.match(f.prompt.requests[0]?.message ?? '', /^LOOM needs a GitHub personal access token for connection connection\.github \(resource: EXAMPLE_GITHUB_RESOURCE\)\. LOOM checks it with GitHub \(read-only\) and then keeps it in the macOS Keychain\./);
  assert.deepEqual(await entries(dataDir), [
    {
      organization_id: ORG,
      connection_id: GITHUB,
      provider: 'github',
      resource: 'EXAMPLE_GITHUB_RESOURCE',
      auth_mode: 'personal_auth',
      channel: 'local',
      store_ref: `keychain:${ACCOUNT}`,
      result: 'verified',
      granted_capabilities: ['github.read', 'github.write'],
      limitations: ['github_excess_scope'],
      account: 'octo-user',
      expires_at: '2027-01-31T00:00:00.000Z',
      verified_at: NOW.toISOString(),
      verified_by: 'core',
    },
  ]);
  assert.equal((await stat(indexPath(dataDir))).mode & 0o777, 0o600);
  assert.deepEqual([r.connection?.state, r.connection?.verified_by, r.connection?.account, r.connection?.granted_capabilities], ['LIMITED', 'core', 'octo-user', ['github.read', 'github.write']]);
  assert.ok(r.notes.some((n) => /kept in the macOS Keychain \(service loom-credential, account example-company\/connection\.github\)/.test(n)));
  await assertNoSecret(dataDir, [r]);
});

test('add: every refusal is decided before the prompt; nothing is asked, stored or written', async (t) => {
  const plain = await installed(t);
  const variant = await installed(t, await variantPack(t));
  const empty = await tempDir(t, 'data');
  const tampered = await installed(t);
  const pointer = await readJson<{ digest: string }>(join(tampered, 'active-pack.json'));
  await writeFile(join(tampered, 'process-packs', ORG, pointer.digest, 'modules', 'org.example.json'), '{}');
  const unresolved = await unresolvedDataDir(t);
  const invalidIndex = await installed(t);
  await writeFile(indexPath(invalidIndex), 'not json');
  const full = await installed(t);
  await writeIndex(full, Array.from({ length: MAX_INDEX_ENTRIES }, (_, i) => hostEntry({ organization_id: 'other-company', connection_id: `connection.c${i}` })));
  const existing = await installed(t);
  await writeIndex(existing, [localEntry()]);

  type Case = [string, string, Partial<AddRequest>, string, string[], ((f: Fakes) => void)?];
  const cases: Case[] = [
    ['no pack', empty, {}, 'no_pack', ['no_active_pack']],
    ['pack fails verification', tampered, {}, 'pack_invalid', []],
    ['unknown connection', plain, { connection_id: 'connection.gitlab' }, 'refused', ['connection_unknown']],
    ['unresolved connection', unresolved, {}, 'refused', ['connection_resolution_rejected']],
    ['invalid index', invalidIndex, {}, 'refused', ['index_invalid']],
    ['Host-only connection (jira: user_oauth)', plain, { connection_id: 'connection.jira' }, 'refused', ['auth_mode_not_allowed']],
    ['--mode not a mode of the connection', plain, { mode: 'api_key' }, 'refused', ['auth_mode_not_allowed']],
    ['--mode disabled by policy', plain, { mode: 'managed_read_token' }, 'refused', ['auth_mode_not_allowed']],
    ['--mode of the Host channel', plain, { mode: 'user_oauth' }, 'refused', ['auth_mode_not_allowed']],
    ['--use-gh-cli on jira', plain, { connection_id: 'connection.jira', use_gh_cli: true }, 'refused', ['auth_mode_not_allowed', 'gh_cli_not_applicable']],
    ['provider without a verifier yet (docs api_key)', variant, { connection_id: 'connection.docs' }, 'refused', ['provider_not_supported']],
    ['--use-gh-cli on docs', variant, { connection_id: 'connection.docs', use_gh_cli: true }, 'refused', ['provider_not_supported', 'gh_cli_not_applicable']],
    ['resource LOOM cannot check', variant, { connection_id: 'connection.github-path' }, 'refused', ['resource_unsupported']],
    ['hostile resource', variant, { connection_id: 'connection.github-hostile' }, 'refused', ['resource_unsupported', 'resource_unusable']],
    ['over-long connection id', variant, { connection_id: LONG_ID }, 'refused', ['connection_id_unsupported']],
    ['index full', full, {}, 'refused', ['index_full']],
    ['existing record without --replace', existing, {}, 'refused', ['existing_credential']],
    ['existing record, --use-gh-cli without --replace', existing, { use_gh_cli: true }, 'refused', ['existing_credential']],
  ];
  for (const [name, dataDir, over, status, expected] of cases) {
    const before = await indexBytes(dataDir);
    const f = fakeDeps({ store: new FakeStore() });
    const r = await addCredential(dataDir, request(over), f.deps);
    assert.equal(r.status, status, `${name}: ${JSON.stringify(r.errors)}`);
    if (expected.length > 0) assert.deepEqual(rules(r), expected, name);
    else assert.ok(r.errors.length > 0, name);
    untouched(f, name);
    assert.deepEqual(f.store.ops(), [], `${name}: the store is not even asked`);
    assert.deepEqual(await indexBytes(dataDir), before, `${name}: index unchanged`);
  }
  const existingRefusal = await addCredential(existing, request(), fakeDeps().deps);
  assert.match(existingRefusal.errors[0]?.message ?? '', /never replaced silently\. Ask the user whether to replace it, then run the command again with --replace/);

  // No secure store: refused after looking at it, before asking; never a plaintext fallback.
  for (const [store, message] of [
    [Object.assign(new FakeStore(), { isAvailable: false }), /macOS Keychain tool \/usr\/bin\/security cannot be run/],
    [Object.assign(new FakeStore('secret-service'), { isAvailable: false }), /secret-tool .* is not installed/],
    [Object.assign(new FakeStore('unsupported'), { isAvailable: false }), /never keeps a credential in a plain file/],
  ] as const) {
    const f = fakeDeps({ store });
    const r = await addCredential(plain, request(), f.deps);
    assert.deepEqual([r.status, rules(r)], ['refused', ['secure_store_unavailable']]);
    assert.match(r.errors[0]?.message ?? '', message);
    untouched(f, store.scheme);
    assert.deepEqual(store.ops(), store.scheme === 'unsupported' ? [] : ['available']);
  }
  assert.equal(await indexBytes(plain), null);
});

test('add: a cancelled, invalid or impossible secure input changes nothing; no secure input names the next step', async (t) => {
  const dataDir = await installed(t);
  const cases: Array<[string, Parameters<typeof fakePrompt>[0], string, string[]]> = [
    ['cancelled', [{ status: 'cancelled' }], 'cancelled', []],
    ['invalid', [{ status: 'invalid', problem: 'the credential may contain only printable ASCII characters, without spaces or line breaks' }], 'refused', ['secret_invalid']],
    ['no terminal and no dialog', [{ status: 'unavailable', reason: 'no_secure_input' }], 'refused', ['secure_input_unavailable']],
  ];
  for (const [name, results, status, expected] of cases) {
    const f = fakeDeps({ prompt: fakePrompt(results) });
    const r = await addCredential(dataDir, request(), f.deps);
    assert.deepEqual([r.status, rules(r)], [status, expected], name);
    assert.equal(f.verifier.calls.length, 0, name);
    assert.deepEqual(f.store.ops(), ['available', `get ${ACCOUNT}`], name);
    assert.equal(await indexBytes(dataDir), null, name);
  }
  const f = fakeDeps({ prompt: fakePrompt([{ status: 'unavailable', reason: 'no_secure_input' }]) });
  const r = await addCredential(dataDir, request(), f.deps);
  assert.match(r.errors[0]?.message ?? '', /run the same loom connections add command in their own terminal; a credential is never accepted through the chat, an argument, an environment variable or a file/);
});

test('a failed verification changes nothing: not the store, not the index, not the existing credential', async (t) => {
  const dataDir = await installed(t);
  await writeIndex(dataDir, [localEntry()]);
  const before = await indexBytes(dataDir);
  const retryAt = '2026-11-27T12:10:00.000Z';
  const outcomes: Array<[Parameters<typeof fakeVerifier>[0], string]> = [
    [{ status: 'rejected' }, 'credential_rejected'],
    [{ status: 'no_access', account: 'octo-user', limitations: ['github_resource_not_accessible'] }, 'resource_not_accessible'],
    [{ status: 'rate_limited', retry_at: retryAt }, 'rate_limited'],
    [{ status: 'unavailable', reason: 'timeout' }, 'provider_unavailable'],
    [{ ...VERIFIED, account: ' octo-user' }, 'provider_unavailable'],
  ];
  for (const [outcome, rule] of outcomes) {
    for (const use_gh_cli of [false, true]) {
      const store = new FakeStore();
      store.secrets.set(ACCOUNT, OTHER_SECRET);
      const f = fakeDeps({ store, verifier: fakeVerifier(outcome) });
      const r = await addCredential(dataDir, request({ replace: true, use_gh_cli }), f.deps);
      assert.deepEqual([r.status, rules(r)], ['refused', [rule]], rule);
      assert.equal(r.retry_at, rule === 'rate_limited' ? retryAt : null);
      assert.match(r.errors[0]?.message ?? '', /nothing was changed/);
      assert.deepEqual(await indexBytes(dataDir), before, `${rule}: the index is byte-identical`);
      assert.deepEqual([...store.secrets], [[ACCOUNT, OTHER_SECRET]], `${rule}: the old credential is kept`);
      assert.deepEqual(store.ops(), use_gh_cli ? [] : ['available'], `${rule}: no store write`);
      await assertNoSecret(dataDir, [r]);
    }
  }
});

test('replace: the old credential stays until the new one is verified; then the entry and the secret are replaced', async (t) => {
  const dataDir = await installed(t);
  await writeIndex(dataDir, [localEntry({ account: 'old-user' })]);
  const before = await indexBytes(dataDir);
  const store = new FakeStore();
  store.secrets.set(ACCOUNT, OTHER_SECRET);
  const f = fakeDeps({
    store,
    verifier: fakeVerifier(async (secret) => {
      assert.equal(secret, FAKE_SECRET);
      assert.equal(store.secrets.get(ACCOUNT), OTHER_SECRET, 'the old credential is still there while the new one is checked');
      assert.deepEqual(await indexBytes(dataDir), before);
      return VERIFIED;
    }),
  });
  const r = await addCredential(dataDir, request({ replace: true }), f.deps);
  assert.equal(r.status, 'added', JSON.stringify(r.errors));
  assert.equal(store.secrets.get(ACCOUNT), FAKE_SECRET);
  const [e] = await entries(dataDir);
  assert.deepEqual([e?.account, e?.verified_at, e?.granted_capabilities], ['octo-user', NOW.toISOString(), ['github.read', 'github.write']]);
  assert.ok(r.notes.some((n) => /replaced only after the new credential was verified/.test(n)));
  assert.deepEqual(store.ops(), ['available', `get ${ACCOUNT}`, `set ${ACCOUNT}`], 'same reference: overwritten, nothing deleted');
});

test('a failed index write puts the previous secret back, or removes the new one when there was none', async (t) => {
  // A data directory that cannot be written once the credential is checked: the index write fails.
  // The directory is made writable again whatever happens (the temp dir cleanup needs it).
  const lockedWhileChecking = async (dataDir: string, store: FakeStore, over: Partial<AddRequest> = {}) => {
    const verifier = fakeVerifier(async () => {
      await chmod(dataDir, 0o555);
      return VERIFIED;
    });
    try {
      return await addCredential(dataDir, request(over), fakeDeps({ store, verifier }).deps);
    } finally {
      await chmod(dataDir, 0o755);
    }
  };

  const withPrevious = await installed(t);
  await writeIndex(withPrevious, [localEntry()]);
  const before = await indexBytes(withPrevious);
  const store = new FakeStore();
  store.secrets.set(ACCOUNT, OTHER_SECRET);
  const r = await lockedWhileChecking(withPrevious, store, { replace: true });
  assert.deepEqual([r.status, rules(r), r.warnings], ['refused', ['write_failed'], []]);
  assert.equal(store.secrets.get(ACCOUNT), OTHER_SECRET, 'the previous credential is back');
  assert.deepEqual(store.ops(), ['available', `get ${ACCOUNT}`, `set ${ACCOUNT}`, `get ${ACCOUNT}`, `set ${ACCOUNT}`], 'restore reads first, then puts the previous one back');
  assert.deepEqual(await indexBytes(withPrevious), before);

  const fresh = await installed(t);
  const newStore = new FakeStore();
  const n = await lockedWhileChecking(fresh, newStore);
  assert.deepEqual([n.status, rules(n)], ['refused', ['write_failed']]);
  assert.equal(newStore.secrets.size, 0, 'the new credential was removed again');
  assert.equal(newStore.ops().at(-1), `delete ${ACCOUNT}`);
  assert.equal(await indexBytes(fresh), null);

  // Putting it back fails too: a warning says what to do.
  const stuck = await installed(t);
  await writeIndex(stuck, [localEntry()]);
  const stuckStore = new FakeStore();
  stuckStore.secrets.set(ACCOUNT, OTHER_SECRET);
  let sets = 0;
  stuckStore.onSet = () => {
    sets += 1;
    if (sets === 2) stuckStore.fail.set = { status: 'failed', reason: 'command_failed' };
  };
  const s = await lockedWhileChecking(stuck, stuckStore, { replace: true });
  assert.deepEqual(rules(s), ['write_failed']);
  assert.match(s.warnings[0] ?? '', /previous credential of connection\.github could not be put back into the macOS Keychain; run loom connections verify connection\.github/);
  await assertNoSecret(stuck, [r, n, s]);
});

test('store failures under the lock: a failed read refuses before writing; a failed set puts the previous credential back', async (t) => {
  const dataDir = await installed(t);
  await writeIndex(dataDir, [localEntry()]);
  const before = await indexBytes(dataDir);
  const unreadable = new FakeStore();
  unreadable.fail.get = { status: 'failed', reason: 'timed_out' };
  const r = await addCredential(dataDir, request({ replace: true }), fakeDeps({ store: unreadable }).deps);
  assert.deepEqual([r.status, rules(r)], ['refused', ['secret_not_stored']]);
  assert.match(r.errors[0]?.message ?? '', /could not be read \(timed_out\), so a credential kept there could not be preserved/);
  assert.deepEqual(unreadable.ops(), ['available', `get ${ACCOUNT}`]);

  const failing = new FakeStore();
  failing.secrets.set(ACCOUNT, OTHER_SECRET);
  failing.fail.setOnce = { status: 'failed', reason: 'read_back_mismatch' };
  const s = await addCredential(dataDir, request({ replace: true }), fakeDeps({ store: failing }).deps);
  assert.deepEqual([s.status, rules(s), s.warnings], ['refused', ['secret_not_stored'], []]);
  assert.equal(failing.secrets.get(ACCOUNT), OTHER_SECRET, 'put back after the failed set removed it');
  assert.deepEqual(await indexBytes(dataDir), before);
});

test('--use-gh-cli: the GitHub CLI login is used in memory only; nothing is stored; a replaced keychain secret is removed', async (t) => {
  const dataDir = await installed(t);
  const f = fakeDeps({ store: new FakeStore() });
  const r = await addCredential(dataDir, request({ use_gh_cli: true }), f.deps);
  assert.equal(r.status, 'added', JSON.stringify(r.errors));
  assert.deepEqual([f.gh.calls, f.prompt.requests.length, f.verifier.calls[0]?.secret, f.store.ops()], [1, 0, FAKE_SECRET, []]);
  const [e] = await entries(dataDir);
  assert.equal(e?.store_ref, 'gh-cli:github.com');
  assert.ok(r.notes.some((n) => /nothing was copied into a secure store/.test(n)));

  for (const [token, rule] of [
    [{ status: 'not_found' }, 'gh_not_found'],
    [{ status: 'not_authenticated' }, 'gh_not_authenticated'],
    [{ status: 'failed' }, 'gh_failed'],
  ] as const) {
    const g = fakeDeps({ gh: fakeGh(token), store: new FakeStore() });
    const refused = await addCredential(dataDir, request({ use_gh_cli: true, replace: true }), g.deps);
    assert.deepEqual([refused.status, rules(refused), g.verifier.calls.length, g.store.ops()], ['refused', [rule], 0, []], rule);
  }

  // A keychain record replaced by the gh login: its secret is removed after the index is written.
  const replaced = await installed(t);
  await writeIndex(replaced, [localEntry()]);
  const store = new FakeStore();
  store.secrets.set(ACCOUNT, OTHER_SECRET);
  const gh = await addCredential(replaced, request({ use_gh_cli: true, replace: true }), fakeDeps({ store }).deps);
  assert.deepEqual([gh.status, gh.warnings, store.ops(), store.secrets.size], ['added', [], [`delete ${ACCOUNT}`], 0]);
  // When that removal fails, the credential is added all the same, with a warning.
  await writeIndex(replaced, [localEntry()]);
  const stuck = new FakeStore();
  stuck.secrets.set(ACCOUNT, OTHER_SECRET);
  stuck.fail.delete = { status: 'failed', reason: 'command_failed' };
  const warned = await addCredential(replaced, request({ use_gh_cli: true, replace: true }), fakeDeps({ store: stuck }).deps);
  assert.equal(warned.status, 'added');
  assert.match(warned.warnings[0] ?? '', /the replaced credential of connection\.github stays in the macOS Keychain: .*; remove it with `security delete-generic-password -s loom-credential -a example-company\/connection\.github`/);
  // A gh record replaced by a typed token: nothing to remove.
  await writeIndex(replaced, [localEntry({ store_ref: 'gh-cli:github.com' })]);
  const typed = new FakeStore();
  assert.equal((await addCredential(replaced, request({ replace: true }), fakeDeps({ store: typed }).deps)).status, 'added');
  assert.deepEqual(typed.ops(), ['available', `get ${ACCOUNT}`, `set ${ACCOUNT}`]);
  await assertNoSecret(replaced, [r, gh, warned]);
});

test('two adds at once: both connections are recorded; for one connection one wins and the other is refused before storing', async (t) => {
  const dataDir = await installed(t, await variantPack(t));
  // Both checks are held until both have started, so both passed step 1 before either takes the lock.
  const barrier = (): (() => Promise<void>) => {
    let arrived = 0;
    let release: () => void = () => undefined;
    const all = new Promise<void>((resolve) => (release = resolve));
    return async () => {
      arrived += 1;
      if (arrived === 2) release();
      await all;
    };
  };
  const wait = barrier();
  const store = new FakeStore();
  const github = fakeVerifier(async () => (await wait(), VERIFIED));
  const docs = fakeVerifier(async () => (await wait(), { status: 'verified', account: 'docs-user', granted: ['docs.read'], limitations: [] }), 'docs');
  const deps: CredentialDeps = { ...fakeDeps({ store }).deps, verifiers: { github, docs } };
  const both = await Promise.all([addCredential(dataDir, request(), deps), addCredential(dataDir, request({ connection_id: 'connection.docs' }), deps)]);
  assert.deepEqual(both.map((r) => r.status), ['added', 'added'], JSON.stringify(both.map((r) => r.errors)));
  assert.deepEqual((await entries(dataDir)).map((e) => e.connection_id).sort(), ['connection.docs', GITHUB]);
  assert.deepEqual([...store.secrets.keys()].sort(), [`${ORG}/connection.docs`, ACCOUNT]);

  // The same connection twice, with different secrets: exactly one is stored and recorded.
  const again = await installed(t);
  const wait2 = barrier();
  const sameStore = new FakeStore();
  const same: CredentialDeps = { ...fakeDeps({ store: sameStore, prompt: fakePrompt([{ status: 'entered', secret: FAKE_SECRET }, { status: 'entered', secret: OTHER_SECRET }]) }).deps, verifiers: { github: fakeVerifier(async () => (await wait2(), VERIFIED)) } };
  const race = await Promise.all([addCredential(again, request(), same), addCredential(again, request(), same)]);
  assert.deepEqual(race.map((r) => r.status).sort(), ['added', 'refused']);
  assert.deepEqual(rules(race.find((r) => r.status === 'refused') as { errors: Array<{ rule: string }> }), ['existing_credential']);
  assert.equal(sameStore.ops().filter((o) => o.startsWith('set')).length, 1, 'the loser never stored its secret');
  assert.equal((await entries(again)).length, 1);
  assert.ok([FAKE_SECRET, OTHER_SECRET].includes(sameStore.secrets.get(ACCOUNT) as string));
});

test('the prompt message is Core text; the pack resource in it is clipped and has no control or bidi characters', () => {
  const c = { id: 'connection.docs', provider: 'docs', resource: `DOCS\u202e\u200b\u2028\u0007${'x'.repeat(300)}`, auth_modes: ['api_key'], capabilities: ['docs.read'] } as unknown as AppliedConnection;
  const { title, message } = promptRequest(c, 'api_key', 'secret-service');
  assert.equal(title, 'LOOM');
  assert.match(message, /^LOOM needs a Docs API key for connection connection\.docs \(resource: DOCS x+\u2026\)\. LOOM checks it with Docs \(read-only\) and then keeps it in the Secret Service \(secret-tool\)\./);
  assert.ok(!/[\u202e\u200b\u2028\u0007]/u.test(message));
  assert.ok(message.length < 500);
});

// ---------------------------------------------------------------------------------------------
// verify

async function verifySetup(t: TestContext, list: IndexEntry[] = [localEntry()], pack?: string): Promise<{ dataDir: string; store: FakeStore }> {
  const dataDir = await installed(t, pack);
  await writeIndex(dataDir, list);
  const store = new FakeStore();
  store.secrets.set(ACCOUNT, FAKE_SECRET);
  return { dataDir, store };
}

test('verify: refreshed, revoked or expired (secret kept), no access, account change, and never-recorded runtime states', async (t) => {
  type Case = [string, Partial<IndexEntry>, Parameters<typeof fakeVerifier>[0], Partial<IndexEntry> | null, { outcome: string; reason: string | null; state: string; retry_at?: string }];
  const retryAt = '2026-11-27T12:30:00.000Z';
  const cases: Case[] = [
    ['refreshed (account case differs)', { expires_at: '2027-06-01T00:00:00.000Z' }, { status: 'verified', account: 'Octo-User', granted: ['github.read'], limitations: [] }, { result: 'verified', account: 'Octo-User', verified_at: NOW.toISOString(), granted_capabilities: ['github.read'], expires_at: undefined }, { outcome: 'updated', reason: null, state: 'LIMITED' }],
    ['refreshed with a new expiry', {}, { ...VERIFIED, expires_at: '2027-02-01T00:00:00.000Z' }, { result: 'verified', granted_capabilities: ['github.read', 'github.write'], expires_at: '2027-02-01T00:00:00.000Z' }, { outcome: 'updated', reason: null, state: 'CONNECTED' }],
    ['rejected: revoked', {}, { status: 'rejected' }, { result: 'revoked', granted_capabilities: [], limitations: [] }, { outcome: 'updated', reason: 'credential_rejected', state: 'REVOKED' }],
    ['rejected after the recorded expiry: expired', { expires_at: '2026-11-01T00:00:00.000Z' }, { status: 'rejected' }, { result: 'expired', granted_capabilities: [] }, { outcome: 'updated', reason: 'credential_rejected', state: 'EXPIRED' }],
    ['no access', {}, { status: 'no_access', account: 'octo-user', limitations: ['github_resource_not_accessible'] }, { result: 'verified', granted_capabilities: [], limitations: ['github_resource_not_accessible'] }, { outcome: 'updated', reason: 'resource_not_accessible', state: 'INVALID' }],
    ['another account', {}, { ...VERIFIED, account: 'someone-else' }, { result: 'needs_consent', granted_capabilities: [], account: 'octo-user' }, { outcome: 'updated', reason: 'account_changed', state: 'NEEDS_CONSENT' }],
    ['another account without access', {}, { status: 'no_access', account: 'someone-else', limitations: [] }, { result: 'needs_consent', granted_capabilities: [] }, { outcome: 'updated', reason: 'account_changed', state: 'NEEDS_CONSENT' }],
    ['rate limited', {}, { status: 'rate_limited', retry_at: retryAt }, null, { outcome: 'unchanged', reason: 'rate_limited', state: 'RATE_LIMITED', retry_at: retryAt }],
    ['unavailable', {}, { status: 'unavailable', reason: 'server_error' }, null, { outcome: 'unchanged', reason: 'provider_unavailable:server_error', state: 'UNAVAILABLE' }],
    ['an account LOOM cannot record', {}, { ...VERIFIED, account: ' octo-user' }, null, { outcome: 'unchanged', reason: 'provider_unavailable:unexpected_response', state: 'UNAVAILABLE' }],
  ];
  for (const [name, entryOver, outcome, expected, itemExpected] of cases) {
    const { dataDir, store } = await verifySetup(t, [localEntry(entryOver)]);
    const before = await indexBytes(dataDir);
    const f = fakeDeps({ store, verifier: fakeVerifier(outcome) });
    const r = await verifyCredentials(dataDir, undefined, f.deps);
    assert.equal(r.status, 'checked', `${name}: ${JSON.stringify(r.errors)}`);
    const item = r.results[0];
    assert.deepEqual({ outcome: item?.outcome, reason: item?.reason, state: item?.state, ...(itemExpected.retry_at !== undefined ? { retry_at: item?.retry_at } : {}) }, itemExpected, name);
    assert.equal(store.secrets.get(ACCOUNT), FAKE_SECRET, `${name}: the secret is kept`);
    assert.deepEqual(store.ops(), [`get ${ACCOUNT}`], `${name}: read only`);
    if (expected === null) {
      assert.deepEqual(await indexBytes(dataDir), before, `${name}: never recorded`);
      assert.ok(r.notes.some((n) => /never recorded/.test(n)));
    } else {
      const [e] = await entries(dataDir);
      for (const [k, v] of Object.entries(expected)) assert.deepEqual(e?.[k as keyof IndexEntry], v, `${name}: ${k}`);
      assert.deepEqual([e?.verified_at, e?.verified_by, e?.store_ref], [NOW.toISOString(), 'core', `keychain:${ACCOUNT}`], name);
    }
    await assertNoSecret(dataDir, [r]);
  }
});

test('verify: a missing secret is invalid; an unusable store is UNAVAILABLE; gh logins; skipped entries make no request', async (t) => {
  const { dataDir } = await verifySetup(t, [localEntry(), hostEntry(), localEntry({ organization_id: 'other-company', store_ref: 'keychain:other-company/connection.github' })]);
  const f = fakeDeps({ store: new FakeStore() });
  const r = await verifyCredentials(dataDir, undefined, f.deps);
  assert.deepEqual(r.results.map((x) => [x.connection_id, x.outcome, x.reason, x.result, x.state]), [
    [GITHUB, 'updated', 'secret_missing', 'invalid', 'INVALID'],
    ['connection.jira', 'skipped', 'host_observation', 'verified', 'LIMITED'],
  ], 'another organization is not checked');
  assert.equal(f.verifier.calls.length, 0);

  const down = new FakeStore();
  down.fail.get = { status: 'unavailable' };
  const unavailable = await verifyCredentials(dataDir, GITHUB, fakeDeps({ store: down }).deps);
  assert.deepEqual(unavailable.results.map((x) => [x.outcome, x.reason, x.state]), [['unchanged', 'secure_store_unavailable', 'UNAVAILABLE']]);

  const gh = await verifySetup(t, [localEntry({ store_ref: 'gh-cli:github.com' })]);
  for (const [token, expected] of [
    [{ status: 'ok', token: FAKE_SECRET }, ['updated', null, 'LIMITED']],
    [{ status: 'not_authenticated' }, ['unchanged', 'gh_not_authenticated', 'UNAVAILABLE']],
    [{ status: 'not_found' }, ['unchanged', 'gh_not_found', 'UNAVAILABLE']],
    [{ status: 'failed' }, ['unchanged', 'gh_failed', 'UNAVAILABLE']],
  ] as const) {
    await writeIndex(gh.dataDir, [localEntry({ store_ref: 'gh-cli:github.com' })]);
    const before = await indexBytes(gh.dataDir);
    const g = fakeDeps({ store: new FakeStore(), gh: fakeGh(token), verifier: fakeVerifier({ ...VERIFIED, granted: ['github.read'] }) });
    const result = await verifyCredentials(gh.dataDir, undefined, g.deps);
    assert.deepEqual(result.results.map((x) => [x.outcome, x.reason, x.state]), [expected], token.status);
    assert.deepEqual(g.store.ops(), [], 'the store is never used for a gh login');
    // gh exits 1 for any error: no gh answer is proof the login is gone, so nothing is recorded.
    if (token.status !== 'ok') assert.deepEqual([await indexBytes(gh.dataDir), g.verifier.calls.length], [before, 0], token.status);
  }

  // Entries that no longer match the pack, or name another platform's store: skipped, no request.
  const hostOnly = await activatableVariant(t, signer, 1, (dir) => mutateModule(dir, GITHUB, (m) => void ((m.data as { auth_modes: string[] }).auth_modes = ['user_oauth'])));
  for (const [name, setup, reason] of [
    ['mode no longer allowed', await verifySetup(t, [localEntry()], hostOnly), 'auth_mode_not_usable'],
    ['resource changed', await verifySetup(t, [localEntry({ resource: 'other-org' })]), 'resource_changed'],
    ['another platform store', await verifySetup(t, [localEntry({ store_ref: `secret-service:${ACCOUNT}` })]), 'store_other_platform'],
  ] as const) {
    const s = fakeDeps({ store: setup.store });
    const before = await indexBytes(setup.dataDir);
    const result = await verifyCredentials(setup.dataDir, undefined, s.deps);
    assert.deepEqual(result.results.map((x) => [x.outcome, x.reason]), [['skipped', reason]], name);
    assert.deepEqual([s.verifier.calls.length, setup.store.ops(), await indexBytes(setup.dataDir)], [0, [], before], name);
  }
});

test('verify: an explicitly named connection must be known and recorded; nothing recorded is an empty check', async (t) => {
  const dataDir = await installed(t);
  const f = fakeDeps({ store: new FakeStore() });
  assert.deepEqual([(await verifyCredentials(dataDir, undefined, f.deps)).status, (await verifyCredentials(dataDir, undefined, f.deps)).results], ['checked', []]);
  assert.deepEqual(rules(await verifyCredentials(dataDir, 'connection.gitlab', f.deps)), ['connection_unknown']);
  assert.deepEqual(rules(await verifyCredentials(dataDir, 'connection.jira', f.deps)), ['nothing_recorded']);
  await writeFile(indexPath(dataDir), '{}');
  assert.deepEqual(rules(await verifyCredentials(dataDir, undefined, f.deps)), ['index_invalid']);
  assert.deepEqual([f.store.ops(), f.verifier.calls.length], [[], 0]);
  assert.deepEqual(rules(await verifyCredentials(await tempDir(t, 'data'), undefined, f.deps)), ['no_active_pack']);
});

test('verify: an entry that changed while it was checked is not overwritten (warning); the rest is recorded once', async (t) => {
  const { dataDir, store } = await verifySetup(t);
  const changed = localEntry({ limitations: ['github_excess_scope'] });
  const f = fakeDeps({
    store,
    verifier: fakeVerifier(async () => {
      await writeIndex(dataDir, [changed]);
      return VERIFIED;
    }),
  });
  const r = await verifyCredentials(dataDir, GITHUB, f.deps);
  assert.deepEqual([r.status, r.results.map((x) => [x.outcome, x.reason, x.result, x.state, x.limitations, x.finding?.result])], ['checked', [['not_recorded', 'changed_meanwhile', 'verified', 'LIMITED', ['github_excess_scope'], 'verified']]], 'the entry as it is now, and what was found');
  assert.match(r.warnings[0] ?? '', /connection\.github changed while it was being checked; this check was not recorded/);
  assert.deepEqual(await entries(dataDir), [changed]);
});

// ---------------------------------------------------------------------------------------------
// forget / reset

test('forget removes the secret first, then the entry; a failed removal keeps the entry; a gh login is never touched', async (t) => {
  const { dataDir, store } = await verifySetup(t, [localEntry(), hostEntry()]);
  let indexAtDelete: IndexEntry[] = [];
  const del = store.delete.bind(store);
  store.delete = async (ref) => {
    indexAtDelete = await entries(dataDir);
    return del(ref);
  };
  const r = await forgetConnection(dataDir, GITHUB, { store });
  assert.equal(r.status, 'forgotten', JSON.stringify(r.errors));
  assert.equal(indexAtDelete.length, 2, 'the secret goes before the entry');
  assert.deepEqual([store.secrets.size, (await entries(dataDir)).map((e) => e.connection_id)], [0, ['connection.jira']]);
  assert.ok(r.notes.some((n) => /the credential was removed from the macOS Keychain/.test(n)));
  assert.ok(!r.notes.some((n) => /not removed by this version/.test(n)));

  await writeIndex(dataDir, [localEntry()]);
  const gone = await forgetConnection(dataDir, GITHUB, { store: new FakeStore() });
  assert.ok(gone.status === 'forgotten' && gone.notes.some((n) => /no credential was left in the macOS Keychain/.test(n)), 'not_found is fine');

  for (const [name, entry, failing, message] of [
    ['delete fails', localEntry(), { status: 'failed', reason: 'command_failed' }, /could not be removed from the macOS Keychain \(it failed \(command_failed\)\); nothing was changed/],
    ['store unavailable', localEntry(), { status: 'unavailable' }, /it is not available/],
  ] as const) {
    await writeIndex(dataDir, [entry]);
    const before = await indexBytes(dataDir);
    const s = new FakeStore();
    s.secrets.set(ACCOUNT, FAKE_SECRET);
    if (failing !== undefined) s.fail.delete = failing;
    const refused = await forgetConnection(dataDir, GITHUB, { store: s });
    assert.deepEqual([refused.status, rules(refused)], ['refused', ['secret_not_removed']], name);
    assert.match(refused.errors[0]?.message ?? '', message, name);
    assert.deepEqual(await indexBytes(dataDir), before, `${name}: the entry stays`);
  }

  await writeIndex(dataDir, [localEntry({ store_ref: 'gh-cli:github.com' })]);
  // The store is asked only to remove the connection's own item (one an interrupted --replace may have left).
  const ghStore = new FakeStore();
  const gh = await forgetConnection(dataDir, GITHUB, { store: ghStore });
  assert.equal(gh.status, 'forgotten');
  assert.ok(gh.notes.some((n) => /GitHub CLI login \(gh\) was not touched/.test(n)));
  assert.deepEqual(ghStore.ops(), ['available', `delete ${ACCOUNT}`]);

  // A secret in the other platform's store cannot be reached from here: noted, and the entry goes.
  await writeIndex(dataDir, [localEntry({ store_ref: `secret-service:${ACCOUNT}` })]);
  const other = new FakeStore('keychain');
  other.secrets.set(ACCOUNT, FAKE_SECRET);
  const away = await forgetConnection(dataDir, GITHUB, { store: other });
  assert.deepEqual([away.status, away.errors], ['forgotten', []]);
  assert.ok(away.notes.some((n) => /kept in the Secret Service \(secret-tool\), which this computer does not use, so it could not be removed from here; remove it on that computer with `secret-tool clear service loom-credential account example-company\/connection\.github`/.test(n)));
  assert.deepEqual([other.ops(), other.secrets.size, await entries(dataDir)], [[], 1, []], 'the keychain item of the same name is not touched');
});

test('forget without a record removes the item a crash or another data directory left in the store for that connection', async (t) => {
  const dataDir = await installed(t);
  const store = new FakeStore();
  store.secrets.set(ACCOUNT, FAKE_SECRET);
  const r = await forgetConnection(dataDir, GITHUB, { store });
  assert.deepEqual([r.status, store.ops(), store.secrets.size], ['forgotten', ['available', `delete ${ACCOUNT}`], 0]);
  assert.match(r.notes[0] ?? '', /nothing was recorded for this connection, but the macOS Keychain held a credential LOOM had left for it/);
  assert.equal((await forgetConnection(dataDir, GITHUB, { store })).status, 'unchanged', 'not_found');
  const failing = new FakeStore();
  failing.fail.delete = { status: 'failed', reason: 'timed_out' };
  const refused = await forgetConnection(dataDir, GITHUB, { store: failing });
  assert.deepEqual([refused.status, rules(refused)], ['refused', ['secret_not_removed']]);
  assert.match(refused.errors[0]?.message ?? '', /remove it with `security delete-generic-password -s loom-credential -a example-company\/connection\.github`/);
  // A connection that takes no local credential never makes the store be asked; neither does an unsupported store.
  assert.equal((await forgetConnection(dataDir, 'connection.jira', { store: untouchedStore() })).status, 'unchanged');
  assert.equal((await forgetConnection(dataDir, GITHUB, { store: untouchedStore('unsupported') })).status, 'unchanged');
  assert.equal(await indexBytes(dataDir), null);
});

test('reset removes every referenced secret of every organization, then the index; a failure keeps the index; an unreadable index says how to clean up', async (t) => {
  const list = [localEntry(), localEntry({ organization_id: 'other-company', store_ref: 'keychain:other-company/connection.github' }), localEntry({ connection_id: 'connection.github2', store_ref: 'gh-cli:github.com' }), hostEntry()];
  const { dataDir, store } = await verifySetup(t, list);
  store.secrets.set('other-company/connection.github', OTHER_SECRET);
  store.secrets.set('unrelated/connection.x', 'FAKE-SECRET-unrelated');
  const r = await resetIndex(dataDir, { store });
  assert.deepEqual([r.status, r.removed], ['reset', [CREDENTIAL_INDEX_FILE]]);
  assert.deepEqual(store.ops(), [`delete ${ACCOUNT}`, 'delete other-company/connection.github']);
  assert.deepEqual([...store.secrets.keys()], ['unrelated/connection.x'], 'only referenced secrets are removed');
  assert.ok(r.notes.some((n) => /removed 2 credential\(s\) from the macOS Keychain/.test(n)));
  assert.ok(r.notes.some((n) => /GitHub CLI login \(gh\) was not touched/.test(n)));
  assert.equal(await indexBytes(dataDir), null);

  await writeIndex(dataDir, list);
  const before = await indexBytes(dataDir);
  const failing = new FakeStore();
  failing.fail.delete = { status: 'failed', reason: 'timed_out' };
  const kept = await resetIndex(dataDir, { store: failing });
  assert.deepEqual([kept.status, rules(kept)], ['rejected', ['secret_not_removed', 'secret_not_removed']]);
  assert.match(kept.notes[0] ?? '', /credential-index\.json was kept so no reference to a remaining credential is lost/);
  assert.deepEqual(await indexBytes(dataDir), before);

  await writeFile(indexPath(dataDir), 'not json');
  const blindStore = new FakeStore();
  blindStore.secrets.set(ACCOUNT, FAKE_SECRET);
  const blind = await resetIndex(dataDir, { store: blindStore });
  assert.deepEqual([blind.status, blind.removed, blindStore.ops(), blindStore.secrets.size], ['reset', [CREDENTIAL_INDEX_FILE], ['available', `delete ${ACCOUNT}`], 0], 'the pack connection\'s own item is still removed');
  assert.ok(blind.notes.some((n) => /cannot tell which credentials it kept for other organizations; any left under service loom-credential can be removed with `security delete-generic-password -s loom-credential -a <organization_id>\/<connection_id>`/.test(n)));
  const linux = await resetIndex(dataDir, { store: new FakeStore('secret-service') });
  assert.deepEqual([linux.removed, linux.notes], [[], []], 'nothing left to remove');
  assert.equal((await resetIndex(dataDir, { store: untouchedStore('unsupported') })).status, 'reset', 'an unsupported store is never asked');
});

test('reset also removes the own items of the active pack\'s local connections (a crash left them unreferenced); other platforms and slow stores', async (t) => {
  // A fresh add that crashed between the store write and the index write: nothing references it.
  const dataDir = await installed(t);
  const store = new FakeStore();
  store.secrets.set(ACCOUNT, FAKE_SECRET);
  store.secrets.set('example-company/connection.jira', 'FAKE-SECRET-not-ours');
  const r = await resetIndex(dataDir, { store });
  assert.deepEqual([r.status, store.ops(), [...store.secrets.keys()]], ['reset', ['available', `delete ${ACCOUNT}`], ['example-company/connection.jira']], 'jira takes no local credential: not touched');
  // A failure there is a warning with the manual removal; the reset goes on.
  const failing = new FakeStore();
  failing.fail.delete = { status: 'failed', reason: 'command_failed' };
  const warned = await resetIndex(dataDir, { store: failing });
  assert.equal(warned.status, 'reset');
  assert.match(warned.warnings[0] ?? '', /could not be checked or removed \(command_failed\); remove it with `security delete-generic-password -s loom-credential -a example-company\/connection\.github`/);

  // An entry naming the other platform's store: noted, the index still goes.
  await writeIndex(dataDir, [localEntry({ store_ref: `secret-service:${ACCOUNT}` })]);
  const other = await resetIndex(dataDir, { store: new FakeStore() });
  assert.deepEqual([other.status, other.removed], ['reset', [CREDENTIAL_INDEX_FILE]]);
  assert.ok(other.notes.some((n) => /kept in the Secret Service \(secret-tool\), which this computer does not use/.test(n)));

  // A store so slow that the lock budget runs out: stopped, index kept, nothing referenced lost.
  const list = [localEntry(), localEntry({ organization_id: 'org-b', store_ref: 'keychain:org-b/connection.github' }), localEntry({ organization_id: 'org-c', store_ref: 'keychain:org-c/connection.github' })];
  await writeIndex(dataDir, list);
  const before = await indexBytes(dataDir);
  let clock = NOW.getTime();
  const slow = new FakeStore();
  for (const org of [ORG, 'org-b', 'org-c']) slow.secrets.set(`${org}/${GITHUB}`, FAKE_SECRET);
  const del = slow.delete.bind(slow);
  slow.delete = async (ref) => {
    clock += 7000;
    return del(ref);
  };
  const stopped = await resetIndex(dataDir, { store: slow, now: () => new Date(clock) });
  assert.deepEqual([stopped.status, rules(stopped)], ['rejected', ['reset_incomplete']]);
  assert.deepEqual(await indexBytes(dataDir), before);
  assert.equal(slow.secrets.size, 1, 'two removed within the budget, the third left for the next run');
  assert.match(stopped.notes[0] ?? '', /2 credential\(s\) were already removed/);
  const resumed = await resetIndex(dataDir, { store: slow });
  assert.deepEqual([resumed.status, slow.secrets.size], ['reset', 0]);
});

// ---------------------------------------------------------------------------------------------
// CLI

/** The CLI in-process with injected effects (the same parsing as src/cli.ts). */
async function cliIn(dataDir: string, deps: CredentialDeps, ...args: string[]): Promise<{ text: string; code: number }> {
  const { values, positionals } = parseArgs({ args: [...args, '--data-dir', dataDir], allowPositionals: true, strict: true, options: OPTIONS });
  const [, command, ...rest] = positionals;
  return runConnections(command, rest, values as unknown as Values, deps);
}

test('CLI in-process: add and verify in JSON and human form; hostile text is escaped', async (t) => {
  const dataDir = await installed(t);
  const f = fakeDeps({ store: new FakeStore() });
  const added = await cliIn(dataDir, f.deps, 'connections', 'add', GITHUB, '--json');
  const json = JSON.parse(added.text);
  assert.deepEqual([added.code, json.status, json.connection.state, json.connection.verified_by, json.retry_at], [0, 'added', 'CONNECTED', 'core', null]);
  assert.deepEqual(Object.keys(json).sort(), ['connection', 'errors', 'notes', 'retry_at', 'status', 'warnings']);
  const human = await cliIn(dataDir, f.deps, 'connections', 'verify');
  assert.equal(human.code, 0);
  assert.match(human.text, /^connections verify: checked\nChecked \(1\):\n {2}- connection\.github: updated; recorded verified; state CONNECTED; granted github\.read, github\.write/);
  const replaced = await cliIn(dataDir, fakeDeps({ store: f.store, verifier: fakeVerifier({ status: 'rate_limited', retry_at: '2026-11-27T13:00:00.000Z' }) }).deps, 'connections', 'add', GITHUB, '--replace');
  assert.equal(replaced.code, 1);
  assert.match(replaced.text, /^connections add: refused\nRetry after: 2026-11-27T13:00:00\.000Z\nErrors \(1\):/);
  const verifyJson = JSON.parse((await cliIn(dataDir, fakeDeps({ store: f.store, verifier: fakeVerifier({ status: 'unavailable', reason: 'timeout' }) }).deps, 'connections', 'verify', GITHUB, '--json')).text);
  assert.deepEqual([verifyJson.status, verifyJson.results[0].state, verifyJson.results[0].reason], ['checked', 'UNAVAILABLE', 'provider_unavailable:timeout']);

  const hidden = '\u202e\u200b\u2028\u0007';
  for (const args of [['connections', 'add', `connection.x${hidden}`], ['connections', 'verify', `connection.x${hidden}`]]) {
    const out = await cliIn(dataDir, f.deps, ...args);
    assert.equal(out.code, 1);
    assert.ok(!/[\u202e\u200b\u2028\u0007]/u.test(out.text), out.text);
    assert.match(out.text, /connection\.x\\u202e\\u200b\\u2028\\u0007/);
  }
  await assertNoSecret(dataDir, [added.text, human.text, replaced.text, verifyJson]);
});

const cli = (dataDir: string, ...args: string[]): Promise<LoomRun> => runLoom(CLI_SOURCE, [...args, '--data-dir', dataDir, '--json']);

test('CLI subprocess (only paths that end before any prompt, store, gh or network): refusals, usage errors, verify without secrets', async (t) => {
  const dataDir = await installed(t);
  const empty = await tempDir(t, 'data');
  assert.deepEqual([(await cli(empty, 'connections', 'add', GITHUB)).json.status, (await cli(empty, 'connections', 'verify')).json.status], ['no_pack', 'no_pack']);
  for (const [args, rule] of [
    [['connections', 'add', 'connection.jira'], ['auth_mode_not_allowed']],
    [['connections', 'add', 'connection.gitlab'], ['connection_unknown']],
    [['connections', 'add', 'connection.jira', '--use-gh-cli'], ['auth_mode_not_allowed', 'gh_cli_not_applicable']],
    [['connections', 'add', GITHUB, '--mode', 'api_key'], ['auth_mode_not_allowed']],
  ] as const) {
    const r = await cli(dataDir, ...args);
    assert.deepEqual([r.code, r.json?.status, r.json?.errors.map((e: { rule: string }) => e.rule)], [1, 'refused', rule], args.join(' '));
  }
  const usage = [
    ['connections', 'add'],
    ['connections', 'add', GITHUB, 'extra'],
    ['connections', 'add', GITHUB, '--mode', ''],
    ['connections', 'add', GITHUB, '--confirm'],
    ['connections', 'add', GITHUB, '--capability', 'github.read'],
    ['connections', 'verify', GITHUB, 'extra'],
    ['connections', 'verify', '--replace'],
    ['connections', 'record', 'connection.jira', '--result', 'verified', '--replace'],
    ['connections', 'forget', 'connection.jira', '--confirm', '--use-gh-cli'],
    ['connections', 'status', '--mode', 'api_key'],
  ];
  for (const args of usage) {
    const r = await cli(dataDir, ...args);
    assert.deepEqual([r.code, r.json?.status, r.json?.error?.kind], [2, 'error', 'usage'], args.join(' '));
  }
  // An existing record without --replace is refused before the store is looked at.
  await writeIndex(dataDir, [localEntry()]);
  const existing = await cli(dataDir, 'connections', 'add', GITHUB);
  assert.deepEqual([existing.code, existing.json.errors[0].rule], [1, 'existing_credential']);
  // verify with only a Host record makes no request and reads no store.
  await writeIndex(dataDir, [hostEntry({ verified_at: new Date().toISOString() })]);
  const v = await cli(dataDir, 'connections', 'verify');
  assert.deepEqual([v.code, v.json.status, v.json.results.map((x: { reason: string }) => x.reason)], [0, 'checked', ['host_observation']]);
  const nothing = await cli(dataDir, 'connections', 'verify', GITHUB);
  assert.deepEqual([nothing.code, nothing.json.errors[0].rule], [1, 'nothing_recorded']);
  const help = await runLoom(CLI_SOURCE, ['--help']);
  assert.match(help.stdout, /loom connections add <connection-id> \[--mode personal_auth\|api_key\] \[--account <text>\] \[--use-gh-cli\] \[--replace\]/);
  assert.match(help.stdout, /loom connections verify \[<connection-id>\]/);
});

// ---------------------------------------------------------------------------------------------
// Leak test

/** Every 10-character piece of the fake secrets (a leak of part of one is a leak too), and base64 of each. */
const SECRET_PIECES = [...[FAKE_SECRET, OTHER_SECRET].flatMap((s) => Array.from({ length: s.length - 9 }, (_, i) => s.slice(i, i + 10))), ...[FAKE_SECRET, OTHER_SECRET].map((s) => Buffer.from(s).toString('base64'))];

async function assertNoSecretPieces(dataDir: string, values: unknown[]): Promise<void> {
  for (const v of values) {
    const text = typeof v === 'string' ? v : JSON.stringify(v);
    const piece = SECRET_PIECES.find((p) => text.includes(p));
    assert.equal(piece, undefined, `part of a secret leaked: ${text.slice(0, 300)}`);
  }
  for (const [path, bytes] of await filesBelow(dataDir)) {
    const piece = SECRET_PIECES.find((p) => bytes.includes(p));
    assert.equal(piece, undefined, `part of a secret leaked into ${path}`);
  }
}

test('leak: no piece of a fake secret reaches a result, the CLI output, the process streams or console, an error, the index or any file', async (t) => {
  // A fake GitHub API on 127.0.0.1 that echoes the Authorization header in every body and header.
  let mode: 'ok' | '401' | '500' | '429' = 'ok';
  const server = createServer((req, res) => {
    const auth = String(req.headers.authorization);
    const echo = { 'content-type': 'application/json', 'x-echo': auth };
    if (mode !== 'ok') {
      res.writeHead(Number(mode), { ...echo, ...(mode === '429' ? { 'retry-after': '60' } : {}) });
      res.end(JSON.stringify({ message: `bad ${auth}` }));
    } else if (req.url === '/user') {
      res.writeHead(200, { ...echo, 'x-oauth-scopes': 'repo' });
      res.end(JSON.stringify({ login: 'octo-user', echoed: auth }));
    } else {
      res.writeHead(200, echo);
      res.end(JSON.stringify({ state: 'active', organization: { login: 'EXAMPLE_GITHUB_RESOURCE' }, echoed: auth }));
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  const github = githubVerifier({ baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, allowHttpLoopback: true, sleep: async () => undefined });

  const dataDir = await installed(t);
  // The real keychain store over an emulated /usr/bin/security that echoes its input on stderr.
  const security = fakeSecurity({ stderrEcho: true });
  const store = keychainStore(security, async () => true);
  const deps = (over: Partial<CredentialDeps> = {}): CredentialDeps => ({ ...fakeDeps().deps, store, verifiers: { github }, ...over });
  const seen: unknown[] = [];
  const run = async (d: CredentialDeps, ...args: string[]): Promise<void> => {
    const out = await runLoomInProcess([...args, '--data-dir', dataDir], d);
    seen.push(out.stdout, out.stderr);
  };

  // Everything the process itself or console prints meanwhile is captured (and still passed on).
  const captured: string[] = [];
  const undo: Array<() => void> = [];
  const tap = (target: Record<string, unknown>, name: string): void => {
    const original = target[name] as (...args: unknown[]) => unknown;
    target[name] = function (this: unknown, ...args: unknown[]) {
      captured.push(args.map((a) => (typeof a === 'string' ? a : a instanceof Uint8Array ? Buffer.from(a).toString('latin1') : String(JSON.stringify(a)))).join(' '));
      return original.apply(this, args);
    };
    undo.push(() => (target[name] = original));
  };
  tap(process.stdout as unknown as Record<string, unknown>, 'write');
  tap(process.stderr as unknown as Record<string, unknown>, 'write');
  for (const m of ['log', 'error', 'warn', 'info', 'debug']) tap(console as unknown as Record<string, unknown>, m);
  try {
    await run(deps(), 'connections', 'add', GITHUB, '--json');
    await run(deps(), 'connections', 'verify', '--json');
    mode = '401';
    await run(deps(), 'connections', 'verify');
    mode = '500';
    await run(deps(), 'connections', 'add', GITHUB, '--replace', '--json');
    mode = '429';
    await run(deps(), 'connections', 'verify', '--json');
    await run(deps(), 'connections', 'add', GITHUB, '--replace');
    mode = 'ok';
    await run(deps({ prompt: fakePrompt([{ status: 'invalid', problem: 'the credential may contain only printable ASCII characters, without spaces or line breaks' }]).prompt }), 'connections', 'add', GITHUB, '--replace');
    // A store that keeps a truncated value: refused, with the tool's stderr full of the secret.
    await run(deps({ store: keychainStore(fakeSecurity({ mangle: (s) => s.slice(0, 4), stderrEcho: true }), async () => true) }), 'connections', 'add', GITHUB, '--replace', '--json');
    // A store that throws: the CLI's internal-error path prints the stack.
    const exploding = new FakeStore();
    exploding.set = async () => {
      throw new Error('store exploded');
    };
    await run(deps({ store: exploding }), 'connections', 'add', GITHUB, '--replace');
    await run(deps({ store: exploding }), 'connections', 'add', GITHUB, '--replace', '--json');
    await run(deps({ gh: fakeGh({ status: 'ok', token: OTHER_SECRET }) }), 'connections', 'add', GITHUB, '--replace', '--use-gh-cli', '--json');
    await run(deps({ gh: fakeGh({ status: 'ok', token: OTHER_SECRET }) }), 'connections', 'verify');
    await run(deps(), 'connections', 'status', '--json');
    await run(deps(), 'connections', 'forget', GITHUB, '--confirm', '--json');
    await run(deps(), 'connections', 'add', GITHUB);
    await run(deps(), 'connections', 'reset', '--confirm', '--json');
  } finally {
    for (const u of undo.reverse()) u();
  }
  assert.ok(security.calls.some((c) => c.stdin?.includes(FAKE_SECRET)), 'the store tool did get the secret on stdin');
  assert.ok(!security.calls.some((c) => c.args.join(' ').includes(FAKE_SECRET)), 'never in argv');
  assert.ok(seen.some((s) => typeof s === 'string' && s.includes('"status": "added"')) && seen.some((s) => typeof s === 'string' && s.includes('store exploded')), 'the flows really ran, error path included');
  await assertNoSecretPieces(dataDir, [...seen, ...captured]);
});

test('end to end with the real GitHub verifier against a fake GitHub API on 127.0.0.1 that echoes the token', async (t) => {
  const requests: string[] = [];
  const server = createServer((req, res) => {
    requests.push(`${req.method} ${req.url} ${req.headers.authorization === `Bearer ${FAKE_SECRET}` ? 'auth' : 'no-auth'}`);
    const echo = { 'x-echo': String(req.headers.authorization) };
    if (req.url === '/user') {
      res.writeHead(200, { 'content-type': 'application/json', 'x-oauth-scopes': 'repo', ...echo });
      res.end(JSON.stringify({ login: 'octo-user', echoed: req.headers.authorization }));
    } else if (req.url === '/user/memberships/orgs/EXAMPLE_GITHUB_RESOURCE') {
      res.writeHead(200, { 'content-type': 'application/json', ...echo });
      res.end(JSON.stringify({ state: 'active', organization: { login: 'EXAMPLE_GITHUB_RESOURCE' }, echoed: req.headers.authorization }));
    } else {
      res.writeHead(404, echo);
      res.end(String(req.headers.authorization));
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const dataDir = await installed(t);
  const deps: CredentialDeps = { ...fakeDeps({ store: new FakeStore() }).deps, verifiers: { github: githubVerifier({ baseUrl, allowHttpLoopback: true, sleep: async () => undefined }) } };
  const added = await addCredential(dataDir, request(), deps);
  assert.equal(added.status, 'added', JSON.stringify(added.errors));
  assert.deepEqual([added.connection?.state, added.connection?.granted_capabilities, added.connection?.limitations], ['LIMITED', ['github.read'], ['github_write_unconfirmed']], 'an organization never shows write');
  const verified = await verifyCredentials(dataDir, undefined, deps);
  assert.deepEqual(verified.results.map((r) => [r.outcome, r.state]), [['updated', 'LIMITED']]);
  assert.deepEqual(requests, ['GET /user auth', 'GET /user/memberships/orgs/EXAMPLE_GITHUB_RESOURCE auth', 'GET /user auth', 'GET /user/memberships/orgs/EXAMPLE_GITHUB_RESOURCE auth']);
  await assertNoSecret(dataDir, [added, verified]);
});

// ---------------------------------------------------------------------------------------------
// Review fixes

/** An emulated /usr/bin/security whose add (`-i`) is killed by the timeout before it writes. */
function timingOutAdd(items: Map<string, string>) {
  return fakeRunner((call) => {
    const opt = (flag: string): string | undefined => call.args[call.args.indexOf(flag) + 1];
    if (call.args[0] === '-i') return { code: null, timedOut: true };
    const key = `${opt('-s')}\u0000${opt('-a')}`;
    if (call.args[0] === 'find-generic-password') return items.has(key) ? { code: 0, stdout: `${items.get(key)}\n` } : { code: 44 };
    if (call.args[0] === 'delete-generic-password') return items.delete(key) ? { code: 0 } : { code: 44 };
    return { code: 1 };
  });
}

test('replace whose store write never lands keeps the working credential: read-back only reports, restore reads first', async (t) => {
  const dataDir = await installed(t);
  await writeIndex(dataDir, [localEntry()]);
  const before = await indexBytes(dataDir);
  const items = new Map([[`loom-credential\u0000${ACCOUNT}`, OTHER_SECRET]]);
  const runner = timingOutAdd(items);
  const deps = { ...fakeDeps().deps, store: keychainStore(runner, async () => true) };
  const r = await addCredential(dataDir, request({ replace: true }), deps);
  assert.deepEqual([r.status, rules(r), r.warnings], ['refused', ['secret_not_stored'], []]);
  assert.deepEqual([...items.values()], [OTHER_SECRET], 'the old credential is still there');
  assert.ok(!runner.calls.some((c) => c.args[0] === 'delete-generic-password'), 'nothing was deleted');
  assert.equal(runner.calls.filter((c) => c.args[0] === '-i').length, 1, 'the failed write is not repeated by the restore');
  assert.deepEqual(await indexBytes(dataDir), before);

  // A partial value was written: the previous one is put back.
  const partial = new FakeStore();
  partial.secrets.set(ACCOUNT, OTHER_SECRET);
  partial.onSet = (account) => void partial.secrets.set(account, 'FAKE-TRUNC');
  partial.fail.setOnce = { status: 'failed', reason: 'read_back_mismatch' };
  const p = await addCredential(dataDir, request({ replace: true }), fakeDeps({ store: partial }).deps);
  assert.deepEqual([rules(p), partial.secrets.get(ACCOUNT)], [['secret_not_stored'], OTHER_SECRET]);
  // The read after the failure fails: nothing more is done, a warning says what to do.
  const blind = new FakeStore();
  blind.secrets.set(ACCOUNT, OTHER_SECRET);
  let gets = 0;
  blind.onGet = () => {
    gets += 1;
    if (gets === 2) blind.fail.get = { status: 'failed', reason: 'timed_out' };
  };
  blind.fail.setOnce = { status: 'failed', reason: 'timed_out' };
  const b = await addCredential(dataDir, request({ replace: true }), fakeDeps({ store: blind }).deps);
  assert.match(b.warnings[0] ?? '', /could not be read after the failed attempt, so LOOM left it as it is; run loom connections verify connection\.github/);
  assert.deepEqual([blind.ops().filter((o) => o.startsWith('set') || o.startsWith('delete')).length, blind.secrets.get(ACCOUNT)], [1, OTHER_SECRET], 'never a delete or a second write after a failed read');
});

test('a store that throws during the write still gets restored (replace and fresh add); the error surfaces through the CLI without the secret', async (t) => {
  const crashing = (store: FakeStore): FakeStore => {
    const set = store.set.bind(store);
    let first = true;
    store.set = async (ref, secret) => {
      const r = await set(ref, secret);
      if (first) {
        first = false;
        throw new Error('simulated crash after set');
      }
      return r;
    };
    return store;
  };
  const replaced = await installed(t);
  await writeIndex(replaced, [localEntry({ account: 'old-user' })]);
  const before = await indexBytes(replaced);
  const store = crashing(new FakeStore());
  store.secrets.set(ACCOUNT, OTHER_SECRET);
  await assert.rejects(addCredential(replaced, request({ replace: true }), fakeDeps({ store }).deps), /simulated crash after set/);
  assert.deepEqual([store.secrets.get(ACCOUNT), await indexBytes(replaced)], [OTHER_SECRET, before], 'the old record and its secret belong together again');

  const fresh = await installed(t);
  const freshStore = crashing(new FakeStore());
  await assert.rejects(addCredential(fresh, request(), fakeDeps({ store: freshStore }).deps));
  assert.deepEqual([freshStore.secrets.size, await indexBytes(fresh)], [0, null], 'no orphan secret is left');

  const cliStore = crashing(new FakeStore());
  const out = await runLoomInProcess(['connections', 'add', GITHUB, '--data-dir', fresh], fakeDeps({ store: cliStore }).deps);
  assert.equal(out.code, 3);
  assert.match(out.stderr, /^loom: Error: simulated crash after set/);
  const json = await runLoomInProcess(['connections', 'add', GITHUB, '--data-dir', fresh, '--json'], fakeDeps({ store: crashing(new FakeStore()) }).deps);
  assert.deepEqual([json.code, json.json.error.kind], [3, 'internal']);
  await assertNoSecret(fresh, [out.stdout, out.stderr, json.stdout, json.stderr]);
});

test('a secret the store holds without a record here is not overwritten without --replace (interrupted run, another data directory)', async (t) => {
  const a = await installed(t);
  const b = await installed(t);
  const security = fakeSecurity();
  const store = keychainStore(security, async () => true);
  const depsA = { ...fakeDeps({ prompt: fakePrompt([{ status: 'entered', secret: OTHER_SECRET }]) }).deps, store };
  assert.equal((await addCredential(a, request(), depsA)).status, 'added');
  const promptB = fakePrompt();
  const rb = await addCredential(b, request(), { ...fakeDeps({ prompt: promptB }).deps, store });
  assert.deepEqual([rb.status, rules(rb), promptB.requests.length], ['refused', ['stored_credential_without_record'], 0], 'refused before anything is asked');
  assert.match(rb.errors[0]?.message ?? '', /already holds a credential for connection\.github \(service loom-credential, account example-company\/connection\.github\) that this LOOM data directory has no record of: an interrupted earlier run, or another LOOM data directory of this OS user, left it\. Run the command again with --replace/);
  assert.deepEqual([...security.items.values()], [OTHER_SECRET], 'data directory a keeps its credential');
  assert.equal(await indexBytes(b), null);
  // With --replace it is overwritten.
  assert.equal((await addCredential(b, request({ replace: true }), { ...fakeDeps().deps, store })).status, 'added');
  assert.deepEqual([...security.items.values()], [FAKE_SECRET]);
  // An item that appears while the user types (another add elsewhere) is caught under the lock as well.
  const c = await installed(t);
  const late = new FakeStore();
  const r = await addCredential(c, request(), fakeDeps({ store: late, prompt: fakePrompt(undefined, () => void late.secrets.set(ACCOUNT, OTHER_SECRET)) }).deps);
  assert.deepEqual([rules(r), late.secrets.get(ACCOUNT), late.ops().filter((o) => o.startsWith('set'))], [['stored_credential_without_record'], OTHER_SECRET, []]);
  // A store that cannot be read before the prompt: refused, nothing asked.
  const unreadable = new FakeStore();
  unreadable.fail.get = { status: 'unavailable' };
  const u = await addCredential(c, request(), fakeDeps({ store: unreadable }).deps);
  assert.deepEqual(rules(u), ['secret_not_stored']);
});

test('the work under the index lock has a time budget: too slow before the write refuses with nothing changed; after it, the index is written and the cleanup is skipped with the manual removal', async (t) => {
  const dataDir = await installed(t);
  await writeIndex(dataDir, [localEntry()]);
  const before = await indexBytes(dataDir);
  let clock = NOW.getTime();
  const slow = new FakeStore();
  slow.secrets.set(ACCOUNT, OTHER_SECRET);
  slow.onGet = () => void (clock += 13_000);
  const deps = { ...fakeDeps({ store: slow }).deps, now: () => new Date(clock) };
  const r = await addCredential(dataDir, request({ replace: true }), deps);
  assert.deepEqual([r.status, rules(r)], ['refused', ['store_too_slow']]);
  assert.deepEqual([slow.secrets.get(ACCOUNT), await indexBytes(dataDir), slow.ops().filter((o) => o.startsWith('set'))], [OTHER_SECRET, before, []]);

  // gh replaces a keychain record while time runs out (each clock reading is 7 s later): the index
  // is written all the same, and removing the old secret is skipped with the manual removal.
  let clock2 = NOW.getTime();
  const store = new FakeStore();
  store.secrets.set(ACCOUNT, OTHER_SECRET);
  const slowIndex = await addCredential(dataDir, request({ use_gh_cli: true, replace: true }), { ...fakeDeps({ store }).deps, now: () => new Date((clock2 += 7000)) });
  assert.equal(slowIndex.status, 'added');
  assert.equal((await entries(dataDir))[0]?.store_ref, 'gh-cli:github.com');
  assert.match(slowIndex.warnings[0] ?? '', /the replaced credential of connection\.github was left in the macOS Keychain: LOOM ran out of time to remove it; remove it with `security delete-generic-password -s loom-credential -a example-company\/connection\.github`/);
  assert.equal(store.secrets.get(ACCOUNT), OTHER_SECRET);
});

test('the active pack switching to another organization during the prompt is refused (pack_changed); nothing is stored', async (t) => {
  const dataDir = await installed(t);
  const other = await activatableVariant(t, signer, 1, (dir) => mutateManifest(dir, (m) => void (m.organization_id = 'other-company')));
  const store = new FakeStore();
  const r = await addCredential(dataDir, request(), fakeDeps({ store, prompt: fakePrompt(undefined, () => installPack(other, dataDir, { allowOrganizationChange: true })) }).deps);
  assert.deepEqual([r.status, rules(r)], ['refused', ['pack_changed']]);
  assert.deepEqual([store.secrets.size, store.ops().filter((o) => o.startsWith('set')), await indexBytes(dataDir)], [0, [], null]);
});

test('add --replace over a Host observation and over a Credential Pack entry of another mode', async (t) => {
  const pack = await activatableVariant(t, signer, 1, (dir) => mutateModule(dir, GITHUB, (m) => void ((m.data as { auth_modes: string[] }).auth_modes = ['user_oauth', 'personal_auth', 'managed_read_token'])));
  const dataDir = await installed(t, pack);
  await writeIndex(dataDir, [localEntry({ auth_mode: 'user_oauth', channel: 'host', store_ref: null, verified_by: 'host', account: 'host-user' })]);
  const store = new FakeStore();
  const host = await addCredential(dataDir, request({ replace: true }), fakeDeps({ store }).deps);
  assert.deepEqual([host.status, (await entries(dataDir))[0]?.channel, store.ops()], ['added', 'local', ['available', `get ${ACCOUNT}`, `set ${ACCOUNT}`]]);
  // A Credential Pack entry naming the same keychain item: replaced only after verification (it is put back if that fails).
  await writeIndex(dataDir, [localEntry({ auth_mode: 'managed_read_token', channel: 'credential_pack', store_ref: `keychain:${ACCOUNT}`, credential_ref: 'github-company-read' })]);
  const company = new FakeStore();
  company.secrets.set(ACCOUNT, OTHER_SECRET);
  company.fail.setOnce = { status: 'failed', reason: 'read_back_mismatch' };
  company.onSet = (account) => void company.secrets.set(account, 'FAKE-TRUNC');
  assert.deepEqual(rules(await addCredential(dataDir, request({ replace: true }), fakeDeps({ store: company }).deps)), ['secret_not_stored']);
  assert.equal(company.secrets.get(ACCOUNT), OTHER_SECRET);
  company.onSet = undefined;
  const replaced = await addCredential(dataDir, request({ replace: true }), fakeDeps({ store: company }).deps);
  assert.deepEqual([replaced.status, (await entries(dataDir))[0]?.auth_mode, company.secrets.get(ACCOUNT)], ['added', 'personal_auth', FAKE_SECRET]);
});

test('--account: required by a verifier that needs an identity, refused for GitHub, validated; verify passes the recorded account back', async (t) => {
  const dataDir = await installed(t, await variantPack(t));
  const docs = fakeVerifier({ status: 'verified', account: 'dev@example.com', granted: ['docs.read'], limitations: [] }, 'docs', true);
  const deps = (): CredentialDeps => ({ ...fakeDeps({ store: new FakeStore() }).deps, verifiers: { github: fakeVerifier(VERIFIED), docs } });
  for (const [over, expected] of [
    [{ connection_id: 'connection.docs' }, ['identity_required']],
    [{ connection_id: 'connection.docs', identity: ' padded ' }, ['text_invalid']],
    [{ connection_id: 'connection.docs', identity: 'a‮b' }, ['text_invalid']],
    [{ identity: 'octo-user' }, ['identity_not_applicable']],
  ] as const) {
    const d = deps();
    const r = await addCredential(dataDir, request(over), d);
    assert.deepEqual(rules(r), expected, JSON.stringify(over));
    assert.equal(d.store instanceof FakeStore && d.store.ops().length, 0, 'decided before the store or the prompt');
  }
  const d = deps();
  const added = await addCredential(dataDir, request({ connection_id: 'connection.docs', identity: 'dev@example.com' }), d);
  assert.equal(added.status, 'added', JSON.stringify(added.errors));
  assert.deepEqual(docs.calls[0]?.target, { resource: 'EXAMPLE_DOCS_RESOURCE', capabilities: ['docs.read', 'docs.write'], identity: 'dev@example.com' });
  assert.equal((await entries(dataDir))[0]?.account, 'dev@example.com');
  const verified = await verifyCredentials(dataDir, 'connection.docs', d);
  assert.deepEqual([verified.results[0]?.outcome, docs.calls[1]?.target.identity], ['updated', 'dev@example.com']);
  // GitHub never gets an identity; an entry needing one without an account is skipped.
  assert.equal(fakeVerifier(VERIFIED).needsIdentity, false);
  await writeIndex(dataDir, [localEntry({ connection_id: 'connection.docs', provider: 'docs', resource: 'EXAMPLE_DOCS_RESOURCE', auth_mode: 'api_key', granted_capabilities: ['docs.read'], store_ref: `keychain:${ORG}/connection.docs`, account: undefined })]);
  const skipped = await verifyCredentials(dataDir, undefined, d);
  assert.deepEqual(skipped.results.map((x) => [x.outcome, x.reason]), [['skipped', 'identity_missing']]);
  const cli = await runLoomInProcess(['connections', 'add', GITHUB, '--account', 'octo-user', '--data-dir', dataDir, '--json'], deps());
  assert.deepEqual(cli.json.errors.map((e: { rule: string }) => e.rule), ['identity_not_applicable']);
});

test('verify: when the result cannot be recorded (busy lock, failed write) each item shows the entry as it still is, with the finding beside it', async (t) => {
  const { dataDir, store } = await verifySetup(t);
  const lock = join(dataDir, `.${CREDENTIAL_INDEX_FILE}.lock`);
  const before = await indexBytes(dataDir);
  const busy = await verifyCredentials(dataDir, undefined, fakeDeps({ store, verifier: fakeVerifier(async () => (await writeFile(lock, 'held by another command'), { status: 'rejected' })) }).deps, { lock: { timeoutMs: 100 } });
  await rm(lock, { force: true });
  assert.deepEqual([busy.status, rules(busy)], ['refused', ['busy']]);
  const item = busy.results[0];
  assert.deepEqual([item?.outcome, item?.reason, item?.result, item?.state, item?.granted_capabilities], ['not_recorded', 'busy', 'verified', 'LIMITED', ['github.read']], 'what is recorded');
  assert.deepEqual([item?.finding?.result, item?.finding?.state, item?.finding?.reason], ['revoked', 'REVOKED', 'credential_rejected'], 'what was found');
  assert.deepEqual(await indexBytes(dataDir), before);

  let failed;
  try {
    failed = await verifyCredentials(dataDir, undefined, fakeDeps({ store, verifier: fakeVerifier(async () => (await chmod(dataDir, 0o555), { status: 'rejected' })) }).deps);
  } finally {
    await chmod(dataDir, 0o755);
  }
  assert.deepEqual([failed.status, rules(failed), failed.results.map((x) => [x.outcome, x.reason, x.result, x.state, x.finding?.result])], ['refused', ['write_failed'], [['not_recorded', 'write_failed', 'verified', 'LIMITED', 'revoked']]]);
  assert.deepEqual(await indexBytes(dataDir), before);
  const human = await runLoomInProcess(['connections', 'verify', '--data-dir', dataDir], fakeDeps({ store, verifier: fakeVerifier(async () => (await writeFile(lock, 'held'), { status: 'rejected' })) }).deps);
  await rm(lock, { force: true });
  assert.match(human.stdout, /- connection\.github: not_recorded; recorded verified; state LIMITED; reason busy; granted github\.read; found revoked \(REVOKED, credential_rejected\), not recorded/);
});

test('verify: the pack changing between the check and the write is not recorded (pack_changed)', async (t) => {
  const { dataDir, store } = await verifySetup(t);
  const narrowed = await activatableVariant(t, signer, 2, (dir) => mutateModule(dir, GITHUB, (m) => void ((m.data as { capabilities: string[] }).capabilities = ['github.read'])));
  const r = await verifyCredentials(dataDir, undefined, fakeDeps({ store, verifier: fakeVerifier(async () => (await installPack(narrowed, dataDir), VERIFIED)) }).deps);
  assert.deepEqual([r.status, r.results.map((x) => [x.outcome, x.reason, x.result])], ['checked', [['not_recorded', 'pack_changed', 'verified']]]);
  assert.match(r.warnings[0] ?? '', /the active pack changed connection\.github while it was being checked/);
  assert.equal((await entries(dataDir))[0]?.verified_at, localEntry().verified_at);

  const moved = await verifySetup(t);
  const other = await activatableVariant(t, signer, 1, (dir) => mutateManifest(dir, (m) => void (m.organization_id = 'other-company')));
  const o = await verifyCredentials(moved.dataDir, undefined, fakeDeps({ store: moved.store, verifier: fakeVerifier(async () => (await installPack(other, moved.dataDir, { allowOrganizationChange: true }), VERIFIED)) }).deps);
  assert.deepEqual([o.status, rules(o), o.results.map((x) => [x.outcome, x.reason])], ['refused', ['pack_changed'], [['not_recorded', 'pack_changed']]]);
});

test('verify: a provider that answered rate_limited is not asked again in the same run', async (t) => {
  const pack = await activatableVariant(t, signer, 1, (dir) => writeModule(dir, githubConnection('connection.github2', 'octo-org2')));
  const second = localEntry({ connection_id: 'connection.github2', resource: 'octo-org2', store_ref: `keychain:${ORG}/connection.github2` });
  const { dataDir, store } = await verifySetup(t, [localEntry(), second], pack);
  store.secrets.set(`${ORG}/connection.github2`, OTHER_SECRET);
  const before = await indexBytes(dataDir);
  const verifier = fakeVerifier({ status: 'rate_limited', retry_at: '2026-11-27T13:00:00.000Z' });
  const r = await verifyCredentials(dataDir, undefined, fakeDeps({ store, verifier }).deps);
  assert.equal(verifier.calls.length, 1);
  assert.deepEqual(r.results.map((x) => [x.connection_id, x.outcome, x.state, x.retry_at]), [
    [GITHUB, 'unchanged', 'RATE_LIMITED', '2026-11-27T13:00:00.000Z'],
    ['connection.github2', 'unchanged', 'RATE_LIMITED', '2026-11-27T13:00:00.000Z'],
  ]);
  assert.deepEqual([store.ops(), await indexBytes(dataDir)], [[`get ${ACCOUNT}`], before], 'not even the second secret is read');
});

test('verify with the real GitHub verifier: a 403 on /user (secondary rate limit) is UNAVAILABLE and never recorded as revoked', async (t) => {
  const server = createServer((req, res) => {
    res.writeHead(req.url === '/user' ? 403 : 404, { 'content-type': 'application/json' });
    res.end('{"message":"You have exceeded a secondary rate limit"}');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const { dataDir, store } = await verifySetup(t);
  const before = await indexBytes(dataDir);
  const deps: CredentialDeps = { ...fakeDeps({ store }).deps, verifiers: { github: githubVerifier({ baseUrl, allowHttpLoopback: true, sleep: async () => undefined }) } };
  const r = await verifyCredentials(dataDir, undefined, deps);
  assert.deepEqual(r.results.map((x) => [x.outcome, x.reason, x.state, x.result]), [['unchanged', 'provider_unavailable:forbidden', 'UNAVAILABLE', 'verified']]);
  assert.deepEqual(await indexBytes(dataDir), before);
});

test('a failed --replace write is always put back, however long the set took; the store write must start within WRITE_BUDGET_MS', async (t) => {
  // The worst case under the lock (before the write, the set with its read-back, the restore) fits the 30 s stale-lock limit.
  assert.ok(WRITE_BUDGET_MS + 5 * STORE_TIMEOUT_MS < 30_000);
  const dataDir = await installed(t);
  await writeIndex(dataDir, [localEntry()]);
  const before = await indexBytes(dataDir);
  // A set that takes 20 s, leaves a partial value behind and fails its read-back.
  let clock = NOW.getTime();
  const store = new FakeStore();
  store.secrets.set(ACCOUNT, OTHER_SECRET);
  store.onSet = (account) => {
    store.secrets.set(account, 'FAKE-TRUNC');
    clock += 20_000;
  };
  store.fail.setOnce = { status: 'failed', reason: 'read_back_mismatch' };
  const r = await addCredential(dataDir, request({ replace: true }), { ...fakeDeps({ store }).deps, now: () => new Date(clock) });
  assert.deepEqual([r.status, rules(r), r.warnings], ['refused', ['secret_not_stored'], []]);
  assert.equal(store.secrets.get(ACCOUNT), OTHER_SECRET, 'the previous credential is back, so the old record still matches it');
  assert.deepEqual(await indexBytes(dataDir), before);

  // Slower than WRITE_BUDGET_MS before the write: refused, nothing written.
  let clock2 = NOW.getTime();
  const slow = new FakeStore();
  slow.secrets.set(ACCOUNT, OTHER_SECRET);
  slow.onGet = () => void (clock2 += WRITE_BUDGET_MS + 1);
  const late = await addCredential(dataDir, request({ replace: true }), { ...fakeDeps({ store: slow }).deps, now: () => new Date(clock2) });
  assert.deepEqual([late.status, rules(late)], ['refused', ['store_too_slow']]);
  assert.deepEqual([slow.ops().filter((o) => o.startsWith('set')), slow.secrets.get(ACCOUNT), await indexBytes(dataDir)], [[], OTHER_SECRET, before]);
});

test('forget of a gh-cli or Host entry also removes the item an interrupted --replace left for the connection; if that fails, the entry still goes with a warning', async (t) => {
  const gh = await installed(t);
  await writeIndex(gh, [localEntry({ store_ref: 'gh-cli:github.com' })]);
  const store = new FakeStore();
  store.secrets.set(ACCOUNT, OTHER_SECRET);
  const r = await forgetConnection(gh, GITHUB, { store });
  assert.deepEqual([r.status, store.secrets.size, await entries(gh)], ['forgotten', 0, []], 'one forget leaves nothing behind');
  assert.ok(r.notes.some((n) => /also held a credential LOOM had left for this connection/.test(n)) && r.notes.includes(GH_CLI_UNTOUCHED), JSON.stringify(r.notes));

  const pack = await activatableVariant(t, signer, 1, (dir) => mutateModule(dir, GITHUB, (m) => void ((m.data as { auth_modes: string[] }).auth_modes = ['user_oauth', 'personal_auth'])));
  const host = await installed(t, pack);
  const hostRecord = localEntry({ auth_mode: 'user_oauth', channel: 'host', store_ref: null, verified_by: 'host' });
  await writeIndex(host, [hostRecord]);
  const broken = new FakeStore();
  broken.secrets.set(ACCOUNT, OTHER_SECRET);
  broken.fail.delete = { status: 'failed', reason: 'timed_out' };
  // A keychain that times out: the Host observation is forgotten all the same (as reset does it).
  const warned = await forgetConnection(host, GITHUB, { store: broken });
  assert.deepEqual([warned.status, warned.errors, await entries(host), broken.secrets.size], ['forgotten', [], [], 1]);
  assert.match(warned.warnings.join('\n'), /could not be removed \(timed_out\); try again, or remove it with `security delete-generic-password -s loom-credential -a example-company\/connection\.github`/);
  // The leftover alone is what the no-entry path removes next time.
  delete broken.fail.delete;
  const done = await forgetConnection(host, GITHUB, { store: broken });
  assert.deepEqual([done.status, broken.secrets.size], ['forgotten', 0]);
  // With no entry at all, a failure still changes nothing (refused).
  broken.secrets.set(ACCOUNT, OTHER_SECRET);
  broken.fail.delete = { status: 'failed', reason: 'timed_out' };
  assert.deepEqual(rules(await forgetConnection(host, GITHUB, { store: broken })), ['secret_not_removed']);
  // Nothing left over: the record goes and nothing more is said.
  await writeIndex(host, [hostRecord]);
  const clean = await forgetConnection(host, GITHUB, { store: new FakeStore() });
  assert.deepEqual([clean.status, clean.notes.some((n) => /also held/.test(n))], ['forgotten', false]);
});

test('a verifier that needs an identity: a credential of another account than --account is refused (account_mismatch); the account given is recorded', async (t) => {
  const dataDir = await installed(t, await variantPack(t));
  const verifierFor = (account: string) => fakeVerifier({ status: 'verified', account, granted: ['docs.read'], limitations: [] }, 'docs', true);
  const depsWith = (store: FakeStore, account: string): CredentialDeps => ({ ...fakeDeps({ store }).deps, verifiers: { github: fakeVerifier(VERIFIED), docs: verifierFor(account) } });
  const store = new FakeStore();
  const r = await addCredential(dataDir, request({ connection_id: 'connection.docs', identity: 'dev@example.com' }), depsWith(store, 'someone-else@example.com'));
  assert.deepEqual([r.status, rules(r)], ['refused', ['account_mismatch']]);
  assert.match(r.errors[0]?.message ?? '', /belongs to someone-else@example\.com, not to the account given with --account \(dev@example\.com\); nothing was changed/);
  assert.deepEqual([store.ops().filter((o) => o.startsWith('set')), await indexBytes(dataDir)], [[], null]);
  // ASCII case differences are the same account, and the account as the user gave it is what verify sends back later.
  const added = await addCredential(dataDir, request({ connection_id: 'connection.docs', identity: 'Dev@Example.com' }), depsWith(new FakeStore(), 'dev@example.com'));
  assert.equal(added.status, 'added', JSON.stringify(added.errors));
  assert.equal((await entries(dataDir))[0]?.account, 'Dev@Example.com');
});
