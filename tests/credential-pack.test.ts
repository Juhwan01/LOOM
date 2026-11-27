// loom credential-pack recipient|inspect|import with every external effect faked (secure store,
// provider verifiers, a fake Jira API on 127.0.0.1). Packs are built here with real age encryption
// to a recipient key generated per test and signed with an Ed25519 issuer key registered through
// the trust helpers. Covers every row of CPS/08: whole-pack refusals before anything is decrypted or
// stored (existing credentials intact), per-entry outcomes and their independence, an existing
// credential kept or replaced only after verification, repeat and interrupted imports, the
// policy-denied managed token and its enabled path (github.read only), pack directory isolation,
// an unsupported secure store, the recipient key's lifecycle and reserved slot, inspect (decrypts
// nothing), the resolver, state and next_action, forget and reset, the CLI, and leak checks for
// every secret involved (payload secrets raw and base64, the age identity).
import assert from 'node:assert/strict';
import { createHash, randomBytes, sign } from 'node:crypto';
import { mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { InMemoryTransport, type JSONRPCMessage } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { Encrypter, generateX25519Identity, identityToRecipient } from 'age-encryption';
import { IGNORED_ENTRIES, importCredentialPack, inspectCredentialPack, MAX_CREDENTIAL_PAYLOAD_BYTES, MAX_CREDENTIAL_SIGNATURE_BYTES, PACK_NOTES, RECIPIENT_ID_NOTE, recipientInit, recipientRemove, recipientShow, type ImportRequest, type ImportResult } from '../src/connection/credential-pack.ts';
import { verifyCredentials, type CredentialDeps } from '../src/connection/credential.ts';
import { CREDENTIAL_INDEX_FILE, parseCredentialIndex, type IndexEntry } from '../src/connection/index.ts';
import { jiraIdentityProblem } from '../src/connection/jira.ts';
import { connectionsStatus, forgetConnection, load, RECIPIENT_KEY_UNTOUCHED, resetIndex } from '../src/connection/manage.ts';
import type { Provider } from '../src/connection/policy.ts';
import { connectionState } from '../src/connection/state.ts';
import type { VerifyOutcome, VerifyTarget } from '../src/connection/verifier.ts';
import { gateConnection } from '../src/mcp/resolver.ts';
import { createLoomMcpServer } from '../src/mcp/server.ts';
import { recipientKeyRef } from '../src/secret/recipient.ts';
import { keychainAddLine, keychainStore, parseStoreRef, RECIPIENT_KEY_LABEL, secretRefProblem, SECRET_SERVICE, secretServiceStore, type CommandRunner } from '../src/secret/store.ts';
import { FAKE_SECRET, FakeStore, fakeApi, fakeDeps, fakeGh, fakeRunner, fakeSecurity, OTHER_SECRET, runLoomInProcess, secretForms, securityWords, untouchedStore, type FakeVerifier } from './fakes.ts';
import { activatableVariant, CLI_SOURCE, installPack, mkfifo, mutateModule, newSigner, runLoom, tempDir, treeDigest, writeModule, writeTrustStore, type Signer } from './helpers.ts';

const signer = newSigner('credential-pack-process-key');
const issuer = newSigner('cred-issuer');
const ORG = 'example-company';
const NOW = new Date('2026-11-27T12:00:00.000Z');
const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;
const PACK_ID = 'credential-2026-001';
const RECIPIENT_ID = 'EMP-0042';
const SITE = 'acme.atlassian.net';
const DOMAIN = 'acme.slack.com';
const EMAIL = 'dev@example.com';
const SLACK_USER = 'U0123ABCDE';
const GITHUB = 'connection.github';
const JIRA = 'connection.jira';
const SLACK = 'connection.slack';
const DOCS = 'connection.docs';
const RECIPIENT_ACCOUNT = `${ORG}/@recipient-key`;
const slot = (id: string): string => `${ORG}/${id}`;
const iso = (ms: number): string => new Date(NOW.getTime() + ms).toISOString();
const sha256 = (data: string | Uint8Array): string => createHash('sha256').update(data).digest('hex');
const ENABLED = { managedGithubRead: true };

/** Recognisable fake credentials of the pack: tests assert they appear nowhere but in the store. */
const SECRETS = { slack: 'FAKE-PACK-SLACK-7c1d2e3f', jira: 'FAKE-PACK-JIRA-4b5a6c7d', github: 'FAKE-PACK-GITHUB-9e8f7a6b', docs: 'FAKE-PACK-DOCS-1f2e3d4c' };

interface Entry {
  credential_ref: string;
  provider: string;
  auth_type: string;
  resource: string;
  secret: string;
  permissions?: string[];
  expires_at?: string;
}
const ENTRY = {
  slack: { credential_ref: 'slack-api', provider: 'slack', auth_type: 'api_key', resource: DOMAIN, secret: SECRETS.slack },
  jira: { credential_ref: 'jira-api', provider: 'jira', auth_type: 'api_key', resource: SITE, secret: SECRETS.jira },
  github: { credential_ref: 'github-company-read', provider: 'github', auth_type: 'fine_grained_pat', resource: 'EXAMPLE_GITHUB_RESOURCE', secret: SECRETS.github, permissions: ['contents:read', 'metadata:read'] },
  docs: { credential_ref: 'docs-api', provider: 'docs', auth_type: 'api_key', resource: 'EXAMPLE_DOCS_RESOURCE', secret: SECRETS.docs },
} satisfies Record<string, Entry>;

// ---------------------------------------------------------------------------------------------
// fixtures

const connectionModule = (id: string, data: Record<string, unknown>): Record<string, unknown> => ({
  id,
  kind: 'connection',
  scope: { type: 'company' },
  owner: 'example-process-owner',
  required: [],
  optional: [],
  data: { required: false, reuse_existing: true, allow_deferred: true, ...data },
});

/** Jira, Slack and Docs take an api_key with a credential_ref; GitHub keeps the fixture's personal_auth + managed_read_token (github-company-read). */
function variantPack(t: TestContext, more?: (dir: string) => Promise<void>, release = 1): Promise<string> {
  return activatableVariant(t, signer, release, async (dir) => {
    await mutateModule(dir, JIRA, (m) => void Object.assign(m.data as Record<string, unknown>, { auth_modes: ['user_oauth', 'api_key'], resource: SITE, credential_ref: 'jira-api' }));
    await mutateModule(dir, SLACK, (m) => void Object.assign(m.data as Record<string, unknown>, { auth_modes: ['api_key'], resource: DOMAIN, credential_ref: 'slack-api' }));
    await mutateModule(dir, DOCS, (m) => void Object.assign(m.data as Record<string, unknown>, { auth_modes: ['api_key'], credential_ref: 'docs-api' }));
    await more?.(dir);
  });
}

const VERIFIED_BY = {
  github: { status: 'verified', account: 'octo-user', granted: ['github.read', 'github.write'], limitations: [] },
  jira: { status: 'verified', account: EMAIL, granted: ['jira.read', 'jira.write'], limitations: [] },
  slack: { status: 'verified', account: SLACK_USER, granted: ['slack.read', 'slack.notify'], limitations: [], expires_at: iso(10 * DAY) },
} satisfies Record<string, VerifyOutcome>;

type Verifiable = 'github' | 'jira' | 'slack';

/** A verifier answering `outcome` (a value or a function of the secret); Jira's needs the account, as the real one does. */
function verifier(provider: Verifiable, outcome: VerifyOutcome | ((secret: string, target: VerifyTarget) => VerifyOutcome | Promise<VerifyOutcome>) = VERIFIED_BY[provider]): FakeVerifier {
  const calls: Array<{ secret: string; target: VerifyTarget }> = [];
  const base = {
    provider,
    modes: provider === 'github' ? (['personal_auth', 'managed_read_token'] as const) : (['api_key'] as const),
    calls,
    resourceProblem: () => undefined,
    async verify(secret: string, target: VerifyTarget): Promise<VerifyOutcome> {
      calls.push({ secret, target });
      return typeof outcome === 'function' ? outcome(secret, target) : outcome;
    },
  };
  return provider === 'jira' ? { ...base, needsIdentity: true, identityProblem: jiraIdentityProblem } : { ...base, needsIdentity: false };
}

interface World {
  dataDir: string;
  store: FakeStore;
  identity: string;
  recipient: string;
  fingerprint: string;
  v: Record<Verifiable, FakeVerifier>;
  deps(over?: Partial<CredentialDeps>): CredentialDeps;
}

/**
 * An installed variant pack, a trust store holding the issuer key (bound to `bind`; null: unbound),
 * and this organization's recipient key in a fake store.
 */
async function world(t: TestContext, options: { pack?: string; bind?: string | null; store?: FakeStore; verifiers?: Partial<Record<Verifiable, FakeVerifier>> } = {}): Promise<World> {
  const dataDir = join(await tempDir(t, 'data'), 'data');
  const bind = options.bind === undefined ? ORG : options.bind;
  await writeTrustStore(dataDir, [signer, issuer], bind === null ? {} : { [issuer.keyId]: bind });
  await installPack(options.pack ?? (await variantPack(t)), dataDir);
  const store = options.store ?? new FakeStore();
  const identity = await generateX25519Identity();
  store.secrets.set(RECIPIENT_ACCOUNT, identity);
  const recipient = await identityToRecipient(identity);
  const v = { github: verifier('github'), jira: verifier('jira'), slack: verifier('slack'), ...options.verifiers };
  return { dataDir, store, identity, recipient, fingerprint: sha256(recipient), v, deps: (over = {}) => ({ ...fakeDeps({ store, now: NOW }).deps, verifiers: v, ...over }) };
}

async function encryptTo(recipient: string, text: string): Promise<Uint8Array> {
  const e = new Encrypter();
  e.addRecipient(recipient);
  return e.encrypt(text);
}

interface Build {
  /** Encrypted to. */
  recipient: string;
  entries: Entry[];
  /** The recipient whose fingerprint the manifest declares (default: `recipient`). */
  fingerprintOf?: string;
  manifest?: (m: Record<string, any>) => void;
  payload?: (p: Record<string, any>) => void;
  /** Used as payload.age instead of the encrypted payload (its hash is still declared). */
  ciphertext?: Uint8Array;
  signWith?: Signer;
  keyId?: string;
  /** Changes payload.age after the manifest declared its hash. */
  tamper?: (bytes: Uint8Array) => Uint8Array | Promise<Uint8Array>;
  /** Runs on the written pack directory last. */
  after?: (dir: string) => Promise<void>;
}

/** A Credential Pack directory as an administrator's tool would write it, changed as `b` says. */
async function buildPack(t: TestContext, b: Build): Promise<string> {
  const dir = join(await tempDir(t, 'cpack'), 'pack');
  await mkdir(dir);
  const payload: Record<string, any> = { pack_id: PACK_ID, organization_id: ORG, recipient_id: RECIPIENT_ID, entries: b.entries.map((e) => ({ credential_ref: e.credential_ref, secret: e.secret })) };
  b.payload?.(payload);
  let bytes = b.ciphertext ?? (await encryptTo(b.recipient, JSON.stringify(payload)));
  const manifest: Record<string, any> = {
    format: '1',
    pack_id: PACK_ID,
    organization_id: ORG,
    recipient_id: RECIPIENT_ID,
    recipient_key_fingerprint: sha256(b.fingerprintOf ?? b.recipient),
    issuer_key_id: issuer.keyId,
    issued_at: iso(-HOUR),
    expires_at: iso(7 * DAY),
    payload_sha256: sha256(bytes),
    entries: b.entries.map(({ secret: _secret, ...e }) => ({ permissions: ['read'], expires_at: iso(30 * DAY), ...e })),
    replace_existing: false,
  };
  b.manifest?.(manifest);
  const manifestBytes = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`);
  await writeFile(join(dir, 'manifest.json'), manifestBytes);
  const by = b.signWith ?? issuer;
  await writeFile(join(dir, 'manifest.sig'), JSON.stringify({ key_id: b.keyId ?? by.keyId, signature: sign(null, manifestBytes, by.privateKey).toString('base64') }));
  if (b.tamper !== undefined) bytes = await b.tamper(bytes);
  await writeFile(join(dir, 'payload.age'), bytes);
  await b.after?.(dir);
  return dir;
}

const importPack = (w: World, packDir: string, over: Partial<ImportRequest> = {}, deps: CredentialDeps = w.deps()): Promise<ImportResult> =>
  importCredentialPack(w.dataDir, { packDir, replace: [], accounts: [], ...over }, deps);
const JIRA_ACCOUNT = { accounts: [{ connection_id: JIRA, identity: EMAIL }] };

const indexPath = (dataDir: string): string => join(dataDir, CREDENTIAL_INDEX_FILE);
const indexBytes = (dataDir: string): Promise<Buffer | null> => readFile(indexPath(dataDir)).catch(() => null);
const writeIndex = (dataDir: string, list: IndexEntry[]): Promise<void> => writeFile(indexPath(dataDir), JSON.stringify({ format: '1', connections: list }));
const entries = async (dataDir: string): Promise<IndexEntry[]> => (JSON.parse(await readFile(indexPath(dataDir), 'utf8')) as { connections: IndexEntry[] }).connections;
const rules = (r: { errors: Array<{ rule: string }> }): string[] => r.errors.map((e) => e.rule);
const writes = (store: FakeStore): string[] => store.ops().filter((o) => o.startsWith('set') || o.startsWith('create') || o.startsWith('delete'));
const outcomes = (r: ImportResult): Array<[string, string | null, string, string | null]> => r.entries.map((e) => [e.credential_ref, e.connection_id, e.outcome, e.reason]);
const calls = (w: World): number => w.v.github.calls.length + w.v.jira.calls.length + w.v.slack.calls.length;

/** A Slack credential the user connected themselves (connections add's shape). */
const slackLocal = (over: Partial<IndexEntry> = {}): IndexEntry => ({
  organization_id: ORG,
  connection_id: SLACK,
  provider: 'slack',
  resource: DOMAIN,
  auth_mode: 'api_key',
  channel: 'local',
  store_ref: `keychain:${slot(SLACK)}`,
  result: 'verified',
  granted_capabilities: ['slack.read', 'slack.notify'],
  limitations: [],
  account: SLACK_USER,
  verified_at: new Date(NOW.getTime() - DAY).toISOString(),
  verified_by: 'core',
  ...over,
});

/** No secret of the pack (raw or base64), no form of the fake secrets and no age identity in `values` or any file below `dataDir`. */
async function assertNoSecret(dataDir: string, values: unknown[], identities: string[]): Promise<void> {
  const forms = [...Object.values(SECRETS).flatMap((s) => secretForms(s, EMAIL)), ...secretForms(FAKE_SECRET), ...secretForms(OTHER_SECRET), ...identities, 'AGE-SECRET-KEY'];
  for (const v of values) {
    const text = typeof v === 'string' ? v : JSON.stringify(v);
    const hit = forms.find((f) => text.includes(f));
    assert.equal(hit, undefined, `leaked ${hit}: ${text.slice(0, 300)}`);
  }
  const files = await treeDigest(dataDir);
  for (const path of Object.keys(files).filter((p) => files[p] !== 'dir')) {
    const bytes = await readFile(join(dataDir, path));
    assert.ok(!forms.some((f) => bytes.includes(f)), `leaked into ${path}`);
  }
}

// ---------------------------------------------------------------------------------------------
// recipient key

test('recipient init|show|remove: one age X25519 key per organization in its own slot; only the public key and fingerprint are shown; an existing one is never replaced', async (t) => {
  const dataDir = join(await tempDir(t, 'data'), 'data');
  await writeTrustStore(dataDir, [signer]);
  const store = new FakeStore();
  assert.equal((await recipientInit(dataDir, { store })).status, 'no_pack');
  await installPack(await variantPack(t), dataDir);

  const created = await recipientInit(dataDir, { store });
  const identity = store.secrets.get(RECIPIENT_ACCOUNT) ?? '';
  assert.match(identity, /^AGE-SECRET-KEY-1[0-9A-Z]{58}$/);
  assert.deepEqual([created.status, created.organization_id, created.recipient, created.fingerprint], ['created', ORG, await identityToRecipient(identity), sha256(await identityToRecipient(identity))]);
  assert.match(created.recipient ?? '', /^age1[0-9a-z]{58}$/);
  assert.deepEqual([...store.secrets.keys()], [RECIPIENT_ACCOUNT], 'nothing but the reserved slot; no record file');
  assert.ok(created.notes.some((n) => /send the recipient \(public key\) and its fingerprint to your administrator/.test(n)));

  // Never overwritten: the existing public half is shown, nothing is written.
  const again = await recipientInit(dataDir, { store });
  assert.deepEqual([again.status, rules(again), again.recipient, again.fingerprint], ['refused', ['recipient_key_exists'], created.recipient, created.fingerprint]);
  assert.equal(store.secrets.get(RECIPIENT_ACCOUNT), identity);
  assert.equal(writes(store).length, 1);
  const shown = await recipientShow(dataDir, { store });
  assert.deepEqual([shown.status, shown.recipient, shown.fingerprint], ['shown', created.recipient, created.fingerprint]);

  // The CLI in JSON and human form: the public half, never the identity.
  const deps = fakeDeps({ store, now: NOW }).deps;
  const seen: string[] = [];
  for (const args of [['recipient', 'show', '--json'], ['recipient', 'show'], ['recipient', 'init'], ['recipient', 'init', '--json']]) {
    const r = await runLoomInProcess(['credential-pack', ...args, '--data-dir', dataDir], deps);
    assert.ok(r.stdout.includes(created.recipient as string) && r.stdout.includes(created.fingerprint as string), args.join(' '));
    assert.equal(r.code, args[1] === 'show' ? 0 : 1, args.join(' '));
    seen.push(r.stdout, r.stderr);
  }
  assert.match(seen[2] ?? '', /Recipient \(public key\): age1/);
  const usage = await runLoomInProcess(['credential-pack', 'recipient', 'remove', '--data-dir', dataDir], deps);
  assert.equal(usage.code, 2, 'remove needs --confirm');
  assert.equal(store.secrets.get(RECIPIENT_ACCOUNT), identity);

  const removed = await recipientRemove(dataDir, { store });
  assert.deepEqual([removed.status, removed.fingerprint, store.secrets.has(RECIPIENT_ACCOUNT)], ['removed', created.fingerprint, false]);
  assert.ok(removed.notes.some((n) => /can no longer be imported/.test(n)) && removed.notes.some((n) => /nothing was revoked/.test(n)));
  const missing = await recipientShow(dataDir, { store });
  assert.deepEqual([missing.status, rules(missing)], ['refused', ['recipient_key_missing']]);
  assert.match(missing.errors[0]?.message ?? '', /recipient init and send its public key/);
  assert.equal((await recipientRemove(dataDir, { store })).status, 'unchanged');
  const rotated = await recipientInit(dataDir, { store });
  assert.equal(rotated.status, 'created');
  assert.notEqual(rotated.fingerprint, created.fingerprint, 'rotation is remove, then init');

  // Something that is not an X25519 identity in the slot is never used or replaced.
  store.secrets.set(RECIPIENT_ACCOUNT, 'AGE-SECRET-KEY-PQ-1NOTANX25519KEY');
  assert.deepEqual(rules(await recipientShow(dataDir, { store })), ['recipient_key_unusable']);
  assert.deepEqual(rules(await recipientInit(dataDir, { store })), ['recipient_key_exists']);
  assert.equal(store.secrets.get(RECIPIENT_ACCOUNT), 'AGE-SECRET-KEY-PQ-1NOTANX25519KEY');
  for (const s of [...seen, JSON.stringify([created, again, shown, removed, rotated])]) assert.ok(!s.includes('AGE-SECRET-KEY') && !s.includes(identity), 'never the identity');
});

test('the recipient-key slot: its own account and label, never a store_ref or an index entry, checked like any slot', async () => {
  const ref = recipientKeyRef(ORG);
  const identity = await generateX25519Identity();
  const words = securityWords(keychainAddLine(ref, identity));
  const opt = (flag: string): string | undefined => words[words.indexOf(flag) + 1];
  assert.deepEqual([opt('-a'), opt('-s'), opt('-l'), opt('-w')], [RECIPIENT_ACCOUNT, SECRET_SERVICE, RECIPIENT_KEY_LABEL, identity]);
  for (const text of [`keychain:${RECIPIENT_ACCOUNT}`, `secret-service:${RECIPIENT_ACCOUNT}`]) assert.equal(parseStoreRef(text), undefined, text);
  assert.equal(secretRefProblem(ref), undefined);
  assert.match(secretRefProblem(recipientKeyRef('Not An Id')) ?? '', /organization id cannot name a secure store entry/);
  const indexWith = (store_ref: string | null, over: Partial<IndexEntry> = {}): boolean =>
    parseCredentialIndex({ format: '1', connections: [slackLocal({ connection_id: GITHUB, provider: 'github', resource: 'EXAMPLE_GITHUB_RESOURCE', auth_mode: 'managed_read_token', channel: 'credential_pack', granted_capabilities: ['github.read'], credential_ref: 'github-company-read', store_ref, ...over })] }).ok;
  assert.equal(indexWith(`keychain:${slot(GITHUB)}`), true, 'a credential_pack entry in its own slot');
  assert.equal(indexWith(`secret-service:${slot(GITHUB)}`), true);
  for (const bad of [`keychain:${RECIPIENT_ACCOUNT}`, 'gh-cli:github.com', null, `keychain:${slot(SLACK)}`, `keychain:other-company/${GITHUB}`]) assert.equal(indexWith(bad), false, String(bad));
  // The real keychain store keeps it like any slot (one -i line on stdin, read back).
  const security = fakeSecurity();
  const store = keychainStore(security, async () => true);
  assert.deepEqual(await store.set(ref, identity), { status: 'ok' });
  assert.deepEqual(await store.get(ref), { status: 'ok', secret: identity });
  assert.ok(!security.calls.some((c) => c.args.join(' ').includes(identity)), 'never in argv');
  assert.deepEqual(await store.delete(ref), { status: 'ok' });
});

test('an unsupported or unavailable secure store: no recipient key and no import, never a plain file instead; nothing is read', async (t) => {
  const w = await world(t);
  const pack = await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack] });
  for (const store of [untouchedStore('unsupported'), Object.assign(new FakeStore(), { isAvailable: false })]) {
    const deps = { ...w.deps(), store };
    const r = await importPack(w, pack, {}, deps);
    assert.deepEqual([r.status, rules(r)], ['refused', ['secure_store_unavailable']]);
    assert.match(r.errors[0]?.message ?? '', /only in the OS secure store/);
    for (const report of [await recipientInit(w.dataDir, { store }), await recipientShow(w.dataDir, { store })]) assert.deepEqual(rules(report), ['secure_store_unavailable']);
    if (store instanceof FakeStore) assert.deepEqual(store.ops().filter((o) => o !== 'available'), []);
  }
  assert.match((await recipientInit(w.dataDir, { store: untouchedStore('unsupported') })).errors[0]?.message ?? '', /never keeps a credential in a plain file/);
  assert.deepEqual([calls(w), await indexBytes(w.dataDir)], [0, null]);
});

// ---------------------------------------------------------------------------------------------
// import

test('import: each verified entry is stored in its connection\'s own slot and recorded with credential_ref; a repeat import keeps them and changes nothing', async (t) => {
  const w = await world(t);
  const pack = await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack, ENTRY.jira] });
  const r = await importPack(w, pack, JIRA_ACCOUNT);
  assert.equal(r.status, 'imported', JSON.stringify(r));
  assert.deepEqual(
    r.entries.map((e) => [e.credential_ref, e.provider, e.connection_id, e.outcome, e.state, e.next_action]),
    [
      ['slack-api', 'slack', SLACK, 'connected', 'CONNECTED', 'none'],
      ['jira-api', 'jira', JIRA, 'connected', 'CONNECTED', 'none'],
    ],
  );
  assert.deepEqual(r.pack, { pack_id: PACK_ID, organization_id: ORG, recipient_id: RECIPIENT_ID, issuer_key_id: issuer.keyId, issued_at: iso(-HOUR), expires_at: iso(7 * DAY) });
  assert.deepEqual(r.errors, []);
  for (const n of PACK_NOTES) assert.ok(r.notes.includes(n));
  // Verified in memory with exactly the connection's declaration; the account Jira needs passed along.
  assert.deepEqual(w.v.slack.calls, [{ secret: SECRETS.slack, target: { resource: DOMAIN, capabilities: ['slack.read', 'slack.notify'] } }]);
  assert.deepEqual(w.v.jira.calls, [{ secret: SECRETS.jira, target: { resource: SITE, capabilities: ['jira.read', 'jira.write'], identity: EMAIL } }]);
  // The recipient key first, then per entry: the slot looked at, then under the lock the previous value read and the new one stored.
  assert.deepEqual(w.store.ops(), ['available', `get ${RECIPIENT_ACCOUNT}`, `get ${slot(SLACK)}`, `get ${slot(SLACK)}`, `set ${slot(SLACK)}`, `get ${slot(JIRA)}`, `get ${slot(JIRA)}`, `set ${slot(JIRA)}`]);
  assert.deepEqual([w.store.secrets.get(slot(SLACK)), w.store.secrets.get(slot(JIRA))], [SECRETS.slack, SECRETS.jira]);
  const [slack, jira] = await entries(w.dataDir);
  assert.deepEqual(slack, {
    organization_id: ORG,
    connection_id: SLACK,
    provider: 'slack',
    resource: DOMAIN,
    auth_mode: 'api_key',
    channel: 'local',
    store_ref: `keychain:${slot(SLACK)}`,
    credential_ref: 'slack-api',
    pack_id: PACK_ID,
    pack_issued_at: iso(-HOUR),
    result: 'verified',
    granted_capabilities: ['slack.read', 'slack.notify'],
    limitations: [],
    account: SLACK_USER,
    expires_at: iso(10 * DAY),
    verified_at: NOW.toISOString(),
    verified_by: 'core',
  });
  assert.deepEqual([jira?.account, jira?.expires_at, jira?.credential_ref], [EMAIL, iso(30 * DAY), 'jira-api'], 'the earlier expiry: the verifier\'s for Slack, the pack\'s for Jira');
  assert.deepEqual(r.entries.map((e) => e.expires_at), [iso(10 * DAY), iso(30 * DAY)], 'each item shows the recorded expiry');
  const status = await connectionsStatus(w.dataDir, NOW);
  assert.equal(status.connections.find((c) => c.id === SLACK)?.expires_at, iso(10 * DAY));
  const human = await runLoomInProcess(['connections', 'status', '--data-dir', w.dataDir], w.deps());
  assert.match(human.stdout, new RegExp(`account ${SLACK_USER}; expires ${iso(10 * DAY)}`));

  // Repeat: kept, no duplicate, no request, no write.
  const before = await indexBytes(w.dataDir);
  const again = await importPack(w, pack, JIRA_ACCOUNT);
  assert.deepEqual([again.status, outcomes(again)], ['unchanged', [['slack-api', SLACK, 'kept_existing', 'recorded'], ['jira-api', JIRA, 'kept_existing', 'recorded']]]);
  assert.deepEqual(again.entries.map((e) => [e.state, e.next_action]), [['CONNECTED', 'none'], ['CONNECTED', 'none']]);
  assert.match(again.entries[0]?.message ?? '', /never replaced automatically.*--replace connection\.slack/);
  assert.deepEqual([calls(w), writes(w.store).length, await indexBytes(w.dataDir)], [2, 2, before]);
  assert.equal((await entries(w.dataDir)).length, 2);
  await assertNoSecret(w.dataDir, [r, again], [w.identity]);
});

test('whole-pack refusals (signature, hash, recipient, organization, issuer key, dates, schema, payload mismatch): nothing decrypted or stored, existing credentials intact', async (t) => {
  const other = await identityToRecipient(await generateX25519Identity());
  const stranger = newSigner('unknown-issuer');
  const impostor = newSigner(issuer.keyId);
  type Case = [name: string, bind: string | null, build: (w: World) => Build, rule: string, readsRecipient: boolean];
  const base = (w: World, more: Partial<Build> = {}): Build => ({ recipient: w.recipient, entries: [ENTRY.slack, ENTRY.jira], ...more });
  const flipLast = (bytes: Uint8Array): Uint8Array => {
    const out = new Uint8Array(bytes);
    out[out.length - 1] = (out[out.length - 1] as number) ^ 1;
    return out;
  };
  const cases: Case[] = [
    ['manifest changed after signing', ORG, (w) => base(w, { after: async (d) => writeFile(join(d, 'manifest.json'), (await readFile(join(d, 'manifest.json'), 'utf8')).replace(RECIPIENT_ID, 'EMP-0043')) }), 'signature_invalid', false],
    ['tampered signature', ORG, (w) => base(w, { after: async (d) => {
      const sig = JSON.parse(await readFile(join(d, 'manifest.sig'), 'utf8'));
      const bytes = Buffer.from(sig.signature, 'base64');
      bytes[0] = (bytes[0] as number) ^ 1;
      await writeFile(join(d, 'manifest.sig'), JSON.stringify({ ...sig, signature: bytes.toString('base64') }));
    } }), 'signature_invalid', false],
    ['signed by another key under the trusted key id', ORG, (w) => base(w, { signWith: impostor }), 'signature_invalid', false],
    ['issuer key not in the trust store', ORG, (w) => base(w, { signWith: stranger, manifest: (m) => void (m['issuer_key_id'] = stranger.keyId) }), 'key_untrusted', false],
    ['manifest.sig names another key than issuer_key_id', ORG, (w) => base(w, { keyId: 'another-key' }), 'issuer_key_mismatch', false],
    ['issuer key bound to another organization', 'other-company', (w) => base(w), 'key_organization_mismatch', false],
    ['issuer key bound to no organization (as a Process Pack key may be)', null, (w) => base(w), 'issuer_key_unbound', false],
    ['a pack of another organization, signed by its bound key', 'other-company', (w) => base(w, { manifest: (m) => void (m['organization_id'] = 'other-company') }), 'organization_mismatch', false],
    ['no entries', ORG, (w) => base(w, { entries: [] }), 'no_entries', false],
    ['too many entries', ORG, (w) => base(w, { entries: Array.from({ length: 33 }, (_, i) => ({ ...ENTRY.slack, credential_ref: `slack-${i}` })) }), 'too_many_entries', false],
    ['a pack_id longer than the index records', ORG, (w) => base(w, { manifest: (m) => void (m['pack_id'] = `p${'x'.repeat(140)}`) }), 'id_unsupported', false],
    ['expiring before it was issued', ORG, (w) => base(w, { manifest: (m) => Object.assign(m, { issued_at: iso(4 * 60 * 1000), expires_at: iso(2 * 60 * 1000) }) }), 'validity_invalid', false],
    ['expired pack', ORG, (w) => base(w, { manifest: (m) => void (m['expires_at'] = iso(-1000)) }), 'pack_expired', false],
    ['issued beyond the clock skew', ORG, (w) => base(w, { manifest: (m) => void (m['issued_at'] = iso(5 * 60 * 1000 + 1000)) }), 'issued_in_future', false],
    ['replace_existing true', ORG, (w) => base(w, { manifest: (m) => void (m['replace_existing'] = true) }), 'schema_const', false],
    ['a timestamp with an offset', ORG, (w) => base(w, { manifest: (m) => void (m['expires_at'] = '2026-12-01T00:00:00+09:00') }), 'schema_format', false],
    ['a credential_ref listed twice', ORG, (w) => base(w, { entries: [ENTRY.slack, ENTRY.slack] }), 'duplicate_credential_ref', false],
    ['payload hash mismatch', ORG, (w) => base(w, { tamper: flipLast }), 'payload_hash_mismatch', false],
    ['payload replaced by another age file', ORG, (w) => base(w, { tamper: () => encryptTo(w.recipient, JSON.stringify({ pack_id: PACK_ID, organization_id: ORG, recipient_id: RECIPIENT_ID, entries: [] })) }), 'payload_hash_mismatch', false],
    ['encrypted for another recipient key', ORG, (w) => base(w, { recipient: other }), 'recipient_mismatch', true],
    ['this key\'s fingerprint, but encrypted for another', ORG, (w) => base(w, { recipient: other, fingerprintOf: w.recipient }), 'payload_undecryptable', true],
    ['payload with an extra entry', ORG, (w) => base(w, { payload: (p) => void p['entries'].push({ credential_ref: 'extra-ref', secret: FAKE_SECRET }) }), 'payload_entry_extra', true],
    ['payload missing an entry', ORG, (w) => base(w, { payload: (p) => void p['entries'].pop() }), 'payload_entry_missing', true],
    ['payload repeating an entry', ORG, (w) => base(w, { payload: (p) => void p['entries'].push({ credential_ref: 'slack-api', secret: FAKE_SECRET }) }), 'payload_entry_duplicate', true],
    ['payload of another pack_id', ORG, (w) => base(w, { payload: (p) => void (p['pack_id'] = 'credential-2026-002') }), 'payload_mismatch', true],
    ['payload for another recipient_id', ORG, (w) => base(w, { payload: (p) => void (p['recipient_id'] = 'EMP-0043') }), 'payload_mismatch', true],
    ['payload with an unknown field', ORG, (w) => base(w, { payload: (p) => void (p[FAKE_SECRET] = OTHER_SECRET) }), 'payload_invalid', true],
    ['payload that is not JSON (it quotes a secret)', ORG, (w) => base(w, { ciphertext: undefined, payload: () => undefined, tamper: undefined, after: async (d) => {
      const bytes = await encryptTo(w.recipient, `{"secret": "${FAKE_SECRET}"`);
      const m = JSON.parse(await readFile(join(d, 'manifest.json'), 'utf8'));
      m.payload_sha256 = sha256(bytes);
      const manifestBytes = Buffer.from(JSON.stringify(m));
      await writeFile(join(d, 'manifest.json'), manifestBytes);
      await writeFile(join(d, 'manifest.sig'), JSON.stringify({ key_id: issuer.keyId, signature: sign(null, manifestBytes, issuer.privateKey).toString('base64') }));
      await writeFile(join(d, 'payload.age'), bytes);
    } }), 'payload_invalid', true],
  ];
  const worlds = new Map<string | null, World>();
  for (const [name, bind, build, rule, readsRecipient] of cases) {
    let w = worlds.get(bind);
    if (w === undefined) {
      w = await world(t, { bind });
      // An existing credential the refusal must leave alone.
      await writeIndex(w.dataDir, [slackLocal()]);
      w.store.secrets.set(slot(SLACK), OTHER_SECRET);
      worlds.set(bind, w);
    }
    const pack = await buildPack(t, build(w));
    const before = await indexBytes(w.dataDir);
    w.store.calls.length = 0;
    const r = await importPack(w, pack, JIRA_ACCOUNT);
    assert.deepEqual([r.status, rules(r), r.entries], ['refused', [rule], []], name);
    assert.deepEqual(w.store.ops(), readsRecipient ? ['available', `get ${RECIPIENT_ACCOUNT}`] : [], `${name}: ${readsRecipient ? 'only the recipient key was read' : 'the store was not used at all'}`);
    assert.deepEqual([calls(w), await indexBytes(w.dataDir), w.store.secrets.get(slot(SLACK)), w.store.secrets.has(slot(JIRA))], [0, before, OTHER_SECRET, false], `${name}: nothing checked or changed`);
    for (const n of PACK_NOTES) assert.ok(r.notes.includes(n), name);
    await assertNoSecret(w.dataDir, [r], [w.identity]);
  }
  // Within the clock skew is accepted.
  const w = await world(t);
  const r = await importPack(w, await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack], manifest: (m) => void (m['issued_at'] = iso(5 * 60 * 1000 - 1000)) }));
  assert.equal(r.status, 'imported');
  // No recipient key on this computer: the guidance names recipient init.
  w.store.secrets.delete(RECIPIENT_ACCOUNT);
  const none = await importPack(w, await buildPack(t, { recipient: w.recipient, entries: [ENTRY.jira] }), JIRA_ACCOUNT);
  assert.deepEqual([none.status, rules(none)], ['refused', ['recipient_key_missing']]);
  assert.match(none.errors[0]?.message ?? '', /loom credential-pack recipient init/);
  // A recipient key the store cannot read: refused, nothing decrypted.
  const u = await world(t);
  u.store.fail.get = { status: 'failed', reason: 'timed_out' };
  const unreadable = await importPack(u, await buildPack(t, { recipient: u.recipient, entries: [ENTRY.slack] }));
  assert.deepEqual([unreadable.status, rules(unreadable), calls(u)], ['refused', ['recipient_key_unreadable'], 0]);
});

test('pack directory isolation: exactly three regular files; extra entries, symlinks, oversized files, archives and missing files are refused before anything is read', async (t) => {
  const w = await world(t);
  const good = await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack] });
  const variant = async (change: (dir: string) => Promise<void>): Promise<string> => buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack], after: change });
  const outside = join(await tempDir(t, 'outside'), 'manifest.json');
  await writeFile(outside, await readFile(join(good, 'manifest.json')));
  const archive = join(await tempDir(t, 'archive'), 'pack.zip');
  await writeFile(archive, 'PK\u0003\u0004');
  const linkedDir = join(await tempDir(t, 'linked'), 'pack');
  await symlink(good, linkedDir);
  const cases: Array<[string, string, string]> = [
    ['an extra file', await variant((d) => writeFile(join(d, 'notes.txt'), 'x')), 'unexpected_entry'],
    ['a hidden extra file', await variant((d) => writeFile(join(d, '.hidden'), 'x')), 'unexpected_entry'],
    ['Finder metadata of another name', await variant((d) => writeFile(join(d, '._notes.txt'), 'x')), 'unexpected_entry'],
    ['a subdirectory', await variant((d) => mkdir(join(d, 'more'))), 'unexpected_entry'],
    ['manifest.json is a symlink', await variant(async (d) => {
      await rm(join(d, 'manifest.json'));
      await symlink(outside, join(d, 'manifest.json'));
    }), 'symlink'],
    ['payload.age is a directory', await variant(async (d) => {
      await rm(join(d, 'payload.age'));
      await mkdir(join(d, 'payload.age'));
    }), 'not_a_file'],
    ['payload.age over its limit', await variant((d) => writeFile(join(d, 'payload.age'), Buffer.alloc(MAX_CREDENTIAL_PAYLOAD_BYTES + 1))), 'file_too_large'],
    ['manifest.sig over its limit', await variant((d) => writeFile(join(d, 'manifest.sig'), Buffer.alloc(MAX_CREDENTIAL_SIGNATURE_BYTES + 1, 0x20))), 'file_too_large'],
    ['payload.age missing', await variant((d) => rm(join(d, 'payload.age'))), 'file_missing'],
    ['the directory is a symlink', linkedDir, 'symlink'],
    ['an archive', archive, 'not_a_directory'],
    ['no such directory', join(good, 'nope'), 'credential_pack_not_found'],
  ];
  for (const [name, dir, rule] of cases) {
    w.store.calls.length = 0;
    const r = await importPack(w, dir);
    assert.deepEqual([r.status, rules(r)[0], w.store.ops(), calls(w), await indexBytes(w.dataDir)], ['refused', rule, [], 0, null], name);
    const inspected = await inspectCredentialPack(w.dataDir, dir, w.deps());
    assert.deepEqual([inspected.status, rules(inspected)[0]], ['refused', rule], `inspect: ${name}`);
  }
  assert.equal((await importPack(w, good)).status, 'imported', 'the untouched pack imports');
});

test('per entry: no matching connection, mismatches, a mode the pack does not allow, no verifier, expiry and the secret\'s form stop that entry only, before it is checked', async (t) => {
  const pack = await variantPack(t, async (dir) => {
    await mutateModule(dir, DOCS, (m) => void ((m.data as { auth_modes: string[] }).auth_modes = ['user_oauth']));
    const slack = (id: string, ref: string, resource: string) => connectionModule(id, { provider: 'slack', resource, auth_modes: ['api_key'], capabilities: ['slack.read'], credential_ref: ref });
    await writeModule(dir, connectionModule('connection.docs-two', { provider: 'docs', resource: 'DOCS_TWO', auth_modes: ['api_key'], capabilities: ['docs.read'], credential_ref: 'docs-two' }));
    await writeModule(dir, slack('connection.slack-two', 'slack-two', 'two.slack.com'));
    await writeModule(dir, slack('connection.slack-three', 'slack-three', 'three.slack.com'));
    await writeModule(dir, slack('connection.slack-four', 'slack-four', 'four.slack.com'));
    await writeModule(dir, slack('connection.slack-five', 'shared', 'five.slack.com'));
    await writeModule(dir, slack('connection.slack-six', 'shared', 'six.slack.com'));
  });
  const w = await world(t, { pack });
  const built = await buildPack(t, {
    recipient: w.recipient,
    entries: [
      ENTRY.slack,
      { credential_ref: 'nobody', provider: 'slack', auth_type: 'api_key', resource: DOMAIN, secret: 'FAKE-NOBODY-1' },
      { ...ENTRY.jira, resource: 'other.atlassian.net' },
      { ...ENTRY.github, auth_type: 'api_key' },
      { credential_ref: 'slack-two', provider: 'jira', auth_type: 'api_key', resource: 'two.slack.com', secret: 'FAKE-TWO-2' },
      ENTRY.docs,
      { credential_ref: 'docs-two', provider: 'docs', auth_type: 'api_key', resource: 'DOCS_TWO', secret: 'FAKE-DOCS-TWO-3' },
      { credential_ref: 'slack-three', provider: 'slack', auth_type: 'api_key', resource: 'three.slack.com', secret: 'FAKE-THREE-4', expires_at: iso(0) },
      { credential_ref: 'slack-four', provider: 'slack', auth_type: 'api_key', resource: 'four.slack.com', secret: 'has a space' },
      { credential_ref: 'shared', provider: 'slack', auth_type: 'api_key', resource: 'five.slack.com', secret: 'FAKE-SHARED-5' },
    ],
  });
  const r = await importPack(w, built);
  assert.equal(r.status, 'partial');
  assert.deepEqual(outcomes(r), [
    ['slack-api', SLACK, 'connected', null],
    ['nobody', null, 'no_matching_connection', null],
    ['jira-api', JIRA, 'entry_mismatch', 'resource_mismatch'],
    ['github-company-read', GITHUB, 'entry_mismatch', 'auth_type_mismatch'],
    ['slack-two', 'connection.slack-two', 'entry_mismatch', 'provider_mismatch'],
    ['docs-api', DOCS, 'auth_mode_not_allowed', null],
    ['docs-two', 'connection.docs-two', 'unsupported_provider', null],
    ['slack-three', 'connection.slack-three', 'entry_expired', null],
    ['slack-four', 'connection.slack-four', 'secret_invalid', null],
    ['shared', null, 'entry_mismatch', 'ambiguous_connection'],
  ]);
  assert.ok(r.entries.slice(1).every((e) => e.next_action === 'ask_administrator'), 'the administrator fixes these');
  assert.deepEqual(r.entries.map((e) => e.state), ['CONNECTED', null, 'UNCONFIGURED', 'UNCONFIGURED', 'UNCONFIGURED', 'UNCONFIGURED', 'UNCONFIGURED', 'UNCONFIGURED', 'UNCONFIGURED', null]);
  assert.match(r.entries[8]?.message ?? '', /printable ASCII characters, without spaces/);
  assert.match(r.entries[9]?.message ?? '', /connection\.slack-five, connection\.slack-six.*never copied into several connections/);
  assert.deepEqual(w.v.slack.calls.map((c) => c.secret), [SECRETS.slack], 'only the importable entry was checked');
  assert.deepEqual([...w.store.secrets.keys()].sort(), [RECIPIENT_ACCOUNT, slot(SLACK)].sort(), 'only it was stored');
  assert.deepEqual((await entries(w.dataDir)).map((e) => e.connection_id), [SLACK]);
  await assertNoSecret(w.dataDir, [r], [w.identity, 'FAKE-NOBODY-1', 'FAKE-TWO-2', 'FAKE-DOCS-TWO-3', 'FAKE-THREE-4', 'has a space', 'FAKE-SHARED-5']);
});

test('a managed GitHub read token: policy_denied by default (not checked, not stored, the personal path suggested); the enabled path grants github.read only, channel credential_pack', async (t) => {
  const w = await world(t);
  const pack = await buildPack(t, { recipient: w.recipient, entries: [ENTRY.github, ENTRY.slack] });
  const denied = await importPack(w, pack);
  assert.deepEqual([denied.status, outcomes(denied)], ['imported', [['github-company-read', GITHUB, 'policy_denied', null], ['slack-api', SLACK, 'connected', null]]], 'policy_denied is settled, not a failure');
  assert.deepEqual([denied.entries[0]?.state, denied.entries[0]?.next_action], ['UNCONFIGURED', 'enter_credential'], 'personal authentication is the allowed alternative');
  assert.match(denied.entries[0]?.message ?? '', /stay disabled.*neither checked nor stored/);
  assert.equal(w.v.github.calls.length, 0);
  assert.ok(!w.store.ops().some((o) => o.endsWith(slot(GITHUB))), 'its slot is never touched');
  // The CPS example shape again, through the CLI: the repeat run is unchanged, and both succeed.
  const repeat = await runLoomInProcess(['credential-pack', 'import', '--pack', pack, '--data-dir', w.dataDir, '--json'], w.deps());
  assert.deepEqual([repeat.code, repeat.json.status, repeat.json.entries.map((x: { outcome: string; reason: string | null }) => [x.outcome, x.reason])], [0, 'unchanged', [['policy_denied', null], ['kept_existing', 'recorded']]]);
  const first = await world(t);
  const firstRun = await runLoomInProcess(['credential-pack', 'import', '--pack', await buildPack(t, { recipient: first.recipient, entries: [ENTRY.github, ENTRY.slack] }), '--data-dir', first.dataDir, '--json'], first.deps());
  assert.deepEqual([firstRun.code, firstRun.json.status], [0, 'imported']);

  const e = await world(t);
  const enabled = await importPack(e, await buildPack(t, { recipient: e.recipient, entries: [ENTRY.github] }), {}, e.deps({ policy: ENABLED }));
  assert.deepEqual([enabled.status, outcomes(enabled), enabled.entries[0]?.state, enabled.entries[0]?.next_action], ['imported', [['github-company-read', GITHUB, 'limited', null]], 'LIMITED', 'none']);
  assert.deepEqual(e.v.github.calls, [{ secret: SECRETS.github, target: { resource: 'EXAMPLE_GITHUB_RESOURCE', capabilities: ['github.read'] } }], 'checked for github.read only');
  const [entry] = await entries(e.dataDir);
  assert.deepEqual(
    [entry?.auth_mode, entry?.channel, entry?.store_ref, entry?.credential_ref, entry?.granted_capabilities],
    ['managed_read_token', 'credential_pack', `keychain:${slot(GITHUB)}`, 'github-company-read', ['github.read']],
    'github.write is never granted from it, even when the token shows it',
  );
  assert.equal(e.store.secrets.get(slot(GITHUB)), SECRETS.github);

  // The product policy stays off: status shows it denied, verify skips it and the resolver refuses it.
  const status = await connectionsStatus(e.dataDir, NOW);
  assert.deepEqual(status.connections.find((c) => c.id === GITHUB)?.state, 'POLICY_DENIED');
  const skipped = await verifyCredentials(e.dataDir, GITHUB, e.deps());
  assert.deepEqual([skipped.results[0]?.outcome, skipped.results[0]?.reason, e.v.github.calls.length], ['skipped', 'auth_mode_not_usable', 1]);
  const loaded = await load(e.dataDir);
  const refusedGate = gateConnection(loaded, 'github', 'github.read', undefined, NOW);
  assert.equal(refusedGate.ok, false);
  // With the policy enabled the resolver uses it for reads like a local credential, never for writes; verify re-checks github.read only.
  const gate = gateConnection(loaded, 'github', 'github.read', undefined, NOW, ENABLED);
  assert.ok(gate.ok && gate.entry.channel === 'credential_pack');
  const write = gateConnection(loaded, 'github', 'github.write', undefined, NOW, ENABLED);
  assert.ok(!write.ok && write.failure.message.includes('without github.write'));
  const checked = await verifyCredentials(e.dataDir, GITHUB, e.deps({ policy: ENABLED }));
  assert.deepEqual([checked.results[0]?.outcome, checked.results[0]?.granted_capabilities], ['updated', ['github.read']]);
  assert.deepEqual(e.v.github.calls[1]?.target.capabilities, ['github.read']);
  assert.equal((await entries(e.dataDir))[0]?.expires_at, iso(30 * DAY), 're-verification keeps the pack\'s expiry');
});

test('an existing credential is kept; --replace replaces it only after the pack\'s one is verified (a failed check or store write keeps the previous one)', async (t) => {
  const w = await world(t);
  await writeIndex(w.dataDir, [slackLocal()]);
  w.store.secrets.set(slot(SLACK), OTHER_SECRET);
  const pack = await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack] });
  const before = await indexBytes(w.dataDir);

  const kept = await importPack(w, pack);
  assert.deepEqual([kept.status, outcomes(kept), kept.entries[0]?.state, kept.entries[0]?.next_action], ['unchanged', [['slack-api', SLACK, 'kept_existing', 'recorded']], 'CONNECTED', 'none']);
  assert.deepEqual([w.v.slack.calls.length, writes(w.store), w.store.secrets.get(slot(SLACK)), await indexBytes(w.dataDir)], [0, [], OTHER_SECRET, before], 'no re-entry, no overwrite');

  const rejected = await importPack(w, pack, { replace: [SLACK] }, w.deps({ verifiers: { ...w.v, slack: verifier('slack', { status: 'rejected' }) } }));
  assert.deepEqual([outcomes(rejected), rejected.entries[0]?.next_action], [[['slack-api', SLACK, 'verification_failed', 'rejected']], 'ask_administrator']);
  assert.deepEqual([writes(w.store), w.store.secrets.get(slot(SLACK)), await indexBytes(w.dataDir)], [[], OTHER_SECRET, before], 'a failed check changes nothing');

  // A store write that never lands: the previous credential is put back.
  w.store.fail.setOnce = { status: 'failed', reason: 'read_back_mismatch' };
  w.store.onSet = (account) => void w.store.secrets.set(account, 'FAKE-TRUNC');
  const failed = await importPack(w, pack, { replace: [SLACK] });
  w.store.onSet = undefined;
  assert.deepEqual(outcomes(failed), [['slack-api', SLACK, 'store_failed', 'secret_not_stored']]);
  assert.deepEqual([w.store.secrets.get(slot(SLACK)), await indexBytes(w.dataDir)], [OTHER_SECRET, before]);

  const replaced = await importPack(w, pack, { replace: [SLACK] });
  assert.deepEqual([replaced.status, outcomes(replaced)], ['imported', [['slack-api', SLACK, 'connected', null]]]);
  assert.ok(replaced.notes.some((n) => /replaced only after the new credential was verified/.test(n)));
  assert.equal(w.store.secrets.get(slot(SLACK)), SECRETS.slack);
  assert.ok(![...w.store.secrets.values()].includes(OTHER_SECRET), 'the previous secret is gone');
  const list = await entries(w.dataDir);
  assert.deepEqual([list.length, list[0]?.credential_ref, list[0]?.store_ref], [1, 'slack-api', `keychain:${slot(SLACK)}`]);
});

test('independent entries: one failing check leaves the others imported and every other connection untouched', async (t) => {
  const w = await world(t, { verifiers: { slack: verifier('slack', { status: 'rate_limited', retry_at: iso(HOUR) }) } });
  const github = slackLocal({ connection_id: GITHUB, provider: 'github', resource: 'EXAMPLE_GITHUB_RESOURCE', auth_mode: 'personal_auth', store_ref: `keychain:${slot(GITHUB)}`, granted_capabilities: ['github.read'], account: 'octo-user' });
  await writeIndex(w.dataDir, [github]);
  w.store.secrets.set(slot(GITHUB), FAKE_SECRET);
  const r = await importPack(w, await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack, ENTRY.jira] }), JIRA_ACCOUNT);
  assert.deepEqual([r.status, outcomes(r)], ['partial', [['slack-api', SLACK, 'verification_failed', 'rate_limited'], ['jira-api', JIRA, 'connected', null]]]);
  assert.deepEqual([r.entries[0]?.next_action, r.entries[0]?.state], ['import_credential_pack', 'UNCONFIGURED']);
  assert.match(r.entries[0]?.message ?? '', new RegExp(`after ${iso(HOUR)}`));
  assert.deepEqual([w.store.secrets.has(slot(SLACK)), w.store.secrets.get(slot(JIRA)), w.store.secrets.get(slot(GITHUB))], [false, SECRETS.jira, FAKE_SECRET]);
  const list = await entries(w.dataDir);
  assert.deepEqual([list.map((e) => e.connection_id), list[0]], [[GITHUB, JIRA], github]);
  const unavailable = await importPack(w, await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack] }), {}, w.deps({ verifiers: { ...w.v, slack: verifier('slack', { status: 'unavailable', reason: 'network' }) } }));
  assert.deepEqual(outcomes(unavailable), [['slack-api', SLACK, 'verification_failed', 'unavailable:network']]);
});

test('interrupted imports: a secret stored without a record is kept (no overwrite without --replace); a failed write leaves nothing behind and the import resumes', async (t) => {
  const w = await world(t);
  const pack = await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack] });
  w.store.secrets.set(slot(SLACK), OTHER_SECRET);
  const r = await importPack(w, pack);
  assert.deepEqual(outcomes(r), [['slack-api', SLACK, 'kept_existing', 'stored_without_record']]);
  assert.match(r.entries[0]?.message ?? '', /no record of.*--replace connection\.slack.*loom connections forget connection\.slack --confirm/);
  assert.deepEqual([writes(w.store), w.store.secrets.get(slot(SLACK)), await indexBytes(w.dataDir), w.v.slack.calls.length], [[], OTHER_SECRET, null, 0]);
  assert.equal((await importPack(w, pack, { replace: [SLACK] })).status, 'imported');
  assert.equal(w.store.secrets.get(slot(SLACK)), SECRETS.slack);

  const fresh = await world(t);
  const again = await buildPack(t, { recipient: fresh.recipient, entries: [ENTRY.slack] });
  fresh.store.fail.setOnce = { status: 'failed', reason: 'timed_out' };
  fresh.store.onSet = (account) => void fresh.store.secrets.set(account, 'FAKE-PARTIAL');
  const interrupted = await importPack(fresh, again);
  fresh.store.onSet = undefined;
  assert.deepEqual(outcomes(interrupted), [['slack-api', SLACK, 'store_failed', 'secret_not_stored']]);
  assert.deepEqual([fresh.store.secrets.has(slot(SLACK)), await indexBytes(fresh.dataDir)], [false, null], 'restored: nothing left without a record');
  const resumed = await importPack(fresh, again);
  assert.deepEqual([resumed.status, (await entries(fresh.dataDir)).length], ['imported', 1]);
});

test('Jira: identity_required without --account; the account must be the credential\'s; --account is validated before the pack is read', async (t) => {
  const w = await world(t);
  const pack = await buildPack(t, { recipient: w.recipient, entries: [ENTRY.jira] });
  const without = await importPack(w, pack);
  assert.deepEqual([outcomes(without), without.entries[0]?.next_action], [[['jira-api', JIRA, 'identity_required', null]], 'import_credential_pack']);
  assert.match(without.entries[0]?.message ?? '', /--account connection\.jira=<the account's email>/);
  assert.equal(w.v.jira.calls.length, 0);
  const mismatch = await importPack(w, pack, { accounts: [{ connection_id: JIRA, identity: 'someone@example.com' }] });
  assert.deepEqual(outcomes(mismatch), [['jira-api', JIRA, 'verification_failed', 'account_mismatch']]);
  assert.equal(w.store.secrets.has(slot(JIRA)), false);
  assert.equal((await importPack(w, pack, JIRA_ACCOUNT)).status, 'imported');
  assert.equal((await entries(w.dataDir))[0]?.account, EMAIL);

  const fresh = await world(t);
  const cases: Array<[Partial<ImportRequest>, string[]]> = [
    [{ accounts: [{ connection_id: SLACK, identity: 'U1' }] }, ['identity_not_applicable']],
    [{ accounts: [{ connection_id: 'connection.unknown', identity: EMAIL }] }, ['connection_unknown']],
    [{ accounts: [{ connection_id: JIRA, identity: ' padded ' }] }, ['text_invalid']],
    [{ accounts: [{ connection_id: JIRA, identity: 'a:b' }] }, ['identity_invalid']],
    [{ accounts: [{ connection_id: JIRA, identity: EMAIL }, { connection_id: JIRA, identity: EMAIL }] }, ['duplicate_value']],
    [{ replace: ['connection.unknown'] }, ['connection_unknown']],
    [{ replace: [SLACK, SLACK] }, ['duplicate_value']],
  ];
  for (const [over, expected] of cases) {
    fresh.store.calls.length = 0;
    const r = await importPack(fresh, join(await tempDir(t, 'never'), 'pack'), over);
    assert.deepEqual([r.status, rules(r), fresh.store.ops()], ['refused', expected, []], JSON.stringify(over));
  }
});

test('inspect: the pack checks and each entry\'s plan; it decrypts nothing (a payload that is not age at all passes), reads only the recipient key and changes nothing', async (t) => {
  const w = await world(t);
  await writeIndex(w.dataDir, [slackLocal()]);
  const pack = await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack, ENTRY.jira, ENTRY.github, ENTRY.docs], ciphertext: randomBytes(300) });
  const before = await treeDigest(w.dataDir);
  const r = await inspectCredentialPack(w.dataDir, pack, w.deps());
  assert.equal(r.status, 'verified', JSON.stringify(r.errors));
  assert.deepEqual(r.recipient, { organization_id: ORG, fingerprint: w.fingerprint });
  assert.deepEqual(
    r.entries.map((e) => [e.credential_ref, e.connection_id, e.outcome, e.state, e.next_action]),
    [
      ['slack-api', SLACK, 'importable', 'CONNECTED', 'import_credential_pack'],
      ['jira-api', JIRA, 'identity_required', 'UNCONFIGURED', 'import_credential_pack'],
      ['github-company-read', GITHUB, 'policy_denied', 'UNCONFIGURED', 'enter_credential'],
      ['docs-api', DOCS, 'unsupported_provider', 'UNCONFIGURED', 'ask_administrator'],
    ],
  );
  assert.match(r.entries[0]?.message ?? '', /already has a credential, which stays unless --replace connection\.slack/);
  assert.deepEqual([r.entries[0]?.auth_type, r.entries[0]?.permissions, r.entries[0]?.expires_at], ['api_key', ['read'], iso(30 * DAY)]);
  assert.deepEqual([w.store.ops(), calls(w), await treeDigest(w.dataDir)], [['available', `get ${RECIPIENT_ACCOUNT}`], 0, before]);
  assert.ok(r.notes.includes(RECIPIENT_ID_NOTE));
  assert.deepEqual(rules(await importPack(w, pack)), ['payload_undecryptable'], 'import does decrypt it');
  const tampered = await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack], keyId: 'another-key' });
  assert.deepEqual(rules(await inspectCredentialPack(w.dataDir, tampered, w.deps())), ['issuer_key_mismatch']);
});


test('pack directory: Finder metadata (exactly the five names) is ignored, never opened, and named in a note; any other entry names itself and the remedy', async (t) => {
  const w = await world(t);
  const outside = join(await tempDir(t, 'outside'), 'secret.txt');
  await writeFile(outside, FAKE_SECRET);
  const pack = await buildPack(t, {
    recipient: w.recipient,
    entries: [ENTRY.slack],
    after: async (d) => {
      // A FIFO would block a read, a dangling or outside link would fail or leak a stat: none is touched.
      mkfifo(join(d, '.DS_Store'));
      await symlink(join(d, 'nowhere'), join(d, '._.DS_Store'));
      await mkdir(join(d, '._manifest.json'));
      await writeFile(join(d, '._manifest.sig'), 'x');
      await symlink(outside, join(d, '._payload.age'));
    },
  });
  const inspected = await inspectCredentialPack(w.dataDir, pack, w.deps());
  const r = await importPack(w, pack);
  for (const x of [inspected, r]) assert.ok(x.notes.some((n) => n.startsWith(`ignored ${[...IGNORED_ENTRIES].sort().join(', ')} in the Credential Pack directory`)), JSON.stringify(x.notes));
  assert.deepEqual([inspected.status, r.status], ['verified', 'imported']);
  const extra = await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack], after: (d) => writeFile(join(d, 'notes.txt'), 'x') });
  const refused = await importPack(w, extra);
  assert.match(refused.errors[0]?.message ?? '', /unexpected entry "notes\.txt" in the Credential Pack directory; it must hold exactly manifest\.json, manifest\.sig and payload\.age: copy those three files into a new, empty folder and import that one/);
});

test('recipient init never updates the slot: another data directory\'s key created at the same moment is kept and shown (keychain and secret-tool); cleanup removes only this run\'s own identity', async (t) => {
  const w = await world(t);
  const other = await generateX25519Identity();
  const otherRecipient = await identityToRecipient(other);
  // macOS: another LOOM data directory creates the item between the look and the add (no -U, so a duplicate).
  const security = fakeSecurity();
  const item = `${SECRET_SERVICE}\u0000${RECIPIENT_ACCOUNT}`;
  const racing: CommandRunner = async (file, args, options) => {
    if (args[0] === '-i' && !security.items.has(item)) security.items.set(item, other);
    return security(file, args, options);
  };
  const keychain = await recipientInit(w.dataDir, { store: keychainStore(racing, async () => true) });
  assert.deepEqual([keychain.status, rules(keychain), keychain.recipient, keychain.fingerprint], ['refused', ['recipient_key_exists'], otherRecipient, sha256(otherRecipient)]);
  assert.equal(security.items.get(item), other, 'the other key is intact');
  assert.ok(security.calls.some((c) => c.args[0] === '-i' && !securityWords(c.stdin ?? '').includes('-U')), 'created without -U');
  assert.ok(!security.calls.some((c) => c.args[0] === 'delete-generic-password'));
  // Linux: secret-tool has no create-only store; another process's value right after ours shows in the read-back.
  const items = new Map<string, string>();
  const tool = fakeRunner((call) => {
    const account = call.args[call.args.indexOf('account') + 1] ?? '';
    if (call.args[0] === 'store') {
      items.set(account, call.stdin ?? '');
      items.set(account, other);
      return { code: 0 };
    }
    if (call.args[0] === 'lookup') {
      const v = items.get(account);
      return v === undefined ? { code: 1 } : { code: 0, stdout: v };
    }
    if (call.args[0] === 'clear') items.delete(account);
    return { code: 0 };
  });
  const linux = await recipientInit(w.dataDir, { store: secretServiceStore(tool, async () => true) });
  assert.deepEqual([linux.status, rules(linux), linux.recipient], ['refused', ['recipient_key_exists'], otherRecipient]);
  assert.deepEqual([items.get(RECIPIENT_ACCOUNT), tool.calls.some((c) => c.args[0] === 'clear')], [other, false], 'reported, nothing deleted');
  // A failed create: a value that is exactly this run's identity is removed, anyone else's stays.
  const mine = new FakeStore();
  mine.onCreate = (account, secret) => void mine.secrets.set(account, secret);
  mine.fail.create = { status: 'failed', reason: 'timed_out' };
  assert.deepEqual(rules(await recipientInit(w.dataDir, { store: mine })), ['recipient_key_not_stored']);
  assert.deepEqual([mine.secrets.has(RECIPIENT_ACCOUNT), mine.ops().includes(`delete ${RECIPIENT_ACCOUNT}`)], [false, true]);
  const theirs = new FakeStore();
  theirs.onCreate = (account) => void theirs.secrets.set(account, other);
  theirs.fail.create = { status: 'failed', reason: 'command_failed' };
  assert.deepEqual(rules(await recipientInit(w.dataDir, { store: theirs })), ['recipient_key_not_stored']);
  assert.deepEqual([theirs.secrets.get(RECIPIENT_ACCOUNT), theirs.ops().some((o) => o.startsWith('delete'))], [other, false]);
  const unreadable = new FakeStore();
  unreadable.fail.get = { status: 'failed', reason: 'timed_out' };
  assert.deepEqual([rules(await recipientInit(w.dataDir, { store: unreadable })), writes(unreadable)], [['recipient_key_unreadable'], []]);
});

test('recipient remove --organization: the key of an organization that is no longer active (validated; refused when nothing is stored); show and init keep to the active one', async (t) => {
  const w = await world(t);
  const old = await generateX25519Identity();
  w.store.secrets.set('old-company/@recipient-key', old);
  const run = (...args: string[]) => runLoomInProcess(['credential-pack', 'recipient', ...args, '--data-dir', w.dataDir], w.deps());
  const removed = await run('remove', '--organization', 'old-company', '--confirm', '--json');
  assert.deepEqual([removed.code, removed.json.status, removed.json.organization_id, removed.json.fingerprint], [0, 'removed', 'old-company', sha256(await identityToRecipient(old))]);
  assert.deepEqual([w.store.secrets.has('old-company/@recipient-key'), w.store.secrets.get(RECIPIENT_ACCOUNT)], [false, w.identity], 'the active organization\'s key stays');
  const again = await run('remove', '--organization', 'old-company', '--confirm', '--json');
  assert.deepEqual([again.code, again.json.errors.map((e: { rule: string }) => e.rule)], [1, ['recipient_key_missing']]);
  assert.deepEqual(rules(await recipientRemove(w.dataDir, { store: w.store }, {}, 'Old Company')), ['organization_invalid']);
  for (const args of [['remove', '--organization', '', '--confirm'], ['show', '--organization', 'old-company'], ['init', '--organization', 'old-company']]) assert.equal((await run(...args)).code, 2, args.join(' '));
  // No active pack is needed for it.
  const bare = join(await tempDir(t, 'bare'), 'data');
  const store = new FakeStore();
  store.secrets.set('old-company/@recipient-key', old);
  assert.equal((await recipientRemove(bare, { store }, {}, 'old-company')).status, 'removed');
});

test('credential_ref drift: a pack credential whose connection now names another credential_ref is UNCONFIGURED, skipped by verify, refused by the resolver, and replaced only with consent', async (t) => {
  const w = await world(t);
  assert.equal((await importPack(w, await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack] }))).status, 'imported');
  await installPack(await variantPack(t, (dir) => mutateModule(dir, SLACK, (m) => void ((m.data as { credential_ref: string }).credential_ref = 'slack-api-2')), 2), w.dataDir);
  const view = (await connectionsStatus(w.dataDir, NOW)).connections.find((c) => c.id === SLACK);
  assert.deepEqual([view?.state, view?.reasons, view?.next_action], ['UNCONFIGURED', ['credential_ref_changed'], 'import_credential_pack']);
  const verified = await verifyCredentials(w.dataDir, SLACK, w.deps());
  assert.deepEqual([verified.results[0]?.outcome, verified.results[0]?.reason, w.v.slack.calls.length], ['skipped', 'credential_ref_changed', 1]);
  const gate = gateConnection(await load(w.dataDir), 'slack', 'slack.read', undefined, NOW);
  assert.ok(!gate.ok && gate.failure.next_action === 'import_credential_pack' && gate.failure.message.includes('state UNCONFIGURED'));
  const renewed = await buildPack(t, { recipient: w.recipient, entries: [{ ...ENTRY.slack, credential_ref: 'slack-api-2' }] });
  const kept = await importPack(w, renewed);
  assert.deepEqual([kept.status, outcomes(kept), kept.entries[0]?.next_action], ['nothing_imported', [['slack-api-2', SLACK, 'kept_existing', 'replace_required']], 'import_credential_pack']);
  assert.match(kept.entries[0]?.message ?? '', /does not work now.*--replace connection\.slack/);
  const replaced = await importPack(w, renewed, { replace: [SLACK] });
  assert.deepEqual([replaced.status, (await entries(w.dataDir))[0]?.credential_ref], ['imported', 'slack-api-2']);
});

test('a kept credential that does not work (revoked, expired, needs consent) asks for --replace; a working one, also a stale one, is settled', async (t) => {
  for (const [name, existing, state] of [
    ['revoked', slackLocal({ result: 'revoked', granted_capabilities: [] }), 'REVOKED'],
    ['expired', slackLocal({ expires_at: iso(-1) }), 'EXPIRED'],
    ['needs consent', slackLocal({ result: 'needs_consent', granted_capabilities: [] }), 'NEEDS_CONSENT'],
  ] as Array<[string, IndexEntry, string]>) {
    const w = await world(t);
    await writeIndex(w.dataDir, [existing]);
    w.store.secrets.set(slot(SLACK), OTHER_SECRET);
    const r = await importPack(w, await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack] }));
    assert.deepEqual([r.status, outcomes(r), r.entries[0]?.state, r.entries[0]?.next_action], ['nothing_imported', [['slack-api', SLACK, 'kept_existing', 'replace_required']], state, 'import_credential_pack'], name);
    assert.match(r.entries[0]?.message ?? '', /--replace connection\.slack/, name);
    assert.deepEqual([w.v.slack.calls.length, w.store.secrets.get(slot(SLACK))], [0, OTHER_SECRET], name);
  }
  // CPS/08 repeat import: the same pack again 8 days later finds its credential working but its check
  // stale (older than VERIFICATION_TTL_DAYS): kept as recorded, settled, re-checked with verify.
  const w = await world(t);
  const pack = await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack], manifest: (m) => void (m['expires_at'] = iso(30 * DAY)) });
  assert.equal((await importPack(w, pack)).status, 'imported');
  const later = w.deps({ now: () => new Date(NOW.getTime() + 8 * DAY) });
  const again = await importPack(w, pack, {}, later);
  assert.deepEqual([again.status, outcomes(again), again.entries[0]?.state, again.entries[0]?.next_action], ['unchanged', [['slack-api', SLACK, 'kept_existing', 'recorded']], 'CONNECTED', 'reverify']);
  assert.match(again.entries[0]?.message ?? '', /working credential.*run loom connections verify connection\.slack/);
  const cli = await runLoomInProcess(['credential-pack', 'import', '--pack', pack, '--data-dir', w.dataDir, '--json'], later);
  assert.deepEqual([cli.code, cli.json.status], [0, 'unchanged']);
  assert.equal(w.v.slack.calls.length, 1, 'kept: not checked again by the import');
});

test('replay: a pack older than the one a credential came from never replaces it, with or without --replace; the same pack again is a harmless re-verified replace', async (t) => {
  const w = await world(t);
  const current = await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack] });
  assert.equal((await importPack(w, current)).status, 'imported');
  const before = await indexBytes(w.dataDir);
  const OLD_ID = 'credential-2026-000';
  const older = await buildPack(t, { recipient: w.recipient, entries: [{ ...ENTRY.slack, secret: OTHER_SECRET }], manifest: (m) => Object.assign(m, { pack_id: OLD_ID, issued_at: iso(-2 * HOUR) }), payload: (p) => void (p['pack_id'] = OLD_ID) });
  // inspect runs the same check: the older pack is shown as older_pack, the current one as importable.
  const inspected = await inspectCredentialPack(w.dataDir, older, w.deps());
  assert.deepEqual([inspected.status, inspected.entries[0]?.outcome, inspected.entries[0]?.connection_id], ['verified', 'older_pack', SLACK]);
  assert.match(inspected.entries[0]?.message ?? '', /never replaces it/);
  assert.equal((await inspectCredentialPack(w.dataDir, current, w.deps())).entries[0]?.outcome, 'importable');
  for (const over of [{}, { replace: [SLACK] }]) {
    const r = await importPack(w, older, over);
    assert.deepEqual([r.status, outcomes(r), r.entries[0]?.expires_at], ['nothing_imported', [['slack-api', SLACK, 'older_pack', null]], iso(10 * DAY)], JSON.stringify(over));
    assert.match(r.entries[0]?.message ?? '', new RegExp(`newer Credential Pack \\(${PACK_ID}, issued ${iso(-HOUR)}\\).*never replaces it`));
  }
  assert.deepEqual([w.v.slack.calls.length, w.store.secrets.get(slot(SLACK)), await indexBytes(w.dataDir)], [1, SECRETS.slack, before], 'never checked, nothing changed');
  const same = await importPack(w, current, { replace: [SLACK] });
  assert.deepEqual([same.status, outcomes(same), w.v.slack.calls.length], ['imported', [['slack-api', SLACK, 'connected', null]], 2]);
  // The index keeps the pack origin together and only with a credential_ref.
  const parse = (over: Record<string, unknown>): boolean => parseCredentialIndex({ format: '1', connections: [{ ...slackLocal(), ...over }] }).ok;
  assert.deepEqual(
    [parse({ credential_ref: 'slack-api', pack_id: PACK_ID, pack_issued_at: iso(0) }), parse({ credential_ref: 'slack-api', pack_id: PACK_ID }), parse({ pack_id: PACK_ID, pack_issued_at: iso(0) }), parse({ credential_ref: 'slack-api', pack_id: PACK_ID, pack_issued_at: '2026-11-27' })],
    [true, false, false, false],
  );
  const managed = slackLocal({ connection_id: GITHUB, provider: 'github', resource: 'EXAMPLE_GITHUB_RESOURCE', auth_mode: 'managed_read_token', channel: 'credential_pack', granted_capabilities: ['github.read'], store_ref: `keychain:${slot(GITHUB)}` });
  assert.deepEqual([parseCredentialIndex({ format: '1', connections: [managed] }).ok, parseCredentialIndex({ format: '1', connections: [{ ...managed, credential_ref: 'github-company-read' }] }).ok], [false, true], 'a credential_pack entry needs its credential_ref');
});

test('a managed read token is imported only with read permissions (CPS/08); after rate_limited a provider is not asked again in the same import', async (t) => {
  const e = await world(t);
  for (const permissions of [['contents:write'], [], ['contents:read', 'administration:write'], ['read'], ['Contents:read']]) {
    const r = await importPack(e, await buildPack(t, { recipient: e.recipient, entries: [{ ...ENTRY.github, permissions }] }), {}, e.deps({ policy: ENABLED }));
    assert.deepEqual([r.status, outcomes(r), r.entries[0]?.next_action], ['nothing_imported', [['github-company-read', GITHUB, 'policy_denied', 'permission_not_allowed']], 'ask_administrator'], JSON.stringify(permissions));
    assert.match(r.entries[0]?.message ?? '', /Ask your administrator for a pack that declares read-only permissions/);
  }
  const writeOnly = await buildPack(t, { recipient: e.recipient, entries: [{ ...ENTRY.github, permissions: ['contents:write'] }] });
  const cli = await runLoomInProcess(['credential-pack', 'import', '--pack', writeOnly, '--data-dir', e.dataDir, '--json'], e.deps({ policy: ENABLED }));
  assert.deepEqual([cli.code, cli.json.status], [1, 'nothing_imported'], 'not settled: it needs a reissued pack');
  assert.deepEqual([e.v.github.calls.length, e.store.secrets.has(slot(GITHUB))], [0, false], 'decided before the secret is used');

  const pack = await variantPack(t, (dir) => writeModule(dir, connectionModule('connection.slack-two', { provider: 'slack', resource: 'two.slack.com', auth_modes: ['api_key'], capabilities: ['slack.read'], credential_ref: 'slack-two' })));
  const w = await world(t, { pack, verifiers: { slack: verifier('slack', { status: 'rate_limited', retry_at: iso(HOUR) }) } });
  const r = await importPack(w, await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack, { ...ENTRY.slack, credential_ref: 'slack-two', resource: 'two.slack.com', secret: 'FAKE-TWO-9' }] }));
  assert.deepEqual(outcomes(r), [['slack-api', SLACK, 'verification_failed', 'rate_limited'], ['slack-two', 'connection.slack-two', 'verification_failed', 'rate_limited']]);
  assert.equal(w.v.slack.calls.length, 1, 'one request to the provider');
  assert.match(r.entries[1]?.message ?? '', new RegExp(`earlier in this import.*no request was sent.*after ${iso(HOUR)}`));
});

test('inspect refuses an invalid credential index as import does, before anything is read', async (t) => {
  const w = await world(t);
  await writeFile(indexPath(w.dataDir), 'not json');
  const pack = await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack] });
  for (const r of [await inspectCredentialPack(w.dataDir, pack, w.deps()), await importPack(w, pack)]) assert.deepEqual([r.status, rules(r)], ['refused', ['index_invalid']]);
  assert.deepEqual(w.store.ops(), []);
});

test('the work under the lock re-checks: a secret stored meanwhile is kept, a pack changed meanwhile or a full index stores nothing; other organizations\' entries stay', async (t) => {
  const store = new FakeStore();
  const a = await world(t, { store, verifiers: { slack: verifier('slack', () => (store.secrets.set(slot(SLACK), OTHER_SECRET), VERIFIED_BY.slack)) } });
  const r = await importPack(a, await buildPack(t, { recipient: a.recipient, entries: [ENTRY.slack] }));
  assert.deepEqual([outcomes(r), r.entries[0]?.next_action], [[['slack-api', SLACK, 'kept_existing', 'stored_without_record']], 'import_credential_pack']);
  assert.match(r.entries[0]?.message ?? '', /--replace connection\.slack/);
  assert.deepEqual([store.secrets.get(slot(SLACK)), await indexBytes(a.dataDir)], [OTHER_SECRET, null]);

  const moved = await variantPack(t, (dir) => mutateModule(dir, SLACK, (m) => void ((m.data as { credential_ref: string }).credential_ref = 'slack-api-2')), 2);
  let b: World | undefined;
  b = await world(t, { verifiers: { slack: verifier('slack', async () => (await installPack(moved, (b as World).dataDir), VERIFIED_BY.slack)) } });
  const changed = await importPack(b, await buildPack(t, { recipient: b.recipient, entries: [ENTRY.slack] }));
  assert.deepEqual(outcomes(changed), [['slack-api', SLACK, 'store_failed', 'pack_changed']]);
  assert.deepEqual([b.store.secrets.has(slot(SLACK)), await indexBytes(b.dataDir)], [false, null]);

  const c = await world(t);
  const others = Array.from({ length: 256 }, (_, i) => slackLocal({ organization_id: 'other-company', connection_id: `connection.c${i}`, store_ref: `keychain:other-company/connection.c${i}` }));
  await writeIndex(c.dataDir, others);
  const before = await indexBytes(c.dataDir);
  const full = await importPack(c, await buildPack(t, { recipient: c.recipient, entries: [ENTRY.slack] }));
  assert.deepEqual([outcomes(full), c.store.secrets.has(slot(SLACK)), await indexBytes(c.dataDir)], [[['slack-api', SLACK, 'store_failed', 'index_full']], false, before]);

  const d = await world(t);
  const foreign = slackLocal({ organization_id: 'other-company', store_ref: 'keychain:other-company/connection.slack' });
  await writeIndex(d.dataDir, [foreign]);
  const imported = await importPack(d, await buildPack(t, { recipient: d.recipient, entries: [ENTRY.slack] }));
  assert.deepEqual(outcomes(imported), [['slack-api', SLACK, 'connected', null]], 'another organization\'s entry is not this one\'s credential');
  const list = await entries(d.dataDir);
  assert.deepEqual([list.length, list[0]], [2, foreign]);
});

// ---------------------------------------------------------------------------------------------
// the rest of Core

async function mcpSession(t: TestContext, deps: Parameters<typeof createLoomMcpServer>[0], dataDir: string): Promise<(name: string, args: Record<string, unknown>) => Promise<any>> {
  const [client, server] = InMemoryTransport.createLinkedPair();
  const waiting = new Map<number, (m: any) => void>();
  client.onmessage = (m: any) => {
    const done = waiting.get(m.id);
    if (done !== undefined) {
      waiting.delete(m.id);
      done(m);
    }
  };
  await client.start();
  const handle = serveStdio(() => createLoomMcpServer(deps, dataDir), { transport: server });
  t.after(() => handle.close());
  let next = 0;
  const request = (method: string, params: Record<string, unknown>): Promise<any> =>
    new Promise((resolve) => {
      next += 1;
      waiting.set(next, resolve);
      void client.send({ jsonrpc: '2.0', id: next, method, params } as JSONRPCMessage);
    });
  await request('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
  await client.send({ jsonrpc: '2.0', method: 'notifications/initialized' } as JSONRPCMessage);
  return async (name, args) => (await request('tools/call', { name, arguments: args })).result.structuredContent;
}

test('the resolver uses a credential from a Credential Pack for a read tool like a local one (fake Jira on 127.0.0.1)', async (t) => {
  const w = await world(t);
  assert.equal((await importPack(w, await buildPack(t, { recipient: w.recipient, entries: [ENTRY.jira] }), JIRA_ACCOUNT)).status, 'imported');
  const api = await fakeApi(t, (req) => (req.path === '/rest/api/3/search/jql' ? { body: { issues: [], isLast: true } } : { status: 404, body: {} }));
  const http = { allowHttpLoopback: true, sleep: async () => undefined, now: () => NOW };
  const call = await mcpSession(t, { store: w.store, gh: fakeGh(), now: () => NOW, jira: { baseUrl: api.base, ...http } }, w.dataDir);
  const r = await call('jira_search_issues', { jql: 'project = AI' });
  assert.equal(r.status, 'ok', JSON.stringify(r));
  assert.equal(api.requests[0]?.headers.authorization, `Basic ${Buffer.from(`${EMAIL}:${SECRETS.jira}`).toString('base64')}`, 'the pack\'s credential with the recorded account');
  assert.ok(!JSON.stringify(r).includes(SECRETS.jira));
});

test('resolver hints for a credential from a Credential Pack: a new pack from the administrator, never connections add', async (t) => {
  const w = await world(t);
  assert.equal((await importPack(w, await buildPack(t, { recipient: w.recipient, entries: [ENTRY.jira] }), JIRA_ACCOUNT)).status, 'imported');
  const api = await fakeApi(t, () => ({ status: 401, body: {} }));
  const http = { allowHttpLoopback: true, sleep: async () => undefined, now: () => NOW };
  const call = await mcpSession(t, { store: w.store, gh: fakeGh(), now: () => NOW, jira: { baseUrl: api.base, ...http } }, w.dataDir);
  w.store.secrets.delete(slot(JIRA));
  const missing = await call('jira_search_issues', { jql: 'project = AI' });
  assert.deepEqual([missing.error.type, missing.error.next_action], ['AUTH_REQUIRED', 'ask_administrator']);
  assert.ok(missing.error.message.includes('ask your administrator for a new Credential Pack and import it (loom credential-pack import --pack <dir> --replace connection.jira)') && !missing.error.message.includes('connections add'), missing.error.message);
  w.store.secrets.set(slot(JIRA), SECRETS.jira);
  // A 401: the tool's AUTH_REQUIRED names the administrator and a new pack, as state.ts does for it.
  const refused = await call('jira_search_issues', { jql: 'project = AI' });
  assert.deepEqual([refused.error.type, refused.error.next_action], ['AUTH_REQUIRED', 'ask_administrator']);
  assert.match(refused.error.message, /^Jira did not accept the credential of connection\.jira .*\. Next: ask your administrator for a new Credential Pack and import it \(loom credential-pack import --pack <dir> --replace connection\.jira\)$/);
  assert.ok(!refused.error.message.includes('connections add'));
  const after = await call('jira_search_issues', { jql: 'project = AI' });
  assert.deepEqual([after.error.type, after.error.next_action], ['CAPABILITY_UNAVAILABLE', 'ask_administrator'], 'the re-check recorded it revoked; the administrator renews it');
  assert.equal((await entries(w.dataDir))[0]?.result, 'revoked');

  // The same for a Slack credential from a pack (Slack's own refusal: HTTP 401 on the read).
  const s = await world(t, { verifiers: { slack: verifier('slack', { ...VERIFIED_BY.slack, account: `T0123ABCDE/${SLACK_USER}` }) } });
  assert.equal((await importPack(s, await buildPack(t, { recipient: s.recipient, entries: [ENTRY.slack] }))).status, 'imported');
  const slackApi = await fakeApi(t, () => ({ status: 401, body: { ok: false, error: 'invalid_auth' } }));
  const slackCall = await mcpSession(t, { store: s.store, gh: fakeGh(), now: () => NOW, slack: { baseUrl: `${slackApi.base}/api`, ...http } }, s.dataDir);
  const slackRefused = await slackCall('slack_search_messages', { query: 'deploy' });
  assert.deepEqual([slackRefused.error.type, slackRefused.error.next_action], ['AUTH_REQUIRED', 'ask_administrator']);
  assert.match(slackRefused.error.message, /^Slack did not accept the credential of connection\.slack .*Next: ask your administrator for a new Credential Pack and import it \(loom credential-pack import --pack <dir> --replace connection\.slack\)$/);
  assert.ok(!slackRefused.error.message.includes('connections add'));
});

test('state: a credential from a Credential Pack is renewed by the administrator whatever its channel', () => {
  const c = { provider: 'slack', resource: DOMAIN, auth_modes: ['api_key'], capabilities: ['slack.read', 'slack.notify'], credential_ref: 'slack-api' };
  const pack = slackLocal({ credential_ref: 'slack-api' });
  for (const [entry, state] of [
    [{ ...pack, expires_at: iso(-1) }, 'EXPIRED'],
    [{ ...pack, result: 'revoked', granted_capabilities: [] }, 'REVOKED'],
    [{ ...pack, result: 'expired', granted_capabilities: [] }, 'EXPIRED'],
    [{ ...pack, result: 'invalid', granted_capabilities: [] }, 'INVALID'],
  ] as Array<[IndexEntry, string]>) {
    assert.deepEqual([connectionState(c, entry, NOW).state, connectionState(c, entry, NOW).next_action], [state, 'ask_administrator'], state);
    const { credential_ref: _ref, ...own } = entry;
    assert.equal(connectionState(c, own, NOW).next_action, 'reauthenticate', `${state} of the user's own credential`);
  }
  assert.deepEqual([connectionState(c, pack, NOW).state, connectionState(c, pack, NOW).next_action], ['CONNECTED', 'none']);
  // Never "enter a credential" for one from a pack: consent, a changed resource or mode go through the administrator.
  const s = (conn: typeof c | Omit<typeof c, 'credential_ref'>, e: IndexEntry): [string, string, string[]] => {
    const r = connectionState(conn, e, NOW);
    return [r.state, r.next_action, r.reasons];
  };
  assert.deepEqual(s(c, { ...pack, result: 'needs_consent', granted_capabilities: [] }), ['NEEDS_CONSENT', 'import_credential_pack', ['result_needs_consent']]);
  assert.deepEqual(s({ ...c, resource: 'other.slack.com' }, pack), ['UNCONFIGURED', 'import_credential_pack', ['resource_changed']]);
  // credential_ref drift (CPS/03, /07): the pack's connection now names another reference, or none.
  assert.deepEqual(s({ ...c, credential_ref: 'slack-api-2' }, pack), ['UNCONFIGURED', 'import_credential_pack', ['credential_ref_changed']]);
  const { credential_ref: _none, ...unreferenced } = c;
  assert.deepEqual(s(unreferenced, pack), ['UNCONFIGURED', 'import_credential_pack', ['credential_ref_changed']]);
  assert.deepEqual(s(unreferenced, { ...pack, credential_ref: undefined } as unknown as IndexEntry).slice(0, 2), ['CONNECTED', 'none'], 'the user\'s own credential has no reference to drift');
});

test('forget and reset remove a pack credential\'s secret but never the recipient key; an interrupted managed-token import is cleaned up too', async (t) => {
  const w = await world(t);
  assert.equal((await importPack(w, await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack, ENTRY.jira] }), JIRA_ACCOUNT)).status, 'imported');
  const jiraEntry = (await entries(w.dataDir)).find((e) => e.connection_id === JIRA);
  const forgot = await forgetConnection(w.dataDir, SLACK, { store: w.store });
  assert.equal(forgot.status, 'forgotten');
  assert.deepEqual([w.store.secrets.has(slot(SLACK)), w.store.secrets.get(RECIPIENT_ACCOUNT)], [false, w.identity]);
  assert.deepEqual([await entries(w.dataDir), w.store.secrets.get(slot(JIRA))], [[jiraEntry], SECRETS.jira], 'the other connection stays as it was');
  const reset = await resetIndex(w.dataDir, { store: w.store });
  assert.equal(reset.status, 'reset');
  assert.ok(reset.notes.includes(RECIPIENT_KEY_UNTOUCHED));
  assert.deepEqual([...w.store.secrets.keys()], [RECIPIENT_ACCOUNT]);
  assert.ok(!w.store.ops().some((o) => o === `delete ${RECIPIENT_ACCOUNT}`));
  assert.equal((await recipientShow(w.dataDir, { store: w.store })).fingerprint, w.fingerprint);

  const managedOnly = await activatableVariant(t, signer, 1, (dir) => mutateModule(dir, GITHUB, (m) => void ((m.data as { auth_modes: string[] }).auth_modes = ['managed_read_token'])));
  const m = await world(t, { pack: managedOnly });
  m.store.secrets.set(slot(GITHUB), SECRETS.github);
  const cleaned = await forgetConnection(m.dataDir, GITHUB, { store: m.store });
  assert.equal(cleaned.status, 'forgotten');
  assert.match(cleaned.notes[0] ?? '', /held a credential LOOM had left for it/);
  assert.deepEqual([...m.store.secrets.keys()], [RECIPIENT_ACCOUNT]);
});

test('CLI in-process: import and inspect in JSON and human form; usage errors; pack text is clipped and escaped', async (t) => {
  const w = await world(t);
  const pack = await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack, ENTRY.jira], manifest: (m) => void (m['recipient_id'] = `EMP‮${'x'.repeat(300)}`), payload: (p) => void (p['recipient_id'] = `EMP‮${'x'.repeat(300)}`) });
  const run = (...args: string[]) => runLoomInProcess(['credential-pack', ...args, '--data-dir', w.dataDir], w.deps());
  const inspected = await run('inspect', '--pack', pack, '--json');
  assert.deepEqual([inspected.code, inspected.json.status], [0, 'verified']);
  assert.ok(inspected.json.pack.recipient_id.length <= 128 && !inspected.json.pack.recipient_id.includes('‮'));
  const human = await run('inspect', '--pack', pack);
  assert.match(human.stdout, /^credential-pack inspect: verified\nCredential Pack: credential-2026-001 \(organization example-company, recipient EMPx+…, issuer key cred-issuer/);
  const imported = await run('import', '--pack', pack, '--account', `${JIRA}=${EMAIL}`, '--json');
  assert.deepEqual([imported.code, imported.json.status, imported.json.entries.map((e: { outcome: string }) => e.outcome)], [0, 'imported', ['connected', 'connected']]);
  const repeat = await run('import', '--pack', pack, '--account', `${JIRA}=${EMAIL}`);
  assert.equal(repeat.code, 0, 'everything kept is not an error');
  assert.match(repeat.stdout, /credential-pack import: unchanged[\s\S]*slack-api \(slack\) -> connection\.slack: kept_existing \(recorded\); state CONNECTED; next: none\n    expires 2026-12-07T12:00:00\.000Z/);
  assert.match(repeat.stdout, /Note: LOOM neither deletes nor keeps the delivered Credential Pack files/);
  const failing = await runLoomInProcess(['credential-pack', 'import', '--pack', pack, '--replace', SLACK, '--data-dir', w.dataDir], w.deps({ verifiers: { ...w.v, slack: verifier('slack', { status: 'rejected' }) } }));
  assert.equal(failing.code, 1, 'a failed entry');
  for (const [args, message] of [
    [['import'], /needs --pack/],
    [['import', '--pack', pack, '--account', 'connection.jira'], /--account takes <connection-id>=<account>/],
    [['import', '--pack', pack, '--account', '=x'], /--account takes/],
    [['import', '--pack', pack, '--replace', ''], /--replace needs a connection id/],
    [['import', '--pack', pack, '--confirm'], /--confirm is not valid for credential-pack import/],
    [['inspect', '--pack', pack, '--replace', SLACK], /--replace is not valid for credential-pack inspect/],
    [['recipient'], /expected credential-pack recipient init\|show\|remove/],
    [['recipient', 'rotate'], /unknown command "credential-pack recipient rotate"/],
    [['export'], /unknown command "credential-pack export"/],
  ] as Array<[string[], RegExp]>) {
    const r = await run(...args);
    assert.equal(r.code, 2, args.join(' '));
    assert.match(r.stderr, message, args.join(' '));
  }
  const jsonUsage = await run('import', '--json');
  assert.deepEqual([jsonUsage.code, jsonUsage.json.error.kind], [2, 'usage']);
  await assertNoSecret(w.dataDir, [inspected.stdout, human.stdout, imported.stdout, repeat.stdout, failing.stdout, failing.stderr], [w.identity]);
});

test('CLI subprocess (paths that end before the secure store): pack directory refusals, usage, and the usage text', async (t) => {
  const w = await world(t);
  const extra = await buildPack(t, { recipient: w.recipient, entries: [ENTRY.slack], after: (d) => writeFile(join(d, 'extra.txt'), 'x') });
  const r = await runLoom(CLI_SOURCE, ['credential-pack', 'import', '--pack', extra, '--data-dir', w.dataDir, '--json']);
  assert.deepEqual([r.code, r.json.status, r.json.errors.map((e: { rule: string }) => e.rule)], [1, 'refused', ['unexpected_entry']]);
  const inspected = await runLoom(CLI_SOURCE, ['credential-pack', 'inspect', '--pack', join(extra, 'manifest.json'), '--data-dir', w.dataDir]);
  assert.equal(inspected.code, 1);
  assert.match(inspected.stdout, /not_a_directory|is not a directory/);
  const help = await runLoom(CLI_SOURCE, ['--help']);
  assert.match(help.stdout, /loom credential-pack import --pack <dir> \[--replace <connection-id>\]\.\.\. \[--account <connection-id>=<text>\]\.\.\./);
  const usage = await runLoom(CLI_SOURCE, ['credential-pack', 'recipient', 'remove', '--data-dir', w.dataDir]);
  assert.equal(usage.code, 2);
});

test('bundles: the age library is only in the CLI bundle, not in the MCP server', async () => {
  const cli = await readFile(new URL('../plugins/loom/scripts/loom.mjs', import.meta.url), 'utf8');
  const mcp = await readFile(new URL('../plugins/loom/scripts/loom-mcp.mjs', import.meta.url), 'utf8');
  assert.ok(cli.includes('age-encryption@0.3.1') && cli.includes('age-encryption.org/v1'));
  assert.ok(!mcp.includes('age-encryption') && !mcp.includes('age-encryption.org/v1'));
  // The notices name each bundled copy at its own version (@noble/post-quantum carries its own hashes and curves).
  const header = cli.slice(0, cli.indexOf('*/'));
  for (const pkg of ['@noble/hashes@2.0.1 (MIT)', '@noble/hashes@2.4.0 (MIT)', '@noble/curves@2.0.1 (MIT)', '@noble/curves@2.4.0 (MIT)', 'age-encryption@0.3.1 (BSD-3-Clause)']) assert.ok(header.includes(`\n${pkg}\n`), pkg);
});

test('leak: no pack secret (raw or base64), no age identity in any result, CLI output, process stream, console, the index or any file', async (t) => {
  // The real keychain store over an emulated /usr/bin/security that echoes its input on stderr.
  const security = fakeSecurity({ stderrEcho: true });
  const store = keychainStore(security, async () => true);
  const dataDir = join(await tempDir(t, 'data'), 'data');
  await writeTrustStore(dataDir, [signer, issuer], { [issuer.keyId]: ORG });
  await installPack(await variantPack(t), dataDir);
  const v = { github: verifier('github'), jira: verifier('jira'), slack: verifier('slack') };
  const deps = (over: Partial<CredentialDeps> = {}): CredentialDeps => ({ ...fakeDeps({ now: NOW }).deps, store, verifiers: v, ...over });
  const seen: unknown[] = [];
  const run = async (d: CredentialDeps, ...args: string[]): Promise<any> => {
    const r = await runLoomInProcess([...args, '--data-dir', dataDir], d);
    seen.push(r.stdout, r.stderr);
    return r;
  };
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
  let identity = '';
  try {
    const init = await run(deps(), 'credential-pack', 'recipient', 'init', '--json');
    const recipient = init.json.recipient as string;
    identity = security.items.get(`${SECRET_SERVICE}\u0000${RECIPIENT_ACCOUNT}`) ?? '';
    const all = [ENTRY.slack, ENTRY.jira, ENTRY.github];
    const pack = await buildPack(t, { recipient, entries: all });
    await run(deps(), 'credential-pack', 'inspect', '--pack', pack, '--json');
    await run(deps(), 'credential-pack', 'import', '--pack', pack, '--json');
    await run(deps({ policy: ENABLED }), 'credential-pack', 'import', '--pack', pack, '--account', `${JIRA}=${EMAIL}`);
    await run(deps({ verifiers: { ...v, slack: verifier('slack', { status: 'rejected' }) } }), 'credential-pack', 'import', '--pack', pack, '--replace', SLACK, '--json');
    await run(deps({ verifiers: { ...v, jira: verifier('jira', { status: 'unavailable', reason: 'unexpected_response' }) } }), 'credential-pack', 'import', '--pack', pack, '--replace', JIRA, '--account', `${JIRA}=${EMAIL}`);
    // Payloads that fail after decryption, one of them quoting a secret in broken JSON.
    for (const payload of [(p: Record<string, any>) => void (p[SECRETS.docs] = SECRETS.slack), (p: Record<string, any>) => void p['entries'].push({ credential_ref: SECRETS.slack.toLowerCase(), secret: SECRETS.docs })]) {
      await run(deps(), 'credential-pack', 'import', '--pack', await buildPack(t, { recipient, entries: all, payload }), '--json');
    }
    await run(deps(), 'credential-pack', 'recipient', 'show');
    await run(deps(), 'connections', 'status', '--json');
    await run(deps({ policy: ENABLED }), 'connections', 'verify', '--json');
    // A store that throws during the write: the internal-error path prints the stack.
    const exploding = new FakeStore();
    exploding.secrets.set(RECIPIENT_ACCOUNT, identity);
    exploding.set = async () => {
      throw new Error('store exploded');
    };
    const crashed = await run(deps({ store: exploding }), 'credential-pack', 'import', '--pack', pack, '--replace', SLACK);
    assert.equal(crashed.code, 3);
    await run(deps(), 'connections', 'reset', '--confirm', '--json');
    await run(deps(), 'credential-pack', 'recipient', 'remove', '--confirm', '--json');
  } finally {
    for (const u of undo.reverse()) u();
  }
  assert.match(identity, /^AGE-SECRET-KEY-1/);
  assert.ok(security.calls.some((c) => c.stdin?.includes(identity)) && security.calls.some((c) => c.stdin?.includes(SECRETS.slack)), 'the store tool did get the secrets on stdin');
  assert.ok(!security.calls.some((c) => c.args.join(' ').includes(identity) || Object.values(SECRETS).some((s) => c.args.join(' ').includes(s))), 'never in argv');
  assert.ok(seen.some((s) => typeof s === 'string' && s.includes('"status": "partial"')) && seen.some((s) => typeof s === 'string' && s.includes('store exploded')), 'the flows really ran, error path included');
  await assertNoSecret(dataDir, [...seen, ...captured], [identity, SECRETS.slack.toLowerCase()]);
});
