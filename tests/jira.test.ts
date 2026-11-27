// Jira verification (API token + the account's email, Basic auth) against a fake Jira on 127.0.0.1
// (never a real atlassian.net), and `loom connections add|verify` of a Jira connection end to end
// with the real verifier and a faked prompt and store. Only the fake server ever sees the
// Authorization header: neither the token, nor base64 of it, nor base64 of email:token appears in
// any result, output, file or stream.
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { CREDENTIAL_INDEX_FILE, type IndexEntry } from '../src/connection/index.ts';
import { jiraIdentityProblem, jiraVerifier, parseJiraResource, verifyJira, type JiraOptions } from '../src/connection/jira.ts';
import type { CredentialDeps } from '../src/connection/credential.ts';
import type { VerifyOutcome, VerifyTarget } from '../src/connection/verifier.ts';
import { FAKE_SECRET, FakeStore, fakeApi, fakeDeps, fakePrompt, fakeVerifier, runLoomInProcess, secretForms, VERIFIED, type ApiReply, type FakeApi } from './fakes.ts';
import { activatableVariant, installPack, mutateModule, newSigner, trustedDataDir } from './helpers.ts';

const signer = newSigner('jira-key');
const ORG = 'example-company';
const JIRA = 'connection.jira';
const ACCOUNT = `${ORG}/${JIRA}`;
const SITE = 'acme.atlassian.net';
const EMAIL = 'dev@example.com';
const ACCOUNT_ID = '5b10ac8d82e05b22cc7d4ef5';
const NOW = new Date('2026-11-27T12:00:00.000Z');
const BASIC = `Basic ${Buffer.from(`${EMAIL}:${FAKE_SECRET}`).toString('base64')}`;
const FORMS = secretForms(FAKE_SECRET, EMAIL);

const myself = (over: Record<string, unknown> = {}, headers: Record<string, string> = {}): ApiReply => ({ headers, body: { accountId: ACCOUNT_ID, emailAddress: EMAIL, displayName: 'Dev', active: true, ...over } });
const projects = (n: number): ApiReply => ({ body: { values: Array.from({ length: n }, (_, i) => ({ id: String(10000 + i), key: `P${i}`, name: `Project ${i}` })), isLast: true, total: n } });

function route(api: FakeApi, r: { me?: ApiReply; projects?: ApiReply } = {}): void {
  api.handler = (req) => (req.path === '/rest/api/3/myself' ? (r.me ?? myself()) : req.path === '/rest/api/3/project/search' ? (r.projects ?? projects(1)) : { status: 404 });
}
const options = (api: FakeApi): JiraOptions => ({ baseUrl: api.base, allowHttpLoopback: true, sleep: async () => undefined, now: () => NOW });
function run(api: FakeApi, over: Partial<VerifyTarget> = {}): Promise<VerifyOutcome> {
  return verifyJira(FAKE_SECRET, { resource: SITE, capabilities: ['jira.read', 'jira.write'], identity: EMAIL, ...over }, options(api));
}

/** No form of the secret in `values` (strings or JSON of them). */
function assertNoSecret(values: unknown[]): void {
  for (const v of values) {
    const text = typeof v === 'string' ? v : JSON.stringify(v);
    const form = FORMS.find((f) => text.includes(f));
    assert.equal(form, undefined, `a form of the secret leaked: ${text.slice(0, 300)}`);
  }
}

async function assertNoSecretInFiles(dir: string): Promise<void> {
  for (const e of await readdir(dir, { withFileTypes: true, recursive: true })) {
    if (!e.isFile()) continue;
    const bytes = await readFile(join(e.parentPath, e.name));
    assert.equal(FORMS.find((f) => bytes.includes(f)), undefined, `a form of the secret leaked into ${e.name}`);
  }
}

test('resource: exactly <site>.atlassian.net in lowercase; anything else is refused before any request', async (t) => {
  for (const ok of ['acme.atlassian.net', 'a.atlassian.net', 'my-site-1.atlassian.net', `${'a'.repeat(63)}.atlassian.net`]) assert.deepEqual(parseJiraResource(ok), { site: ok.slice(0, -'.atlassian.net'.length), host: ok }, ok);
  const api = await fakeApi(t);
  for (const bad of ['https://acme.atlassian.net', 'acme.atlassian.net/', 'ACME.atlassian.net', 'acme.atlassian.net:443', 'acme.jira.com', '-acme.atlassian.net', 'acme-.atlassian.net', 'a.b.atlassian.net', '.atlassian.net', `${'a'.repeat(64)}.atlassian.net`, 'api.atlassian.com', 'acme.atlassian.net.evil.example', 'EXAMPLE_JIRA_RESOURCE', '']) {
    assert.equal(parseJiraResource(bad), undefined, bad);
    assert.deepEqual(await run(api, { resource: bad }), { status: 'resource_unsupported' }, bad);
  }
  assert.equal(api.requests.length, 0);
  const v = jiraVerifier();
  assert.deepEqual([v.provider, v.modes, v.needsIdentity, v.resourceProblem(SITE)], ['jira', ['api_key'], true, undefined]);
  assert.match(v.resourceProblem('acme.example') ?? '', /only as the Jira Cloud site address <site>\.atlassian\.net .*scoped API tokens through api\.atlassian\.com are not supported/);
});

test('identity: the email is printable ASCII without spaces or ":", bounded; an unusable one is refused before any request', async (t) => {
  assert.equal(jiraIdentityProblem(EMAIL), undefined);
  assert.equal(jiraIdentityProblem('first.last+tag@example.co.uk'), undefined);
  for (const bad of ['dev @example.com', 'dev:x@example.com', 'dév@example.com', '', `${'a'.repeat(200)}@x`, 'a\tb', 'a‮b']) assert.notEqual(jiraIdentityProblem(bad), undefined, bad);
  const api = await fakeApi(t);
  route(api);
  assert.deepEqual(await run(api, { identity: 'a:b' }), { status: 'unavailable', reason: 'identity_invalid' });
  const { identity: _none, ...noIdentity } = { resource: SITE, capabilities: ['jira.read'], identity: EMAIL };
  assert.deepEqual(await verifyJira(FAKE_SECRET, noIdentity, options(api)), { status: 'unavailable', reason: 'identity_invalid' });
  assert.equal(api.requests.length, 0);
});

test('verify: myself then one project search, read-only GETs with Basic auth of email:token and fixed headers; write is never granted', async (t) => {
  const api = await fakeApi(t);
  route(api);
  assert.deepEqual(await run(api), { status: 'verified', account: EMAIL, granted: ['jira.read'], limitations: ['jira_write_unconfirmed'] });
  assert.deepEqual(api.requests.map((r) => `${r.method} ${r.path}?${r.query.toString()}`), ['GET /rest/api/3/myself?', 'GET /rest/api/3/project/search?maxResults=1']);
  const h = api.requests[0]?.headers ?? {};
  assert.deepEqual([h.authorization, h.accept, h['user-agent']], [BASIC, 'application/json', 'loom-core']);
  // Only declared capabilities: write alone is never shown, and no project is even looked up.
  api.requests.length = 0;
  assert.deepEqual(await run(api, { capabilities: ['jira.write'] }), { status: 'no_access', account: EMAIL, limitations: ['jira_write_unconfirmed'] });
  assert.deepEqual(api.requests.map((r) => r.path), ['/rest/api/3/myself']);
  assert.deepEqual(await run(api, { capabilities: ['jira.read'] }), { status: 'verified', account: EMAIL, granted: ['jira.read'], limitations: [] });
});

test('verify: 401, AUTHENTICATED_FAILED, a 200 without accountId, an email of another account, a hidden email, no visible project, rate limits and outages', async (t) => {
  const api = await fakeApi(t);
  const reset = String(Math.floor(NOW.getTime() / 1000) + 600);
  const cases: Array<[string, { me?: ApiReply; projects?: ApiReply }, VerifyOutcome, number]> = [
    ['401', { me: { status: 401 } }, { status: 'rejected' }, 1],
    ['401 on the project search', { projects: { status: 401 } }, { status: 'rejected' }, 2],
    ['seraph AUTHENTICATED_FAILED on a 200', { me: myself({}, { 'x-seraph-loginreason': 'AUTHENTICATED_FAILED' }) }, { status: 'rejected' }, 1],
    ['seraph on the project search', { projects: { ...projects(1), headers: { 'X-Seraph-LoginReason': 'AUTHENTICATED_FAILED' } } }, { status: 'rejected' }, 2],
    ['anonymous-looking 200 without accountId', { me: { body: { displayName: 'Anonymous' } } }, { status: 'unavailable', reason: 'unexpected_response' }, 1],
    ['accountId not a string', { me: myself({ accountId: 42 }) }, { status: 'unavailable', reason: 'unexpected_response' }, 1],
    ['accountId with unsafe characters', { me: myself({ accountId: 'abc def‮' }) }, { status: 'unavailable', reason: 'unexpected_response' }, 1],
    ['another account', { me: myself({ emailAddress: 'other@example.com' }) }, { status: 'verified', account: 'other@example.com', granted: ['jira.read'], limitations: ['jira_write_unconfirmed'] }, 2],
    ['same account in another case', { me: myself({ emailAddress: 'DEV@Example.com' }) }, { status: 'verified', account: EMAIL, granted: ['jira.read'], limitations: ['jira_write_unconfirmed'] }, 2],
    ['hidden email (absent)', { me: myself({ emailAddress: undefined }) }, { status: 'verified', account: EMAIL, granted: ['jira.read'], limitations: ['jira_write_unconfirmed'] }, 2],
    ['hidden email (empty)', { me: myself({ emailAddress: '' }) }, { status: 'verified', account: EMAIL, granted: ['jira.read'], limitations: ['jira_write_unconfirmed'] }, 2],
    ['zero visible projects', { projects: projects(0) }, { status: 'no_access', account: EMAIL, limitations: ['jira_no_visible_project', 'jira_write_unconfirmed'] }, 2],
    ['project search 403', { projects: { status: 403 } }, { status: 'no_access', account: EMAIL, limitations: ['jira_no_visible_project', 'jira_write_unconfirmed'] }, 2],
    ['project search 404', { projects: { status: 404 } }, { status: 'no_access', account: EMAIL, limitations: ['jira_no_visible_project', 'jira_write_unconfirmed'] }, 2],
    ['projects without keys', { projects: { body: { values: [{ id: 1 }, 'x'] } } }, { status: 'no_access', account: EMAIL, limitations: ['jira_no_visible_project', 'jira_write_unconfirmed'] }, 2],
    ['project search malformed', { projects: { body: { values: 'many' } } }, { status: 'unavailable', reason: 'unexpected_response' }, 2],
    ['429 with Retry-After', { me: { status: 429, headers: { 'retry-after': '60' } } }, { status: 'rate_limited', retry_at: '2026-11-27T12:01:00.000Z' }, 1],
    ['429 on the project search', { projects: { status: 429, headers: { 'retry-after': '120' } } }, { status: 'rate_limited', retry_at: '2026-11-27T12:02:00.000Z' }, 2],
    ['403 on myself is no rate limit', { me: { status: 403 } }, { status: 'unavailable', reason: 'forbidden' }, 1],
    ['403 with a rate-limit header', { me: { status: 403, headers: { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': reset } } }, { status: 'rate_limited', retry_at: new Date(Number(reset) * 1000).toISOString() }, 1],
    ['503 (retried)', { me: { status: 503 } }, { status: 'unavailable', reason: 'server_error' }, 3],
    ['a redirect within the site is not followed', { me: { status: 302, headers: { location: '/rest/api/3/myself' } } }, { status: 'unavailable', reason: 'redirect_refused' }, 1],
    ['a redirect of the project search is not followed', { projects: { status: 301, headers: { location: '/rest/api/3/project/search' } } }, { status: 'unavailable', reason: 'redirect_refused' }, 2],
  ];
  for (const [name, r, expected, requests] of cases) {
    route(api, r);
    api.requests.length = 0;
    assert.deepEqual(await run(api), expected, name);
    assert.equal(api.requests.length, requests, `${name}: requests`);
    assert.ok(api.requests.every((x) => x.method === 'GET'), name);
  }
});

test('nothing the server echoes reaches an outcome: not the token, nor base64 of it, nor of email:token', async (t) => {
  const api = await fakeApi(t);
  const outcomes: VerifyOutcome[] = [];
  for (const status of [200, 401, 403, 500]) {
    api.handler = (req) => ({ status, headers: { 'x-echo': String(req.headers.authorization) }, body: { accountId: ACCOUNT_ID, emailAddress: String(req.headers.authorization), message: String(req.headers.authorization), values: [{ key: 'P', name: String(req.headers.authorization) }] } });
    outcomes.push(await run(api));
  }
  assert.ok(api.requests.some((r) => r.headers.authorization === BASIC), 'the fake server did see the header');
  assertNoSecret(outcomes);
  assert.deepEqual(outcomes[0], { status: 'unavailable', reason: 'unexpected_response' }, 'an echoed header is no account email');
  for (const echoed of [Buffer.from(`${EMAIL}:${FAKE_SECRET}`).toString('base64'), `x@${FAKE_SECRET}`, 'not-an-email', 'a b@example.com']) {
    route(api, { me: myself({ emailAddress: echoed }) });
    assert.deepEqual(await run(api), { status: 'unavailable', reason: 'unexpected_response' }, echoed);
  }
  assert.ok(outcomes.every((o) => !JSON.stringify(o).includes('127.0.0.1')));
});

// ---------------------------------------------------------------------------------------------
// connections add | verify end to end (prompt and store faked, the real Jira verifier, a fake Jira)

async function installed(t: TestContext, data: Record<string, unknown> = {}): Promise<string> {
  const pack = await activatableVariant(t, signer, 1, (dir) => mutateModule(dir, JIRA, (m) => void Object.assign(m.data as Record<string, unknown>, { auth_modes: ['api_key'], resource: SITE, ...data })));
  const dataDir = await trustedDataDir(t, [signer]);
  await installPack(pack, dataDir);
  return dataDir;
}

const indexPath = (dataDir: string): string => join(dataDir, CREDENTIAL_INDEX_FILE);
const indexBytes = (dataDir: string): Promise<Buffer | null> => readFile(indexPath(dataDir)).catch(() => null);
const entries = async (dataDir: string): Promise<IndexEntry[]> => (JSON.parse(await readFile(indexPath(dataDir), 'utf8')) as { connections: IndexEntry[] }).connections;

function depsFor(api: FakeApi, store: FakeStore, prompt = fakePrompt()): CredentialDeps & { prompt_requests: Array<{ message: string }> } {
  return { ...fakeDeps({ store, prompt }).deps, verifiers: { github: fakeVerifier(VERIFIED), jira: jiraVerifier(options(api)) }, prompt_requests: prompt.requests };
}

test('connections add connection.jira --account: prompt, check with Jira, store, record; refusals before the prompt; nothing stored on a mismatch', async (t) => {
  const dataDir = await installed(t);
  const api = await fakeApi(t);
  route(api);
  const outputs: unknown[] = [];
  const add = async (args: string[], store = new FakeStore()) => {
    const deps = depsFor(api, store);
    const r = await runLoomInProcess(['connections', 'add', JIRA, ...args, '--data-dir', dataDir, '--json'], deps);
    outputs.push(r.stdout, r.stderr);
    return { r, store, prompted: deps.prompt_requests.length };
  };

  // Refused before the prompt, the store or any request.
  for (const [args, rule] of [
    [[], 'identity_required'],
    [['--account', 'dev @example.com'], 'identity_invalid'],
    [['--account', 'dev:x@example.com'], 'identity_invalid'],
    [['--account', EMAIL, '--use-gh-cli'], 'gh_cli_not_applicable'],
  ] as const) {
    const { r, store, prompted } = await add([...args]);
    assert.deepEqual([r.code, r.json.status, r.json.errors.map((e: { rule: string }) => e.rule)], [1, 'refused', [rule]], args.join(' '));
    assert.deepEqual([prompted, store.ops().filter((o) => o.startsWith('set')).length], [0, 0], args.join(' '));
  }
  assert.match((await add([])).r.json.errors[0].message, /checked together with the account it belongs to; pass --account/);
  assert.match((await add(['--account', 'a:b'])).r.json.errors[0].message, /printable ASCII without spaces or ":"/);
  assert.equal(api.requests.length, 0, 'no request before the credential is entered');

  const store = new FakeStore();
  // The CLI trims --account: a padded email is the email.
  const added = await add(['--account', ` ${EMAIL} `], store);
  assert.equal(added.r.json.status, 'added', JSON.stringify(added.r.json.errors));
  assert.equal(store.secrets.get(ACCOUNT), FAKE_SECRET);
  const [entry] = await entries(dataDir);
  assert.deepEqual(entry, {
    organization_id: ORG,
    connection_id: JIRA,
    provider: 'jira',
    resource: SITE,
    auth_mode: 'api_key',
    channel: 'local',
    store_ref: `keychain:${ACCOUNT}`,
    result: 'verified',
    granted_capabilities: ['jira.read'],
    limitations: ['jira_write_unconfirmed'],
    account: EMAIL,
    verified_at: NOW.toISOString(),
    verified_by: 'core',
  });
  assert.deepEqual([added.r.json.connection.state, added.r.json.connection.account], ['LIMITED', EMAIL]);
  assert.ok(api.requests.length > 0 && api.requests.every((r) => r.headers.authorization === BASIC && r.method === 'GET'));

  // Another account than --account: nothing is stored, the record stays as it was.
  const before = await indexBytes(dataDir);
  route(api, { me: myself({ emailAddress: 'other@example.com' }) });
  const mismatch = await add(['--account', EMAIL, '--replace'], new FakeStore());
  assert.deepEqual([mismatch.r.json.status, mismatch.r.json.errors.map((e: { rule: string }) => e.rule)], ['refused', ['account_mismatch']]);
  assert.match(mismatch.r.json.errors[0].message, /belongs to other@example\.com, not to the account given with --account \(dev@example\.com\)/);
  assert.deepEqual([mismatch.store.ops().filter((o) => o.startsWith('set')), await indexBytes(dataDir)], [[], before]);

  // A refused token says which kind of token works.
  route(api, { me: { status: 401 } });
  const rejected = await add(['--account', EMAIL, '--replace'], new FakeStore());
  assert.deepEqual(rejected.r.json.errors.map((e: { rule: string }) => e.rule), ['credential_rejected']);
  assert.match(rejected.r.json.errors[0].message, /nothing was changed\. LOOM uses a classic Atlassian API token together with the email of the account it belongs to \(--account\).*a scoped API token \(used through api\.atlassian\.com\) does not work here/);
  assert.deepEqual(await indexBytes(dataDir), before);

  // No visible project: nothing is recorded.
  route(api, { projects: projects(0) });
  const none = await add(['--account', EMAIL, '--replace'], new FakeStore());
  assert.deepEqual(none.r.json.errors.map((e: { rule: string }) => e.rule), ['resource_not_accessible']);
  assert.match(none.r.json.errors[0].message, /jira_no_visible_project/);

  assertNoSecret(outputs);
  await assertNoSecretInFiles(dataDir);
});

test('connections verify connection.jira: refreshed; a 401 records revoked and keeps the secret; a rate limit or an outage changes nothing; another email asks for consent', async (t) => {
  const dataDir = await installed(t);
  const api = await fakeApi(t);
  route(api);
  const store = new FakeStore();
  const outputs: unknown[] = [];
  const cli = async (...args: string[]) => {
    const r = await runLoomInProcess(['connections', ...args, '--data-dir', dataDir, '--json'], depsFor(api, store));
    outputs.push(r.stdout, r.stderr);
    return r;
  };
  assert.equal((await cli('add', JIRA, '--account', EMAIL)).json.status, 'added');
  api.requests.length = 0;
  const fresh = await cli('verify', JIRA);
  assert.deepEqual(fresh.json.results.map((r: { outcome: string; state: string }) => [r.outcome, r.state]), [['updated', 'LIMITED']]);
  assert.equal(api.requests[0]?.headers.authorization, BASIC, 'verify sends the recorded account back as the identity');

  for (const [name, reply] of [
    ['rate limited', { status: 429, headers: { 'retry-after': '30' } }],
    ['outage', { status: 503 }],
  ] as const) {
    const before = await indexBytes(dataDir);
    route(api, { me: reply });
    const r = await cli('verify', JIRA);
    assert.deepEqual(r.json.results.map((x: { outcome: string }) => x.outcome), ['unchanged'], name);
    assert.deepEqual(await indexBytes(dataDir), before, `${name}: the index is unchanged`);
  }
  route(api, { me: myself({ emailAddress: 'someone-else@example.com' }) });
  const changed = await cli('verify', JIRA);
  assert.deepEqual(changed.json.results.map((x: { reason: string; result: string }) => [x.reason, x.result]), [['account_changed', 'needs_consent']]);
  // Put back, then a 401.
  route(api);
  await cli('add', JIRA, '--account', EMAIL, '--replace');
  route(api, { me: { status: 401 } });
  const revoked = await cli('verify', JIRA);
  assert.deepEqual(revoked.json.results.map((x: { reason: string; result: string }) => [x.reason, x.result]), [['credential_rejected', 'revoked']]);
  assert.equal(store.secrets.get(ACCOUNT), FAKE_SECRET, 'the secret is kept: the user decides');
  assert.equal((await entries(dataDir))[0]?.result, 'revoked');
  assertNoSecret(outputs);
  await assertNoSecretInFiles(dataDir);
});
