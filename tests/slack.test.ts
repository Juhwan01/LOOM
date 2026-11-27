// Slack verification against a fake Slack Web API on 127.0.0.1 (never slack.com): the ok:false
// classifier, auth.test as a POST that is never retried, the workspace check, scopes only from the
// x-oauth-scopes header, the grant rules, and `loom connections add|verify` of a Slack connection end
// to end with the real verifier and a faked prompt and store. Neither the token nor base64 of it
// appears in any result, output, file or stream.
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import type { CredentialDeps } from '../src/connection/credential.ts';
import { CREDENTIAL_INDEX_FILE, type IndexEntry } from '../src/connection/index.ts';
import { parseSlackResource, slackAnswer, slackVerifier, verifySlack, type SlackOptions } from '../src/connection/slack.ts';
import type { VerifyOutcome, VerifyTarget } from '../src/connection/verifier.ts';
import type { HttpOk } from '../src/net/http.ts';
import { FAKE_SECRET, FakeStore, fakeApi, fakeDeps, fakeVerifier, runLoomInProcess, secretForms, VERIFIED, type ApiReply, type FakeApi } from './fakes.ts';
import { activatableVariant, installPack, mutateModule, newSigner, trustedDataDir } from './helpers.ts';

const signer = newSigner('slack-key');
const ORG = 'example-company';
const SLACK = 'connection.slack';
const ACCOUNT = `${ORG}/${SLACK}`;
const TEAM = 'T0123ABCDE';
const USER = 'U0123ABCDE';
const DOMAIN = 'acme.slack.com';
const NOW = new Date('2026-11-27T12:00:00.000Z');
const BOTH = ['slack.read', 'slack.notify'];
/** The account LOOM records for the token: the workspace and the user it showed. */
const ACCOUNT_OF = `${TEAM}/${USER}`;
const FORMS = secretForms(FAKE_SECRET);

const authOk = (over: Record<string, unknown> = {}, headers: Record<string, string> = {}): ApiReply => ({ headers, body: { ok: true, url: 'https://acme.slack.com/', team: 'Acme', user: 'dev', team_id: TEAM, user_id: USER, ...over } });
const listOk = (headers: Record<string, string> = {}): ApiReply => ({ headers, body: { ok: true, channels: [{ id: 'C0123456789', name: 'general' }], response_metadata: { next_cursor: '' } } });
const slackError = (error: string, headers: Record<string, string> = {}): ApiReply => ({ headers, body: { ok: false, error } });

/** `list` answers the read probe of both channel types, `pub` the one of public channels alone (default: `list`). */
function route(api: FakeApi, r: { auth?: ApiReply; list?: ApiReply; pub?: ApiReply } = {}): void {
  api.handler = (req) => {
    if (req.path === '/api/auth.test') return r.auth ?? authOk();
    if (req.path !== '/api/conversations.list') return { status: 404 };
    return req.query.get('types') === 'public_channel' ? (r.pub ?? r.list ?? listOk()) : (r.list ?? listOk());
  };
}
const options = (api: FakeApi): SlackOptions => ({ baseUrl: `${api.base}/api`, allowHttpLoopback: true, sleep: async () => undefined, now: () => NOW });
function run(api: FakeApi, over: Partial<VerifyTarget> = {}): Promise<VerifyOutcome> {
  return verifySlack(FAKE_SECRET, { resource: TEAM, capabilities: BOTH, ...over }, options(api));
}

function assertNoSecret(values: unknown[]): void {
  for (const v of values) {
    const text = typeof v === 'string' ? v : JSON.stringify(v);
    assert.equal(FORMS.find((f) => text.includes(f)), undefined, `a form of the secret leaked: ${text.slice(0, 300)}`);
  }
}

test('resource: a team id T… or <name>.slack.com; Enterprise ids and anything else are refused before any request', async (t) => {
  assert.deepEqual(parseSlackResource(TEAM), { kind: 'team', team_id: TEAM });
  assert.deepEqual(parseSlackResource('acme-corp.slack.com'), { kind: 'domain', name: 'acme-corp' });
  const api = await fakeApi(t);
  for (const bad of ['E0123ABCDE', 'T0123', 't0123abcde', `T${'A'.repeat(21)}`, 'ACME.slack.com', 'acme.slack.com/', 'https://acme.slack.com', '-acme.slack.com', 'acme.enterprise.slack.com', 'acme.slack.com.evil.example', 'slack.com', 'EXAMPLE_SLACK_RESOURCE', '']) {
    assert.equal(parseSlackResource(bad), undefined, bad);
    assert.deepEqual(await run(api, { resource: bad }), { status: 'resource_unsupported' }, bad);
  }
  assert.equal(api.requests.length, 0);
  const v = slackVerifier();
  assert.deepEqual([v.provider, v.modes, v.needsIdentity, v.resourceProblem(DOMAIN), v.resourceProblem(TEAM)], ['slack', ['api_key'], false, undefined, undefined]);
  assert.match(v.resourceProblem('E0123ABCDE') ?? '', /Enterprise Grid organization \(E\.\.\.\) is not supported/);
});

test('slackAnswer: ok exactly true; each fixed error class; an unknown or malformed answer is unexpected and never named', () => {
  const ok = (json: unknown, headers: Record<string, string> = {}): HttpOk => ({ ok: true, status: 200, json, header: (name) => headers[name.toLowerCase()] ?? null });
  const kind = (error: unknown, headers: Record<string, string> = {}) => {
    const a = slackAnswer(ok({ ok: false, error }, headers), NOW);
    assert.equal(a.ok, false);
    return a.ok ? undefined : a.failure;
  };
  assert.deepEqual(slackAnswer(ok({ ok: true, x: 1 }), NOW), { ok: true, json: { ok: true, x: 1 } });
  for (const code of ['invalid_auth', 'not_authed', 'token_revoked', 'token_expired', 'account_inactive']) assert.deepEqual(kind(code), { kind: 'AUTH_REQUIRED', code, upstream: null, retry_at: null }, code);
  for (const code of ['missing_scope', 'not_allowed_token_type', 'no_permission', 'access_denied', 'ekm_access_denied', 'team_access_not_granted', 'not_in_channel']) assert.equal(kind(code)?.kind, 'FORBIDDEN', code);
  for (const code of ['channel_not_found', 'thread_not_found', 'user_not_found']) assert.equal(kind(code)?.kind, 'NOT_FOUND', code);
  for (const code of ['internal_error', 'fatal_error', 'service_unavailable', 'request_timeout']) assert.deepEqual(kind(code), { kind: 'UPSTREAM_ERROR', code, upstream: 'transient', retry_at: null }, code);
  for (const code of ['invalid_cursor', 'invalid_arguments', 'invalid_ts_latest', 'invalid_ts_oldest', 'invalid_limit', 'invalid_types']) assert.deepEqual(kind(code), { kind: 'UPSTREAM_ERROR', code, upstream: 'request', retry_at: null }, code);
  assert.deepEqual(kind('ratelimited', { 'retry-after': '30' }), { kind: 'RATE_LIMIT', code: 'ratelimited', upstream: null, retry_at: '2026-11-27T12:00:30.000Z' });
  assert.deepEqual(kind('rate_limited', { 'x-ratelimit-reset': String(NOW.getTime() / 1000 + 60) }), { kind: 'RATE_LIMIT', code: 'rate_limited', upstream: null, retry_at: null }, 'retry_at only from Retry-After');
  for (const error of [`secret ${FAKE_SECRET}`, 'unknown_method', 42, undefined]) assert.deepEqual(kind(error), { kind: 'UPSTREAM_ERROR', code: null, upstream: 'unexpected', retry_at: null }, String(error));
  for (const json of [{ ok: 'true' }, { ok: 1 }, {}, [], 'ok', null, { ok: false }]) {
    const a = slackAnswer(ok(json), NOW);
    assert.deepEqual(a, { ok: false, failure: { kind: 'UPSTREAM_ERROR', code: null, upstream: 'unexpected', retry_at: null } }, JSON.stringify(json));
  }
});

test('verify: auth.test is a POST with an empty form body, then one read of both channel types; the account is team_id/user_id; Enterprise grants nothing; scopes only from the header', async (t) => {
  const api = await fakeApi(t);
  route(api);
  assert.deepEqual(await run(api), { status: 'verified', account: ACCOUNT_OF, granted: ['slack.read'], limitations: ['slack_search_unconfirmed', 'slack_notify_unconfirmed'] });
  assert.deepEqual(api.requests.map((r) => `${r.method} ${r.path}?${r.query.toString()}`), ['POST /api/auth.test?', 'GET /api/conversations.list?limit=1&types=public_channel%2Cprivate_channel'], 'the read probe asks for what slack_find_channel asks for');
  const [post, get] = api.requests;
  assert.deepEqual([post?.body, post?.headers['content-type'], post?.headers.authorization, post?.headers.accept, post?.headers['user-agent']], ['', 'application/x-www-form-urlencoded', `Bearer ${FAKE_SECRET}`, 'application/json', 'loom-core']);
  assert.deepEqual([get?.body, get?.headers.authorization], ['', `Bearer ${FAKE_SECRET}`]);

  const cases: Array<[string, { auth?: ApiReply; list?: ApiReply; pub?: ApiReply }, VerifyOutcome]> = [
    ['all scopes shown', { auth: authOk({}, { 'x-oauth-scopes': 'channels:read, search:read, chat:write' }) }, { status: 'verified', account: ACCOUNT_OF, granted: BOTH, limitations: [] }],
    ['scopes on the read only', { list: listOk({ 'x-oauth-scopes': 'channels:read,search:read,chat:write' }) }, { status: 'verified', account: ACCOUNT_OF, granted: BOTH, limitations: [] }],
    ['without search:read and chat:write', { auth: authOk({}, { 'x-oauth-scopes': 'channels:read' }) }, { status: 'verified', account: ACCOUNT_OF, granted: ['slack.read'], limitations: ['slack_search_scope_missing', 'slack_notify_unconfirmed'] }],
    ['an empty scopes header is known: none', { auth: authOk({}, { 'x-oauth-scopes': '' }) }, { status: 'verified', account: ACCOUNT_OF, granted: ['slack.read'], limitations: ['slack_search_scope_missing', 'slack_notify_unconfirmed'] }],
    ['admin scopes', { auth: authOk({}, { 'x-oauth-scopes': 'channels:read,search:read,admin.users:read,admin' }) }, { status: 'verified', account: ACCOUNT_OF, granted: ['slack.read'], limitations: ['slack_notify_unconfirmed', 'slack_excess_scope'] }],
    ['a bot token cannot search', { auth: authOk({ bot_id: 'B0123ABCDE' }, { 'x-oauth-scopes': 'channels:read,search:read,chat:write' }) }, { status: 'verified', account: ACCOUNT_OF, granted: BOTH, limitations: ['slack_search_unavailable_bot_token'] }],
    ['Enterprise Grid install grants nothing', { auth: authOk({ enterprise_id: 'E0123ABCDE', is_enterprise_install: false }, { 'x-oauth-scopes': 'channels:read,search:read,chat:write' }) }, { status: 'no_access', account: ACCOUNT_OF, limitations: ['slack_enterprise_unsupported'] }],
    ['is_enterprise_install grants nothing', { auth: authOk({ enterprise_id: null, is_enterprise_install: true }) }, { status: 'no_access', account: ACCOUNT_OF, limitations: ['slack_enterprise_unsupported'] }],
    ['an empty enterprise_id is a string all the same', { auth: authOk({ enterprise_id: '' }) }, { status: 'no_access', account: ACCOUNT_OF, limitations: ['slack_enterprise_unsupported'] }],
    ['private channels refused: public ones alone', { list: slackError('missing_scope'), pub: listOk() }, { status: 'verified', account: ACCOUNT_OF, granted: ['slack.read'], limitations: ['slack_private_channels_unavailable', 'slack_search_unconfirmed', 'slack_notify_unconfirmed'] }],
    ['notify alone, read scope missing', { auth: authOk({}, { 'x-oauth-scopes': 'chat:write' }), list: slackError('missing_scope'), pub: slackError('missing_scope') }, { status: 'verified', account: ACCOUNT_OF, granted: ['slack.notify'], limitations: ['slack_read_scope_missing'] }],
  ];
  for (const [name, r, expected] of cases) {
    route(api, r);
    assert.deepEqual(await run(api), expected, name);
  }
  route(api, { auth: authOk({}, { 'x-oauth-scopes': 'channels:read,search:read,chat:write' }) });
  assert.deepEqual(await run(api, { capabilities: ['slack.read'] }), { status: 'verified', account: ACCOUNT_OF, granted: ['slack.read'], limitations: [] }, 'only declared capabilities');
  api.requests.length = 0;
  assert.deepEqual(await run(api, { capabilities: ['slack.notify'] }), { status: 'verified', account: ACCOUNT_OF, granted: ['slack.notify'], limitations: [] });
  assert.deepEqual(api.requests.map((r) => r.path), ['/api/auth.test'], 'nothing is sent to check notify, and no read without slack.read');
});

test("verify: the workspace must be the pack's (team id, or the https url's host); a mismatch is no_access", async (t) => {
  const api = await fakeApi(t);
  const cases: Array<[string, string, ApiReply, VerifyOutcome]> = [
    ['domain form', DOMAIN, authOk(), { status: 'verified', account: ACCOUNT_OF, granted: ['slack.read'], limitations: ['slack_search_unconfirmed', 'slack_notify_unconfirmed'] }],
    ['domain form, url without a slash', DOMAIN, authOk({ url: 'https://acme.slack.com' }), { status: 'verified', account: ACCOUNT_OF, granted: ['slack.read'], limitations: ['slack_search_unconfirmed', 'slack_notify_unconfirmed'] }],
    ['another team id', TEAM, authOk({ team_id: 'T9999ZZZZZ' }), { status: 'no_access', account: 'T9999ZZZZZ/U0123ABCDE', limitations: ['slack_workspace_mismatch'] }],
    ['another domain', DOMAIN, authOk({ url: 'https://other.slack.com/' }), { status: 'no_access', account: ACCOUNT_OF, limitations: ['slack_workspace_mismatch'] }],
    ['a look-alike domain', DOMAIN, authOk({ url: 'https://acme.slack.com.evil.example/' }), { status: 'no_access', account: ACCOUNT_OF, limitations: ['slack_workspace_mismatch'] }],
    ['http url', DOMAIN, authOk({ url: 'http://acme.slack.com/' }), { status: 'no_access', account: ACCOUNT_OF, limitations: ['slack_workspace_mismatch'] }],
    ['no url', DOMAIN, authOk({ url: undefined }), { status: 'no_access', account: ACCOUNT_OF, limitations: ['slack_workspace_mismatch'] }],
    ['unparseable url', DOMAIN, authOk({ url: 'not a url' }), { status: 'no_access', account: ACCOUNT_OF, limitations: ['slack_workspace_mismatch'] }],
    ['enterprise, another team', TEAM, authOk({ team_id: 'T9999ZZZZZ', enterprise_id: 'E0123ABCDE' }), { status: 'no_access', account: 'T9999ZZZZZ/U0123ABCDE', limitations: ['slack_enterprise_unsupported'] }],
  ];
  for (const [name, resource, auth, expected] of cases) {
    route(api, { auth });
    api.requests.length = 0;
    assert.deepEqual(await run(api, { resource }), expected, name);
    if (expected.status === 'no_access') assert.equal(api.requests.length, 1, `${name}: nothing is read from another workspace`);
  }
});

test('verify: every error class of auth.test and of the read; a malformed identity; the POST is never retried, the GET is', async (t) => {
  const api = await fakeApi(t);
  const cases: Array<[string, { auth?: ApiReply; list?: ApiReply; pub?: ApiReply }, VerifyOutcome, string[]]> = [
    ['invalid_auth', { auth: slackError('invalid_auth') }, { status: 'rejected' }, ['POST']],
    ['token_revoked', { auth: slackError('token_revoked') }, { status: 'rejected' }, ['POST']],
    ['HTTP 401', { auth: { status: 401 } }, { status: 'rejected' }, ['POST']],
    ['missing_scope on auth.test', { auth: slackError('missing_scope') }, { status: 'unavailable', reason: 'missing_scope' }, ['POST']],
    ['ratelimited', { auth: slackError('ratelimited', { 'retry-after': '60' }) }, { status: 'rate_limited', retry_at: '2026-11-27T12:01:00.000Z' }, ['POST']],
    ['HTTP 429', { auth: { status: 429, headers: { 'retry-after': '120' }, body: { ok: false, error: 'ratelimited' } } }, { status: 'rate_limited', retry_at: '2026-11-27T12:02:00.000Z' }, ['POST']],
    ['internal_error', { auth: slackError('internal_error') }, { status: 'unavailable', reason: 'internal_error' }, ['POST']],
    ['user_not_found', { auth: slackError('user_not_found') }, { status: 'unavailable', reason: 'user_not_found' }, ['POST']],
    ['an unknown error is never named', { auth: slackError(`weird ${FAKE_SECRET}`) }, { status: 'unavailable', reason: 'unexpected_response' }, ['POST']],
    ['ok as a string', { auth: { body: { ok: 'true', team_id: TEAM, user_id: USER } } }, { status: 'unavailable', reason: 'unexpected_response' }, ['POST']],
    ['user_id missing', { auth: authOk({ user_id: undefined }) }, { status: 'unavailable', reason: 'unexpected_response' }, ['POST']],
    ['team_id malformed', { auth: authOk({ team_id: 'team one' }) }, { status: 'unavailable', reason: 'unexpected_response' }, ['POST']],
    ['user_id of a bot (B…) is no user', { auth: authOk({ user_id: 'B0123ABCDE' }) }, { status: 'unavailable', reason: 'unexpected_response' }, ['POST']],
    ['not JSON', { auth: { raw: 'nope' } }, { status: 'unavailable', reason: 'invalid_json' }, ['POST']],
    ['auth.test 503 is not retried', { auth: { status: 503 } }, { status: 'unavailable', reason: 'server_error' }, ['POST']],
    ['auth.test redirected (never followed)', { auth: { status: 307, headers: { location: '/api/auth.test' } } }, { status: 'unavailable', reason: 'redirect_refused' }, ['POST']],
    ['read redirected within the origin (never followed)', { list: { status: 301, headers: { location: '/api/conversations.list' } } }, { status: 'unavailable', reason: 'redirect_refused' }, ['POST', 'GET']],
    ['read: missing_scope for both types and for public ones', { list: slackError('missing_scope'), pub: slackError('missing_scope') }, { status: 'no_access', account: ACCOUNT_OF, limitations: ['slack_read_scope_missing', 'slack_notify_unconfirmed'] }, ['POST', 'GET', 'GET']],
    ['read: missing_scope, then public ones refused otherwise', { list: slackError('missing_scope'), pub: { status: 403 } }, { status: 'no_access', account: ACCOUNT_OF, limitations: ['slack_read_scope_missing', 'slack_notify_unconfirmed'] }, ['POST', 'GET', 'GET']],
    ['read: missing_scope, then public ones rate limited', { list: slackError('missing_scope'), pub: slackError('ratelimited') }, { status: 'rate_limited', retry_at: null }, ['POST', 'GET', 'GET']],
    ['read: invalid_cursor is a request error', { list: slackError('invalid_cursor') }, { status: 'unavailable', reason: 'invalid_cursor' }, ['POST', 'GET']],
    ['read: not_allowed_token_type', { list: slackError('not_allowed_token_type') }, { status: 'no_access', account: ACCOUNT_OF, limitations: ['slack_read_scope_missing', 'slack_notify_unconfirmed'] }, ['POST', 'GET']],
    ['read: HTTP 403', { list: { status: 403 } }, { status: 'no_access', account: ACCOUNT_OF, limitations: ['slack_read_scope_missing', 'slack_notify_unconfirmed'] }, ['POST', 'GET']],
    ['read: invalid_auth', { list: slackError('invalid_auth') }, { status: 'rejected' }, ['POST', 'GET']],
    ['read: ratelimited', { list: slackError('ratelimited', { 'retry-after': '5' }) }, { status: 'rate_limited', retry_at: '2026-11-27T12:00:05.000Z' }, ['POST', 'GET']],
    ['read: fatal_error', { list: slackError('fatal_error') }, { status: 'unavailable', reason: 'fatal_error' }, ['POST', 'GET']],
    ['read: 503 is retried (a GET)', { list: { status: 503 } }, { status: 'unavailable', reason: 'server_error' }, ['POST', 'GET', 'GET', 'GET']],
  ];
  for (const [name, r, expected, methods] of cases) {
    route(api, r);
    api.requests.length = 0;
    const outcome = await run(api);
    assert.deepEqual(outcome, expected, name);
    assert.deepEqual(api.requests.map((x) => x.method), methods, `${name}: requests`);
    assertNoSecret([outcome]);
  }
});

// ---------------------------------------------------------------------------------------------
// connections add | verify end to end (prompt and store faked, the real Slack verifier, a fake Slack)

async function installed(t: TestContext, resource = DOMAIN): Promise<string> {
  const pack = await activatableVariant(t, signer, 1, (dir) => mutateModule(dir, SLACK, (m) => void Object.assign(m.data as Record<string, unknown>, { auth_modes: ['api_key'], resource })));
  const dataDir = await trustedDataDir(t, [signer]);
  await installPack(pack, dataDir);
  return dataDir;
}
const indexPath = (dataDir: string): string => join(dataDir, CREDENTIAL_INDEX_FILE);
const indexBytes = (dataDir: string): Promise<Buffer | null> => readFile(indexPath(dataDir)).catch(() => null);
const entries = async (dataDir: string): Promise<IndexEntry[]> => (JSON.parse(await readFile(indexPath(dataDir), 'utf8')) as { connections: IndexEntry[] }).connections;
const depsFor = (api: FakeApi, store: FakeStore): CredentialDeps => ({ ...fakeDeps({ store }).deps, verifiers: { github: fakeVerifier(VERIFIED), slack: slackVerifier(options(api)) } });

test('connections add and verify connection.slack: check, store, record; --account refused; invalid_auth revokes (secret kept); a rate limit changes nothing', async (t) => {
  const dataDir = await installed(t);
  const api = await fakeApi(t);
  route(api, { auth: authOk({}, { 'x-oauth-scopes': 'channels:read,search:read' }) });
  const store = new FakeStore();
  const outputs: unknown[] = [];
  const cli = async (...args: string[]) => {
    const r = await runLoomInProcess(['connections', ...args, '--data-dir', dataDir, '--json'], depsFor(api, store));
    outputs.push(r.stdout, r.stderr);
    return r;
  };
  const withAccount = await cli('add', SLACK, '--account', USER);
  assert.deepEqual(withAccount.json.errors.map((e: { rule: string }) => e.rule), ['identity_not_applicable']);
  assert.equal(api.requests.length, 0);

  const added = await cli('add', SLACK);
  assert.equal(added.json.status, 'added', JSON.stringify(added.json.errors));
  assert.equal(store.secrets.get(ACCOUNT), FAKE_SECRET);
  const [entry] = await entries(dataDir);
  assert.deepEqual([entry?.provider, entry?.auth_mode, entry?.channel, entry?.account, entry?.granted_capabilities, entry?.limitations], ['slack', 'api_key', 'local', ACCOUNT_OF, ['slack.read'], ['slack_notify_unconfirmed']], 'the workspace and the user the token showed');

  const before = await indexBytes(dataDir);
  route(api, { auth: slackError('ratelimited', { 'retry-after': '60' }) });
  const limited = await cli('verify', SLACK);
  assert.deepEqual(limited.json.results.map((x: { outcome: string; state: string; retry_at: string }) => [x.outcome, x.state, x.retry_at]), [['unchanged', 'RATE_LIMITED', '2026-11-27T12:01:00.000Z']]);
  assert.deepEqual(await indexBytes(dataDir), before);

  route(api, { auth: authOk({ url: 'https://other.slack.com/' }) });
  const other = await cli('verify', SLACK);
  assert.deepEqual(other.json.results.map((x: { reason: string; granted_capabilities: string[]; limitations: string[] }) => [x.reason, x.granted_capabilities, x.limitations]), [['resource_not_accessible', [], ['slack_workspace_mismatch']]]);

  // A token of another workspace (the same domain) or another user is an account change: consent is needed.
  route(api, { auth: authOk({ team_id: 'T9999ZZZZZ' }) });
  const moved = await cli('verify', SLACK);
  assert.deepEqual(moved.json.results.map((x: { reason: string; result: string }) => [x.reason, x.result]), [['account_changed', 'needs_consent']]);
  route(api);
  assert.equal((await cli('add', SLACK, '--replace')).json.status, 'added');
  route(api, { auth: slackError('invalid_auth') });
  const revoked = await cli('verify', SLACK);
  assert.deepEqual(revoked.json.results.map((x: { reason: string; result: string }) => [x.reason, x.result]), [['credential_rejected', 'revoked']]);
  assert.equal(store.secrets.get(ACCOUNT), FAKE_SECRET);
  assert.ok(api.requests.every((r) => r.headers.authorization === `Bearer ${FAKE_SECRET}`));
  assertNoSecret(outputs);
  for (const e of await readdir(dataDir, { withFileTypes: true, recursive: true })) {
    if (!e.isFile()) continue;
    const bytes = await readFile(join(e.parentPath, e.name));
    assert.equal(FORMS.find((f) => bytes.includes(f)), undefined, `a form of the secret leaked into ${e.name}`);
  }
});
