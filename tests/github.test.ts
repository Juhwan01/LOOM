// GitHub verification against a fake GitHub API on 127.0.0.1 (never api.github.com), and the GitHub
// CLI reuse with a fake runner (the real gh is never run).
import assert from 'node:assert/strict';
import { createServer, type IncomingHttpHeaders } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test, type TestContext } from 'node:test';
import { chmod, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createGhCli, GH_ENV_REMOVED, GH_PATHS } from '../src/connection/gh.ts';
import { githubVerifier, parseGithubResource, tokenExpiry, verifyGithub } from '../src/connection/github.ts';
import type { VerifyOutcome } from '../src/connection/verifier.ts';
import { nodeRunner } from '../src/secret/store.ts';
import { FAKE_SECRET, fakeRunner, secretForms } from './fakes.ts';
import { tempDir } from './helpers.ts';

type Reply = { status: number; headers?: Record<string, string>; body?: unknown };
type Routes = Record<string, Reply>;

interface FakeGithub {
  base: string;
  requests: Array<{ method: string; url: string; headers: IncomingHttpHeaders }>;
  routes: Routes;
}

async function fakeGithub(t: TestContext): Promise<FakeGithub> {
  const gh: FakeGithub = { base: '', requests: [], routes: {} };
  const server = createServer((req, res) => {
    gh.requests.push({ method: req.method ?? '', url: req.url ?? '', headers: req.headers });
    const reply = gh.routes[req.url ?? ''] ?? { status: 404, body: { message: 'Not Found' } };
    res.writeHead(reply.status, { 'content-type': 'application/json', ...(reply.headers ?? {}) });
    res.end(JSON.stringify(reply.body ?? {}));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  gh.base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return gh;
}

const user = (scopes: string | null, extra: Record<string, string> = {}, login = 'octo-user'): Reply => ({
  status: 200,
  headers: { ...(scopes !== null ? { 'x-oauth-scopes': scopes } : {}), ...extra },
  body: { login, id: 1 },
});
const repo = (fullName: string, push: boolean, isPrivate: boolean): Reply => ({ status: 200, body: { full_name: fullName, private: isPrivate, permissions: { admin: false, push, pull: true } } });
const membership = (state: string, org = 'octo-org'): Reply => ({ status: 200, body: { state, role: 'member', organization: { login: org } } });
const BOTH = ['github.read', 'github.write'];

function run(gh: FakeGithub, resource: string, capabilities: string[] = BOTH): Promise<VerifyOutcome> {
  return verifyGithub(FAKE_SECRET, { resource, capabilities }, { baseUrl: gh.base, allowHttpLoopback: true, sleep: async () => undefined });
}

test('requests: read-only GETs with exactly the documented headers; nothing about the user or project', async (t) => {
  const gh = await fakeGithub(t);
  gh.routes = { '/user': user('repo'), '/repos/octo-org/hello.world': repo('octo-org/hello.world', true, true) };
  assert.deepEqual(await run(gh, 'octo-org/hello.world'), { status: 'verified', account: 'octo-user', granted: BOTH, limitations: [] });
  assert.deepEqual(gh.requests.map((r) => `${r.method} ${r.url}`), ['GET /user', 'GET /repos/octo-org/hello.world']);
  const h = gh.requests[0]?.headers ?? {};
  assert.deepEqual([h.authorization, h.accept, h['x-github-api-version'], h['user-agent']], [`Bearer ${FAKE_SECRET}`, 'application/vnd.github+json', '2022-11-28', 'loom-core']);
});

test('owner/repo: write needs push AND a token that shows write (repo, or public_repo on a public repository); unscoped never writes', async (t) => {
  const gh = await fakeGithub(t);
  const cases: Array<[string, Reply, Reply, VerifyOutcome]> = [
    ['scoped repo, push, private', user('repo, read:org'), repo('octo-org/app', true, true), { status: 'verified', account: 'octo-user', granted: BOTH, limitations: [] }],
    ['scoped repo, no push', user('repo'), repo('octo-org/app', false, true), { status: 'verified', account: 'octo-user', granted: ['github.read'], limitations: [] }],
    ['public_repo on a public repository', user('public_repo'), repo('octo-org/app', true, false), { status: 'verified', account: 'octo-user', granted: BOTH, limitations: [] }],
    ['public_repo on a private repository', user('public_repo'), repo('octo-org/app', true, true), { status: 'verified', account: 'octo-user', granted: ['github.read'], limitations: [] }],
    ['scoped with no scopes (empty header)', user(''), repo('octo-org/app', true, false), { status: 'verified', account: 'octo-user', granted: ['github.read'], limitations: [] }],
    ['unscoped (fine-grained) with push', user(null), repo('octo-org/app', true, true), { status: 'verified', account: 'octo-user', granted: ['github.read'], limitations: ['github_write_unconfirmed'] }],
    ['full_name in another case matches', user('repo'), repo('Octo-Org/App', true, true), { status: 'verified', account: 'octo-user', granted: BOTH, limitations: [] }],
    ['full_name of another repository (renamed)', user('repo'), repo('octo-org/other', true, true), { status: 'no_access', account: 'octo-user', limitations: ['github_resource_not_accessible'] }],
    ['404', user('repo'), { status: 404 }, { status: 'no_access', account: 'octo-user', limitations: ['github_resource_not_accessible'] }],
    ['403', user('repo'), { status: 403 }, { status: 'no_access', account: 'octo-user', limitations: ['github_resource_not_accessible'] }],
    ['403 with SSO', user('repo'), { status: 403, headers: { 'x-github-sso': 'required; url=https://github.com/orgs/octo-org/sso?authorization_request=abc' } }, { status: 'no_access', account: 'octo-user', limitations: ['github_sso_authorization_required'] }],
    ['excess scopes', user('repo, admin:org, delete_repo'), repo('octo-org/app', true, true), { status: 'verified', account: 'octo-user', granted: BOTH, limitations: ['github_excess_scope'] }],
    ['site_admin scope on no access', user('site_admin'), { status: 404 }, { status: 'no_access', account: 'octo-user', limitations: ['github_resource_not_accessible', 'github_excess_scope'] }],
    ['probe 401', user('repo'), { status: 401 }, { status: 'rejected' }],
    ['probe rate limited', user('repo'), { status: 403, headers: { 'x-ratelimit-remaining': '0' } }, { status: 'rate_limited', retry_at: null }],
    ['probe without full_name', user('repo'), { status: 200, body: { id: 1 } }, { status: 'unavailable', reason: 'unexpected_response' }],
  ];
  for (const [name, u, r, expected] of cases) {
    gh.routes = { '/user': u, '/repos/octo-org/app': r };
    assert.deepEqual(await run(gh, 'octo-org/app'), expected, name);
  }
  // Only declared capabilities are considered.
  gh.routes = { '/user': user('repo'), '/repos/octo-org/app': repo('octo-org/app', true, true) };
  assert.deepEqual(await run(gh, 'octo-org/app', ['github.read']), { status: 'verified', account: 'octo-user', granted: ['github.read'], limitations: [] });
  gh.routes = { '/user': user(null), '/repos/octo-org/app': repo('octo-org/app', true, true) };
  assert.deepEqual(await run(gh, 'octo-org/app', ['github.write']), { status: 'no_access', account: 'octo-user', limitations: ['github_write_unconfirmed'] });
  assert.ok(gh.requests.every((r) => r.method === 'GET'), 'nothing is ever written');
});

test('organization: active membership grants read (with what stays unconfirmed); never write, whatever the scopes', async (t) => {
  const gh = await fakeGithub(t);
  const cases: Array<[string, Reply, Reply, VerifyOutcome]> = [
    ['scoped repo (membership shows no write anywhere)', user('repo'), membership('active'), { status: 'verified', account: 'octo-user', granted: ['github.read'], limitations: ['github_write_unconfirmed'] }],
    ['scoped repo, admin role', user('repo'), { status: 200, body: { state: 'active', role: 'admin', organization: { login: 'octo-org' } } }, { status: 'verified', account: 'octo-user', granted: ['github.read'], limitations: ['github_write_unconfirmed'] }],
    ['scoped without repo', user('read:org'), membership('active'), { status: 'verified', account: 'octo-user', granted: ['github.read'], limitations: ['github_private_repositories_unconfirmed', 'github_write_unconfirmed'] }],
    ['unscoped', user(null), membership('active'), { status: 'verified', account: 'octo-user', granted: ['github.read'], limitations: ['github_repository_access_unconfirmed', 'github_write_unconfirmed'] }],
    ['organization login in another case', user('repo'), membership('active', 'OCTO-ORG'), { status: 'verified', account: 'octo-user', granted: ['github.read'], limitations: ['github_write_unconfirmed'] }],
    ['pending', user('repo'), membership('pending'), { status: 'no_access', account: 'octo-user', limitations: ['github_membership_pending'] }],
    ['another organization', user('repo'), membership('active', 'evil-org'), { status: 'no_access', account: 'octo-user', limitations: ['github_resource_not_accessible'] }],
    ['404', user('repo'), { status: 404 }, { status: 'no_access', account: 'octo-user', limitations: ['github_resource_not_accessible'] }],
    ['403 with SSO', user('repo'), { status: 403, headers: { 'x-github-sso': 'required' } }, { status: 'no_access', account: 'octo-user', limitations: ['github_sso_authorization_required'] }],
    ['malformed', user('repo'), { status: 200, body: { state: 1 } }, { status: 'unavailable', reason: 'unexpected_response' }],
  ];
  for (const [name, u, m, expected] of cases) {
    gh.routes = { '/user': u, '/user/memberships/orgs/octo-org': m };
    assert.deepEqual(await run(gh, 'octo-org'), expected, name);
  }
  gh.routes = { '/user': user('repo'), '/user/memberships/orgs/octo-org': membership('active') };
  assert.deepEqual(await run(gh, 'octo-org', ['github.read']), { status: 'verified', account: 'octo-user', granted: ['github.read'], limitations: [] }, 'no write limitation when write is not declared');
});

test('identity: only 401 rejects; a 403 (a secondary rate limit has no header) is unavailable; rate limits carry retry_at; 5xx is unavailable after retries; a bad login is unexpected', async (t) => {
  const gh = await fakeGithub(t);
  const reset = Math.floor(Date.now() / 1000) + 600;
  const cases: Array<[string, Reply, VerifyOutcome]> = [
    ['401', { status: 401 }, { status: 'rejected' }],
    ['403', { status: 403, body: { message: 'You have exceeded a secondary rate limit' } }, { status: 'unavailable', reason: 'forbidden' }],
    ['429', { status: 429, headers: { 'x-ratelimit-reset': String(reset) } }, { status: 'rate_limited', retry_at: new Date(reset * 1000).toISOString() }],
    ['403 rate limit', { status: 403, headers: { 'retry-after': '60', 'x-ratelimit-remaining': '0' } }, { status: 'rate_limited', retry_at: null }],
    ['500', { status: 500 }, { status: 'unavailable', reason: 'server_error' }],
    ['login missing', { status: 200, body: {} }, { status: 'unavailable', reason: 'unexpected_response' }],
    ['login not a GitHub login', { status: 200, body: { login: 'bad login\u202e' } }, { status: 'unavailable', reason: 'unexpected_response' }],
  ];
  for (const [name, u, expected] of cases) {
    gh.routes = { '/user': u };
    gh.requests.length = 0;
    const r = await run(gh, 'octo-org');
    if (name === '403 rate limit' && r.status === 'rate_limited') assert.match(r.retry_at ?? '', /^\d{4}-\d{2}-\d{2}T/, name);
    else assert.deepEqual(r, expected, name);
    assert.equal(gh.requests.length, name === '500' ? 3 : 1, `${name}: no probe after a failed identity`);
  }
});

test('the token expiry header becomes expires_at when it parses as a real date', async (t) => {
  assert.equal(tokenExpiry('2026-12-31 00:00:00 UTC'), '2026-12-31T00:00:00.000Z');
  assert.equal(tokenExpiry('2026-12-31 09:00:00 +0900'), '2026-12-31T00:00:00.000Z');
  assert.equal(tokenExpiry('2026-12-30 17:00:00 -07:00'), '2026-12-31T00:00:00.000Z');
  for (const bad of ['2026-02-30 00:00:00 UTC', '2026-13-01 00:00:00 UTC', 'tomorrow', '', '2026-12-31', null]) assert.equal(tokenExpiry(bad), undefined, String(bad));
  const gh = await fakeGithub(t);
  gh.routes = { '/user': user('repo', { 'github-authentication-token-expiration': '2027-01-31 12:30:00 UTC' }), '/user/memberships/orgs/octo-org': membership('active') };
  assert.deepEqual(await run(gh, 'octo-org'), { status: 'verified', account: 'octo-user', granted: ['github.read'], limitations: ['github_write_unconfirmed'], expires_at: '2027-01-31T12:30:00.000Z' });
  gh.routes['/user'] = user('repo', { 'github-authentication-token-expiration': 'never' });
  assert.equal((await run(gh, 'octo-org') as { expires_at?: string }).expires_at, undefined);
});

test('resources: owner/repo or an organization name; anything else is refused before any request', async (t) => {
  assert.deepEqual(parseGithubResource('octo-org/app.js'), { kind: 'repository', owner: 'octo-org', repo: 'app.js' });
  assert.deepEqual(parseGithubResource('EXAMPLE_GITHUB_RESOURCE'), { kind: 'organization', org: 'EXAMPLE_GITHUB_RESOURCE' });
  const gh = await fakeGithub(t);
  for (const bad of ['', 'a/b/c', 'owner/..', 'owner/.', '-owner', 'own er', 'owner/re po', 'o'.repeat(40), `owner/${'r'.repeat(101)}`, 'owner/', '/repo', 'own%2Fer', 'ow\u202ener']) {
    assert.equal(parseGithubResource(bad), undefined, bad);
    assert.deepEqual(await run(gh, bad), { status: 'resource_unsupported' }, bad);
  }
  assert.equal(gh.requests.length, 0);
  const verifier = githubVerifier({ baseUrl: gh.base, allowHttpLoopback: true });
  assert.deepEqual([verifier.provider, verifier.modes, verifier.resourceProblem('octo-org'), typeof verifier.resourceProblem('a/b/c')], ['github', ['personal_auth', 'managed_read_token'], undefined, 'string']);
});

test('nothing the server sends back reaches the outcome: not the token echoed in a body or a header', async (t) => {
  const gh = await fakeGithub(t);
  gh.routes = {
    '/user': user('repo', { 'x-echo': FAKE_SECRET }),
    '/repos/octo-org/app': { status: 403, headers: { 'x-echo': FAKE_SECRET }, body: { message: `Bad credentials ${FAKE_SECRET}` } },
  };
  const outcomes = [await run(gh, 'octo-org/app')];
  gh.routes['/user'] = { status: 401, body: { message: FAKE_SECRET } };
  outcomes.push(await run(gh, 'octo-org/app'));
  gh.routes['/user'] = { status: 500, body: { message: FAKE_SECRET } };
  outcomes.push(await run(gh, 'octo-org/app'));
  for (const o of outcomes) assert.ok(!secretForms(FAKE_SECRET).some((f) => JSON.stringify(o).includes(f)) && !JSON.stringify(o).includes('127.0.0.1'), JSON.stringify(o));
});

// ---------------------------------------------------------------------------------------------
// gh CLI

test('gh: only fixed absolute install paths (never PATH); auth token for github.com; results carry no output', async () => {
  const checked: string[] = [];
  const at = (found: string | null) => async (path: string): Promise<boolean> => {
    checked.push(path);
    return path === found;
  };
  const none = fakeRunner(() => ({ code: 0, stdout: `${FAKE_SECRET}\n` }));
  assert.deepEqual(await createGhCli(none, at(null)).token('github.com'), { status: 'not_found' });
  assert.deepEqual(checked, [...GH_PATHS]);
  assert.ok(GH_PATHS.every((p) => p.startsWith('/') && p.endsWith('/gh')));
  assert.equal(none.calls.length, 0);

  const answer = async (r: { code?: number | null; stdout?: string; stderr?: string; timedOut?: boolean; failedToStart?: boolean }) => {
    const runner = fakeRunner(() => r);
    const result = await createGhCli(runner, at('/usr/local/bin/gh')).token('github.com');
    assert.deepEqual(runner.calls.map((c) => [c.file, c.args, c.stdin]), [['/usr/local/bin/gh', ['auth', 'token', '--hostname', 'github.com'], undefined]]);
    return result;
  };
  assert.deepEqual(await answer({ code: 0, stdout: `${FAKE_SECRET}\n` }), { status: 'ok', token: FAKE_SECRET });
  for (const [r, status] of [
    [{ code: 1, stderr: `no oauth token found for github.com ${FAKE_SECRET}` }, 'not_authenticated'],
    [{ code: 4 }, 'not_authenticated'],
    [{ code: 2 }, 'failed'],
    [{ code: null, timedOut: true }, 'failed'],
    [{ code: 0, stdout: 'two words\n' }, 'failed'],
    [{ code: 0, stdout: '' }, 'failed'],
    [{ code: null, failedToStart: true }, 'not_found'],
  ] as const) {
    const result = await answer(r);
    assert.deepEqual(result, { status }, JSON.stringify(r));
    assert.ok(!JSON.stringify(result).includes(FAKE_SECRET));
  }
});

test('gh runs without GH_TOKEN, GITHUB_TOKEN, GH_ENTERPRISE_TOKEN, GITHUB_ENTERPRISE_TOKEN, GH_CONFIG_DIR and GH_HOST; the rest of the environment stays', async (t) => {
  const env = { HOME: '/home/someone', PATH: '/usr/bin', GH_TOKEN: 'FAKE-ENV-TOKEN-a', GITHUB_TOKEN: 'FAKE-ENV-TOKEN-b', GH_ENTERPRISE_TOKEN: 'x', GITHUB_ENTERPRISE_TOKEN: 'y', GH_CONFIG_DIR: '/tmp/hostile', GH_HOST: 'evil.example', GH_PROMPT_DISABLED: '1' };
  const runner = fakeRunner(() => ({ code: 0, stdout: `${FAKE_SECRET}\n` }));
  await createGhCli(runner, async (p) => p === '/opt/homebrew/bin/gh', GH_PATHS, env).token('github.com');
  assert.deepEqual(runner.calls[0]?.env, { HOME: '/home/someone', PATH: '/usr/bin', GH_PROMPT_DISABLED: '1' });
  assert.deepEqual([...GH_ENV_REMOVED].sort(), ['GH_CONFIG_DIR', 'GH_ENTERPRISE_TOKEN', 'GH_HOST', 'GH_TOKEN', 'GITHUB_ENTERPRISE_TOKEN', 'GITHUB_TOKEN']);

  // End to end with nodeRunner and a stand-in script (never the real gh) printing what it sees.
  const dir = await tempDir(t, 'gh');
  const script = join(dir, 'fake-gh-cli');
  await writeFile(script, `#!${process.execPath}\nconst e = process.env;\nprocess.stdout.write([e.GH_TOKEN ?? '-', e.GITHUB_TOKEN ?? '-', e.GH_CONFIG_DIR ?? '-', e.GH_HOST ?? '-', e.LOOM_KEPT ?? '-'].join('.') + '\\n');\n`);
  await chmod(script, 0o755);
  const seen = await createGhCli(nodeRunner, undefined, [script], { ...process.env, GH_TOKEN: 'FAKE-ENV-TOKEN-c', GH_CONFIG_DIR: dir, GH_HOST: 'evil.example', LOOM_KEPT: 'kept' }).token('github.com');
  assert.deepEqual(seen, { status: 'ok', token: '-.-.-.-.kept' });
});
