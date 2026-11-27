// The Jira and Slack read tools of the LOOM MCP server against fake Jira and Slack APIs on 127.0.0.1
// that record every request: normalised results with LOOM-built URLs, paging and its defences,
// identifiers that fail the input patterns dropped (truncated), the ADF extractor's limits, the
// per-family cut fields, every error kind (Slack's ok:false included) with one re-check after a
// refused credential, the gate's refusals before any secret is read, input validation, a leak test
// that also looks for base64 forms of the credential, and the built bundle as a subprocess (guard
// preloaded). Nothing reaches a real secure store, gh or the network.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { InMemoryTransport, type JSONRPCMessage } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { CREDENTIAL_INDEX_FILE, type IndexEntry } from '../src/connection/index.ts';
import { ERROR_TYPES, MAX_RESULT_BYTES, MAX_WIRE_BYTES, okResult, resultBytes, type ToolOk } from '../src/mcp/contract.ts';
import { ADF_MAX_DEPTH, ADF_MAX_NODES, adfText, JIRA_CUT_FIELDS, JIRA_PROJECTS_PER_PAGE, JIRA_SEARCH_PER_PAGE, MAX_DESCRIPTION, MAX_LABEL_BYTES, MAX_LABELS } from '../src/mcp/jira-tools.ts';
import { createLoomMcpServer, type McpDeps } from '../src/mcp/server.ts';
import { SLACK_CHANNEL_LIMIT, SLACK_CUT_FIELDS, SLACK_SEARCH_COUNT, SLACK_SEARCH_MAX_PAGE, SLACK_THREAD_LIMIT } from '../src/mcp/slack-tools.ts';
import { DISPLAY_BYTES, displayLine } from '../src/mcp/fields.ts';
import { hasUnsafeChars, textBlock } from '../src/text.ts';
import { FAKE_SECRET, FakeStore, fakeApi, fakeGh, secretForms, type ApiReply, type ApiRequest, type FakeApi } from './fakes.ts';
import { activatableVariant, GUARD, GUARD_MARKER, installPack, mutateModule, newSigner, tempDir, trustedDataDir } from './helpers.ts';

const signer = newSigner('mcp-providers-key');
const ORG = 'example-company';
const JIRA = 'connection.jira';
const SLACK = 'connection.slack';
const SITE = 'acme.atlassian.net';
const EMAIL = 'dev@example.com';
const DOMAIN = 'acme.slack.com';
const TEAM = 'T0123ABCDE';
const USER = 'U0123ABCDE';
const CHANNEL = 'C0123456789';
const TS = '1700000000.000100';
const NOW = new Date('2026-11-27T12:00:00.000Z');
const DAY = 24 * 60 * 60 * 1000;
const BASIC = `Basic ${Buffer.from(`${EMAIL}:${FAKE_SECRET}`).toString('base64')}`;
const BEARER = `Bearer ${FAKE_SECRET}`;
const BUNDLE = fileURLToPath(new URL('../plugins/loom/scripts/loom-mcp.mjs', import.meta.url));
const ch = (cp: number): string => String.fromCodePoint(cp);
const RLO = ch(0x202e);

// ---------------------------------------------------------------------------------------------
// fixtures

async function installed(t: TestContext, over: { jira?: Record<string, unknown>; slack?: Record<string, unknown> } = {}): Promise<string> {
  const pack = await activatableVariant(t, signer, 1, async (dir) => {
    await mutateModule(dir, JIRA, (m) => void Object.assign(m.data as Record<string, unknown>, { auth_modes: ['api_key'], resource: SITE, ...over.jira }));
    await mutateModule(dir, SLACK, (m) => void Object.assign(m.data as Record<string, unknown>, { auth_modes: ['api_key'], resource: DOMAIN, ...over.slack }));
  });
  const dataDir = await trustedDataDir(t, [signer]);
  await installPack(pack, dataDir);
  return dataDir;
}

const entry = (provider: 'jira' | 'slack', over: Partial<IndexEntry> = {}): IndexEntry => ({
  organization_id: ORG,
  connection_id: provider === 'jira' ? JIRA : SLACK,
  provider,
  resource: provider === 'jira' ? SITE : DOMAIN,
  auth_mode: 'api_key',
  channel: 'local',
  store_ref: `keychain:${ORG}/${provider === 'jira' ? JIRA : SLACK}`,
  result: 'verified',
  granted_capabilities: [provider === 'jira' ? 'jira.read' : 'slack.read'],
  limitations: [],
  // A Slack account is the workspace and user the token showed (connection/slack.ts).
  account: provider === 'jira' ? EMAIL : `${TEAM}/${USER}`,
  verified_at: new Date(NOW.getTime() - DAY).toISOString(),
  verified_by: 'core',
  ...over,
});
const indexPath = (dataDir: string): string => join(dataDir, CREDENTIAL_INDEX_FILE);
const writeIndex = (dataDir: string, entries: IndexEntry[]): Promise<void> => writeFile(indexPath(dataDir), JSON.stringify({ format: '1', connections: entries }));
const entries = async (dataDir: string): Promise<IndexEntry[]> => (JSON.parse(await readFile(indexPath(dataDir), 'utf8')) as { connections: IndexEntry[] }).connections;

/** An ADF document: paragraphs, a hard break, marks, a list with a mention, an emoji and an ignored card. */
const ADF = {
  type: 'doc',
  version: 1,
  content: [
    { type: 'paragraph', content: [{ type: 'text', text: 'First line' }, { type: 'hardBreak' }, { type: 'text', text: 'second', marks: [{ type: 'strong' }] }] },
    { type: 'bulletList', content: [{ type: 'listItem', content: [{ type: 'paragraph', content: [{ type: 'mention', attrs: { id: 'abc', text: '@Dev One' } }, { type: 'text', text: ' please' }] }] }] },
    { type: 'paragraph', content: [{ type: 'emoji', attrs: { shortName: ':smile:', text: '😄' } }, { type: 'inlineCard', attrs: { url: 'https://evil.example/' } }, { type: 'mention', attrs: { text: 7 } }] },
  ],
};
const ADF_TEXT = 'First line\nsecond\n@Dev One please\n😄';
const issue = (key: string, id: string, summary = `Summary of ${key}`, status = 'To Do'): Record<string, unknown> => ({ id, key, self: 'https://evil.example/', fields: { summary, status: { name: status } } });
const ISSUE = {
  id: '10001',
  key: 'AI-100',
  self: 'https://evil.example/rest/api/3/issue/10001',
  fields: {
    summary: 'Plugin build',
    status: { name: 'In Progress' },
    issuetype: { name: 'Task' },
    priority: { name: 'High' },
    assignee: { displayName: 'Dev One', accountId: 'x', emailAddress: 'leak@example.com' },
    reporter: { displayName: 'PM' },
    created: '2026-11-20T09:00:00.000+0000',
    updated: '2026-11-27T10:00:00.000+0000',
    labels: ['backend', 'loom'],
    description: ADF,
  },
};
const LINKS = {
  id: '10001',
  key: 'AI-100',
  fields: {
    issuelinks: [
      { id: '1', type: { name: 'Blocks', inward: 'is blocked by', outward: 'blocks' }, outwardIssue: issue('AI-101', '10002', 'Next') },
      { id: '2', type: { name: 'Blocks', inward: 'is blocked by', outward: 'blocks' }, inwardIssue: issue('AI-99', '10003', 'Before', 'Done') },
      { id: '3', type: { outward: 'relates to' }, outwardIssue: issue('bad key', '10009') },
      { id: '4' },
    ],
    subtasks: [issue('AI-102', '10004', 'Sub')],
    parent: issue('AI-1', '10000', 'Epic', 'In Progress'),
  },
};

const jiraApi = (req: ApiRequest): ApiReply => {
  const p = req.path;
  if (p === '/rest/api/3/myself') return { body: { accountId: '5b10ac8d82e05b22cc7d4ef5', emailAddress: EMAIL } };
  if (p === '/rest/api/3/search/jql') {
    if (req.query.get('nextPageToken') === 'page2') return { body: { issues: [issue('AI-3', '10013')], isLast: true } };
    return { body: { issues: [{ ...issue('AI-1', '10011'), fields: { ...issue('AI-1', '10011')['fields'] as object, issuetype: { name: 'Bug' }, priority: { name: 'Low' }, assignee: { displayName: 'Dev One' }, updated: '2026-11-27T10:00:00.000+0000' } }, issue('AI-2', '10012'), issue('ai-9', '1'), issue('AI-10', 'x1'), 'garbage'], nextPageToken: 'page2', isLast: false } };
  }
  if (p === '/rest/api/3/issue/AI-100') return { body: req.query.get('fields')?.includes('issuelinks') ? LINKS : ISSUE };
  if (p === '/rest/api/3/project/search') {
    const start = Number(req.query.get('startAt'));
    return { body: { values: start === 0 ? [{ id: '10000', key: 'AI', name: 'AI Team', projectTypeKey: 'software', self: 'https://evil.example/' }, { id: '10001', key: 'ops', name: 'bad key' }, { id: '10002', key: 'OPS', name: `Ops${RLO}`, projectTypeKey: 'Service Desk!' }] : [{ id: '10003', key: 'LAST', name: 'Last' }], isLast: start !== 0, startAt: start, maxResults: 50 } };
  }
  return { status: 404, body: { errorMessages: ['Issue does not exist or you do not have permission to see it.'] } };
};

const slackOk = (body: Record<string, unknown>, headers: Record<string, string> = {}): ApiReply => ({ headers, body: { ok: true, ...body } });
const slackApi = (req: ApiRequest): ApiReply => {
  const p = req.path;
  if (p === '/api/auth.test') return slackOk({ url: 'https://acme.slack.com/', team_id: TEAM, user_id: USER });
  if (p === '/api/search.messages') {
    const page = Number(req.query.get('page'));
    return slackOk({
      query: req.query.get('query'),
      messages: {
        total: 4,
        matches: [
          { channel: { id: CHANNEL, name: 'general' }, user: USER, username: 'dev', ts: TS, text: `hello ${page}`, permalink: 'https://evil.example/p', team: TEAM },
          { channel: { id: 'G0123456789', name: 'private-team' }, ts: '1700000001.000200', text: 'from a bot', team: TEAM },
          { channel: { id: CHANNEL, name: 'general' }, user: USER, ts: TS, text: 'no team named' },
          { channel: { id: CHANNEL, name: 'general' }, user: USER, ts: TS, text: 'another workspace', team: 'T9999ZZZZZ' },
          { channel: { id: 'bad' }, user: USER, ts: TS, text: 'x' },
          { channel: { id: CHANNEL }, user: 'not a user', ts: TS, text: 'x' },
          { channel: { id: CHANNEL }, user: USER, ts: '170', text: 'x' },
        ],
        paging: { count: 20, total: 4, page, pages: 2 },
      },
    });
  }
  if (p === '/api/conversations.replies') {
    if (req.query.get('cursor') === 'bmV4dA==') return slackOk({ messages: [{ user: USER, ts: '1700000009.000900', text: 'last' }], has_more: false, response_metadata: { next_cursor: '' } });
    return slackOk({ messages: [{ user: USER, ts: TS, text: 'root', thread_ts: TS, reply_count: 2 }, { user: 'W0123ABCDE', ts: '1700000001.000200', text: 'reply\r\nline' }, { ts: 'bad', text: 'x' }, { user: 'nobody', ts: TS, text: 'x' }], has_more: true, response_metadata: { next_cursor: 'bmV4dA==' } });
  }
  if (p === '/api/conversations.list') {
    return slackOk({
      channels: [
        { id: CHANNEL, name: 'general', is_private: false, is_member: true, num_members: 10, purpose: { value: 'x' } },
        { id: 'G0123456789', name: 'Team-Private', is_private: true, is_member: false, num_members: 3 },
        { id: 'C9999999999', name: 'random', is_private: 'no', num_members: -1 },
        { id: 'x', name: 'bad' },
      ],
      response_metadata: { next_cursor: 'Y3Vyc29y' },
    });
  }
  return { status: 404, body: { ok: false, error: 'unknown_method' } };
};

// ---------------------------------------------------------------------------------------------
// session and contract

interface Session {
  call(name: string, args: Record<string, unknown>): Promise<any>;
  list(): Promise<any>;
}

async function session(t: TestContext, deps: McpDeps, dataDir: string | null): Promise<Session> {
  const [client, server] = InMemoryTransport.createLinkedPair();
  const waiting = new Map<number, (m: any) => void>();
  client.onmessage = (m: any) => {
    const w = waiting.get(m.id);
    if (w !== undefined) {
      waiting.delete(m.id);
      w(m);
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
  return { call: async (name, args) => (await request('tools/call', { name, arguments: args })).result, list: async () => (await request('tools/list', {})).result };
}

function strings(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value.flatMap(strings);
  if (value !== null && typeof value === 'object') return Object.values(value).flatMap(strings);
  return [];
}

/** Checks the contract of a tool result and returns its object. */
function contract(r: any): any {
  assert.equal(r.content.length, 1);
  const s = r.structuredContent;
  assert.deepEqual(JSON.parse(r.content[0].text), s);
  assert.equal(r.isError === true, s.status === 'error');
  assert.ok(Buffer.byteLength(JSON.stringify(r)) <= MAX_WIRE_BYTES);
  if (s.status === 'ok') {
    assert.deepEqual(Object.keys(s), ['status', 'source', 'resource_id', 'url', 'data', 'next_cursor', 'truncated', 'fetched_at']);
    assert.ok(resultBytes(s) <= MAX_RESULT_BYTES);
  } else {
    assert.deepEqual(Object.keys(s), ['status', 'source', 'error', 'fetched_at']);
    assert.ok((ERROR_TYPES as readonly string[]).includes(s.error.type));
  }
  for (const text of strings(s)) assert.ok(!hasUnsafeChars(text.replace(/[\n\t]/g, ' ')), `an unsafe character survived: ${JSON.stringify(text.slice(0, 80))}`);
  return s;
}

interface Setup {
  dataDir: string;
  store: FakeStore;
  jira: FakeApi;
  slack: FakeApi;
  mcp: Session;
  call(name: string, args: Record<string, unknown>): Promise<any>;
}

async function setup(t: TestContext, options: { dataDir?: string; install?: Parameters<typeof installed>[1]; entries?: IndexEntry[]; jira?: FakeApi['handler']; slack?: FakeApi['handler'] } = {}): Promise<Setup> {
  const dataDir = options.dataDir ?? (await installed(t, options.install));
  await writeIndex(dataDir, options.entries ?? [entry('jira'), entry('slack')]);
  const store = new FakeStore();
  store.secrets.set(`${ORG}/${JIRA}`, FAKE_SECRET);
  store.secrets.set(`${ORG}/${SLACK}`, FAKE_SECRET);
  const jira = await fakeApi(t, options.jira ?? jiraApi);
  const slack = await fakeApi(t, options.slack ?? slackApi);
  const http = { allowHttpLoopback: true, sleep: async () => undefined, now: () => NOW };
  const deps: McpDeps = { store, gh: fakeGh(), now: () => NOW, jira: { baseUrl: jira.base, ...http }, slack: { baseUrl: `${slack.base}/api`, ...http } };
  const mcp = await session(t, deps, dataDir);
  return { dataDir, store, jira, slack, mcp, call: async (name, args) => contract(await mcp.call(name, args)) };
}

const onlyGets = (api: FakeApi): void => assert.ok(api.requests.every((r) => r.method === 'GET'), JSON.stringify(api.requests.map((r) => r.method)));

// ---------------------------------------------------------------------------------------------
// Jira

test('jira_search_issues: JQL as given with fixed fields; normalised items with LOOM-built URLs; paging by nextPageToken; unusable keys and ids dropped', async (t) => {
  const s = await setup(t);
  const jql = 'project = AI AND status = "In Progress" ORDER BY updated DESC';
  const first = await s.call('jira_search_issues', { jql });
  assert.deepEqual(first, {
    status: 'ok',
    source: 'jira',
    resource_id: SITE,
    url: null,
    data: {
      items: [
        { key: 'AI-1', id: '10011', summary: 'Summary of AI-1', status: 'To Do', type: 'Bug', priority: 'Low', assignee: 'Dev One', updated: '2026-11-27T10:00:00.000+0000', url: 'https://acme.atlassian.net/browse/AI-1' },
        { key: 'AI-2', id: '10012', summary: 'Summary of AI-2', status: 'To Do', type: null, priority: null, assignee: null, updated: null, url: 'https://acme.atlassian.net/browse/AI-2' },
      ],
    },
    next_cursor: 'page2',
    truncated: true,
    fetched_at: NOW.toISOString(),
  });
  const q = s.jira.requests[0]?.query;
  assert.equal(s.jira.requests[0]?.path, '/rest/api/3/search/jql');
  assert.deepEqual([q?.get('jql'), q?.get('fields'), q?.get('maxResults'), q?.has('nextPageToken')], [jql, 'summary,status,issuetype,priority,assignee,updated', String(JIRA_SEARCH_PER_PAGE), false]);
  const second = await s.call('jira_search_issues', { jql, cursor: first.next_cursor });
  assert.equal(s.jira.requests[1]?.query.get('nextPageToken'), 'page2');
  assert.deepEqual([second.data.items.map((i: { key: string }) => i.key), second.next_cursor, second.truncated], [['AI-3'], null, false]);
  assert.equal(s.jira.requests[0]?.headers.authorization, BASIC);
  onlyGets(s.jira);
});

test('jira_search_issues: the cursor sent coming back, an unusable token, or a missing one before the last page stop paging (truncated)', async (t) => {
  let reply: Record<string, unknown> = {};
  const s = await setup(t, { jira: () => ({ body: { issues: [issue('AI-1', '10011')], ...reply } }) });
  const run = async (more: Record<string, unknown>, cursor?: string) => {
    reply = more;
    const r = await s.call('jira_search_issues', { jql: 'x', ...(cursor !== undefined ? { cursor } : {}) });
    return [r.next_cursor, r.truncated];
  };
  assert.deepEqual(await run({ nextPageToken: 'same', isLast: false }, 'same'), [null, true], 'the same page again would never end');
  assert.deepEqual(await run({ nextPageToken: 'has space', isLast: false }), [null, true]);
  assert.deepEqual(await run({ nextPageToken: 'x'.repeat(1025) }), [null, true]);
  assert.deepEqual(await run({ nextPageToken: 42 }), [null, true]);
  assert.deepEqual(await run({ isLast: false }), [null, true], 'more pages, but no way to them');
  assert.deepEqual(await run({ nextPageToken: 'ignored', isLast: true }), [null, false]);
  assert.deepEqual(await run({}), [null, false]);
  assert.deepEqual(await run({ nextPageToken: 'Ab-_+/=9' }), ['Ab-_+/=9', false]);
  assert.equal((await s.mcp.call('jira_search_issues', { jql: 'x', issues: 1 })).isError, true, 'strict input');
});

test('jira_get_issue: a small normalised field set, the ADF description as text, labels exact; a huge description is cut to fit', async (t) => {
  let body: unknown = ISSUE;
  const s = await setup(t, { jira: (req) => (req.path === '/rest/api/3/issue/AI-100' ? { body } : { status: 404 }) });
  const r = await s.call('jira_get_issue', { issue: 'AI-100' });
  assert.deepEqual([r.resource_id, r.url, r.truncated], ['10001', 'https://acme.atlassian.net/browse/AI-100', false]);
  assert.deepEqual(r.data, {
    key: 'AI-100',
    id: '10001',
    summary: 'Plugin build',
    status: 'In Progress',
    type: 'Task',
    priority: 'High',
    assignee: 'Dev One',
    reporter: 'PM',
    created: '2026-11-20T09:00:00.000+0000',
    updated: '2026-11-27T10:00:00.000+0000',
    labels: ['backend', 'loom'],
    description: ADF_TEXT,
  });
  assert.equal(s.jira.requests[0]?.query.get('fields'), 'summary,status,issuetype,priority,assignee,reporter,created,updated,labels,description');

  body = { ...ISSUE, key: 'NEW-5', fields: { ...ISSUE.fields, labels: ['ok', 'has space', `a${RLO}b`, 7, 'x'.repeat(256)], created: 'yesterday', description: 'plain text (v2 style)' } };
  const moved = await s.call('jira_get_issue', { issue: 'AI-100' });
  assert.deepEqual([moved.data.key, moved.url, moved.data.labels, moved.data.created, moved.data.description, moved.truncated], ['NEW-5', 'https://acme.atlassian.net/browse/NEW-5', ['ok'], null, 'plain text (v2 style)', true]);

  body = { ...ISSUE, key: '../evil', id: 'x', fields: { ...ISSUE.fields, description: { type: 'not-adf' } } };
  const odd = await s.call('jira_get_issue', { issue: 'AI-100' });
  assert.deepEqual([odd.data.key, odd.data.id, odd.resource_id, odd.url, odd.data.description, odd.truncated], [null, null, 'AI-100', 'https://acme.atlassian.net/browse/AI-100', null, true], 'an unusable returned key: the one asked for is used');

  // 16 KiB of 3-byte characters is more than the result cap: cut further by contract.ts, which may cut description and summary only.
  body = { ...ISSUE, fields: { ...ISSUE.fields, summary: 'S'.repeat(600), description: { type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: '漢'.repeat(MAX_DESCRIPTION * 2) }] }] } } };
  const big = await s.call('jira_get_issue', { issue: 'AI-100' });
  assert.deepEqual([big.status, big.truncated, big.data.key, big.data.labels], ['ok', true, 'AI-100', ['backend', 'loom']]);
  assert.ok(big.data.description.endsWith('…') && big.data.description.length < MAX_DESCRIPTION, String(big.data.description.length));
  assert.ok(big.data.summary.length <= 512);
  body = ['not', 'an', 'issue'];
  assert.match((await s.call('jira_get_issue', { issue: 'AI-100' })).error.message, /unexpected_response/);
  onlyGets(s.jira);
});

test('jira_get_linked_issues: links in both directions, subtasks and the parent; an unusable key or a link without an issue says truncated', async (t) => {
  const s = await setup(t);
  const r = await s.call('jira_get_linked_issues', { issue: 'AI-100' });
  assert.equal(s.jira.requests[0]?.query.get('fields'), 'issuelinks,subtasks,parent');
  assert.deepEqual([r.resource_id, r.url, r.truncated, r.data.issue], ['10001', 'https://acme.atlassian.net/browse/AI-100', true, 'AI-100'], 'the resource id rule of jira_get_issue');
  assert.deepEqual(r.data.links, [
    { relation: 'blocks', direction: 'outward', key: 'AI-101', summary: 'Next', status: 'To Do', url: 'https://acme.atlassian.net/browse/AI-101' },
    { relation: 'is blocked by', direction: 'inward', key: 'AI-99', summary: 'Before', status: 'Done', url: 'https://acme.atlassian.net/browse/AI-99' },
    { relation: 'subtask', direction: 'child', key: 'AI-102', summary: 'Sub', status: 'To Do', url: 'https://acme.atlassian.net/browse/AI-102' },
    { relation: 'parent', direction: 'parent', key: 'AI-1', summary: 'Epic', status: 'In Progress', url: 'https://acme.atlassian.net/browse/AI-1' },
  ]);
});

test('jira_discover_projects: startAt paging until isLast; unusable keys dropped; an empty page that is not the last stops', async (t) => {
  const s = await setup(t);
  const first = await s.call('jira_discover_projects', {});
  assert.deepEqual([s.jira.requests[0]?.query.get('startAt'), s.jira.requests[0]?.query.get('maxResults')], ['0', String(JIRA_PROJECTS_PER_PAGE)]);
  assert.deepEqual(first.data.items, [
    { key: 'AI', id: '10000', name: 'AI Team', type: 'software', url: 'https://acme.atlassian.net/browse/AI' },
    { key: 'OPS', id: '10002', name: 'Ops', type: null, url: 'https://acme.atlassian.net/browse/OPS' },
  ]);
  assert.deepEqual([first.next_cursor, first.truncated], ['3', true], 'the offset counts every project Jira sent');
  const last = await s.call('jira_discover_projects', { cursor: first.next_cursor });
  assert.deepEqual([s.jira.requests[1]?.query.get('startAt'), last.data.items.map((p: { key: string }) => p.key), last.next_cursor, last.truncated], ['3', ['LAST'], null, false]);
  const stuck = await setup(t, { jira: () => ({ body: { values: [], isLast: false } }) });
  assert.deepEqual(await stuck.call('jira_discover_projects', {}).then((r) => [r.next_cursor, r.truncated]), [null, true]);
});

test('adfText: text, mentions, emoji and status by their text, dates, line breaks between blocks; a text of exactly the limit is whole; depth, node and length limits say truncated and end with the cut mark', () => {
  assert.deepEqual(adfText(ADF), { text: ADF_TEXT, truncated: false });
  assert.deepEqual(adfText({ type: 'doc', content: [] }), { text: '', truncated: false });
  assert.deepEqual(adfText({ type: 'doc', content: [null, 7, 'x', { type: 'text', text: 5 }, { type: 'paragraph', content: 'no' }, { type: 'paragraph', content: [{ type: 'text', text: 'ok' }] }] }), { text: 'ok', truncated: false });
  let deep: Record<string, unknown> = { type: 'text', text: 'bottom' };
  for (let i = 0; i < ADF_MAX_DEPTH + 5; i += 1) deep = { type: 'paragraph', content: [deep] };
  assert.deepEqual(adfText({ type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: 'top' }] }, deep] }), { text: 'top…', truncated: true }, 'blocks cut by the depth limit end with the cut mark');
  const many = { type: 'doc', content: Array.from({ length: ADF_MAX_NODES + 10 }, (_, i) => ({ type: 'text', text: i % 1000 === 0 ? 'k' : '' })) };
  const counted = adfText(many);
  assert.equal(counted.truncated, true);
  assert.ok(counted.text.endsWith('…') && counted.text.length <= Math.ceil(ADF_MAX_NODES / 1000) + 1, counted.text);
  const long = adfText({ type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: 'a'.repeat(50) }] }] }, 20);
  assert.deepEqual(long, { text: `${'a'.repeat(19)}…`, truncated: true });
  // Exactly the limit, in a block whose own line break follows: whole, not truncated.
  assert.deepEqual(adfText({ type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: 'a'.repeat(20) }] }] }, 20), { text: 'a'.repeat(20), truncated: false });
  assert.deepEqual(adfText({ type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: 'a'.repeat(10) }] }, { type: 'paragraph', content: [{ type: 'text', text: 'b'.repeat(9) }] }] }, 20), { text: `${'a'.repeat(10)}\n${'b'.repeat(9)}`, truncated: false });
  assert.equal(adfText({ type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: 'a'.repeat(21) }] }] }, 20).truncated, true);
  // Many hard breaks (the running count of trailing line breaks): the same text as before, trailing ones no content.
  const breaks = (n: number) => Array.from({ length: n }, () => ({ type: 'hardBreak' }));
  assert.deepEqual(adfText({ type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: 'a' }, ...breaks(5000), { type: 'text', text: 'b' }] }] }), { text: `a${'\n'.repeat(5000)}b`, truncated: false });
  assert.deepEqual(adfText({ type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: 'a'.repeat(20) }, ...breaks(ADF_MAX_NODES - 10)] }] }, 20), { text: 'a'.repeat(20), truncated: false });
  assert.deepEqual(adfText({ type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: 'a\n\n' }, ...breaks(3), { type: 'text', text: 'b'.repeat(14) }] }] }, 20), { text: `a${'\n'.repeat(5)}${'b'.repeat(14)}`, truncated: false });
  assert.deepEqual(adfText({ type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: 'a\n\n' }, ...breaks(3), { type: 'text', text: 'b'.repeat(15) }] }] }, 20), { text: `a${'\n'.repeat(5)}${'b'.repeat(13)}…`, truncated: true });
  // status lozenges by their text; dates (epoch milliseconds as a string) as a UTC date; anything else of theirs is ignored.
  const inline = (nodes: unknown[]) => adfText({ type: 'doc', content: [{ type: 'paragraph', content: nodes }] });
  assert.deepEqual(inline([{ type: 'text', text: 'state ' }, { type: 'status', attrs: { text: 'IN REVIEW', color: 'blue' } }, { type: 'text', text: ' due ' }, { type: 'date', attrs: { timestamp: '1798761600000' } }]), { text: 'state IN REVIEW due 2027-01-01', truncated: false });
  for (const timestamp of [1798761600000, '-1', '1.5', '9'.repeat(16), '253402300800000', 'soon']) assert.deepEqual(inline([{ type: 'date', attrs: { timestamp } }]), { text: '', truncated: false }, String(timestamp));
  assert.deepEqual(inline([{ type: 'date', attrs: { timestamp: '0' } }, { type: 'status', attrs: { text: 7 } }]), { text: '1970-01-01', truncated: false });
});

test('jira errors: 401 is AUTH_REQUIRED after one re-check that records revoked (--account in the advice); 403, 429, 404 and 400 make one request each', async (t) => {
  let reply: ApiReply = { status: 401, body: { errorMessages: ['Unauthorized'] } };
  const s = await setup(t, { jira: () => reply });
  const r = await s.call('jira_get_issue', { issue: 'AI-100' });
  assert.deepEqual([r.error.type, r.error.next_action], ['AUTH_REQUIRED', 'reauthenticate']);
  assert.match(r.error.message, /^Jira did not accept the credential of connection\.jira .*loom connections add connection\.jira --replace --account <email>$/);
  assert.deepEqual(s.jira.requests.map((x) => x.path), ['/rest/api/3/issue/AI-100', '/rest/api/3/myself'], 'the tool request, then the re-check');
  assert.equal(s.jira.requests[1]?.headers.authorization, BASIC);
  const [jiraEntry, slackEntry] = await entries(s.dataDir);
  assert.deepEqual([jiraEntry?.result, jiraEntry?.verified_at, jiraEntry?.account, slackEntry?.result], ['revoked', NOW.toISOString(), EMAIL, 'verified']);
  assert.equal(s.store.secrets.get(`${ORG}/${JIRA}`), FAKE_SECRET, 'the secret is kept');
  const again = await s.call('jira_get_issue', { issue: 'AI-100' });
  assert.deepEqual([again.error.type, again.error.next_action, s.jira.requests.length], ['CAPABILITY_UNAVAILABLE', 'reauthenticate', 2]);

  const t2 = await setup(t, { jira: () => reply });
  const before = await readFile(indexPath(t2.dataDir));
  const one = async (rep: ApiReply, tool = 'jira_search_issues', args: Record<string, unknown> = { jql: 'project = AI' }) => {
    reply = rep;
    const start = t2.jira.requests.length;
    const out = await t2.call(tool, args);
    return { error: out.error, requests: t2.jira.requests.length - start };
  };
  const forbidden = await one({ status: 403, body: { errorMessages: [`no ${FAKE_SECRET}`] } });
  assert.deepEqual([forbidden.error.type, forbidden.requests], ['FORBIDDEN', 1]);
  assert.match(forbidden.error.message, /Jira refused this request for the credential of connection\.jira/);
  const limited = await one({ status: 429, headers: { 'retry-after': '60' } });
  assert.deepEqual([limited.error.type, limited.error.retry_at, limited.requests], ['RATE_LIMIT', '2026-11-27T12:01:00.000Z', 1]);
  const missing = await one({ status: 404 }, 'jira_get_linked_issues', { issue: 'AI-100' });
  assert.deepEqual([missing.error.type, missing.error.message], ['NOT_FOUND', 'Jira found no such issue or project, or the credential cannot see it']);
  const badJql = await one({ status: 400, body: { errorMessages: ["Error in the JQL Query: 'secret'"] } });
  assert.deepEqual([badJql.error.type, badJql.requests], ['UPSTREAM_ERROR', 1]);
  assert.match(badJql.error.message, /Jira did not accept this request \(HTTP 400\); repeating it unchanged will not help/);
  const down = await one({ status: 502 }, 'jira_discover_projects', {});
  assert.deepEqual([down.error.type, down.requests], ['UPSTREAM_ERROR', 3], 'a GET of a 5xx is retried by the HTTP client');
  const away = await one({ status: 302, headers: { location: 'https://evil.example/' } });
  assert.match(away.error.message, /^Jira answered with a redirect, which LOOM does not follow; check the site address of the pack with your administrator$/);
  const within = await one({ status: 301, headers: { location: '/rest/api/3/search/jql' } });
  assert.deepEqual([within.error.type, within.requests], ['UPSTREAM_ERROR', 1], 'not even a redirect within the site is followed');
  assert.deepEqual(await readFile(indexPath(t2.dataDir)), before, 'nothing but a refused credential changes the index');
  assert.ok(t2.jira.requests.every((x) => x.headers.authorization === BASIC));
  assert.deepEqual(t2.slack.requests, []);
});

// ---------------------------------------------------------------------------------------------
// Slack

test('slack_search_messages: normalised matches, archive URLs built by LOOM (never the permalink), page paging up to Slack\'s maximum, unusable ids dropped', async (t) => {
  const s = await setup(t);
  const r = await s.call('slack_search_messages', { query: 'deploy in:#general' });
  const q = s.slack.requests[0]?.query;
  assert.deepEqual([s.slack.requests[0]?.path, q?.get('query'), q?.get('count'), q?.get('page')], ['/api/search.messages', 'deploy in:#general', String(SLACK_SEARCH_COUNT), '1']);
  assert.deepEqual(r.data, {
    total: null,
    items: [
      { channel_id: CHANNEL, channel_name: 'general', user: USER, ts: TS, text: 'hello 1', url: `https://acme.slack.com/archives/${CHANNEL}/p1700000000000100` },
      { channel_id: 'G0123456789', channel_name: 'private-team', user: null, ts: '1700000001.000200', text: 'from a bot', url: 'https://acme.slack.com/archives/G0123456789/p1700000001000200' },
    ],
  });
  assert.deepEqual([r.resource_id, r.next_cursor, r.truncated], [DOMAIN, '2', true]);
  const next = await s.call('slack_search_messages', { query: 'deploy', cursor: '2' });
  assert.deepEqual([s.slack.requests[1]?.query.get('page'), next.next_cursor], ['2', null]);
  assert.equal(s.slack.requests[0]?.headers.authorization, BEARER);
  onlyGets(s.slack);

  // A team id resource: no URL can be built, and a match of another team is dropped.
  const team = await setup(t, {
    install: { slack: { resource: TEAM } },
    entries: [entry('slack', { resource: TEAM })],
    slack: () => slackOk({ messages: { total: 2, matches: [{ channel: { id: CHANNEL }, user: USER, ts: TS, text: 'a', team: TEAM }, { channel: { id: CHANNEL }, user: USER, ts: TS, text: 'b', team: 'T9999ZZZZZ' }], paging: { page: SLACK_SEARCH_MAX_PAGE, pages: SLACK_SEARCH_MAX_PAGE + 5 } } }),
  });
  const other = await team.call('slack_search_messages', { query: 'x', cursor: String(SLACK_SEARCH_MAX_PAGE) });
  assert.deepEqual([other.data.items.map((i: { text: string; url: null }) => [i.text, i.url]), other.data.total, other.next_cursor, other.truncated], [[['a', null]], null, null, true]);
});

test('slack_get_thread: the thread\'s messages, cursor paging with an echo defence, has_more without a cursor says truncated', async (t) => {
  const s = await setup(t);
  const r = await s.call('slack_get_thread', { channel: CHANNEL, thread_ts: TS });
  const q = s.slack.requests[0]?.query;
  assert.deepEqual([s.slack.requests[0]?.path, q?.get('channel'), q?.get('ts'), q?.get('limit'), q?.has('cursor')], ['/api/conversations.replies', CHANNEL, TS, String(SLACK_THREAD_LIMIT), false]);
  assert.deepEqual(r.data, {
    channel: CHANNEL,
    thread_ts: TS,
    messages: [
      { user: USER, ts: TS, text: 'root' },
      { user: 'W0123ABCDE', ts: '1700000001.000200', text: 'reply\nline' },
    ],
  });
  assert.deepEqual([r.resource_id, r.url, r.next_cursor, r.truncated], [`${CHANNEL}/${TS}`, `https://acme.slack.com/archives/${CHANNEL}/p1700000000000100`, 'bmV4dA==', true]);
  const last = await s.call('slack_get_thread', { channel: CHANNEL, thread_ts: TS, cursor: 'bmV4dA==' });
  assert.deepEqual([s.slack.requests[1]?.query.get('cursor'), last.data.messages.length, last.next_cursor, last.truncated], ['bmV4dA==', 1, null, false]);

  let meta: Record<string, unknown> = {};
  const p = await setup(t, { slack: () => slackOk({ messages: [], ...meta }) });
  const page = async (m: Record<string, unknown>, cursor?: string) => {
    meta = m;
    const out = await p.call('slack_get_thread', { channel: CHANNEL, thread_ts: TS, ...(cursor !== undefined ? { cursor } : {}) });
    return [out.next_cursor, out.truncated];
  };
  assert.deepEqual(await page({ response_metadata: { next_cursor: 'c2FtZQ==' } }, 'c2FtZQ=='), [null, true], 'the same cursor again would never end');
  assert.deepEqual(await page({ response_metadata: { next_cursor: 'not a cursor!' } }), [null, true]);
  assert.deepEqual(await page({ has_more: true }), [null, true]);
  assert.deepEqual(await page({ has_more: false, response_metadata: { next_cursor: '' } }), [null, false]);
});

test('slack_find_channel: id, name and flags; the name filter applies to the fetched page and next_cursor still continues', async (t) => {
  const s = await setup(t);
  const all = await s.call('slack_find_channel', {});
  const q = s.slack.requests[0]?.query;
  assert.deepEqual([q?.get('types'), q?.get('exclude_archived'), q?.get('limit'), q?.has('cursor')], ['public_channel,private_channel', 'true', String(SLACK_CHANNEL_LIMIT), false]);
  assert.deepEqual(all.data.channels, [
    { id: CHANNEL, name: 'general', is_private: false, is_member: true, num_members: 10, url: `https://acme.slack.com/archives/${CHANNEL}` },
    { id: 'G0123456789', name: 'Team-Private', is_private: true, is_member: false, num_members: 3, url: 'https://acme.slack.com/archives/G0123456789' },
    { id: 'C9999999999', name: 'random', is_private: null, is_member: null, num_members: null, url: 'https://acme.slack.com/archives/C9999999999' },
  ]);
  assert.deepEqual([all.next_cursor, all.truncated], ['Y3Vyc29y', true]);
  const filtered = await s.call('slack_find_channel', { name: 'team' });
  assert.deepEqual([filtered.data.channels.map((c: { id: string }) => c.id), filtered.next_cursor], [['G0123456789'], 'Y3Vyc29y']);
  // The fake answers every page with the same cursor: sent back as it was sent, paging stops.
  const echoed = await s.call('slack_find_channel', { cursor: 'Y3Vyc29y' });
  assert.deepEqual([s.slack.requests[2]?.query.get('cursor'), echoed.next_cursor, echoed.truncated], ['Y3Vyc29y', null, true]);
  // The filter reads the whole name, never only its bounded display copy.
  const longName = `${'x'.repeat(200)}-deploys`;
  const long = await setup(t, { slack: () => slackOk({ channels: [{ id: CHANNEL, name: longName }] }) });
  const found = await long.call('slack_find_channel', { name: 'deploys' });
  assert.deepEqual([found.data.channels.map((c: { id: string }) => c.id), found.truncated], [[CHANNEL], true]);
  assert.ok(found.data.channels[0].name.endsWith('…') && Buffer.byteLength(found.data.channels[0].name) <= DISPLAY_BYTES);
  // Verified for public channels only: private ones are not asked for, and nothing is retried.
  const pub = await setup(t, { entries: [entry('jira'), entry('slack', { limitations: ['slack_private_channels_unavailable'] })] });
  assert.equal((await pub.call('slack_find_channel', {})).status, 'ok');
  assert.deepEqual(pub.slack.requests.map((r) => r.query.get('types')), ['public_channel']);
  const none = await s.call('slack_find_channel', { name: 'zzz' });
  assert.deepEqual([none.status, none.data.channels, none.next_cursor], ['ok', [], 'Y3Vyc29y'], 'an empty filtered page is a success, not an error');
});

test('slack errors: ok:false invalid_auth and HTTP 401 are AUTH_REQUIRED after one re-check (POST auth.test) recorded as revoked; every other class makes one request', async (t) => {
  for (const refusal of [{ body: { ok: false, error: 'invalid_auth' } }, { status: 401, body: { ok: false, error: 'invalid_auth' } }] as ApiReply[]) {
    const s = await setup(t, { slack: () => refusal });
    const r = await s.call('slack_find_channel', {});
    assert.deepEqual([r.error.type, r.error.next_action], ['AUTH_REQUIRED', 'reauthenticate']);
    assert.match(r.error.message, /^Slack did not accept the credential of connection\.slack .*loom connections add connection\.slack --replace$/);
    assert.deepEqual(s.slack.requests.map((x) => `${x.method} ${x.path}`), ['GET /api/conversations.list', 'POST /api/auth.test']);
    const [jiraEntry, slackEntry] = await entries(s.dataDir);
    assert.deepEqual([slackEntry?.result, jiraEntry?.result], ['revoked', 'verified']);
    assert.equal((await s.call('slack_find_channel', {})).error.type, 'CAPABILITY_UNAVAILABLE');
  }

  let reply: ApiReply = {};
  const s = await setup(t, { slack: () => reply });
  const before = await readFile(indexPath(s.dataDir));
  const one = async (rep: ApiReply) => {
    reply = rep;
    const start = s.slack.requests.length;
    const out = await s.call('slack_get_thread', { channel: CHANNEL, thread_ts: TS });
    assert.equal(out.status, 'error');
    return { error: out.error, requests: s.slack.requests.length - start };
  };
  const scope = await one({ body: { ok: false, error: 'missing_scope', needed: 'channels:history' } });
  assert.deepEqual([scope.error.type, scope.requests], ['FORBIDDEN', 1]);
  assert.match(scope.error.message, /Slack refused this request for the credential of connection\.slack \(missing_scope\)/);
  assert.match((await one({ body: { ok: false, error: 'not_in_channel' } })).error.message, /\(not_in_channel\)/);
  const limited = await one({ body: { ok: false, error: 'ratelimited' }, headers: { 'retry-after': '30' } });
  assert.deepEqual([limited.error.type, limited.error.retry_at, limited.requests], ['RATE_LIMIT', '2026-11-27T12:00:30.000Z', 1]);
  const http429 = await one({ status: 429, headers: { 'retry-after': '60' } });
  assert.deepEqual([http429.error.type, http429.error.retry_at, http429.requests], ['RATE_LIMIT', '2026-11-27T12:01:00.000Z', 1]);
  const missing = await one({ body: { ok: false, error: 'thread_not_found' } });
  assert.deepEqual([missing.error.type, missing.error.message], ['NOT_FOUND', 'Slack found no such channel, thread or user (thread_not_found), or the credential cannot see it']);
  const busy = await one({ body: { ok: false, error: 'service_unavailable' } });
  assert.deepEqual([busy.error.type, busy.error.message], ['UPSTREAM_ERROR', 'Slack answered with an error (service_unavailable); try again later']);
  const badCursor = await one({ body: { ok: false, error: 'invalid_cursor' } });
  assert.deepEqual([badCursor.error.type, badCursor.error.message, badCursor.requests], ['UPSTREAM_ERROR', 'Slack did not accept this request (invalid_cursor); repeating it unchanged will not help: change the request', 1]);
  assert.match((await one({ body: { ok: false, error: 'invalid_arguments' } })).error.message, /\(invalid_arguments\); repeating it unchanged will not help/);
  const unknown = await one({ body: { ok: false, error: `leak_${FAKE_SECRET}` } });
  assert.deepEqual([unknown.error.type, unknown.error.message], ['UPSTREAM_ERROR', 'Slack answered with something LOOM cannot read (unexpected_response); try again later'], 'an unknown code is never quoted');
  assert.equal((await one({ body: { ok: 'true', messages: [] } })).error.type, 'UPSTREAM_ERROR');
  assert.equal((await one({ body: { ok: true, messages: 'none' } })).error.type, 'UPSTREAM_ERROR');
  assert.deepEqual(await readFile(indexPath(s.dataDir)), before);
  assert.ok(s.slack.requests.every((x) => x.method === 'GET' && x.headers.authorization === BEARER));
});

// ---------------------------------------------------------------------------------------------
// gate, input validation, size caps, leak

test('gate: a Host connection, a connection that is not usable, a Jira record without an account: refused before any secret is read or request sent', async (t) => {
  const host = (provider: 'jira' | 'slack') => entry(provider, { auth_mode: 'user_oauth', channel: 'host', store_ref: null, verified_by: 'host' });
  const cases: Array<{ name: string; install?: Parameters<typeof installed>[1]; entries: IndexEntry[]; tool: string; args: Record<string, unknown>; next: string }> = [
    { name: 'jira via the Host', install: { jira: { auth_modes: ['api_key', 'user_oauth'] } }, entries: [host('jira')], tool: 'jira_get_issue', args: { issue: 'AI-1' }, next: 'use_host_connector' },
    { name: 'slack via the Host', install: { slack: { auth_modes: ['api_key', 'user_oauth'] } }, entries: [host('slack')], tool: 'slack_find_channel', args: {}, next: 'use_host_connector' },
    { name: 'jira revoked', entries: [entry('jira', { result: 'revoked', granted_capabilities: [] })], tool: 'jira_search_issues', args: { jql: 'x' }, next: 'reauthenticate' },
    { name: 'slack nothing recorded', entries: [], tool: 'slack_get_thread', args: { channel: CHANNEL, thread_ts: TS }, next: 'enter_credential' },
    { name: 'slack read not granted', entries: [entry('slack', { granted_capabilities: ['slack.notify'] })], tool: 'slack_search_messages', args: { query: 'x' }, next: 'reauthenticate' },
    { name: 'jira without an account', entries: [entry('jira', { account: undefined })], tool: 'jira_discover_projects', args: {}, next: 'reauthenticate' },
    { name: 'jira with an unusable account', entries: [entry('jira', { account: 'not:an email' })], tool: 'jira_discover_projects', args: {}, next: 'reauthenticate' },
    { name: 'slack recorded with a bare user id', entries: [entry('slack', { account: USER })], tool: 'slack_search_messages', args: { query: 'x' }, next: 'reauthenticate' },
    { name: 'slack recorded without an account', entries: [entry('slack', { account: undefined })], tool: 'slack_find_channel', args: {}, next: 'reauthenticate' },
  ];
  for (const c of cases) {
    const s = await setup(t, { entries: c.entries, ...(c.install !== undefined ? { install: c.install } : {}) });
    const r = await s.call(c.tool, c.args);
    assert.deepEqual([r.status, r.error.type, r.error.next_action], ['error', 'CAPABILITY_UNAVAILABLE', c.next], c.name);
    assert.deepEqual([s.store.calls.length, s.jira.requests.length, s.slack.requests.length], [0, 0, 0], `${c.name}: no secret read, no request`);
  }
  // A GitHub CLI login is no Jira credential: the index holding one is unreadable, so nothing is used.
  const gh = await setup(t, { entries: [entry('jira', { store_ref: 'gh-cli:github.com' })] });
  const viaGh = await gh.call('jira_get_issue', { issue: 'AI-1' });
  assert.match(viaGh.error.message, /credential index cannot be read/);
  assert.deepEqual([gh.store.calls.length, gh.jira.requests.length], [0, 0]);
  // A resource LOOM cannot read (the fixture's placeholder) is the administrator's to fix.
  const placeholder = await setup(t, { install: { jira: { resource: 'EXAMPLE_JIRA_RESOURCE' } }, entries: [entry('jira', { resource: 'EXAMPLE_JIRA_RESOURCE' })] });
  const r = await placeholder.call('jira_get_issue', { issue: 'AI-1' });
  assert.deepEqual([r.error.type, r.error.next_action], ['CAPABILITY_UNAVAILABLE', 'ask_administrator']);
  assert.match(r.error.message, /only as a site address <site>\.atlassian\.net/);
});

test('input validation: issue keys, JQL, cursors, channel ids, timestamps, name filters and extra keys are refused before any request', async (t) => {
  const s = await setup(t);
  const NUL = ch(0);
  const bad: Array<[string, Record<string, unknown>]> = [
    ...['ai-1', 'AI-0', 'AI-01', 'AI1', '1AI-1', 'AI-1/../x', `AI-1${RLO}`, `${'A'.repeat(51)}-1`, ''].map((key): [string, Record<string, unknown>] => ['jira_get_issue', { issue: key }]),
    ['jira_get_linked_issues', { issue: 'AI-1', extra: 1 }],
    ...['', 'x'.repeat(2001), `a${NUL}b`, `a${RLO}b`].map((jql): [string, Record<string, unknown>] => ['jira_search_issues', { jql }]),
    ...['', 'a b', 'x'.repeat(1025), 'a&b'].map((cursor): [string, Record<string, unknown>] => ['jira_search_issues', { jql: 'x', cursor }]),
    ...['0', '-1', 'abc', '1000000'].map((cursor): [string, Record<string, unknown>] => ['jira_discover_projects', { cursor }]),
    ...['', 'x'.repeat(501), `a${RLO}b`].map((query): [string, Record<string, unknown>] => ['slack_search_messages', { query }]),
    ...['0', '101', 'x'].map((cursor): [string, Record<string, unknown>] => ['slack_search_messages', { query: 'x', cursor }]),
    ...['general', 'c0123456789', 'C01', 'X0123456789'].map((channel): [string, Record<string, unknown>] => ['slack_get_thread', { channel, thread_ts: TS }]),
    ...['1700000000', '1700000000.1', 'x.y'].map((ts): [string, Record<string, unknown>] => ['slack_get_thread', { channel: CHANNEL, thread_ts: ts }]),
    ['slack_get_thread', { channel: CHANNEL, thread_ts: TS, cursor: 'a b' }],
    ...['General', '-x', '', 'x'.repeat(81), 'a b'].map((name): [string, Record<string, unknown>] => ['slack_find_channel', { name }]),
    ['slack_find_channel', { connection: 'BAD ID' }],
  ];
  for (const [tool, args] of bad) assert.equal((await s.mcp.call(tool, args)).isError, true, `${tool} ${JSON.stringify(args)}`);
  assert.deepEqual([s.jira.requests.length, s.slack.requests.length, s.store.calls.length], [0, 0, 0]);
});

test('size caps: each family cuts only its own free-text fields (Slack text, Jira summary and description); no field is cut unless named', async (t) => {
  const s = await setup(t, { slack: () => slackOk({ messages: Array.from({ length: SLACK_THREAD_LIMIT }, (_, i) => ({ user: USER, ts: `17000000${String(i).padStart(2, '0')}.000100`, text: `${i}`.repeat(20_000) })), has_more: false }) });
  const thread = await s.call('slack_get_thread', { channel: CHANNEL, thread_ts: TS });
  assert.deepEqual([thread.status, thread.truncated, thread.data.messages.length], ['ok', true, SLACK_THREAD_LIMIT], 'a page keeps every message; texts are cut');
  assert.ok(thread.data.messages.every((m: { text: string; ts: string }, i: number) => m.text.startsWith(`${i}`) && m.text.length < 8 * 1024 && m.ts.length === 17));

  const huge = 'x'.repeat(100_000);
  const notJira = okResult('jira', { resource_id: null, url: null, data: { text: huge }, next_cursor: null, truncated: false }, NOW, { cutFields: JIRA_CUT_FIELDS });
  assert.equal(notJira.status, 'error', "'text' is not a Jira field to cut");
  const jira = okResult('jira', { resource_id: null, url: null, data: { description: huge }, next_cursor: null, truncated: false }, NOW, { cutFields: JIRA_CUT_FIELDS }) as ToolOk;
  assert.deepEqual([jira.status, jira.truncated], ['ok', true]);
  const notSlack = okResult('slack', { resource_id: null, url: null, data: { description: huge }, next_cursor: null, truncated: false }, NOW, { cutFields: SLACK_CUT_FIELDS });
  assert.equal(notSlack.status, 'error');
  for (const source of ['github', 'jira', 'slack'] as const) {
    const none = okResult(source, { resource_id: null, url: null, data: { text: huge, body: huge, patch: huge, description: huge }, next_cursor: null, truncated: false }, NOW);
    assert.equal(none.status, 'error', `${source}: without cutFields nothing is cut (no hidden default)`);
  }
});

test('leak: no form of the credential (the token, base64 of it, base64 of email:token) reaches a result, stderr, console or any file, whatever Jira and Slack echo', async (t) => {
  let mode: 'ok' | '401' | '403' | '404' | '429' | '500' = 'ok';
  const echoing = (base: (req: ApiRequest) => ApiReply) => (req: ApiRequest): ApiReply => {
    const auth = String(req.headers.authorization);
    const echo = { 'x-echo': auth, 'x-oauth-scopes': auth, 'retry-after': mode === '429' ? '60' : undefined };
    if (mode !== 'ok') return { status: Number(mode), headers: echo, body: { ok: false, error: auth, errorMessages: [auth], message: auth } };
    const reply = base(req);
    const body = reply.body as Record<string, unknown>;
    return { ...reply, headers: { ...reply.headers, ...echo }, body: { ...body, leak: auth, self: auth, response_metadata: { next_cursor: '' } } };
  };
  const s = await setup(t, { jira: echoing(jiraApi), slack: echoing(slackApi) });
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
  tap(process.stderr as unknown as Record<string, unknown>, 'write');
  for (const m of ['log', 'error', 'warn', 'info', 'debug']) tap(console as unknown as Record<string, unknown>, m);
  const calls: Array<[string, Record<string, unknown>]> = [
    ['jira_search_issues', { jql: 'x' }],
    ['jira_get_issue', { issue: 'AI-100' }],
    ['jira_get_linked_issues', { issue: 'AI-100' }],
    ['jira_discover_projects', {}],
    ['slack_search_messages', { query: 'x' }],
    ['slack_get_thread', { channel: CHANNEL, thread_ts: TS }],
    ['slack_find_channel', {}],
    ['connections_status', {}],
  ];
  const results: unknown[] = [];
  try {
    for (const m of ['ok', '403', '404', '429', '500', '401'] as const) {
      mode = m;
      for (const [tool, args] of calls) results.push(await s.mcp.call(tool, args));
    }
  } finally {
    for (const u of undo.reverse()) u();
  }
  assert.ok(s.jira.requests.some((r) => r.headers.authorization === BASIC) && s.slack.requests.some((r) => r.headers.authorization === BEARER), 'the credential really went to the fake servers');
  assert.ok(results.some((r) => (r as { structuredContent: { status: string } }).structuredContent.status === 'ok'), 'the happy paths ran');
  const forms = [...secretForms(FAKE_SECRET, EMAIL), ...Array.from({ length: FAKE_SECRET.length - 9 }, (_, i) => FAKE_SECRET.slice(i, i + 10))];
  for (const v of [...results, ...captured]) {
    const text = typeof v === 'string' ? v : JSON.stringify(v);
    assert.equal(forms.find((f) => text.includes(f)), undefined, `a form of the credential leaked: ${text.slice(0, 300)}`);
  }
  for (const e of await readdir(s.dataDir, { withFileTypes: true, recursive: true })) {
    if (!e.isFile()) continue;
    const bytes = await readFile(join(e.parentPath, e.name));
    assert.equal(forms.find((f) => bytes.includes(f)), undefined, `leaked into ${e.name}`);
  }
});

test('jira: an answer marked AUTHENTICATED_FAILED (any status) is a refused credential for every tool: AUTH_REQUIRED and one re-check that records it, never data', async (t) => {
  const anonymous = { 'x-seraph-loginreason': 'AUTHENTICATED_FAILED' };
  const cases: Array<[string, Record<string, unknown>, number]> = [
    ['jira_search_issues', { jql: 'x' }, 200],
    ['jira_get_issue', { issue: 'AI-100' }, 403],
    ['jira_get_linked_issues', { issue: 'AI-100' }, 404],
    ['jira_discover_projects', {}, 429],
  ];
  for (const [tool, args, status] of cases) {
    // Every answer, the re-check's /myself included, is the anonymous one; a 200 still carries data that must not be returned.
    const s = await setup(t, { jira: (req) => ({ status, headers: anonymous, body: jiraApi(req).body }) });
    const r = await s.call(tool, args);
    assert.deepEqual([r.status, r.error?.type, r.error?.next_action], ['error', 'AUTH_REQUIRED', 'reauthenticate'], `${tool} (${status})`);
    assert.equal(s.jira.requests.at(-1)?.path, '/rest/api/3/myself', `${tool}: the re-check ran`);
    assert.equal(s.jira.requests.length, 2, `${tool}: one tool request, one re-check`);
    assert.equal((await entries(s.dataDir))[0]?.result, 'revoked', tool);
  }
  // Another login reason is no refusal.
  const ok = await setup(t, { jira: (req) => ({ ...jiraApi(req), headers: { 'x-seraph-loginreason': 'OK' } }) });
  assert.equal((await ok.call('jira_get_issue', { issue: 'AI-100' })).status, 'ok');
});

// A full page of the largest items each paged tool can return must fit the result cap. CJK text is
// 3 bytes a character; a literal ⟪ becomes a 12-byte escape and a quote is escaped: both are tried.
const LONG_SITE = `${'s'.repeat(63)}.atlassian.net`;
const LONG_DOMAIN = `${'w'.repeat(63)}.slack.com`;
const WIDE = ['漢', '⟪', '"\\'];
const big = (unit: string, chars: number): string => unit.repeat(Math.ceil(chars / unit.length));

test('size: a full page of the largest items of every paged Jira and Slack tool fits the result cap (worst-case CJK, ⟪ and quoted text)', async (t) => {
  for (const unit of WIDE) {
    const name = big(unit, 400);
    const text = big(unit, 9000);
    const key = `${'K'.repeat(50)}-${'9'.repeat(10)}`;
    const id = '9'.repeat(18);
    const channel = `C${'Z'.repeat(20)}`;
    const user = `W${'Z'.repeat(20)}`;
    const jira: FakeApi['handler'] = (req) =>
      req.path === '/rest/api/3/search/jql'
        ? { body: { issues: Array.from({ length: JIRA_SEARCH_PER_PAGE }, () => ({ id, key, fields: { summary: text, status: { name }, issuetype: { name }, priority: { name }, assignee: { displayName: name }, updated: '2026-11-27T10:00:00.000000+00:00' } })), nextPageToken: 'A'.repeat(1024), isLast: false } }
        : { body: { values: Array.from({ length: JIRA_PROJECTS_PER_PAGE }, () => ({ id, key: 'K'.repeat(50), name, projectTypeKey: 'a'.repeat(32) })), isLast: false } };
    const slack: FakeApi['handler'] = (req) => {
      if (req.path === '/api/search.messages') return slackOk({ messages: { total: 99999, matches: Array.from({ length: SLACK_SEARCH_COUNT }, () => ({ channel: { id: channel, name }, user, ts: TS, text, team: TEAM })), paging: { page: 1, pages: 100 } } });
      if (req.path === '/api/conversations.replies') return slackOk({ messages: Array.from({ length: SLACK_THREAD_LIMIT }, () => ({ user, ts: TS, text })), has_more: true, response_metadata: { next_cursor: 'A'.repeat(512) } });
      return slackOk({ channels: Array.from({ length: SLACK_CHANNEL_LIMIT }, () => ({ id: channel, name, is_private: true, is_member: false, num_members: Number.MAX_SAFE_INTEGER })), response_metadata: { next_cursor: 'A'.repeat(512) } });
    };
    const s = await setup(t, { install: { jira: { resource: LONG_SITE }, slack: { resource: LONG_DOMAIN } }, entries: [entry('jira', { resource: LONG_SITE }), entry('slack', { resource: LONG_DOMAIN })], jira, slack });
    const pages: Array<[string, Record<string, unknown>, (r: any) => unknown[], number]> = [
      ['jira_search_issues', { jql: 'x' }, (r) => r.data.items, JIRA_SEARCH_PER_PAGE],
      ['jira_discover_projects', {}, (r) => r.data.items, JIRA_PROJECTS_PER_PAGE],
      ['slack_search_messages', { query: 'x' }, (r) => r.data.items, SLACK_SEARCH_COUNT],
      ['slack_get_thread', { channel: CHANNEL, thread_ts: TS }, (r) => r.data.messages, SLACK_THREAD_LIMIT],
      ['slack_find_channel', {}, (r) => r.data.channels, SLACK_CHANNEL_LIMIT],
    ];
    for (const [tool, args, items, size] of pages) {
      // contract() checks the result and the tool result as sent against both caps.
      const r = await s.call(tool, args);
      assert.equal(r.status, 'ok', `${tool} (${unit}): ${JSON.stringify(r).slice(0, 200)}`);
      assert.equal(items(r).length, size, `${tool} (${unit}): every item of the page is kept`);
      assert.deepEqual([r.truncated, r.next_cursor !== null], [true, true], `${tool} (${unit})`);
    }
  }
});

test('display text is bounded at the source in result bytes, a cut one marked and truncated; identifiers never cut', async (t) => {
  for (const [value, expected] of [
    ['In Progress', { text: 'In Progress', cut: false }],
    ['a'.repeat(DISPLAY_BYTES), { text: 'a'.repeat(DISPLAY_BYTES), cut: false }],
    ['a'.repeat(DISPLAY_BYTES + 1), { text: `${'a'.repeat(DISPLAY_BYTES - 3)}…`, cut: true }],
    ['漢'.repeat(32), { text: '漢'.repeat(32), cut: false }],
    ['漢'.repeat(33), { text: `${'漢'.repeat(31)}…`, cut: true }],
    [`a\nb${RLO}c\td`, { text: 'a bc d', cut: false }],
    [7, { text: null, cut: false }],
  ] as const) assert.deepEqual(displayLine(value), expected, JSON.stringify(value));
  const wide = displayLine('⟪'.repeat(40));
  assert.ok(wide.cut && wide.text !== null && Buffer.byteLength(textBlock(wide.text)) <= DISPLAY_BYTES, String(wide.text));
  const quotes = displayLine('"'.repeat(200));
  assert.ok(quotes.cut && Buffer.byteLength(JSON.stringify(quotes.text)) <= DISPLAY_BYTES + 2, String(quotes.text?.length));
  // Through a tool: a long status is cut (truncated), the key next to it never.
  const s = await setup(t, { jira: () => ({ body: { ...ISSUE, fields: { ...ISSUE.fields, status: { name: '진행'.repeat(100) }, labels: Array.from({ length: 80 }, (_, i) => `label-${i}-${'x'.repeat(40)}`) } } }) });
  const r = await s.call('jira_get_issue', { issue: 'AI-100' });
  assert.deepEqual([r.data.key, r.truncated], ['AI-100', true]);
  assert.ok(r.data.status.endsWith('…') && Buffer.byteLength(r.data.status) <= DISPLAY_BYTES, r.data.status);
  assert.ok(r.data.labels.length <= MAX_LABELS && Buffer.byteLength(JSON.stringify(r.data.labels)) <= MAX_LABEL_BYTES + r.data.labels.length + 2, String(r.data.labels.length));
  assert.ok(r.data.labels.every((l: string, i: number) => l === `label-${i}-${'x'.repeat(40)}`), 'labels are kept whole, in order, or dropped');
});

test('a page longer than asked keeps the first page-size items and says truncated (Jira and Slack); Jira projects continue after the kept ones', async (t) => {
  const extra = 7;
  const jira: FakeApi['handler'] = (req) =>
    req.path === '/rest/api/3/search/jql'
      ? { body: { issues: Array.from({ length: JIRA_SEARCH_PER_PAGE + extra }, (_, i) => issue(`AI-${i + 1}`, String(10000 + i))), isLast: true } }
      : { body: { values: Array.from({ length: JIRA_PROJECTS_PER_PAGE + extra }, (_, i) => ({ id: String(20000 + i), key: `P${i}`, name: `Project ${i}` })), isLast: false } };
  const slack: FakeApi['handler'] = (req) => {
    if (req.path === '/api/search.messages') return slackOk({ messages: { total: 99, matches: Array.from({ length: SLACK_SEARCH_COUNT + extra }, (_, i) => ({ channel: { id: CHANNEL }, user: USER, ts: TS, text: `m${i}`, team: TEAM })), paging: { page: 1, pages: 1 } } });
    if (req.path === '/api/conversations.replies') return slackOk({ messages: Array.from({ length: SLACK_THREAD_LIMIT + extra }, (_, i) => ({ user: USER, ts: TS, text: `r${i}` })), has_more: false });
    return slackOk({ channels: Array.from({ length: SLACK_CHANNEL_LIMIT + extra }, (_, i) => ({ id: CHANNEL, name: `c${i}` })) });
  };
  const s = await setup(t, { jira, slack });
  const cases: Array<[string, Record<string, unknown>, (r: any) => string[], string[]]> = [
    ['jira_search_issues', { jql: 'x' }, (r) => r.data.items.map((i: { key: string }) => i.key), Array.from({ length: JIRA_SEARCH_PER_PAGE }, (_, i) => `AI-${i + 1}`)],
    ['jira_discover_projects', {}, (r) => r.data.items.map((i: { key: string }) => i.key), Array.from({ length: JIRA_PROJECTS_PER_PAGE }, (_, i) => `P${i}`)],
    ['slack_search_messages', { query: 'x' }, (r) => r.data.items.map((i: { text: string }) => i.text), Array.from({ length: SLACK_SEARCH_COUNT }, (_, i) => `m${i}`)],
    ['slack_get_thread', { channel: CHANNEL, thread_ts: TS }, (r) => r.data.messages.map((m: { text: string }) => m.text), Array.from({ length: SLACK_THREAD_LIMIT }, (_, i) => `r${i}`)],
    ['slack_find_channel', {}, (r) => r.data.channels.map((c: { name: string }) => c.name), Array.from({ length: SLACK_CHANNEL_LIMIT }, (_, i) => `c${i}`)],
  ];
  for (const [tool, args, got, expected] of cases) {
    const r = await s.call(tool, args);
    assert.deepEqual([got(r), r.truncated], [expected, true], tool);
    if (tool === 'jira_discover_projects') assert.equal(r.next_cursor, String(JIRA_PROJECTS_PER_PAGE), 'the next offset follows the projects kept: none is skipped');
    if (tool === 'slack_search_messages') assert.equal(r.next_cursor, '2', 'a cut page never ends the paging, even on the last page Slack named');
  }
});

test('jira_discover_projects: a page cut to the page size continues at the next offset whatever isLast says (60 projects in one answer)', async (t) => {
  for (const isLast of [true, undefined]) {
    const s = await setup(t, { jira: (req) => ({ body: { values: Array.from({ length: 60 }, (_, i) => ({ id: String(20000 + i), key: `P${i}`, name: `Project ${i}` })), ...(isLast !== undefined ? { isLast } : {}) } }) });
    const first = await s.call('jira_discover_projects', {});
    assert.deepEqual([first.data.items.length, first.data.items.at(-1)?.key, first.next_cursor, first.truncated], [JIRA_PROJECTS_PER_PAGE, 'P49', '50', true], String(isLast));
    await s.call('jira_discover_projects', { cursor: first.next_cursor });
    assert.equal(s.jira.requests[1]?.query.get('startAt'), '50', 'P50 to P59 are reachable');
  }
});

// ---------------------------------------------------------------------------------------------
// the built bundle

test('bundle (guard preloaded): tools/list carries the Jira and Slack tools; with nothing recorded they answer with a Core error, no secure store or network', async (t) => {
  const dataDir = await installed(t);
  const messages = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'jira_get_issue', arguments: { issue: 'AI-1' } } },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'slack_find_channel', arguments: {} } },
  ];
  const env: Record<string, string | undefined> = { ...process.env, LOOM_DATA_DIR: dataDir };
  delete env['CLAUDE_PLUGIN_DATA'];
  const responses = await new Promise<any[]>((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', GUARD, BUNDLE], { env, stdio: ['pipe', 'pipe', 'pipe'] });
    const got: any[] = [];
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`the MCP bundle did not answer: ${stderr.slice(-300)}`));
    }, 20_000);
    child.stdout.setEncoding('utf8').on('data', (c: string) => {
      stdout += c;
      let at: number;
      while ((at = stdout.indexOf('\n')) >= 0) {
        got.push(JSON.parse(stdout.slice(0, at)));
        stdout = stdout.slice(at + 1);
        if (got.filter((m) => m.id !== undefined).length === 4) child.stdin.end();
      }
    });
    child.stderr.setEncoding('utf8').on('data', (c: string) => (stderr += c));
    child.on('error', reject);
    child.on('close', () => {
      clearTimeout(timer);
      if (stderr.includes(GUARD_MARKER)) reject(new Error(`the MCP server tried to reach a real secure store, gh or the network: ${stderr}`));
      else resolve(got);
    });
    for (const m of messages) child.stdin.write(`${JSON.stringify(m)}\n`);
  });
  const answer = (id: number): any => responses.find((m) => m.id === id);
  const names = answer(2).result.tools.map((x: { name: string }) => x.name);
  for (const name of ['jira_search_issues', 'jira_get_issue', 'jira_get_linked_issues', 'jira_discover_projects', 'slack_search_messages', 'slack_get_thread', 'slack_find_channel']) assert.ok(names.includes(name), name);
  for (const id of [3, 4]) {
    const r = contract(answer(id).result);
    assert.deepEqual([r.error.type, r.error.next_action], ['CAPABILITY_UNAVAILABLE', 'enter_credential'], String(id));
  }
  assert.deepEqual([contract(answer(3).result).source, contract(answer(4).result).source], ['jira', 'slack']);
});

test('no pack: the Jira and Slack tools answer install_pack, before any secret or request', async (t) => {
  const empty = await tempDir(t, 'data');
  const s = await session(t, { store: new FakeStore(), gh: fakeGh(), now: () => NOW }, empty);
  for (const [tool, args] of [['jira_discover_projects', {}], ['slack_search_messages', { query: 'x' }]] as const) {
    const r = contract(await s.call(tool, args));
    assert.deepEqual([r.error.type, r.error.next_action], ['CAPABILITY_UNAVAILABLE', 'install_pack'], tool);
  }
});
