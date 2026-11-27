// The provider HTTP client against node:http servers on 127.0.0.1 only (and injected fetch
// functions for the URL checks): every error classification, retry counts, timeout, size cap,
// redirects within the origin, a refused cross-origin redirect, and https enforcement.
import assert from 'node:assert/strict';
import { createServer, type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test, type TestContext } from 'node:test';
import { createHttpClient, createHttpPostClient, retryAt, type HttpClientOptions, type HttpFailure } from '../src/net/http.ts';
import { FAKE_SECRET, secretForms } from './fakes.ts';

const NOW = new Date('2026-11-27T12:00:00.000Z');

interface Server {
  base: string;
  requests: Array<{ method: string; url: string; headers: IncomingHttpHeaders }>;
}

async function serve(t: TestContext, handler: (req: IncomingMessage, res: ServerResponse) => void): Promise<Server> {
  const requests: Server['requests'] = [];
  const server = createServer((req, res) => {
    requests.push({ method: req.method ?? '', url: req.url ?? '', headers: req.headers });
    handler(req, res);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  t.after(() => server.closeAllConnections());
  return { base: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, requests };
}

const json = (res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void => {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
};

function client(base: string, over: Partial<HttpClientOptions> = {}) {
  const sleeps: number[] = [];
  const http = createHttpClient({
    baseUrl: base,
    headers: { Authorization: `Bearer ${FAKE_SECRET}`, Accept: 'application/json' },
    allowHttpLoopback: true,
    sleep: async (ms) => void sleeps.push(ms),
    now: () => NOW,
    ...over,
  });
  return { http, sleeps };
}

/** A failure with no header value, URL or body text in it. */
function clean(f: HttpFailure, server?: Server): void {
  const text = JSON.stringify(f);
  assert.ok(!secretForms(FAKE_SECRET).some((s) => text.includes(s)) && !text.includes('Bearer') && !text.includes('127.0.0.1') && !text.includes('BODY-TEXT'), text);
  if (server !== undefined) assert.ok(!text.includes(server.base));
}

test('2xx JSON: parsed, headers only through header(), the request carries the given headers and is a GET', async (t) => {
  const s = await serve(t, (req, res) => json(res, 200, { path: req.url }, { 'X-Custom': 'v1' }));
  const { http } = client(s.base);
  const r = await http.getJson('/user', { q: 'a b&c', per_page: '1' });
  assert.ok(r.ok);
  assert.deepEqual([r.status, r.json, r.header('x-custom'), r.header('X-CUSTOM'), r.header('missing')], [200, { path: '/user?q=a+b%26c&per_page=1' }, 'v1', 'v1', null]);
  assert.deepEqual([s.requests[0]?.method, s.requests[0]?.headers.authorization, s.requests[0]?.headers.accept], ['GET', `Bearer ${FAKE_SECRET}`, 'application/json']);
  assert.deepEqual(Object.keys(r).sort(), ['header', 'json', 'ok', 'status']);
});

test('classification: 401, 403, 403 rate limit, 404, 429, 5xx, other status; 401/403/404/429 are never retried', async (t) => {
  const reset = String(Math.floor(NOW.getTime() / 1000) + 120);
  const routes: Record<string, [number, Record<string, string>]> = {
    '/401': [401, {}],
    '/403': [403, {}],
    '/403-remaining': [403, { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': reset }],
    '/403-retry': [403, { 'retry-after': '30' }],
    '/404': [404, {}],
    '/429-date': [429, { 'retry-after': new Date(NOW.getTime() + 90_000).toUTCString() }],
    '/429-far': [429, { 'retry-after': String(25 * 3600) }],
    '/429-past': [429, { 'retry-after': new Date(NOW.getTime() - 1000).toUTCString(), 'x-ratelimit-reset': reset }],
    '/429-garbage': [429, { 'retry-after': 'soon' }],
    '/429-none': [429, {}],
    '/500': [500, {}],
    '/503': [503, {}],
    '/418': [418, {}],
    '/304': [304, {}],
  };
  const s = await serve(t, (req, res) => {
    const [status, headers] = routes[req.url ?? ''] ?? [500, {}];
    res.writeHead(status, headers);
    res.end(status === 304 ? undefined : `BODY-TEXT ${FAKE_SECRET}`);
  });
  const expected: Array<[string, string, string, string | null, number]> = [
    ['/401', 'AUTH_REQUIRED', 'unauthorized', null, 1],
    ['/403', 'FORBIDDEN', 'forbidden', null, 1],
    ['/403-remaining', 'RATE_LIMIT', 'rate_limited', new Date(Number(reset) * 1000).toISOString(), 1],
    ['/403-retry', 'RATE_LIMIT', 'rate_limited', new Date(NOW.getTime() + 30_000).toISOString(), 1],
    ['/404', 'NOT_FOUND', 'not_found', null, 1],
    ['/429-date', 'RATE_LIMIT', 'rate_limited', new Date(NOW.getTime() + 90_000).toISOString(), 1],
    ['/429-far', 'RATE_LIMIT', 'rate_limited', null, 1],
    ['/429-past', 'RATE_LIMIT', 'rate_limited', null, 1],
    ['/429-garbage', 'RATE_LIMIT', 'rate_limited', null, 1],
    ['/429-none', 'RATE_LIMIT', 'rate_limited', null, 1],
    ['/500', 'UPSTREAM_ERROR', 'server_error', null, 3],
    ['/503', 'UPSTREAM_ERROR', 'server_error', null, 3],
    ['/418', 'UPSTREAM_ERROR', 'unexpected_status', null, 1],
    ['/304', 'UPSTREAM_ERROR', 'unexpected_status', null, 1],
  ];
  for (const [path, kind, reason, retryAt, requests] of expected) {
    const before = s.requests.length;
    const { http, sleeps } = client(s.base);
    const r = await http.getJson(path);
    assert.ok(!r.ok, path);
    assert.deepEqual([r.kind, r.reason, r.status, r.retry_at], [kind, reason, Number(path.slice(1, 4)), retryAt], path);
    assert.equal(s.requests.length - before, requests, `${path}: ${requests} request(s)`);
    assert.equal(sleeps.length, requests - 1, `${path}: a backoff before each retry`);
    clean(r, s);
  }
  // retries: 0 means one request even for a 5xx.
  const before = s.requests.length;
  assert.equal((await client(s.base, { retries: 0 }).http.getJson('/500')).ok, false);
  assert.equal(s.requests.length - before, 1);
});

test('a transient 5xx is retried and then succeeds; a 2xx body that is not JSON or not UTF-8 is not retried', async (t) => {
  let calls = 0;
  const s = await serve(t, (req, res) => {
    if (req.url === '/flaky') {
      calls += 1;
      if (calls < 3) {
        res.writeHead(502);
        res.end();
      } else json(res, 200, { ok: true });
    } else if (req.url === '/text') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(`BODY-TEXT ${FAKE_SECRET}`);
    } else if (req.url === '/latin') {
      res.writeHead(200);
      res.end(Buffer.from([0x22, 0xff, 0x22]));
    } else {
      res.writeHead(204);
      res.end();
    }
  });
  const { http, sleeps } = client(s.base);
  const flaky = await http.getJson('/flaky');
  assert.deepEqual([flaky.ok, sleeps], [true, [250, 500]]);
  for (const path of ['/text', '/latin', '/empty']) {
    const before = s.requests.length;
    const r = await http.getJson(path);
    assert.deepEqual([r.ok, !r.ok && r.reason, s.requests.length - before], [false, 'invalid_json', 1], path);
    if (!r.ok) clean(r, s);
  }
});

test('timeout per attempt (retried), network errors (retried), and the response size cap', async (t) => {
  const s = await serve(t, (req, res) => {
    if (req.url === '/slow') setTimeout(() => json(res, 200, {}), 1500);
    else if (req.url === '/stall') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.write('{"a":');
    } else if (req.url === '/big') json(res, 200, { pad: 'x'.repeat(2000) });
    else if (req.url === '/chunked') {
      res.writeHead(200, { 'content-type': 'application/json' });
      for (let i = 0; i < 10; i += 1) res.write(i === 0 ? '["' : 'x'.repeat(300));
      res.end('"]');
    } else json(res, 200, { pad: 'x'.repeat(900) });
  });
  const slowStart = Date.now();
  const slow = await client(s.base, { timeoutMs: 100, retries: 2 }).http.getJson('/slow');
  assert.deepEqual([slow.ok, !slow.ok && slow.kind, !slow.ok && slow.reason, !slow.ok && slow.status], [false, 'UPSTREAM_ERROR', 'timeout', null]);
  assert.equal(s.requests.filter((r) => r.url === '/slow').length, 3, 'a timeout is retried twice');
  assert.ok(Date.now() - slowStart < 1400, 'never waited for the slow answer');
  const stall = await client(s.base, { timeoutMs: 150, retries: 0 }).http.getJson('/stall');
  assert.deepEqual([stall.ok, !stall.ok && stall.reason], [false, 'timeout'], 'the timeout also covers reading the body');

  for (const path of ['/big', '/chunked']) {
    const r = await client(s.base, { maxBytes: 1024 }).http.getJson(path);
    assert.deepEqual([r.ok, !r.ok && r.reason, s.requests.filter((x) => x.url === path).length], [false, 'response_too_large', 1], path);
  }
  assert.equal((await client(s.base, { maxBytes: 1024 }).http.getJson('/fits')).ok, true);

  // A port nothing listens on any more: a network error, retried twice.
  const closed = createServer();
  await new Promise<void>((resolve) => closed.listen(0, '127.0.0.1', resolve));
  const port = (closed.address() as AddressInfo).port;
  await new Promise<void>((resolve) => closed.close(() => resolve()));
  let fetches = 0;
  const counting: typeof fetch = (input, init) => {
    fetches += 1;
    return fetch(input, init);
  };
  const down = await client(`http://127.0.0.1:${port}`, { fetch: counting }).http.getJson('/x');
  if (!down.ok && down.reason === 'network_error') assert.equal(fetches, 3);
  else assert.fail(`expected a network error, got ${JSON.stringify(down)}`);
  clean(down);
});

test('redirects: followed within the origin (at most 3); a redirect to another origin is refused and that server never sees a request', async (t) => {
  const other = await serve(t, (_req, res) => json(res, 200, { stolen: true }));
  const s = await serve(t, (req, res) => {
    const go = (location: string, status = 302): void => {
      res.writeHead(status, { location });
      res.end('BODY-TEXT');
    };
    if (req.url === '/old') go('/new', 301);
    else if (req.url === '/rel') go('new?x=1', 307);
    else if (req.url === '/away') go(`${other.base}/steal`);
    else if (req.url === '/away-host') go(`http://localhost:${new URL(s.base).port}/new`);
    else if (req.url === '/userinfo') go(`http://user:pw@127.0.0.1:${new URL(s.base).port}/new`);
    else if (req.url === '/scheme') go(`https://127.0.0.1:${new URL(s.base).port}/new`);
    else if (req.url === '/no-location') {
      res.writeHead(302);
      res.end();
    } else if (req.url?.startsWith('/loop')) go(`/loop${Number(req.url.slice(5) || '0') + 1}`);
    else json(res, 200, { at: req.url });
  });
  const { http } = client(s.base);
  const followed = await http.getJson('/old');
  assert.ok(followed.ok);
  assert.deepEqual(followed.json, { at: '/new' });
  assert.equal(s.requests.find((r) => r.url === '/new')?.headers.authorization, `Bearer ${FAKE_SECRET}`, 'same origin: the header goes along');
  assert.deepEqual((await http.getJson('/rel')).ok && true, true);
  for (const path of ['/away', '/away-host', '/userinfo', '/scheme', '/no-location']) {
    const r = await http.getJson(path);
    assert.deepEqual([r.ok, !r.ok && r.kind, !r.ok && r.reason], [false, 'UPSTREAM_ERROR', 'redirect_refused'], path);
    if (!r.ok) clean(r, s);
  }
  assert.equal(other.requests.length, 0, 'the other server never received the Authorization header (no request at all)');
  const before = s.requests.length;
  const loop = await http.getJson('/loop');
  assert.deepEqual([loop.ok, !loop.ok && loop.reason, s.requests.length - before], [false, 'too_many_redirects', 4], 'the first request and 3 redirects');
});

test('https only: http, userinfo, query, fragment or a bad URL are refused without a request; http loopback only when allowed', async () => {
  let fetched: string[] = [];
  const fake: typeof fetch = async (input) => {
    fetched.push(String(input));
    return new Response('{"ok":1}', { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const options = { headers: { Authorization: `Bearer ${FAKE_SECRET}` }, fetch: fake, sleep: async () => undefined };
  for (const [baseUrl, allowHttpLoopback] of [
    ['http://api.example.invalid', false],
    ['http://api.example.invalid', true],
    ['http://127.0.0.1:9', false],
    ['http://10.0.0.1', true],
    ['https://user:pw@api.example.invalid', false],
    ['https://api.example.invalid/?x=1', false],
    ['https://api.example.invalid/?', false],
    ['https://api.example.invalid/#f', false],
    ['ftp://api.example.invalid', false],
    ['not a url', false],
  ] as const) {
    const r = await createHttpClient({ ...options, baseUrl, allowHttpLoopback }).getJson('/user');
    assert.deepEqual([r.ok, !r.ok && r.reason], [false, 'base_url_refused'], baseUrl);
  }
  assert.deepEqual(fetched, [], 'no request was made');
  const ghe = await createHttpClient({ ...options, baseUrl: 'https://ghe.example.invalid/api/v3/' }).getJson('/repos/a/b', { page: '2' });
  assert.equal(ghe.ok, true);
  assert.deepEqual(fetched, ['https://ghe.example.invalid/api/v3/repos/a/b?page=2'], 'a path prefix is kept');
  for (const [loopback, expected] of [['http://localhost:9', 'http://localhost:9/user'], ['http://[::1]:9', 'http://[::1]:9/user']] as const) {
    fetched = [];
    assert.equal((await createHttpClient({ ...options, baseUrl: loopback, allowHttpLoopback: true }).getJson('/user')).ok, true);
    assert.deepEqual(fetched, [expected]);
  }
  // A path that is not a plain absolute path, or a header value fetch would reject (its error quotes the value).
  fetched = [];
  for (const path of ['user', '/a?b=1', '/a#b', '//evil.example/x']) {
    const r = await createHttpClient({ ...options, baseUrl: 'https://api.example.invalid' }).getJson(path);
    assert.deepEqual([r.ok, !r.ok && r.reason], [false, 'request_invalid'], path);
  }
  const badHeader = await createHttpClient({ ...options, headers: { Authorization: `Bearer ${FAKE_SECRET}\r\nX: y` }, baseUrl: 'https://api.example.invalid' }).getJson('/user');
  assert.deepEqual([badHeader.ok, !badHeader.ok && badHeader.reason], [false, 'request_invalid']);
  assert.ok(!JSON.stringify(badHeader).includes(FAKE_SECRET));
  assert.deepEqual(fetched, []);
  // A fetch that throws with the URL and the header in its message: only the kind is kept.
  const throwing: typeof fetch = async () => {
    throw new TypeError(`fetch failed for https://api.example.invalid/user with Bearer ${FAKE_SECRET}`);
  };
  const thrown = await createHttpClient({ ...options, fetch: throwing, baseUrl: 'https://api.example.invalid' }).getJson('/user');
  assert.deepEqual([thrown.ok, !thrown.ok && thrown.reason], [false, 'network_error']);
  if (!thrown.ok) clean(thrown);
});

test('retry_at: retry-after wins whenever present (beyond 24 h or unparseable: null, never the earlier reset); only delta seconds and IMF-fixdate; an empty retry-after is no rate-limit signal', async (t) => {
  const reset = String(NOW.getTime() / 1000 + 60);
  const resetAt = new Date(NOW.getTime() + 60_000).toISOString();
  const cases: Array<[Record<string, string>, string | null]> = [
    [{ 'retry-after': '30' }, new Date(NOW.getTime() + 30_000).toISOString()],
    [{ 'retry-after': ' 30 ' }, new Date(NOW.getTime() + 30_000).toISOString()],
    [{ 'retry-after': '0' }, NOW.toISOString()],
    [{ 'retry-after': '86400' }, new Date(NOW.getTime() + 86_400_000).toISOString()],
    [{ 'retry-after': '86401', 'x-ratelimit-reset': reset }, null],
    [{ 'retry-after': '999999999', 'x-ratelimit-reset': reset }, null],
    [{ 'retry-after': '30.5', 'x-ratelimit-reset': reset }, null],
    [{ 'retry-after': '-5' }, null],
    [{ 'retry-after': '1e3' }, null],
    [{ 'retry-after': 'Fri, 27 Nov 2026 12:05:00 GMT' }, new Date(NOW.getTime() + 300_000).toISOString()],
    [{ 'retry-after': 'Thu, 27 Nov 2026 12:05:00 GMT' }, null],
    [{ 'retry-after': 'Fri, 27 Nov 2026 11:59:59 GMT', 'x-ratelimit-reset': reset }, null],
    [{ 'retry-after': 'Friday, 27-Nov-26 12:05:00 GMT' }, null],
    [{ 'retry-after': '2026-11-27T12:05:00' }, null],
    [{ 'retry-after': '2026-11-27' }, null],
    [{ 'retry-after': 'Fri, 27 Nov 2026 12:05:00 +0000' }, null],
    [{ 'retry-after': '', 'x-ratelimit-reset': reset }, resetAt],
    [{ 'x-ratelimit-reset': reset }, resetAt],
    [{ 'x-ratelimit-reset': String(NOW.getTime()) }, null],
  ];
  for (const [headers, expected] of cases) assert.equal(retryAt(new Headers(headers), NOW), expected, JSON.stringify(headers));

  const s = await serve(t, (req, res) => {
    res.writeHead(req.url === '/empty' ? 403 : 429, req.url === '/empty' ? { 'retry-after': '' } : { 'retry-after': String(30 * 3600), 'x-ratelimit-reset': reset });
    res.end();
  });
  const empty = await client(s.base).http.getJson('/empty');
  assert.deepEqual([empty.ok, !empty.ok && empty.kind], [false, 'FORBIDDEN'], 'an empty retry-after does not make a 403 a rate limit');
  const far = await client(s.base).http.getJson('/far');
  assert.deepEqual([far.ok, !far.ok && far.kind, !far.ok && far.retry_at], [false, 'RATE_LIMIT', null]);
});

test('POST (createHttpPostClient only): an empty form body, the same classification, never retried, never redirected; a GET client has no POST', async (t) => {
  const other = await serve(t, (_req, res) => json(res, 200, { stolen: true }));
  const bodies: string[] = [];
  const s = await serve(t, (req, res) => {
    let body = '';
    req.setEncoding('utf8').on('data', (c: string) => (body += c));
    req.on('end', () => {
      bodies.push(body);
      if (req.url === '/ok') json(res, 200, { method: req.method, type: req.headers['content-type'] });
      else if (req.url === '/down') json(res, 503, { message: 'BODY-TEXT' });
      else if (req.url === '/slow') setTimeout(() => json(res, 200, {}), 1500);
      else if (req.url === '/old') {
        res.writeHead(307, { location: '/ok' });
        res.end();
      } else if (req.url === '/away') {
        res.writeHead(307, { location: `${other.base}/steal` });
        res.end();
      } else if (req.url === '/limited') json(res, 429, {}, { 'retry-after': '60' });
      else json(res, 401, { message: 'BODY-TEXT' });
    });
  });
  const sleeps: number[] = [];
  const http = createHttpPostClient({ baseUrl: s.base, headers: { Authorization: `Bearer ${FAKE_SECRET}` }, allowHttpLoopback: true, sleep: async (ms) => void sleeps.push(ms), now: () => NOW, timeoutMs: 100 });
  const ok = await http.postJson('/ok');
  assert.ok(ok.ok);
  assert.deepEqual(ok.json, { method: 'POST', type: 'application/x-www-form-urlencoded' });
  assert.equal(s.requests[0]?.headers.authorization, `Bearer ${FAKE_SECRET}`);
  assert.deepEqual(bodies, ['']);
  for (const [path, kind, reason] of [
    ['/down', 'UPSTREAM_ERROR', 'server_error'],
    ['/slow', 'UPSTREAM_ERROR', 'timeout'],
    ['/limited', 'RATE_LIMIT', 'rate_limited'],
    ['/nope', 'AUTH_REQUIRED', 'unauthorized'],
    ['/away', 'UPSTREAM_ERROR', 'redirect_refused'],
  ] as const) {
    const before = s.requests.length;
    const r = await http.postJson(path);
    assert.deepEqual([r.ok, !r.ok && r.kind, !r.ok && r.reason, s.requests.length - before], [false, kind, reason, 1], `${path}: one request, never repeated`);
    if (!r.ok) clean(r, s);
  }
  assert.deepEqual(sleeps, [], 'no retry was even waited for');
  assert.equal(other.requests.length, 0);
  // A POST never follows a redirect, not even within the origin: no second request.
  const before307 = s.requests.length;
  const moved = await http.postJson('/old');
  assert.deepEqual([moved.ok, !moved.ok && moved.reason, s.requests.length - before307, s.requests.at(-1)?.url], [false, 'redirect_refused', 1, '/old']);
  if (!moved.ok) clean(moved, s);
  // A network error is not repeated either.
  let fetches = 0;
  const failing: typeof fetch = async () => {
    fetches += 1;
    throw new TypeError(`fetch failed ${FAKE_SECRET}`);
  };
  const down = await createHttpPostClient({ baseUrl: s.base, allowHttpLoopback: true, fetch: failing, sleep: async () => undefined }).postJson('/ok');
  assert.deepEqual([down.ok, !down.ok && down.reason, fetches], [false, 'network_error', 1]);
  if (!down.ok) clean(down);
  // The same client still retries its GETs; a GET-only client has no POST at all.
  const before = s.requests.length;
  assert.equal((await http.getJson('/down')).ok, false);
  assert.equal(s.requests.length - before, 3);
  assert.deepEqual(Object.keys(createHttpClient({ baseUrl: s.base, allowHttpLoopback: true })), ['getJson']);
  assert.deepEqual(Object.keys(http).sort(), ['getJson', 'postJson']);
});
