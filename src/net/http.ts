// HTTP client for provider APIs: GET and JSON only, with the error kinds of architecture 13.2. It is
// bounded everywhere: a timeout per attempt, a response size cap, at most `retries` retries of a
// transient failure (5xx, network error, timeout; never 401, 403, 404 or 429), and redirects
// followed only within the base URL's origin, so the Authorization header can never reach another
// host (or never followed, with followRedirects false). A failure carries codes only, never a header value, a URL or body text: the request headers
// hold a credential and an error body may echo it. Response headers are reachable only through
// `header(name)`. Nothing here throws.
// One exception to GET: createHttpPostClient adds postJson, a POST with an empty form body for a
// provider method that is documented as POST and changes nothing (Slack's auth.test). It has the
// same bounds and classification, but is never retried, not even after a 5xx or a network error (a
// POST is not assumed to be safe to repeat), and never follows a redirect, whatever followRedirects
// says (any 3xx is redirect_refused). Every other client has no POST at all.
import { setTimeout as delay } from 'node:timers/promises';

export const HTTP_ERROR_KINDS = ['AUTH_REQUIRED', 'FORBIDDEN', 'RATE_LIMIT', 'NOT_FOUND', 'UPSTREAM_ERROR'] as const;
export type HttpErrorKind = (typeof HTTP_ERROR_KINDS)[number];
export type HttpFailureReason =
  | 'unauthorized'
  | 'forbidden'
  | 'rate_limited'
  | 'not_found'
  | 'server_error'
  | 'unexpected_status'
  | 'network_error'
  | 'timeout'
  | 'response_too_large'
  | 'invalid_json'
  | 'redirect_refused'
  | 'too_many_redirects'
  | 'base_url_refused'
  | 'request_invalid';

export interface HttpOk {
  ok: true;
  status: number;
  header(name: string): string | null;
  json: unknown;
}
export interface HttpFailure {
  ok: false;
  kind: HttpErrorKind;
  /** null when no response was received. */
  status: number | null;
  /** ISO UTC; only for RATE_LIMIT, and only from a header within the next 24 h. */
  retry_at: string | null;
  reason: HttpFailureReason;
  /** The failed response's headers (null for every name when there was none); never copied into a message. */
  header(name: string): string | null;
}
export type HttpResult = HttpOk | HttpFailure;

export interface HttpClientOptions {
  /** `https:` without userinfo, query or fragment (a path prefix is fine); never chosen by a flag or an environment variable. */
  baseUrl: string;
  headers?: Readonly<Record<string, string>>;
  fetch?: typeof globalThis.fetch;
  timeoutMs?: number;
  maxBytes?: number;
  retries?: number;
  sleep?: (ms: number) => Promise<void>;
  now?: () => Date;
  /** Tests only: allows `http:` to 127.0.0.1, ::1 or localhost. Production code never sets it. */
  allowHttpLoopback?: boolean;
  /**
   * false: a redirect is refused (redirect_refused) instead of followed within the origin. For a
   * caller that must not read anything but the path it asked for (an MCP tool limited to the
   * connection's resource: GitHub redirects a renamed or transferred repository elsewhere).
   */
  followRedirects?: boolean;
}

export interface HttpClient {
  getJson(path: string, query?: Readonly<Record<string, string>>): Promise<HttpResult>;
}

export interface HttpPostClient extends HttpClient {
  /** POST with an empty application/x-www-form-urlencoded body; never retried, never redirected. */
  postJson(path: string): Promise<HttpResult>;
}

type Method = 'GET' | 'POST';

// Implementation limits (not from the design documents).
export const DEFAULT_TIMEOUT_MS = 10_000;
export const MAX_RESPONSE_BYTES = 1024 * 1024;
export const DEFAULT_RETRIES = 2;
export const MAX_REDIRECTS = 3;
const RETRY_BACKOFF_MS = 250;
const MAX_RETRY_AT_MS = 24 * 60 * 60 * 1000;
const REDIRECTS = new Set([301, 302, 303, 307, 308]);
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]', 'localhost']);
const HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/;
/** Printable ASCII and space: a value fetch would refuse is refused here first, since fetch's error quotes the value. */
const HEADER_VALUE = /^[\x20-\x7e]*$/;
/** One absolute path below the base URL: no query or fragment (those go through `query`), no leading "//". */
const PATH = /^\/(?!\/)[^?#]*$/;

const noHeaders = (): null => null;

/** The base URL if the client may use it. */
function usableBase(text: string, allowHttpLoopback: boolean): URL | undefined {
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return undefined;
  }
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '' || text.includes('?') || text.includes('#')) return undefined;
  if (url.protocol === 'https:') return url;
  return url.protocol === 'http:' && allowHttpLoopback && LOOPBACK_HOSTS.has(url.hostname) ? url : undefined;
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const IMF_FIXDATE = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$/;

/** An RFC 9110 IMF-fixdate ("Fri, 27 Nov 2026 12:00:00 GMT") as epoch ms; no other shape, and no local time zone. */
function imfFixdate(text: string): number | undefined {
  const m = IMF_FIXDATE.exec(text);
  if (m === null) return undefined;
  const ms = Date.UTC(Number(m[3]), MONTHS.indexOf(m[2] as string), Number(m[1]), Number(m[4]), Number(m[5]), Number(m[6]));
  // The round trip rejects a wrong weekday and out-of-range fields (Date.UTC would roll them over).
  return new Date(ms).toUTCString() === text ? ms : undefined;
}

/** A non-empty `retry-after`; an empty one says nothing. */
const retryAfter = (headers: Headers): string | undefined => {
  const value = headers.get('retry-after')?.trim();
  return value === undefined || value === '' ? undefined : value;
};

/**
 * When to try again, within the next 24 h: from `retry-after` (delta seconds or an IMF-fixdate)
 * when it is present, else from `x-ratelimit-reset` (epoch seconds). A `retry-after` that does not
 * parse or lies beyond 24 h gives null, never the earlier reset time.
 */
export function retryAt(headers: Headers, now: Date): string | null {
  const within = (ms: number): string | null => (Number.isFinite(ms) && ms >= now.getTime() && ms - now.getTime() <= MAX_RETRY_AT_MS ? new Date(ms).toISOString() : null);
  const after = retryAfter(headers);
  if (after !== undefined) {
    if (/^\d+$/.test(after)) {
      const seconds = Number(after);
      return seconds * 1000 <= MAX_RETRY_AT_MS ? within(now.getTime() + seconds * 1000) : null;
    }
    const at = imfFixdate(after);
    return at !== undefined ? within(at) : null;
  }
  const reset = headers.get('x-ratelimit-reset')?.trim();
  return reset !== undefined && /^\d{1,12}$/.test(reset) ? within(Number(reset) * 1000) : null;
}

/** Releases a body that is never read (error responses are discarded unread). */
function discard(response: Response): void {
  response.body?.cancel().catch(() => undefined);
}

type Attempt = { result: HttpResult; retryable: boolean };

/** A GET-only client. */
export function createHttpClient(options: HttpClientOptions): HttpClient {
  const request = requester(options);
  return { getJson: (path, query) => request('GET', path, query) };
}

/** A client that may also POST (see the file comment); only for the provider method that needs it. */
export function createHttpPostClient(options: HttpClientOptions): HttpPostClient {
  const request = requester(options);
  return { getJson: (path, query) => request('GET', path, query), postJson: (path) => request('POST', path) };
}

function requester(options: HttpClientOptions): (method: Method, path: string, query?: Readonly<Record<string, string>>) => Promise<HttpResult> {
  const fetchFn = options.fetch ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? MAX_RESPONSE_BYTES;
  const retries = options.retries ?? DEFAULT_RETRIES;
  const sleep = options.sleep ?? ((ms: number) => delay(ms).then(() => undefined));
  const now = options.now ?? (() => new Date());
  const base = usableBase(options.baseUrl, options.allowHttpLoopback === true);
  const headers = { ...(options.headers ?? {}) };
  const headersOk = Object.entries(headers).every(([name, value]) => HEADER_NAME.test(name) && typeof value === 'string' && HEADER_VALUE.test(value));
  const followRedirects = options.followRedirects ?? true;

  const failure = (kind: HttpErrorKind, status: number | null, reason: HttpFailureReason, header: (name: string) => string | null = noHeaders, retry_at: string | null = null): HttpFailure => ({ ok: false, kind, status, retry_at, reason, header });

  function classify(response: Response): Attempt {
    const s = response.status;
    const header = (name: string): string | null => response.headers.get(name);
    const limited = (): HttpFailure => failure('RATE_LIMIT', s, 'rate_limited', header, retryAt(response.headers, now()));
    if (s === 401) return { result: failure('AUTH_REQUIRED', s, 'unauthorized', header), retryable: false };
    if (s === 403) {
      const rateLimited = retryAfter(response.headers) !== undefined || response.headers.get('x-ratelimit-remaining')?.trim() === '0';
      return { result: rateLimited ? limited() : failure('FORBIDDEN', s, 'forbidden', header), retryable: false };
    }
    if (s === 404) return { result: failure('NOT_FOUND', s, 'not_found', header), retryable: false };
    if (s === 429) return { result: limited(), retryable: false };
    if (s >= 500 && s <= 599) return { result: failure('UPSTREAM_ERROR', s, 'server_error', header), retryable: true };
    return { result: failure('UPSTREAM_ERROR', s, 'unexpected_status', header), retryable: false };
  }

  async function body(response: Response, signal: AbortSignal): Promise<Attempt> {
    const header = (name: string): string | null => response.headers.get(name);
    const upstream = (reason: HttpFailureReason, retryable: boolean): Attempt => ({ result: failure('UPSTREAM_ERROR', response.status, reason, header), retryable });
    const declared = Number(response.headers.get('content-length') ?? '');
    if (Number.isFinite(declared) && declared > maxBytes) {
      discard(response);
      return upstream('response_too_large', false);
    }
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      const reader = response.body?.getReader();
      while (reader !== undefined) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          return upstream('response_too_large', false);
        }
        chunks.push(value);
      }
    } catch {
      return signal.aborted ? upstream('timeout', true) : upstream('network_error', true);
    }
    let json: unknown;
    try {
      json = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
    } catch {
      return upstream('invalid_json', false);
    }
    return { result: { ok: true, status: response.status, header, json }, retryable: false };
  }

  async function attempt(url: URL, origin: string, method: Method): Promise<Attempt> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    // The POST body is always empty: nothing of the caller's reaches it.
    const init: RequestInit = method === 'GET' ? { method, headers } : { method, headers: { ...headers, 'Content-Type': 'application/x-www-form-urlencoded' }, body: '' };
    try {
      let current = url;
      for (let followed = 0; ; followed += 1) {
        let response: Response;
        try {
          response = await fetchFn(current.href, { ...init, redirect: 'manual', signal: controller.signal });
        } catch {
          // The error text may name the URL; only its kind is kept.
          return { result: failure('UPSTREAM_ERROR', null, controller.signal.aborted ? 'timeout' : 'network_error'), retryable: true };
        }
        if (REDIRECTS.has(response.status)) {
          discard(response);
          if (!followRedirects || method === 'POST') return { result: failure('UPSTREAM_ERROR', response.status, 'redirect_refused'), retryable: false };
          let next: URL | undefined;
          try {
            next = new URL(response.headers.get('location') ?? '', current);
          } catch {
            next = undefined;
          }
          // Followed only within the origin (scheme, host and port): the Authorization header stays there.
          if (next === undefined || response.headers.get('location') === null || next.origin !== origin || next.username !== '' || next.password !== '') {
            return { result: failure('UPSTREAM_ERROR', response.status, 'redirect_refused'), retryable: false };
          }
          if (followed >= MAX_REDIRECTS) return { result: failure('UPSTREAM_ERROR', response.status, 'too_many_redirects'), retryable: false };
          current = next;
          continue;
        }
        if (response.status >= 200 && response.status <= 299) return await body(response, controller.signal);
        discard(response);
        return classify(response);
      }
    } finally {
      clearTimeout(timer);
    }
  }

  return async (method, path, query) => {
    if (base === undefined) return failure('UPSTREAM_ERROR', null, 'base_url_refused');
    if (!headersOk || !PATH.test(path)) return failure('UPSTREAM_ERROR', null, 'request_invalid');
    const prefix = base.pathname.endsWith('/') ? base.pathname.slice(0, -1) : base.pathname;
    const search = query !== undefined && Object.keys(query).length > 0 ? `?${new URLSearchParams(query as Record<string, string>).toString()}` : '';
    const url = new URL(`${base.origin}${prefix}${path}${search}`);
    if (url.origin !== base.origin) return failure('UPSTREAM_ERROR', null, 'request_invalid');
    for (let retry = 0; ; retry += 1) {
      const a = await attempt(url, base.origin, method);
      // A POST is never repeated (see the file comment).
      if (a.result.ok || !a.retryable || method === 'POST' || retry >= retries) return a.result;
      await sleep(RETRY_BACKOFF_MS * 2 ** retry);
    }
  };
}
