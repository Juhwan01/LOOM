// Slack verification of a token (auth mode api_key), and the reading of every Slack Web API answer
// (the verifier here and the MCP tools). Slack reports most failures as HTTP 200 with
// {"ok": false, "error": "<code>"}, which no HTTP status says, so slackAnswer classifies them into
// the error kinds of architecture 13.2; success needs `ok` to be exactly true. Only codes of the
// fixed lists below are ever named in a message; any other code (or a malformed answer) is
// "unexpected" and is never repeated, since an error text could carry anything.
// Verification, read-only (a capability the real responses did not show is never granted; CPS/05):
//   1. POST /auth.test (Slack documents it as POST; it needs no scope and changes nothing; never
//      retried, never redirected): the identity. team_id and user_id must be well-formed; the
//      recorded account is the workspace and user the token showed, `<team_id>/<user_id>`, so a
//      token of another workspace or user is an account change at the next verify (needs_consent).
//      An Enterprise Grid answer (enterprise_id, or is_enterprise_install) grants nothing
//      (slack_enterprise_unsupported): such a token may reach several workspaces, and LOOM reads
//      only one. The workspace must be the pack's: a team id resource equals team_id, a
//      <name>.slack.com resource equals the hostname of the https `url` (else no_access,
//      slack_workspace_mismatch).
//   2. slack.read: GET /conversations.list?limit=1 for the channel types slack_find_channel asks
//      for (public and private) must answer ok:true. On missing_scope, public channels alone are
//      tried once: if they answer, slack.read is granted with slack_private_channels_unavailable
//      (the tool then asks for public channels only); any other refusal is slack_read_scope_missing.
// Scopes are read from the `x-oauth-scopes` response header only where Slack sends it (older
// documentation shows it); without it they are unknown, never assumed. search.messages needs a user
// token with search:read: a bot token (auth.test shows bot_id) cannot search, unknown scopes leave
// it unconfirmed. slack.notify is granted only when the header lists chat:write; nothing is ever
// sent to check it. Admin scopes are a limitation (slack_excess_scope).
// Known limitation: Slack answers invalid_auth also when a workspace's IP allowlist refuses the
// request, so a valid token used off the allowed network is recorded revoked (by verify, or by the
// re-check after a tool's refusal) until the next successful verify from an allowed network.
// Resource: a workspace (team) id `T…` or `<name>.slack.com` (LOOM-chosen, conservative forms; an
// Enterprise Grid organization id `E…` is not one). The base URL is always slack.com/api, and no
// redirect is ever followed.
import { createHttpClient, createHttpPostClient, retryAt, type HttpClient, type HttpClientOptions, type HttpErrorKind, type HttpFailure, type HttpOk, type HttpResult } from '../net/http.ts';
import { isPlainObject } from '../pack/types.ts';
import type { ProviderVerifier, VerifyOutcome, VerifyTarget } from './verifier.ts';

export const SLACK_API = 'https://slack.com/api';
export const SLACK_TEAM_ID = /^T[A-Z0-9]{8,20}$/;
export const SLACK_USER_ID = /^[UW][A-Z0-9]{8,20}$/;
const DOMAIN = /^([a-z0-9][a-z0-9-]{0,62})\.slack\.com$/;
/** The account LOOM records for a Slack token: `<team_id>/<user_id>`. */
const ACCOUNT = /^(T[A-Z0-9]{8,20})\/([UW][A-Z0-9]{8,20})$/;
/** Both channel types slack_find_channel reads, and public ones alone (slack_private_channels_unavailable). */
export const SLACK_CHANNEL_TYPES = 'public_channel,private_channel';
export const SLACK_PUBLIC_CHANNELS = 'public_channel';

/** Refusals of the credential itself. */
const AUTH_ERRORS = new Set(['invalid_auth', 'not_authed', 'token_revoked', 'token_expired', 'account_inactive']);
/** The credential works but may not do this. */
const FORBIDDEN_ERRORS = new Set(['missing_scope', 'not_allowed_token_type', 'no_permission', 'access_denied', 'ekm_access_denied', 'team_access_not_granted', 'not_in_channel']);
const RATE_ERRORS = new Set(['ratelimited', 'rate_limited']);
const NOT_FOUND_ERRORS = new Set(['channel_not_found', 'thread_not_found', 'user_not_found']);
/** Slack's own trouble: trying again later may help. */
const TRANSIENT_ERRORS = new Set(['internal_error', 'fatal_error', 'service_unavailable', 'request_timeout']);
/** Slack refused the request itself: repeating it unchanged will not help. */
const REQUEST_ERRORS = new Set(['invalid_cursor', 'invalid_arguments', 'invalid_ts_latest', 'invalid_ts_oldest', 'invalid_limit', 'invalid_types']);

type Limitation =
  | 'slack_workspace_mismatch'
  | 'slack_enterprise_unsupported'
  | 'slack_read_scope_missing'
  | 'slack_private_channels_unavailable'
  | 'slack_search_unconfirmed'
  | 'slack_search_scope_missing'
  | 'slack_search_unavailable_bot_token'
  | 'slack_notify_unconfirmed'
  | 'slack_excess_scope';

export const SLACK_PRIVATE_CHANNELS_UNAVAILABLE = 'slack_private_channels_unavailable' satisfies Limitation;

export type SlackResource = { kind: 'team'; team_id: string } | { kind: 'domain'; name: string };

/** A team id or `<name>.slack.com`; anything else is undefined (and never requested). */
export function parseSlackResource(resource: string): SlackResource | undefined {
  if (SLACK_TEAM_ID.test(resource)) return { kind: 'team', team_id: resource };
  const m = DOMAIN.exec(resource);
  return m !== null ? { kind: 'domain', name: m[1] as string } : undefined;
}

/** The workspace and user of a recorded account `<team_id>/<user_id>`; undefined for any other form. */
export function parseSlackAccount(account: string | undefined): { team_id: string; user_id: string } | undefined {
  const m = account === undefined ? null : ACCOUNT.exec(account);
  return m !== null ? { team_id: m[1] as string, user_id: m[2] as string } : undefined;
}

export interface SlackFailure {
  kind: HttpErrorKind;
  /** The error code when it is one of the fixed lists (null: unknown or malformed, never repeated). */
  code: string | null;
  /**
   * UPSTREAM_ERROR only (else null): Slack's own trouble (transient: try again later), a request
   * Slack refused (request: change it), or an answer LOOM cannot read (unexpected).
   */
  upstream: 'transient' | 'request' | 'unexpected' | null;
  retry_at: string | null;
}

export type SlackAnswer = { ok: true; json: Record<string, unknown> } | { ok: false; failure: SlackFailure };

/** When to try again, from a Retry-After header only (Slack's documented signal). */
function retryAfterOnly(value: string | null, now: Date): string | null {
  if (value === null) return null;
  try {
    return retryAt(new Headers({ 'retry-after': value }), now);
  } catch {
    return null;
  }
}

/** A Slack Web API answer received with HTTP 2xx: ok exactly true, or a classified failure. */
export function slackAnswer(res: HttpOk, now: Date): SlackAnswer {
  const json = res.json;
  if (isPlainObject(json) && json['ok'] === true) return { ok: true, json };
  const error = isPlainObject(json) && json['ok'] === false ? json['error'] : undefined;
  const fail = (kind: HttpErrorKind, code: string | null, upstream: SlackFailure['upstream'] = null, retry_at: string | null = null): SlackAnswer => ({ ok: false, failure: { kind, code, upstream, retry_at } });
  if (typeof error !== 'string') return fail('UPSTREAM_ERROR', null, 'unexpected');
  if (AUTH_ERRORS.has(error)) return fail('AUTH_REQUIRED', error);
  if (FORBIDDEN_ERRORS.has(error)) return fail('FORBIDDEN', error);
  if (RATE_ERRORS.has(error)) return fail('RATE_LIMIT', error, null, retryAfterOnly(res.header('retry-after'), now));
  if (NOT_FOUND_ERRORS.has(error)) return fail('NOT_FOUND', error);
  if (TRANSIENT_ERRORS.has(error)) return fail('UPSTREAM_ERROR', error, 'transient');
  if (REQUEST_ERRORS.has(error)) return fail('UPSTREAM_ERROR', error, 'request');
  return fail('UPSTREAM_ERROR', null, 'unexpected');
}

export interface SlackOptions extends Omit<HttpClientOptions, 'baseUrl' | 'headers'> {
  /** Tests only (a fake server on 127.0.0.1); default https://slack.com/api. */
  baseUrl?: string;
}

const clientOptions = (token: string, options: SlackOptions): HttpClientOptions => ({ ...options, followRedirects: false, baseUrl: options.baseUrl ?? SLACK_API, headers: { Authorization: `Bearer ${token}`, Accept: 'application/json', 'User-Agent': 'loom-core' } });

/**
 * The Slack API client of the MCP tools: the token and fixed headers only, nothing about the user
 * or the project. GET only, no redirect followed. The token lives only inside the returned client.
 */
export function slackApiClient(token: string, options: SlackOptions = {}): HttpClient {
  return createHttpClient(clientOptions(token, options));
}

const unavailable = (reason: string): VerifyOutcome => ({ status: 'unavailable', reason });

/** A request that failed at the HTTP level. */
function httpOutcome(f: HttpFailure): VerifyOutcome {
  if (f.kind === 'AUTH_REQUIRED') return { status: 'rejected' };
  if (f.kind === 'RATE_LIMIT') return { status: 'rate_limited', retry_at: f.retry_at };
  return unavailable(f.reason);
}

/** An ok:false answer. */
function answerOutcome(f: SlackFailure): VerifyOutcome {
  if (f.kind === 'AUTH_REQUIRED') return { status: 'rejected' };
  if (f.kind === 'RATE_LIMIT') return { status: 'rate_limited', retry_at: f.retry_at };
  return unavailable(f.code ?? 'unexpected_response');
}

/** The token's workspace is the pack's resource. */
function sameWorkspace(resource: SlackResource, team: string, url: unknown): boolean {
  if (resource.kind === 'team') return team === resource.team_id;
  if (typeof url !== 'string') return false;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  return parsed.protocol === 'https:' && parsed.hostname === `${resource.name}.slack.com`;
}

/** One read probe: it answered, the scope is missing, the read was refused otherwise, or an outcome ends the check. */
type Probe = { status: 'read' } | { status: 'missing_scope' } | { status: 'refused' } | { status: 'outcome'; outcome: VerifyOutcome };

function readProbe(res: HttpResult, now: Date): Probe {
  if (!res.ok) return res.kind === 'FORBIDDEN' || res.kind === 'NOT_FOUND' ? { status: 'refused' } : { status: 'outcome', outcome: httpOutcome(res) };
  const read = slackAnswer(res, now);
  if (read.ok) return { status: 'read' };
  if (read.failure.kind === 'FORBIDDEN') return read.failure.code === 'missing_scope' ? { status: 'missing_scope' } : { status: 'refused' };
  return { status: 'outcome', outcome: answerOutcome(read.failure) };
}

export async function verifySlack(token: string, target: VerifyTarget, options: SlackOptions = {}): Promise<VerifyOutcome> {
  const resource = parseSlackResource(target.resource);
  if (resource === undefined) return { status: 'resource_unsupported' };
  const now = options.now ?? (() => new Date());
  const declared = (capability: string): boolean => target.capabilities.includes(capability);
  const http = createHttpPostClient(clientOptions(token, options));

  const auth = await http.postJson('/auth.test');
  if (!auth.ok) return httpOutcome(auth);
  const a = slackAnswer(auth, now());
  if (!a.ok) return answerOutcome(a.failure);
  const team = a.json['team_id'];
  const user = a.json['user_id'];
  if (typeof team !== 'string' || !SLACK_TEAM_ID.test(team) || typeof user !== 'string' || !SLACK_USER_ID.test(user)) return unavailable('unexpected_response');
  const account = `${team}/${user}`;
  if (typeof a.json['enterprise_id'] === 'string' || a.json['is_enterprise_install'] === true) return { status: 'no_access', account, limitations: ['slack_enterprise_unsupported'] };
  if (!sameWorkspace(resource, team, a.json['url'])) return { status: 'no_access', account, limitations: ['slack_workspace_mismatch'] };
  const bot = typeof a.json['bot_id'] === 'string' && a.json['bot_id'] !== '';
  let scopesHeader = auth.header('x-oauth-scopes');

  const granted: string[] = [];
  const limitations: Limitation[] = [];
  if (declared('slack.read')) {
    const both = await http.getJson('/conversations.list', { limit: '1', types: SLACK_CHANNEL_TYPES });
    scopesHeader ??= both.header('x-oauth-scopes');
    let probe = readProbe(both, now());
    if (probe.status === 'missing_scope') {
      const pub = await http.getJson('/conversations.list', { limit: '1', types: SLACK_PUBLIC_CHANNELS });
      scopesHeader ??= pub.header('x-oauth-scopes');
      probe = readProbe(pub, now());
      if (probe.status === 'read') limitations.push('slack_private_channels_unavailable');
      else if (probe.status === 'missing_scope') probe = { status: 'refused' };
    }
    if (probe.status === 'outcome') return probe.outcome;
    if (probe.status === 'read') granted.push('slack.read');
    else limitations.push('slack_read_scope_missing');
  }
  const scopes = scopesHeader === null ? null : scopesHeader.split(',').map((s) => s.trim()).filter((s) => s.length > 0);
  if (granted.includes('slack.read')) {
    if (bot) limitations.push('slack_search_unavailable_bot_token');
    else if (scopes === null) limitations.push('slack_search_unconfirmed');
    else if (!scopes.includes('search:read')) limitations.push('slack_search_scope_missing');
  }
  if (declared('slack.notify')) {
    if (scopes !== null && scopes.includes('chat:write')) granted.push('slack.notify');
    else limitations.push('slack_notify_unconfirmed');
  }
  if (scopes !== null && scopes.some((s) => s === 'admin' || s.startsWith('admin.'))) limitations.push('slack_excess_scope');
  if (granted.length > 0) return { status: 'verified', account, granted, limitations };
  return { status: 'no_access', account, limitations };
}

export function slackVerifier(options: SlackOptions = {}): ProviderVerifier {
  return {
    provider: 'slack',
    modes: ['api_key'],
    needsIdentity: false,
    resourceProblem: (resource) =>
      parseSlackResource(resource) === undefined
        ? 'LOOM can check a Slack resource only as a workspace (team) id such as T0123456789 or as <name>.slack.com; an Enterprise Grid organization (E...) is not supported; ask your administrator to fix the pack'
        : undefined,
    verify: (secret, target) => verifySlack(secret, target, options),
  };
}
