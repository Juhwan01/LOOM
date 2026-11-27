// The Slack read tools of the LOOM MCP server (architecture 13: search_messages, get_thread,
// find_channel). Read-only: one GET per call through the shared call path (provider-call.ts: gate,
// secret, failure kinds, the re-check after a refused credential). Slack answers most failures with
// HTTP 200 and ok:false; connection/slack.ts classifies them, and only a code of its fixed lists is
// ever named in a message.
// Scope: the token's own workspace. Verification compared it with the pack's resource, refused an
// Enterprise Grid token, and recorded it in the entry's account (`<team_id>/<user_id>`); an entry
// without that form is refused before the secret is read. search.messages drops every match whose
// `team` is not exactly that team id (a missing one too), whatever the resource's form. With
// Enterprise refused the token is a single-workspace token, so conversations.replies and
// conversations.list cannot leave that workspace: this rests on Slack's design and was not
// confirmed against the real service. The base URL is always slack.com/api; no redirect is followed.
// Results are small normalised field sets (field helpers: fields.ts). Identifiers (channel, user and
// team ids, timestamps, cursors) are never cut: one that fails the input patterns drops its item,
// and the result says truncated. A channel name is display text bounded at the source (the name
// filter reads the whole name); message text is free text contract.ts may cut. A web URL is built
// by LOOM only for a <name>.slack.com resource (the archive link of a channel and message), never
// taken from a response (not its permalink).
import { parseSlackAccount, SLACK_CHANNEL_TYPES, SLACK_PRIVATE_CHANNELS_UNAVAILABLE, SLACK_PUBLIC_CHANNELS, SLACK_TEAM_ID, SLACK_USER_ID, slackAnswer, slackVerifier, type SlackFailure, type SlackResource } from '../connection/slack.ts';
import type { HttpOk, HttpResult } from '../net/http.ts';
import { clip, plainLine } from '../text.ts';
import { failure, okResult, type ToolFailure, type ToolResult } from './contract.ts';
import { count, displayLine, field, firstPage, flag, match } from './fields.ts';
import { withProvider, type Call, type ProviderCall, type ToolDeps } from './provider-call.ts';
import { gateSlack, openSlack } from './resolver.ts';

// Implementation limits (not from the design documents), except SLACK_SEARCH_MAX_PAGE. The page
// sizes are small enough that a page of the largest items fits the result cap (tests prove it); a
// longer page than asked is cut to the page size (firstPage, truncated).
export const SLACK_SEARCH_COUNT = 20;
/** search.messages serves at most page 100 (Slack's documented maximum). */
export const SLACK_SEARCH_MAX_PAGE = 100;
export const SLACK_THREAD_LIMIT = 30;
export const SLACK_CHANNEL_LIMIT = 50;
export const MAX_SLACK_QUERY = 500;
export const SLACK_CHANNEL_ID = /^[CGD][A-Z0-9]{8,20}$/;
export const SLACK_TS = /^[0-9]{10}\.[0-9]{6}$/;
/** Slack's cursors are opaque base64: LOOM passes on only a bounded one of base64/url-safe characters. */
export const SLACK_CURSOR = /^[A-Za-z0-9_+/=-]{1,512}$/;
/** The name filter of slack_find_channel: lowercase channel-name characters. */
export const CHANNEL_FILTER = /^[a-z0-9][a-z0-9._-]{0,79}$/;
const MAX_TEXT = 8 * 1024;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
/** The free-text fields of Slack results, the only ones contract.ts may cut. */
export const SLACK_CUT_FIELDS = ['text'] as const;
const CUT = { cutFields: SLACK_CUT_FIELDS };

const named = (code?: string): string => (code !== undefined ? ` (${code})` : '');

const SLACK: ProviderCall<SlackResource> = {
  source: 'slack',
  text: {
    name: 'Slack',
    forbidden: (id, _header, code) => `Slack refused this request for the credential of ${id}${named(code)}: it lacks the scope or the access, or the workspace blocks it`,
    notFound: (code) => `Slack found no such channel, thread or user${named(code)}, or the credential cannot see it`,
    redirect: 'Slack answered with a redirect, which LOOM does not follow',
  },
  gate: gateSlack,
  open: (target, deps) => openSlack(target, deps, { maxBytes: MAX_RESPONSE_BYTES, ...deps.slack }),
  verifier: (deps) => slackVerifier(deps.slack),
};

const unexpected = (): ToolFailure => failure('UPSTREAM_ERROR', 'Slack answered with something LOOM cannot read (unexpected_response); try again later');

/** The archive link of a channel (and a message) in a <name>.slack.com workspace; null for a team id resource. */
function archiveUrl(resource: SlackResource, channel: string, ts?: string): string | null {
  if (resource.kind !== 'domain') return null;
  return `https://${resource.name}.slack.com/archives/${channel}${ts !== undefined ? `/p${ts.replace('.', '')}` : ''}`;
}

/** A message's text: cut to MAX_TEXT here (contract.ts may cut it further to fit). */
function messageText(value: unknown): { text: string | null; cut: boolean } {
  if (typeof value !== 'string') return { text: null, cut: false };
  return { text: clip(value, MAX_TEXT), cut: value.length > MAX_TEXT };
}

/** An ok:false answer as the tool's error: refusals through the shared texts, Slack's own trouble here. */
function slackFailed(f: SlackFailure, res: HttpOk, call: Call<SlackResource>): Promise<ToolResult> | ToolResult {
  if (f.kind !== 'UPSTREAM_ERROR') return call.refused({ kind: f.kind, retry_at: f.retry_at, header: res.header, ...(f.code !== null ? { code: f.code } : {}) });
  if (f.upstream === 'transient') return call.error(failure('UPSTREAM_ERROR', `Slack answered with an error${named(f.code ?? undefined)}; try again later`));
  if (f.upstream === 'request') return call.error(failure('UPSTREAM_ERROR', `Slack did not accept this request${named(f.code ?? undefined)}; repeating it unchanged will not help: change the request`));
  return call.error(unexpected());
}

/** The answer's object, or the tool's error (HTTP failure or ok:false). */
async function read(res: HttpResult, call: Call<SlackResource>): Promise<{ ok: true; json: Record<string, unknown> } | { ok: false; result: ToolResult }> {
  if (!res.ok) return { ok: false, result: await call.failed(res) };
  const answer = slackAnswer(res, call.now);
  if (answer.ok) return answer;
  return { ok: false, result: await slackFailed(answer.failure, res, call) };
}

/** Slack's next cursor: '' or none ends paging; one LOOM cannot pass on, or the one just sent, stops it (truncated). */
function nextCursor(json: Record<string, unknown>, sent: string | undefined): { next_cursor: string | null; truncated: boolean } {
  const next = field(json['response_metadata'], 'next_cursor');
  if (next === undefined || next === null || next === '') return { next_cursor: null, truncated: json['has_more'] === true };
  if (typeof next === 'string' && SLACK_CURSOR.test(next) && next !== sent) return { next_cursor: next, truncated: false };
  return { next_cursor: null, truncated: true };
}

export async function searchMessages(dataDir: string, deps: ToolDeps, args: { query: string; cursor?: string | undefined; connection?: string | undefined }): Promise<ToolResult> {
  return withProvider(SLACK, dataDir, deps, args.connection, undefined, async (call) => {
    const { target, http, now, error } = call;
    // openSlack refused an entry without this form.
    const team = parseSlackAccount(target.entry.account)?.team_id;
    const page = args.cursor !== undefined ? Number(args.cursor) : 1;
    const got = await read(await http.getJson('/search.messages', { query: args.query, count: String(SLACK_SEARCH_COUNT), page: String(page) }), call);
    if (!got.ok) return got.result;
    const messages = got.json['messages'];
    const matches = field(messages, 'matches');
    if (!Array.isArray(matches)) return error(unexpected());
    const sent = firstPage(matches, SLACK_SEARCH_COUNT);
    let truncated = sent.over;
    let dropped = false;
    const items = [];
    for (const m of sent.items) {
      const channel = field(m, 'channel');
      const channelId = match(field(channel, 'id'), SLACK_CHANNEL_ID);
      const ts = match(field(m, 'ts'), SLACK_TS);
      const user = field(m, 'user');
      // Only the recorded workspace: a match of another team, or of none named, is dropped.
      const sameTeam = team !== undefined && match(field(m, 'team'), SLACK_TEAM_ID) === team;
      if (channelId === undefined || ts === undefined || (user !== undefined && user !== null && match(user, SLACK_USER_ID) === undefined) || !sameTeam) {
        dropped = true;
        continue;
      }
      const text = messageText(field(m, 'text'));
      const name = displayLine(field(channel, 'name'));
      if (text.cut || name.cut) truncated = true;
      items.push({ channel_id: channelId, channel_name: name.text, user: typeof user === 'string' ? user : null, ts, text: text.text, url: archiveUrl(target.resource, channelId, ts) });
    }
    if (dropped) truncated = true;
    const pages = count(field(field(messages, 'paging'), 'pages'));
    // A cut page never ends the paging: the next page number starts right after the matches kept.
    const more = (pages !== null && pages > page) || sent.over;
    if (more && page >= SLACK_SEARCH_MAX_PAGE) truncated = true;
    const total = count(field(messages, 'total'));
    return okResult(
      'slack',
      { resource_id: target.resource_text, url: null, data: { total: dropped ? null : total, items }, next_cursor: more && page < SLACK_SEARCH_MAX_PAGE ? String(page + 1) : null, truncated },
      now,
      CUT,
    );
  });
}

export async function getThread(dataDir: string, deps: ToolDeps, args: { channel: string; thread_ts: string; cursor?: string | undefined; connection?: string | undefined }): Promise<ToolResult> {
  return withProvider(SLACK, dataDir, deps, args.connection, undefined, async (call) => {
    const { target, http, now, error } = call;
    const query = { channel: args.channel, ts: args.thread_ts, limit: String(SLACK_THREAD_LIMIT), ...(args.cursor !== undefined ? { cursor: args.cursor } : {}) };
    const got = await read(await http.getJson('/conversations.replies', query), call);
    if (!got.ok) return got.result;
    const list = got.json['messages'];
    if (!Array.isArray(list)) return error(unexpected());
    const sent = firstPage(list, SLACK_THREAD_LIMIT);
    let truncated = sent.over;
    const messages = [];
    for (const m of sent.items) {
      const ts = match(field(m, 'ts'), SLACK_TS);
      const user = field(m, 'user');
      if (ts === undefined || (user !== undefined && user !== null && match(user, SLACK_USER_ID) === undefined)) {
        truncated = true;
        continue;
      }
      const text = messageText(field(m, 'text'));
      if (text.cut) truncated = true;
      messages.push({ user: typeof user === 'string' ? user : null, ts, text: text.text });
    }
    const paging = nextCursor(got.json, args.cursor);
    return okResult(
      'slack',
      { resource_id: `${args.channel}/${args.thread_ts}`, url: archiveUrl(target.resource, args.channel, args.thread_ts), data: { channel: args.channel, thread_ts: args.thread_ts, messages }, next_cursor: paging.next_cursor, truncated: truncated || paging.truncated },
      now,
      CUT,
    );
  });
}

export async function findChannel(dataDir: string, deps: ToolDeps, args: { name?: string | undefined; cursor?: string | undefined; connection?: string | undefined }): Promise<ToolResult> {
  return withProvider(SLACK, dataDir, deps, args.connection, undefined, async (call) => {
    const { target, http, now, error } = call;
    // Verification showed only public channels: private ones are not asked for (nothing is retried here).
    const types = target.entry.limitations.includes(SLACK_PRIVATE_CHANNELS_UNAVAILABLE) ? SLACK_PUBLIC_CHANNELS : SLACK_CHANNEL_TYPES;
    const query = { types, exclude_archived: 'true', limit: String(SLACK_CHANNEL_LIMIT), ...(args.cursor !== undefined ? { cursor: args.cursor } : {}) };
    const got = await read(await http.getJson('/conversations.list', query), call);
    if (!got.ok) return got.result;
    const list = got.json['channels'];
    if (!Array.isArray(list)) return error(unexpected());
    const sent = firstPage(list, SLACK_CHANNEL_LIMIT);
    let truncated = sent.over;
    const channels = [];
    for (const c of sent.items) {
      const id = match(field(c, 'id'), SLACK_CHANNEL_ID);
      if (id === undefined) {
        truncated = true;
        continue;
      }
      const raw = field(c, 'name');
      // The filter reads the whole name and applies to this page only; next_cursor still reaches the rest.
      if (args.name !== undefined && (typeof raw !== 'string' || !plainLine(raw).toLowerCase().includes(args.name))) continue;
      const name = displayLine(raw);
      if (name.cut) truncated = true;
      channels.push({ id, name: name.text, is_private: flag(field(c, 'is_private')), is_member: flag(field(c, 'is_member')), num_members: count(field(c, 'num_members')), url: archiveUrl(target.resource, id) });
    }
    const paging = nextCursor(got.json, args.cursor);
    return okResult('slack', { resource_id: target.resource_text, url: null, data: { channels }, next_cursor: paging.next_cursor, truncated: truncated || paging.truncated }, now, CUT);
  });
}
