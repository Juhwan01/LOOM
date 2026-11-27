// The Jira read tools of the LOOM MCP server (architecture 13: search_issues (JQL), get_issue,
// get_linked_issues, discover_projects). Read-only: one GET per call through the shared call path
// (provider-call.ts: gate, secret, failure kinds, the re-check after a refused credential). Jira
// may answer a credential it did not accept as an anonymous request (x-seraph-loginreason
// AUTHENTICATED_FAILED, whatever the status): every response of every tool is checked for it once,
// in the call path (JIRA.anonymous), and such an answer is a refused credential, never data.
// Scope: the connection's Jira site only. The base URL comes from the pack's resource
// (https://<site>.atlassian.net), never from tool input, and no redirect is followed; JQL is sent
// as given, since nothing in it can leave the site (Jira's own permissions then decide what the
// account sees).
// Results are small normalised field sets, never a raw provider payload (field helpers: fields.ts).
// Identifiers (issue and project keys and ids, labels, cursors) are never cut: one that fails the
// input patterns drops its item (or, for the issue itself, becomes null), and the result says
// truncated. Display names (status, type, priority, people, link relations, project names) are
// bounded at the source (displayLine), and labels in count and bytes, so a full page always fits
// the result cap; summary and description are the free text contract.ts may cut. Web URLs are built
// by LOOM (https://<site>.atlassian.net/browse/<KEY>), never taken from a response. Jira's v3
// descriptions are Atlassian Document Format (a JSON tree): adfText reads only its text, bounded.
import { jiraLoginFailed, jiraVerifier, type JiraResource } from '../connection/jira.ts';
import { isPlainObject } from '../pack/types.ts';
import { clip, plainLine } from '../text.ts';
import { failure, okResult, type ToolFailure, type ToolResult } from './contract.ts';
import { displayLine, field, firstPage, keptAsIs, line, match } from './fields.ts';
import { withProvider, type ProviderCall, type ToolDeps } from './provider-call.ts';
import { gateJira, openJira } from './resolver.ts';

// Implementation limits (not from the design documents or Jira's documentation). The page sizes
// are small enough that a page of the largest items fits the result cap (tests prove it); a longer
// page than asked is cut to the page size (firstPage, truncated).
export const JIRA_SEARCH_PER_PAGE = 15;
export const JIRA_PROJECTS_PER_PAGE = 50;
/** The largest project offset a cursor may name. */
export const JIRA_MAX_START = 999_999;
export const MAX_JQL = 2000;
/** Jira's nextPageToken is opaque: LOOM passes on only a bounded one of base64/url-safe characters. */
export const JIRA_CURSOR = /^[A-Za-z0-9_+/=-]{1,1024}$/;
/** No official format was found; a conservative pattern of Jira's default keys (PROJ-123). */
export const ISSUE_KEY = /^[A-Z][A-Z0-9_]{0,49}-[1-9][0-9]{0,9}$/;
const PROJECT_KEY = /^[A-Z][A-Z0-9_]{0,49}$/;
const NUMERIC_ID = /^[1-9][0-9]{0,17}$/;
const PROJECT_TYPE = /^[a-z][a-z_]{0,31}$/;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})$/;
const MAX_SUMMARY = 512;
const MAX_LABEL = 255;
export const MAX_LABELS = 50;
/** The labels of an issue together, as JSON strings. */
export const MAX_LABEL_BYTES = 2048;
export const MAX_DESCRIPTION = 16 * 1024;
export const ADF_MAX_DEPTH = 32;
export const ADF_MAX_NODES = 10_000;
/** ADF date nodes: epoch milliseconds up to 9999-12-31. */
const MAX_EPOCH_MS = 253_402_300_799_999;
/** A description in ADF can be large JSON for little text. */
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
/** The free-text fields of Jira results, the only ones contract.ts may cut. */
export const JIRA_CUT_FIELDS = ['summary', 'description'] as const;
const CUT = { cutFields: JIRA_CUT_FIELDS };

const SEARCH_FIELDS = 'summary,status,issuetype,priority,assignee,updated';
const ISSUE_FIELDS = 'summary,status,issuetype,priority,assignee,reporter,created,updated,labels,description';
const LINK_FIELDS = 'issuelinks,subtasks,parent';

const JIRA: ProviderCall<JiraResource> = {
  source: 'jira',
  text: {
    name: 'Jira',
    forbidden: (id) => `Jira refused this request for the credential of ${id}: the account lacks the permission for it`,
    notFound: () => 'Jira found no such issue or project, or the credential cannot see it',
    redirect: 'Jira answered with a redirect, which LOOM does not follow; check the site address of the pack with your administrator',
  },
  gate: gateJira,
  open: (target, deps) => openJira(target, deps, { maxBytes: MAX_RESPONSE_BYTES, ...deps.jira }),
  verifier: (deps) => jiraVerifier(deps.jira),
  anonymous: jiraLoginFailed,
};

const timestamp = (value: unknown): string | null => match(value, TIMESTAMP) ?? null;
const unexpected = (): ToolFailure => failure('UPSTREAM_ERROR', 'Jira answered with something LOOM cannot read (unexpected_response); try again later');
const browseUrl = (resource: JiraResource, key: string): string => `https://${resource.host}/browse/${key}`;

/** Bounded display text (fields.ts) of a tool's result; `cut()` says whether any was shortened. */
function shown(): { text(value: unknown): string | null; name(value: unknown): string | null; cut(): boolean } {
  let cut = false;
  const text = (value: unknown): string | null => {
    const d = displayLine(value);
    if (d.cut) cut = true;
    return d.text;
  };
  return { text, name: (value) => text(field(value, 'name')), cut: () => cut };
}

/** An ADF date node's text: its epoch-milliseconds `timestamp` string as a UTC date, if it is a sane one. */
function adfDate(value: unknown): string | undefined {
  if (typeof value !== 'string' || !/^\d{1,15}$/.test(value) || Number(value) > MAX_EPOCH_MS) return undefined;
  return new Date(Number(value)).toISOString().slice(0, 10);
}

/**
 * The text of an ADF document: `text` nodes, the plain-string `text` attribute of mentions, emoji
 * and status lozenges, a date node's date, a line break for hardBreak and after each block;
 * everything else is ignored. Bounded: past ADF_MAX_DEPTH levels, ADF_MAX_NODES nodes or `max`
 * characters it stops, says truncated and ends with "…" (a block's own trailing line break is no
 * content: a text of exactly `max` characters is whole).
 */
export function adfText(doc: unknown, max = MAX_DESCRIPTION): { text: string; truncated: boolean } {
  let out = '';
  /** How many line breaks `out` ends with, kept as it grows (they are no content until text follows). */
  let trailing = 0;
  let nodes = 0;
  let truncated = false;
  const add = (s: string): void => {
    let end = 0;
    while (end < s.length && s[s.length - 1 - end] === '\n') end += 1;
    trailing = end === s.length ? trailing + end : end;
    out += s;
    if (out.length - trailing > max) truncated = true;
  };
  const walk = (node: unknown, depth: number): void => {
    if (truncated) return;
    nodes += 1;
    if (nodes > ADF_MAX_NODES || depth > ADF_MAX_DEPTH) {
      truncated = true;
      return;
    }
    if (!isPlainObject(node)) return;
    const type = node['type'];
    if (type === 'text') {
      if (typeof node['text'] === 'string') add(node['text']);
      return;
    }
    if (type === 'hardBreak') return add('\n');
    if (type === 'mention' || type === 'emoji' || type === 'status') {
      const text = field(node['attrs'], 'text');
      if (typeof text === 'string') add(text);
      return;
    }
    if (type === 'date') {
      const date = adfDate(field(node['attrs'], 'timestamp'));
      if (date !== undefined) add(date);
      return;
    }
    const content = node['content'];
    if (!Array.isArray(content)) return;
    for (const child of content) {
      if (truncated) break;
      walk(child, depth + 1);
    }
    // A block ends its line.
    if (type !== 'doc' && out !== '' && !out.endsWith('\n')) add('\n');
  };
  walk(doc, 0);
  const text = out.replace(/\n+$/, '');
  if (text.length > max) return { text: clip(text, max), truncated: true };
  if (!truncated) return { text, truncated: false };
  // Cut by a limit before `max`: marked all the same.
  const cut = clip(text, max - 1);
  return { text: cut !== text ? cut : `${cut}…`, truncated: true };
}

/** A description: ADF (v3), plain text, or none; anything else is left out and says truncated. */
function description(value: unknown): { text: string | null; truncated: boolean } {
  if (value === undefined || value === null) return { text: null, truncated: false };
  if (typeof value === 'string') return { text: clip(value, MAX_DESCRIPTION), truncated: value.length > MAX_DESCRIPTION };
  if (isPlainObject(value) && value['type'] === 'doc') return adfText(value);
  return { text: null, truncated: true };
}

/** The issue's labels exactly as sent, bounded in count and bytes; an unusable or extra one says truncated. */
function labelsOf(value: unknown): { labels: string[]; truncated: boolean } {
  const labels: string[] = [];
  let bytes = 0;
  let truncated = false;
  for (const label of Array.isArray(value) ? value : []) {
    const size = typeof label === 'string' ? Buffer.byteLength(JSON.stringify(label), 'utf8') : 0;
    if (labels.length < MAX_LABELS && typeof label === 'string' && label !== '' && label.length <= MAX_LABEL && !/\s/.test(label) && keptAsIs(label) && bytes + size <= MAX_LABEL_BYTES) {
      labels.push(label);
      bytes += size;
    } else truncated = true;
  }
  return { labels, truncated };
}

/** key, id, summary and status of an issue, or undefined when its key or id cannot be used. */
function issueRef(issue: unknown, resource: JiraResource, show: ReturnType<typeof shown>): { key: string; id: string; summary: string | null; status: string | null; url: string; cut: boolean } | undefined {
  const key = match(field(issue, 'key'), ISSUE_KEY);
  const id = match(field(issue, 'id'), NUMERIC_ID);
  if (key === undefined || id === undefined) return undefined;
  const f = field(issue, 'fields');
  const summary = field(f, 'summary');
  const cut = typeof summary === 'string' && plainLine(summary).length > MAX_SUMMARY;
  return { key, id, summary: line(summary, MAX_SUMMARY), status: show.name(field(f, 'status')), url: browseUrl(resource, key), cut };
}

/** The issue a response describes: its key and id when usable (Jira answers a moved issue under its new key), and the resource id and URL every issue tool reports. */
function issueIdentity(j: Record<string, unknown>, asked: string, resource: JiraResource): { key: string | null; id: string | null; resource_id: string; url: string } {
  const key = match(j['key'], ISSUE_KEY) ?? null;
  const id = match(j['id'], NUMERIC_ID) ?? null;
  return { key, id, resource_id: id ?? key ?? asked, url: browseUrl(resource, key ?? asked) };
}

export async function searchIssues(dataDir: string, deps: ToolDeps, args: { jql: string; cursor?: string | undefined; connection?: string | undefined }): Promise<ToolResult> {
  return withProvider(JIRA, dataDir, deps, args.connection, undefined, async ({ target, http, now, failed, error }) => {
    const query = { jql: args.jql, fields: SEARCH_FIELDS, maxResults: String(JIRA_SEARCH_PER_PAGE), ...(args.cursor !== undefined ? { nextPageToken: args.cursor } : {}) };
    // /rest/api/3/search was removed; /search/jql pages with an opaque nextPageToken.
    const res = await http.getJson('/rest/api/3/search/jql', query);
    if (!res.ok) return failed(res);
    const found = field(res.json, 'issues');
    if (!Array.isArray(found)) return error(unexpected());
    const show = shown();
    const sent = firstPage(found, JIRA_SEARCH_PER_PAGE);
    let truncated = sent.over;
    const items = [];
    for (const issue of sent.items) {
      const ref = issueRef(issue, target.resource, show);
      if (ref === undefined) {
        truncated = true;
        continue;
      }
      if (ref.cut) truncated = true;
      const f = field(issue, 'fields');
      items.push({ key: ref.key, id: ref.id, summary: ref.summary, status: ref.status, type: show.name(field(f, 'issuetype')), priority: show.name(field(f, 'priority')), assignee: show.text(field(field(f, 'assignee'), 'displayName')), updated: timestamp(field(f, 'updated')), url: ref.url });
    }
    const token = field(res.json, 'nextPageToken');
    const last = field(res.json, 'isLast');
    let next_cursor: string | null = null;
    if (token === undefined || token === null || token === '') {
      // More pages, but no way to reach them.
      if (last === false) truncated = true;
    } else if (last !== true) {
      // A token LOOM cannot pass on, or the one just sent (the same page again, without end), stops paging.
      if (typeof token === 'string' && JIRA_CURSOR.test(token) && token !== args.cursor) next_cursor = token;
      else truncated = true;
    }
    return okResult('jira', { resource_id: target.resource_text, url: null, data: { items }, next_cursor, truncated: truncated || show.cut() }, now, CUT);
  });
}

export async function getIssue(dataDir: string, deps: ToolDeps, args: { issue: string; connection?: string | undefined }): Promise<ToolResult> {
  return withProvider(JIRA, dataDir, deps, args.connection, undefined, async ({ target, http, now, failed, error }) => {
    const res = await http.getJson(`/rest/api/3/issue/${encodeURIComponent(args.issue)}`, { fields: ISSUE_FIELDS });
    if (!res.ok) return failed(res);
    const j = res.json;
    if (!isPlainObject(j)) return error(unexpected());
    const f = j['fields'];
    const issue = issueIdentity(j, args.issue, target.resource);
    const show = shown();
    const labels = labelsOf(field(f, 'labels'));
    const summary = field(f, 'summary');
    const text = description(field(f, 'description'));
    const data = {
      key: issue.key,
      id: issue.id,
      summary: line(summary, MAX_SUMMARY),
      status: show.name(field(f, 'status')),
      type: show.name(field(f, 'issuetype')),
      priority: show.name(field(f, 'priority')),
      assignee: show.text(field(field(f, 'assignee'), 'displayName')),
      reporter: show.text(field(field(f, 'reporter'), 'displayName')),
      created: timestamp(field(f, 'created')),
      updated: timestamp(field(f, 'updated')),
      labels: labels.labels,
      description: text.text,
    };
    const truncated = issue.key === null || issue.id === null || labels.truncated || text.truncated || show.cut() || (typeof summary === 'string' && plainLine(summary).length > MAX_SUMMARY);
    return okResult('jira', { resource_id: issue.resource_id, url: issue.url, data, next_cursor: null, truncated }, now, CUT);
  });
}

type Linked = { relation: string | null; direction: 'inward' | 'outward' | 'child' | 'parent'; key: string; summary: string | null; status: string | null; url: string };

export async function getLinkedIssues(dataDir: string, deps: ToolDeps, args: { issue: string; connection?: string | undefined }): Promise<ToolResult> {
  return withProvider(JIRA, dataDir, deps, args.connection, undefined, async ({ target, http, now, failed, error }) => {
    const res = await http.getJson(`/rest/api/3/issue/${encodeURIComponent(args.issue)}`, { fields: LINK_FIELDS });
    if (!res.ok) return failed(res);
    const j = res.json;
    if (!isPlainObject(j)) return error(unexpected());
    const f = j['fields'];
    const issue = issueIdentity(j, args.issue, target.resource);
    const show = shown();
    let truncated = issue.key === null;
    const links: Linked[] = [];
    const add = (linked: unknown, relation: string | null, direction: Linked['direction']): void => {
      const ref = issueRef(linked, target.resource, show);
      if (ref === undefined || ref.cut) truncated = true;
      if (ref !== undefined) links.push({ relation, direction, key: ref.key, summary: ref.summary, status: ref.status, url: ref.url });
    };
    const issuelinks = field(f, 'issuelinks');
    for (const link of Array.isArray(issuelinks) ? issuelinks : []) {
      const type = field(link, 'type');
      if (isPlainObject(field(link, 'outwardIssue'))) add(field(link, 'outwardIssue'), show.text(field(type, 'outward')), 'outward');
      else if (isPlainObject(field(link, 'inwardIssue'))) add(field(link, 'inwardIssue'), show.text(field(type, 'inward')), 'inward');
      else truncated = true;
    }
    const subtasks = field(f, 'subtasks');
    for (const sub of Array.isArray(subtasks) ? subtasks : []) add(sub, 'subtask', 'child');
    const parent = field(f, 'parent');
    if (parent !== undefined && parent !== null) add(parent, 'parent', 'parent');
    // Not paged: the list may be shortened to fit.
    return okResult('jira', { resource_id: issue.resource_id, url: issue.url, data: { issue: issue.key, links }, next_cursor: null, truncated: truncated || show.cut() }, now, { shortenLists: true, ...CUT });
  });
}

export async function discoverProjects(dataDir: string, deps: ToolDeps, args: { cursor?: string | undefined; connection?: string | undefined }): Promise<ToolResult> {
  return withProvider(JIRA, dataDir, deps, args.connection, undefined, async ({ target, http, now, failed, error }) => {
    const start = args.cursor !== undefined ? Number(args.cursor) : 0;
    const res = await http.getJson('/rest/api/3/project/search', { startAt: String(start), maxResults: String(JIRA_PROJECTS_PER_PAGE) });
    if (!res.ok) return failed(res);
    const values = field(res.json, 'values');
    if (!Array.isArray(values)) return error(unexpected());
    const show = shown();
    // A longer page than asked: the next offset follows the projects kept, so none is skipped.
    const sent = firstPage(values, JIRA_PROJECTS_PER_PAGE);
    let truncated = sent.over;
    const items = [];
    for (const p of sent.items) {
      const key = match(field(p, 'key'), PROJECT_KEY);
      const id = match(field(p, 'id'), NUMERIC_ID);
      if (key === undefined || id === undefined) {
        truncated = true;
        continue;
      }
      items.push({ key, id, name: show.name(p), type: match(field(p, 'projectTypeKey'), PROJECT_TYPE) ?? null, url: browseUrl(target.resource, key) });
    }
    const next = start + sent.items.length;
    let next_cursor: string | null = null;
    // A cut page continues at the next offset whatever isLast says: the projects left out come next.
    if (field(res.json, 'isLast') === false || sent.over) {
      // An empty page that is not the last would repeat itself.
      if (sent.items.length > 0 && next <= JIRA_MAX_START) next_cursor = String(next);
      else truncated = true;
    }
    return okResult('jira', { resource_id: target.resource_text, url: null, data: { items }, next_cursor, truncated: truncated || show.cut() }, now, CUT);
  });
}
