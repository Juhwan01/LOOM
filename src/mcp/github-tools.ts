// The GitHub read tools of the LOOM MCP server (architecture 13: search_code, get_file, get_pr,
// get_diff). Read-only: GET and JSON only (net/http.ts), one request per call (a diff page too large
// to fetch is read again one file at a time, at most DIFF_PER_PAGE more). Gate, secret, failure
// kinds and the re-check after a 401 are the shared call path of provider-call.ts (field helpers:
// fields.ts); what is GitHub's own here is its SSO text for a 403, its redirect text and its
// NOT_FOUND wording.
// Scope: nothing outside the connection's `resource` is ever requested. owner/repo -> only that
// repository; an organization -> only repositories it owns (ASCII case-insensitive). An
// out-of-scope repo is refused before any secret is read or anything is requested. Search puts
// LOOM's own repo:/org: qualifier first, and refuses a query that could widen or cancel it (another
// scope qualifier, AND/OR/NOT, parentheses, an unbalanced quote; see queryProblem); every returned
// item outside the scope is dropped all the same, and then no total is reported.
// Results are small normalised field sets, never a raw provider payload. Identifiers (repository,
// path, sha, ref) are never cut: one that is too long or fails the input checks drops its item, and
// the result says truncated. Web URLs are built by LOOM from checked parts, never taken from a response.
import { githubVerifier, parseGithubResource, type GithubResource } from '../connection/github.ts';
import { isPlainObject } from '../pack/types.ts';
import { asciiFold, clip, hasUnsafeChars, plainLine } from '../text.ts';
import { errorResult, failure, okResult, type ToolFailure, type ToolResult } from './contract.ts';
import { count, exact, field, firstPage, flag, keptAsIs, line, oneOf } from './fields.ts';
import { withProvider, type Call, type ProviderCall, type ToolDeps } from './provider-call.ts';
import { gateGithub, openGithub } from './resolver.ts';

export type GithubToolDeps = ToolDeps;

export const GITHUB_WEB = 'https://github.com';
/** The free-text fields of GitHub results, the only ones contract.ts may cut. */
export const GITHUB_CUT_FIELDS = ['text', 'body', 'patch'] as const;
const CUT = { cutFields: GITHUB_CUT_FIELDS };
// Implementation limits (not from the design documents). Texts are cut here first; contract.ts
// then fits the whole result under its cap.
/** GitHub's code search returns at most the first 1000 results, however it is paged. */
export const SEARCH_MAX_RESULTS = 1000;
/**
 * A divisor of 1000, so the last page ends exactly at result 1000. A search item is identifiers only
 * (never cut); a page of ordinary paths fits the result cap many times over, but 20 of the largest
 * (paths of MAX_PATH 3-byte characters, about 3.3 KB each) do not: then the page keeps its leading
 * items that fit and counts the rest (omitted_too_large; see fittedPage), never failing.
 */
export const SEARCH_PER_PAGE = 20;
export const SEARCH_MAX_PAGE = SEARCH_MAX_RESULTS / SEARCH_PER_PAGE;
/** Small enough that a page of patches is readable under the result cap (about 2.5 KB each when full). */
export const DIFF_PER_PAGE = 8;
const MAX_PAGE = 9999;
/** The longest path the input schema accepts; a longer one from GitHub drops its item. */
export const MAX_PATH = 1024;
const MAX_NAME = 255;
const MAX_REF = 255;
const MAX_LOGIN = 100;
const MAX_FILE_TEXT = 64 * 1024;
const MAX_BODY = 16 * 1024;
export const MAX_PATCH = 16 * 1024;
const MAX_TITLE = 1024;
const MAX_URL = 1024;
/** A file the contents API still returns inline (up to 1 MB) is about 1.4 MB as base64 in JSON. */
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

const SHA = /^[0-9a-f]{40}$/;
const BASE64 = /^[A-Za-z0-9+/=\s]*$/;
const ENTRY_TYPES = ['file', 'dir', 'symlink', 'submodule'] as const;
const FILE_STATUSES = ['added', 'removed', 'modified', 'renamed', 'copied', 'changed', 'unchanged'] as const;
/** At the start of a token outside quotes, optionally negated, followed directly by a value. */
const SCOPE_QUALIFIER = /^-?(?:repo|org|user|owner):\S/i;
const OPERATORS = new Set(['AND', 'OR', 'NOT']);

/**
 * What LOOM refuses in a search query (undefined: it may be sent after LOOM's scope). Any of these
 * could widen the search past the scope or cancel it: a backslash anywhere (GitHub reads \" inside
 * quotes as a literal quote, so the quotes would not pair up as counted here); an odd number of
 * double quotes; outside quotes, a parenthesis, a standalone AND, OR or NOT, or a token starting
 * with repo:, org:, user: or owner: (any case, also negated) directly followed by a value. Inside
 * quotes everything is literal text, and "user: string" or "const repo: Repo" (a space after the
 * colon) are ordinary code.
 */
export function queryProblem(query: string): string | undefined {
  if (query.includes('\\')) return 'a backslash';
  if ((query.match(/"/g) ?? []).length % 2 === 1) return 'an unbalanced double quote';
  let quoted = false;
  for (let i = 0; i < query.length; i += 1) {
    const c = query[i] as string;
    if (c === '"') {
      quoted = !quoted;
      continue;
    }
    if (quoted) continue;
    if (c === '(' || c === ')') return 'a parenthesis';
    // A token starts after whitespace or a closing quote.
    if (i > 0 && !/\s|"/.test(query[i - 1] as string)) continue;
    const rest = query.slice(i);
    if (SCOPE_QUALIFIER.test(rest)) return 'a scope qualifier (repo:, org:, user: or owner:)';
    if (OPERATORS.has(/^[^\s"]+/.exec(rest)?.[0] ?? '')) return 'AND, OR or NOT';
  }
  return undefined;
}

/** A path inside a repository: "/"-separated segments, none empty, "." or "..", no backslash, control or invisible character. */
export function pathOk(path: string): boolean {
  return !path.includes('\\') && keptAsIs(path) && path.split('/').every((s) => s !== '' && s !== '.' && s !== '..');
}

/** Beyond REF_PATTERN, the git ref rules a conservative ref must keep. */
export const REF_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/;
export function refOk(ref: string): boolean {
  if (!REF_PATTERN.test(ref) || ref.includes('..') || ref.includes('//') || ref.endsWith('/') || ref.endsWith('.')) return false;
  return ref.split('/').every((s) => !s.startsWith('.') && !s.endsWith('.lock'));
}

export function inScope(owner: string, repo: string, resource: GithubResource): boolean {
  if (resource.kind === 'organization') return asciiFold(owner) === asciiFold(resource.org);
  return asciiFold(owner) === asciiFold(resource.owner) && asciiFold(repo) === asciiFold(resource.repo);
}

/** A path the input schema would accept, exactly as GitHub sent it. */
const validPath = (value: unknown): value is string => typeof value === 'string' && value.length <= MAX_PATH && pathOk(value);
const sha = (value: unknown): string | null => (typeof value === 'string' && SHA.test(value) ? value : null);
/** Each "/"-separated segment percent-encoded (only for text without unsafe characters: a lone surrogate makes encodeURIComponent throw). */
const segments = (path: string): string => path.split('/').map(encodeURIComponent).join('/');
const hasNext = (header: (name: string) => string | null): boolean => /\brel="next"/.test(header('link') ?? '');
/** A github.com URL from parts, each segment encoded; null for a part no URL should carry, or an unreasonably long URL. */
function webUrl(parts: readonly string[]): string | null {
  if (parts.some(hasUnsafeChars)) return null;
  const url = `${GITHUB_WEB}/${parts.map(segments).join('/')}`;
  return url.length <= MAX_URL ? url : null;
}
const unexpected = (): ToolFailure => failure('UPSTREAM_ERROR', 'GitHub answered with something LOOM cannot read (unexpected_response); try again later');

const GITHUB: ProviderCall<GithubResource> = {
  source: 'github',
  text: {
    name: 'GitHub',
    forbidden: (id, header) =>
      header('x-github-sso') !== null
        ? `GitHub requires single sign-on authorization of the credential of ${id} for this organization; authorize it on GitHub, then try again`
        : `GitHub refused this request for the credential of ${id}: it lacks the permission, or the organization blocks it`,
    notFound: () => 'GitHub found no such repository, path, ref or pull request, or the credential cannot see it',
    redirect: "GitHub redirected the request (the repository may have been renamed or transferred); LOOM does not follow it, since the target may be outside the connection's resource. Use the repository's current name",
  },
  gate: gateGithub,
  open: (target, deps) => openGithub(target, deps, { maxBytes: MAX_RESPONSE_BYTES, ...deps.github }),
  verifier: (deps) => githubVerifier(deps.github),
};

/** The shared call path, with the scope check of `repo` (when the tool names one) before any secret is read. */
function withGithub(dataDir: string, deps: GithubToolDeps, connection: string | undefined, repo: string | undefined, run: (call: Call<GithubResource>) => Promise<ToolResult>): Promise<ToolResult> {
  const check = (target: Call<GithubResource>['target']): ToolFailure | undefined => {
    if (repo === undefined) return undefined;
    const named = parseGithubResource(repo);
    if (named?.kind === 'repository' && inScope(named.owner, named.repo, target.resource)) return undefined;
    return failure('CAPABILITY_UNAVAILABLE', `${clip(plainLine(repo), 140)} is outside the resource of ${target.connection_id} (${target.resource_text}); LOOM reads only within it`);
  };
  return withProvider(GITHUB, dataDir, deps, connection, check, run);
}

/** owner and name of a repo the input schema checked (exactly one "/"). */
function ownerName(repo: string): [string, string] {
  const at = repo.indexOf('/');
  return [repo.slice(0, at), repo.slice(at + 1)];
}

type SearchItem = { repository: string; path: string; sha: string; url: string | null };

/**
 * The page `answer` builds of `items`, or, when the whole page does not fit the result cap (the result
 * and the tool result as sent; contract.ts says so by an error), its longest leading run in the
 * provider's order that does, the rest counted as omitted: an explicit, counted omission of this
 * tool, never a cut identifier and never a failed page (the cursor still advances). Paged lists are
 * otherwise never shortened (contract.ts).
 */
function fittedPage<T>(items: readonly T[], answer: (kept: T[], omitted: number) => ToolResult): ToolResult {
  const whole = answer([...items], 0);
  if (whole.status === 'ok') return whole;
  // The largest k whose leading k items fit (more items never fit better).
  let lo = 0;
  let hi = items.length - 1;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (answer(items.slice(0, mid), items.length - mid).status === 'ok') lo = mid;
    else hi = mid - 1;
  }
  return answer(items.slice(0, lo), items.length - lo);
}

export async function searchCode(dataDir: string, deps: GithubToolDeps, args: { query: string; connection?: string | undefined; cursor?: string | undefined }): Promise<ToolResult> {
  const refused = queryProblem(args.query);
  if (refused !== undefined) {
    return errorResult(
      'github',
      failure(
        'CAPABILITY_UNAVAILABLE',
        `the query has ${refused}; LOOM puts the connection's repo:/org: scope first itself and refuses repo:, org:, user: and owner: qualifiers, AND, OR and NOT, parentheses outside quotes, unbalanced double quotes and any backslash, since they could widen the search`,
      ),
      deps.now(),
    );
  }
  return withGithub(dataDir, deps, args.connection, undefined, async ({ target, http, now, failed, error }) => {
    const r = target.resource;
    const page = args.cursor !== undefined ? Number(args.cursor) : 1;
    const scope = r.kind === 'repository' ? `repo:${r.owner}/${r.repo}` : `org:${r.org}`;
    // The scope comes first: nothing the query says can reach back and change it.
    const res = await http.getJson('/search/code', { q: `${scope} ${args.query}`, per_page: String(SEARCH_PER_PAGE), page: String(page) });
    if (!res.ok) return failed(res);
    const found = field(res.json, 'items');
    if (!Array.isArray(found)) return error(unexpected());
    const items: SearchItem[] = [];
    let dropped = false;
    const sent = firstPage(found, SEARCH_PER_PAGE);
    let unusable = sent.over;
    for (const item of sent.items) {
      const full = field(field(item, 'repository'), 'full_name');
      const repo = typeof full === 'string' ? parseGithubResource(full) : undefined;
      // Defence in depth: whatever the query matched, nothing outside the resource is returned.
      if (repo?.kind !== 'repository' || !inScope(repo.owner, repo.repo, r)) {
        dropped = true;
        continue;
      }
      const path = field(item, 'path');
      const blob = sha(field(item, 'sha'));
      if (!validPath(path) || blob === null) {
        dropped = true;
        unusable = true;
        continue;
      }
      items.push({ repository: `${repo.owner}/${repo.repo}`, path, sha: blob, url: webUrl([repo.owner, repo.repo, 'blob', 'HEAD', path]) });
    }
    const total = count(field(res.json, 'total_count'));
    const truncated = field(res.json, 'incomplete_results') === true || unusable || (total !== null && total > SEARCH_MAX_RESULTS);
    // A cut page never ends the paging: the next page number starts right after the items kept.
    const next_cursor = (hasNext(res.header) || sent.over) && page < SEARCH_MAX_PAGE ? String(page + 1) : null;
    return fittedPage(items, (kept, omitted) =>
      okResult(
        'github',
        {
          resource_id: target.resource_text,
          url: null,
          // After a dropped item the count may describe a wider search: none is reported. Omitted
          // items were in scope: the count stays.
          data: { total_count: dropped ? null : total, items: kept, ...(omitted > 0 ? { omitted_too_large: omitted } : {}) },
          next_cursor,
          truncated: truncated || omitted > 0,
        },
        now,
        CUT,
      ),
    );
  });
}

export async function getFile(dataDir: string, deps: GithubToolDeps, args: { repo: string; path: string; ref?: string | undefined; connection?: string | undefined }): Promise<ToolResult> {
  return withGithub(dataDir, deps, args.connection, args.repo, async ({ http, now, failed, error }) => {
    const [owner, name] = ownerName(args.repo);
    const res = await http.getJson(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/contents/${segments(args.path)}`, args.ref !== undefined ? { ref: args.ref } : undefined);
    if (!res.ok) return failed(res);
    const ref = args.ref ?? 'HEAD';
    const resource_id = `${owner}/${name}:${args.path}`;
    const base = { path: args.path, ref: args.ref ?? null };
    if (Array.isArray(res.json)) {
      const entries = [];
      let unusable = false;
      for (const e of res.json) {
        const entryName = exact(field(e, 'name'), MAX_NAME);
        const path = field(e, 'path');
        if (entryName === undefined || entryName.includes('/') || !validPath(path)) {
          unusable = true;
          continue;
        }
        entries.push({ name: entryName, path, type: oneOf(field(e, 'type'), ENTRY_TYPES) ?? 'unknown', size: count(field(e, 'size')) });
      }
      // A listing has no further page, so it may be shortened to fit.
      return okResult('github', { resource_id, url: webUrl([owner, name, 'tree', ref, args.path]), data: { type: 'dir', ...base, entries }, next_cursor: null, truncated: unusable }, now, { shortenLists: true, ...CUT });
    }
    const json = res.json;
    const type = field(json, 'type');
    const meta = { ...base, sha: sha(field(json, 'sha')), size: count(field(json, 'size')) };
    const answer = (data: Record<string, unknown>, truncated: boolean): ToolResult => okResult('github', { resource_id, url: webUrl([owner, name, 'blob', ref, args.path]), data, next_cursor: null, truncated }, now, CUT);
    if (type === 'symlink' || type === 'submodule') return answer({ type, ...meta }, false);
    if (type !== 'file') return error(unexpected());
    const content = field(json, 'content');
    const encoding = field(json, 'encoding');
    // GitHub withholds the content of a file over 1 MB (encoding "none", empty content).
    if (encoding === 'none' || (content === '' && (meta.size ?? 0) > 0)) return answer({ type: 'file', ...meta }, true);
    if (encoding !== 'base64' || typeof content !== 'string' || !BASE64.test(content)) return error(unexpected());
    const bytes = Buffer.from(content.replace(/\s+/g, ''), 'base64');
    let text: string;
    try {
      // A byte order mark is data of the file: it stays (and shows as an escape).
      text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    } catch {
      return answer({ type: 'file', ...meta, binary: true }, false);
    }
    // Valid UTF-8 with NUL bytes is binary all the same (git's own heuristic).
    if (text.includes('\u0000')) return answer({ type: 'file', ...meta, binary: true }, false);
    return answer({ type: 'file', ...meta, binary: false, text: clip(text, MAX_FILE_TEXT) }, text.length > MAX_FILE_TEXT);
  });
}

export async function getPr(dataDir: string, deps: GithubToolDeps, args: { repo: string; number: number; connection?: string | undefined }): Promise<ToolResult> {
  return withGithub(dataDir, deps, args.connection, args.repo, async ({ http, now, failed, error }) => {
    const [owner, name] = ownerName(args.repo);
    const res = await http.getJson(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/pulls/${args.number}`);
    if (!res.ok) return failed(res);
    const j = res.json;
    if (!isPlainObject(j)) return error(unexpected());
    let truncated = false;
    /** An identifier (a ref, the author's login) exactly as sent, or null; one that is there but unusable says truncated. */
    const identifier = (value: unknown, max: number): string | null => {
      const r = exact(value, max);
      if (r === undefined && value !== undefined && value !== null) truncated = true;
      return r ?? null;
    };
    const title = j['title'];
    const body = j['body'];
    if ((typeof title === 'string' && plainLine(title).length > MAX_TITLE) || (typeof body === 'string' && body.length > MAX_BODY)) truncated = true;
    const data = {
      number: count(j['number']),
      title: line(title, MAX_TITLE),
      state: oneOf(j['state'], ['open', 'closed'] as const),
      draft: flag(j['draft']),
      merged: flag(j['merged']),
      author: identifier(field(j['user'], 'login'), MAX_LOGIN),
      base_ref: identifier(field(j['base'], 'ref'), MAX_REF),
      head_ref: identifier(field(j['head'], 'ref'), MAX_REF),
      commits: count(j['commits']),
      additions: count(j['additions']),
      deletions: count(j['deletions']),
      changed_files: count(j['changed_files']),
      body: typeof body === 'string' ? clip(body, MAX_BODY) : null,
    };
    return okResult('github', { resource_id: `${owner}/${name}#${args.number}`, url: webUrl([owner, name, 'pull', String(args.number)]), data, next_cursor: null, truncated }, now, CUT);
  });
}

/** `position` (1-based in the page) and `path: null` only for a placeholder: a file too large to fetch even alone. */
type DiffFile = { position?: number; path: string | null; previous_path?: string; status: string; additions: number | null; deletions: number | null; patch: string | null; patch_omitted?: 'binary_or_too_large' | 'too_large' };

/** One entry of the files API, or undefined when its path (or a renamed file's previous path) cannot be used. */
function diffFile(f: unknown): DiffFile | undefined {
  const path = field(f, 'filename');
  const previous = field(f, 'previous_filename');
  if (!validPath(path) || (previous !== undefined && previous !== null && !validPath(previous))) return undefined;
  const patch = field(f, 'patch');
  return {
    path,
    ...(validPath(previous) ? { previous_path: previous } : {}),
    status: oneOf(field(f, 'status'), FILE_STATUSES) ?? 'unknown',
    additions: count(field(f, 'additions')),
    deletions: count(field(f, 'deletions')),
    // GitHub sends no patch for a binary file or a very large diff: said so, never mistaken for "no change".
    ...(typeof patch === 'string' ? { patch: clip(patch, MAX_PATCH) } : { patch: null, patch_omitted: 'binary_or_too_large' as const }),
  };
}

export async function getDiff(dataDir: string, deps: GithubToolDeps, args: { repo: string; number: number; cursor?: string | undefined; connection?: string | undefined }): Promise<ToolResult> {
  return withGithub(dataDir, deps, args.connection, args.repo, async ({ http, now, failed, error }) => {
    const [owner, name] = ownerName(args.repo);
    const page = args.cursor !== undefined ? Number(args.cursor) : 1;
    const path = `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/pulls/${args.number}/files`;
    const res = await http.getJson(path, { per_page: String(DIFF_PER_PAGE), page: String(page) });
    let rows: unknown[];
    let more: boolean;
    let truncated = false;
    /** Row index -> position in the page of a file too large to fetch even alone. */
    const placeholders = new Map<number, number>();
    if (res.ok) {
      if (!Array.isArray(res.json)) return error(unexpected());
      const sent = firstPage(res.json, DIFF_PER_PAGE);
      rows = sent.items;
      truncated = sent.over;
      // A cut page never ends the paging: the next page number starts right after the files kept.
      more = hasNext(res.header) || sent.over;
    } else if (res.reason === 'response_too_large') {
      // A page too large to fetch (huge patches) is read one file at a time, so the cursor still
      // advances: at most DIFF_PER_PAGE more requests. A file too large even alone keeps its place
      // as a placeholder, so the model sees which position is missing.
      more = hasNext(res.header);
      rows = [];
      for (let k = (page - 1) * DIFF_PER_PAGE + 1; k <= page * DIFF_PER_PAGE; k += 1) {
        const one = await http.getJson(path, { per_page: '1', page: String(k) });
        if (one.ok) {
          if (!Array.isArray(one.json)) return error(unexpected());
          if (one.json.length === 0) break;
          rows.push(one.json[0]);
        } else if (one.reason === 'response_too_large') {
          truncated = true;
          placeholders.set(rows.length, k - (page - 1) * DIFF_PER_PAGE);
          rows.push(undefined);
        } else return failed(one);
      }
    } else return failed(res);
    const files: DiffFile[] = [];
    for (const [i, row] of rows.entries()) {
      const position = placeholders.get(i);
      if (position !== undefined) {
        files.push({ position, path: null, status: 'unknown', additions: null, deletions: null, patch: null, patch_omitted: 'too_large' });
        continue;
      }
      const f = diffFile(row);
      if (f === undefined) truncated = true;
      else {
        if (typeof field(row, 'patch') === 'string' && (field(row, 'patch') as string).length > MAX_PATCH) truncated = true;
        files.push(f);
      }
    }
    const next_cursor = more && page < MAX_PAGE ? String(page + 1) : null;
    const answer = (list: DiffFile[], cut: boolean): ToolResult =>
      okResult('github', { resource_id: `${owner}/${name}#${args.number}`, url: webUrl([owner, name, 'pull', String(args.number), 'files']), data: { files: list }, next_cursor, truncated: cut }, now, CUT);
    // The list is never shortened (a dropped file would never be seen): patches are cut to fit,
    // and when even that is too large (very long paths), the page goes out without patches.
    const full = answer(files, truncated);
    if (full.status === 'ok') return full;
    const bare = answer(
      files.map((f) => ({ ...f, patch: null, patch_omitted: 'too_large' as const })),
      true,
    );
    if (bare.status === 'ok') return bare;
    return error(failure('UPSTREAM_ERROR', `this page of the pull request's files is too large to return even without patches; ${next_cursor !== null ? `continue with cursor ${next_cursor}` : 'it was the last page'}`));
  });
}
