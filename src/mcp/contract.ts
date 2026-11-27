// The result contract of every LOOM MCP tool (architecture 13.2). Success and failure have different
// shapes, so a failed lookup is never mistaken for an empty result:
//   ok     { status, source, resource_id, url, data, next_cursor, truncated, fetched_at }
//   error  { status, source, error: { type, message, retry_at?, next_action? }, fetched_at }
//          sent with isError: true
// One object travels twice: as the JSON text content and as structuredContent. Every string in it is
// neutralised first (textBlock: no control, bidi or invisible character survives but the line feed
// and the tab), so text from a provider cannot hide or reorder what the model reads. A success is
// capped at MAX_RESULT_BYTES of serialised JSON, and the tool result as sent (text copy, escaped
// once more, plus structuredContent) at MAX_WIRE_BYTES: long text fields (the free-text keys the
// calling tool family names in `cutFields`; none unless named) are cut on a character boundary,
// then, only where the caller allows it (a list no cursor pages through), lists are shortened; the
// result then says truncated: true. Messages are fixed Core text with only what the next step
// needs; they never quote a provider body, a header or a credential.
import type { NextAction } from '../connection/state.ts';
import { isPlainObject } from '../pack/types.ts';
import { clip, jsonText, textBlock } from '../text.ts';

export const ERROR_TYPES = ['AUTH_REQUIRED', 'FORBIDDEN', 'RATE_LIMIT', 'NOT_FOUND', 'UPSTREAM_ERROR', 'CAPABILITY_UNAVAILABLE'] as const;
export type ErrorType = (typeof ERROR_TYPES)[number];
export type ToolSource = 'loom' | 'github' | 'jira' | 'slack';
/** The codes of state.ts, plus what only a tool call can ask for. A Skill translates them. */
export type ToolNextAction = NextAction | 'install_pack' | 'use_host_connector' | 'name_connection';

export interface ToolFailure {
  type: ErrorType;
  message: string;
  /** ISO UTC; RATE_LIMIT only, when the provider said. */
  retry_at?: string;
  next_action?: ToolNextAction;
}

export interface ToolOk {
  status: 'ok';
  source: ToolSource;
  resource_id: string | null;
  url: string | null;
  data: unknown;
  next_cursor: string | null;
  truncated: boolean;
  fetched_at: string;
}

export interface ToolError {
  status: 'error';
  source: ToolSource;
  error: ToolFailure;
  fetched_at: string;
}

export type ToolResult = ToolOk | ToolError;

/**
 * Implementation limit (not from the design documents). Each result travels twice, as the JSON text
 * and as structuredContent, so 24 KiB keeps both together near 48 KiB: well under Claude Code's
 * 25,000-token MCP output limit even when both copies are counted.
 */
export const MAX_RESULT_BYTES = 24 * 1024;
/**
 * The whole tool result as sent. Text of quotes or backslashes doubles in the object and again in
 * its text copy, so the object cap alone does not bound this; both are checked.
 */
export const MAX_WIRE_BYTES = 64 * 1024;
/** No text is cut shorter than this; past it, lists are shortened (where allowed) or the result fails. */
const MIN_CUT = 200;

export function failure(type: ErrorType, message: string, more: Pick<ToolFailure, 'retry_at' | 'next_action'> = {}): ToolFailure {
  return { type, message, ...(more.retry_at !== undefined ? { retry_at: more.retry_at } : {}), ...(more.next_action !== undefined ? { next_action: more.next_action } : {}) };
}

/** Every string of `value` through textBlock (a deep copy of plain data; other values as they are). */
export function neutralise<T>(value: T): T {
  if (typeof value === 'string') return textBlock(value) as T;
  if (Array.isArray(value)) return value.map((v) => neutralise(v)) as T;
  if (isPlainObject(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, neutralise(v)])) as T;
  return value;
}

export const resultBytes = (result: ToolResult): number => Buffer.byteLength(jsonText(result, false), 'utf8');
/** The tool result as sent: the JSON-RPC result holding the text copy and structuredContent. */
export const wireBytes = (result: ToolResult): number => Buffer.byteLength(JSON.stringify(callToolResult(result)), 'utf8');
const fits = (result: ToolOk): boolean => resultBytes(result) <= MAX_RESULT_BYTES && wireBytes(result) <= MAX_WIRE_BYTES;

/** Keys whose string values may be cut (free text); identifiers (paths, shas, keys, urls) are never named. */
type CutFields = ReadonlySet<string>;

/** A copy with every `cut` string longer than `max` cut to `max`. */
function cutTexts(value: unknown, max: number, cut: CutFields, key = ''): unknown {
  if (typeof value === 'string') return cut.has(key) && value.length > max ? clip(value, max) : value;
  if (Array.isArray(value)) return value.map((v) => cutTexts(v, max, cut));
  if (isPlainObject(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, cutTexts(v, max, cut, k)]));
  return value;
}

/** A copy with every list longer than `max` shortened to its first `max` items. */
function cutLists(value: unknown, max: number): unknown {
  if (Array.isArray(value)) return value.slice(0, max).map((v) => cutLists(v, max));
  if (isPlainObject(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, cutLists(v, max)]));
  return value;
}

function longest(value: unknown, kind: 'text' | 'list', cut: CutFields, key = ''): number {
  if (typeof value === 'string') return kind === 'text' && cut.has(key) ? value.length : 0;
  if (Array.isArray(value)) return Math.max(kind === 'list' ? value.length : 0, ...value.map((v) => longest(v, kind, cut)));
  if (isPlainObject(value)) return Math.max(0, ...Object.entries(value).map(([k, v]) => longest(v, kind, cut, k)));
  return 0;
}

/** The largest n in [lo, hi] for which `ok(n)` holds, given that ok(lo) holds and ok is monotone. */
function largest(lo: number, hi: number, ok: (n: number) => boolean): number {
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (ok(mid)) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

/** `result` under MAX_RESULT_BYTES (see the file comment), or undefined when even the shortest form is too large. */
function fit(result: ToolOk, shortenLists: boolean, fields: CutFields): ToolOk | undefined {
  if (fits(result)) return result;
  const cut = (data: unknown): ToolOk => ({ ...result, data, truncated: true });
  let data = result.data;
  const text = longest(data, 'text', fields);
  if (text > MIN_CUT) {
    const shortest = cutTexts(data, MIN_CUT, fields);
    if (fits(cut(shortest))) return cut(cutTexts(data, largest(MIN_CUT, text - 1, (n) => fits(cut(cutTexts(data, n, fields)))), fields));
    data = shortest;
  }
  const list = longest(data, 'list', fields);
  const texts = data;
  if (shortenLists && list > 0 && fits(cut(cutLists(texts, 0)))) return cut(cutLists(texts, largest(0, list - 1, (n) => fits(cut(cutLists(texts, n))))));
  return undefined;
}

export function errorResult(source: ToolSource, f: ToolFailure, now: Date): ToolError {
  return neutralise({ status: 'error', source, error: f, fetched_at: now.toISOString() });
}

export interface OkFields {
  resource_id: string | null;
  url: string | null;
  data: unknown;
  next_cursor: string | null;
  truncated: boolean;
}

export interface OkOptions {
  /** Allows shortening lists: only for results no cursor pages through (a dropped item of a page would never be seen). */
  shortenLists?: boolean;
  /** The keys of free text that may be cut, named by each tool family for its own results (none by default). */
  cutFields?: readonly string[];
}

/** A success, neutralised and fitted under the cap (see OkOptions). A result that cannot be fitted is an UPSTREAM_ERROR. */
export function okResult(source: ToolSource, fields: OkFields, now: Date, options: OkOptions = {}): ToolResult {
  const result = neutralise<ToolOk>({ status: 'ok', source, ...fields, fetched_at: now.toISOString() });
  return fit(result, options.shortenLists === true, new Set(options.cutFields ?? [])) ?? errorResult(source, failure('UPSTREAM_ERROR', 'the result is too large to return even when shortened; ask for less (a narrower query, a smaller file)'), now);
}

export interface CallToolResult {
  [key: string]: unknown;
  content: Array<{ type: 'text'; text: string }>;
  structuredContent: Record<string, unknown>;
  isError?: true;
}

/** The MCP tool result: the same object as JSON text and as structuredContent; isError for a failure. */
export function callToolResult(result: ToolResult): CallToolResult {
  return {
    content: [{ type: 'text', text: jsonText(result, false) }],
    structuredContent: result as unknown as Record<string, unknown>,
    ...(result.status === 'error' ? { isError: true as const } : {}),
  };
}
