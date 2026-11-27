// Reading provider JSON into the small normalised field sets of the MCP tools (GitHub, Jira, Slack).
// Two kinds of provider strings come out:
//   identifiers (paths, keys, ids, refs, labels) are returned exactly as sent or not at all: one
//     that is too long, fails a pattern or would be altered by the result's neutraliser drops its
//     item (or becomes null), and the tool says truncated. An identifier is never cut, since a cut
//     one could not be used again.
//   display text that is no identifier (a status, a person's or a channel's name) is one plain line
//     bounded at the source in bytes of the result (displayLine), so that a full page of such items
//     always fits contract.ts's cap without cutting anything else; a cut one ends with "…" and the
//     tool says truncated. Free text the contract may cut further (a body, a message) is `line` or
//     the tool's own clip, named in the tool family's cutFields.
import { isPlainObject } from '../pack/types.ts';
import { clip, hasUnsafeChars, plainLine, textBlock } from '../text.ts';

/**
 * Implementation limit (not from the design documents): a display text takes at most this many
 * bytes of the result, as neutralised and serialised: 96 ASCII characters, or 32 CJK ones.
 */
export const DISPLAY_BYTES = 96;
const ELLIPSIS_BYTES = Buffer.byteLength('…', 'utf8');

export const field = (value: unknown, name: string): unknown => (isPlainObject(value) ? value[name] : undefined);
export const count = (value: unknown): number | null => (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null);
export const flag = (value: unknown): boolean | null => (typeof value === 'boolean' ? value : null);
export const oneOf = <T extends string>(value: unknown, list: readonly T[]): T | null => (typeof value === 'string' && (list as readonly string[]).includes(value) ? (value as T) : null);
export const match = (value: unknown, pattern: RegExp): string | undefined => (typeof value === 'string' && pattern.test(value) ? value : undefined);

/**
 * An identifier comes back exactly as given only if the result's neutraliser leaves it alone (no
 * unsafe character, no ⟪, no CRLF); one it would alter could not be used again, so it is unusable.
 */
export const keptAsIs = (text: string): boolean => !hasUnsafeChars(text) && textBlock(text) === text;

/** An identifier exactly as sent, or undefined: never cut. */
export const exact = (value: unknown, max: number): string | undefined => (typeof value === 'string' && value !== '' && value.length <= max && keptAsIs(value) ? value : undefined);

/** Provider free text that must stay on one line (a title, a summary): may be cut, here and by contract.ts. */
export const line = (value: unknown, max: number): string | null => (typeof value === 'string' ? clip(plainLine(value), max) : null);

/**
 * What one character costs in the result: its UTF-8 bytes once neutralised (a literal ⟪ becomes a
 * 12-byte escape), a quote or backslash one more for its JSON escape. The tool result as sent holds
 * the result twice, the text copy escaped once more: twice these costs, except a quote or backslash,
 * three times (2 bytes in the result object, 4 in its text copy). Nothing relies on the factor:
 * contract.ts checks both caps, and the tests fit full pages of quoted text.
 */
const cost = (c: string): number => Buffer.byteLength(textBlock(c), 'utf8') + (c === '"' || c === '\\' ? 1 : 0);

/** Display text (see the file comment): one plain line of at most `maxBytes` result bytes; `cut` when shortened. */
export function displayLine(value: unknown, maxBytes = DISPLAY_BYTES): { text: string | null; cut: boolean } {
  if (typeof value !== 'string') return { text: null, cut: false };
  const plain = plainLine(value);
  let used = 0;
  let at = 0;
  let end = 0;
  for (const c of plain) {
    used += cost(c);
    if (used > maxBytes) return { text: `${plain.slice(0, end)}…`, cut: true };
    at += c.length;
    if (used <= maxBytes - ELLIPSIS_BYTES) end = at;
  }
  return { text: plain, cut: false };
}

/**
 * At most `size` items of a page as the provider sent it (one may send more than LOOM asked for):
 * the first ones in its order, and whether any were left out (the tool then says truncated). A page
 * longer than asked would otherwise grow the result past what the page sizes were chosen for.
 */
export function firstPage<T>(list: readonly T[], size: number): { items: T[]; over: boolean } {
  return { items: list.slice(0, size), over: list.length > size };
}
