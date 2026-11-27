// Neutralizing untrusted text (pack- or user-derived) for terminal, JSON and model-context output.
// The classes are written with escapes, so the source itself contains no such characters.

/**
 * Invisible characters: format characters (Cf: bidi controls and isolates, ALM, LRM/RLM, zero-width
 * characters, BOM, tag characters), variation selectors, the whole tag block, Mongolian free
 * variation selectors, the combining grapheme joiner and the Hangul fillers.
 */
const INVISIBLE_SET = '\\p{Cf}\\u{FE00}-\\u{FE0F}\\u{E0100}-\\u{E01EF}\\u{E0000}-\\u{E007F}\\u{180B}-\\u{180F}\\u{034F}\\u{115F}\\u{1160}\\u{3164}\\u{FFA0}';
/** Characters that break or end a line: controls (C0, DEL, C1) and line/paragraph separators. */
const BREAKING_SET = '\\p{Cc}\\p{Zl}\\p{Zp}';

const HUMAN_ESCAPED = new RegExp(`[${BREAKING_SET}${INVISIBLE_SET}\\p{Cs}]`, 'gu');
/** JSON.stringify already escapes C0 (and lone surrogates); DEL, C1, separators and invisible characters would stay raw. */
const JSON_ESCAPED = new RegExp(`[\\u{7F}-\\u{9F}\\p{Zl}\\p{Zp}${INVISIBLE_SET}]`, 'gu');
const BREAKING = new RegExp(`[${BREAKING_SET}]`, 'gu');
const INVISIBLE = new RegExp(`[${INVISIBLE_SET}\\p{Cs}]`, 'gu');
const UNSAFE = new RegExp(`[${BREAKING_SET}${INVISIBLE_SET}\\p{Cs}]`, 'u');
/** The opening and closing marks of textBlock's escapes; the opening one is itself always escaped. */
export const ESCAPE_OPEN = '⟪';
export const ESCAPE_CLOSE = '⟫';
/** Everything HUMAN_ESCAPED covers except the line feed and the tab, plus ESCAPE_OPEN itself. */
const BLOCK_ESCAPED = new RegExp(`[^\\t\\n\\P{Cc}]|[\\p{Zl}\\p{Zp}${INVISIBLE_SET}\\p{Cs}${ESCAPE_OPEN}]`, 'gu');

const hex4 = (n: number): string => `\\u${n.toString(16).padStart(4, '0')}`;
/** Each UTF-16 unit as a four-digit \u escape (astral characters become an escaped surrogate pair). */
const escapeUnits = (c: string): string => c.split('').map((u) => hex4(u.charCodeAt(0))).join('');
const escapeWith = (pattern: RegExp, text: string): string => text.replace(pattern, escapeUnits);

/** JSON text with the characters above escaped: still valid JSON with the same parsed value. */
export function jsonText(value: unknown, pretty = true): string {
  return escapeWith(JSON_ESCAPED, JSON.stringify(value, null, pretty ? 2 : undefined));
}

/** Human output: each line is escaped on its own, so only the line breaks added here survive. */
export function humanText(lines: string[]): string {
  return lines.map((line) => escapeWith(HUMAN_ESCAPED, line)).join('\n');
}

/**
 * Multi-line text (file content, a patch, a description) for model context: line feeds and tabs stay,
 * CRLF becomes LF, and every other control, separator, invisible or lone surrogate character becomes
 * a visible escape ⟪U+XXXX⟫ (the code point), so the text cannot hide or reorder what is read (bidi
 * "Trojan Source" tricks). Unambiguous: a literal ⟪ is escaped too (⟪U+27EA⟫), so a real U+202E and
 * the text "⟪U+202E⟫" never come out the same, and backslashes stay as they are (code reads as
 * written). Not idempotent for that reason: apply it once.
 */
export function textBlock(text: string): string {
  return text.replace(/\r\n/g, '\n').replace(BLOCK_ESCAPED, (c) => `${ESCAPE_OPEN}U+${(c.codePointAt(0) as number).toString(16).toUpperCase().padStart(4, '0')}${ESCAPE_CLOSE}`);
}

/** True when `text` holds a control, separator, invisible or lone surrogate character. */
export function hasUnsafeChars(text: string): boolean {
  return UNSAFE.test(text);
}

/**
 * One line of plain text for model context: breaking characters become spaces, invisible ones are
 * removed, whitespace runs collapse. The result cannot start a new line or hide or reorder text.
 */
export function plainLine(text: string): string {
  return text.replace(BREAKING, ' ').replace(INVISIBLE, '').replace(/\s+/gu, ' ').trim();
}

/** plainLine, with "<" and ">" replaced by single angle quotation marks so no text can imitate a markup or host tag. */
export function contextText(text: string): string {
  return plainLine(text).replace(/</g, '‹').replace(/>/g, '›');
}

/**
 * Truncates to at most `max` UTF-16 units (the unit every length budget here uses), never splitting
 * a surrogate pair, marking the cut with an ellipsis.
 */
export function clip(text: string, max: number): string {
  if (text.length <= max) return text;
  let out = '';
  for (const c of text) {
    if (out.length + c.length > max - 1) break;
    out += c;
  }
  return `${out}…`;
}

/** For comparing ids and names: A-Z and a-z compare equal; nothing else is folded or normalised (U+212A KELVIN SIGN is not "k"). */
export const asciiFold = (text: string): string => text.replace(/[A-Z]+/g, (m) => m.toLowerCase());

/** Length in code points. */
export function codePoints(text: string): number {
  return Array.from(text).length;
}
