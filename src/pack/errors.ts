// Bounded error lists, shared by the loader, schema, graph and semantic checks. Implementation
// limits (not from the protocol): any error rejects the pack, so a cap never changes a verdict;
// it only keeps the report (and the memory and output size behind it) bounded.
import { packError, type PackError } from './types.ts';

/** Errors kept per list (one pack evaluation); later ones are only counted in one too_many_errors error. */
export const MAX_ERRORS = 10_000;

/** Per rule and subject (a module's schema, a contract variant, a template), errors listed one by one before one summary. */
export const MAX_LISTED_ERRORS = 10;

/** Pack strings quoted in a message (ids, keys, tokens, values) are cut at this many characters. */
export const MAX_QUOTED = 80;

/** A whole message or path is cut at this many characters. */
const MAX_TEXT = 1000;

/** A pack string for a message, cut at `max` characters. */
export function clip(text: string, max = MAX_QUOTED): string {
  return text.length <= max ? text : `${text.slice(0, max)}… (${text.length} characters)`;
}

/**
 * Keeps the first MAX_ERRORS errors in the order they are added (messages and paths cut at
 * MAX_TEXT characters) and counts the rest; list() appends one too_many_errors error for them.
 */
export class ErrorList {
  private readonly kept: PackError[] = [];
  private unlisted = 0;
  private readonly unlistedRules = new Set<string>();

  /** Errors added so far, kept or only counted. */
  get size(): number {
    return this.kept.length + this.unlisted;
  }

  /** True once further errors are only counted; hot loops may then call drop() instead of building one. */
  get full(): boolean {
    return this.kept.length >= MAX_ERRORS;
  }

  add(error: PackError): void {
    if (this.full) {
      this.drop(error.rule);
      return;
    }
    this.kept.push({ ...error, message: clip(error.message, MAX_TEXT), ...(error.path !== undefined ? { path: clip(error.path, MAX_TEXT) } : {}) });
  }

  addAll(errors: Iterable<PackError>): void {
    for (const e of errors) this.add(e);
  }

  /** Counts an error of `rule` that is not kept. */
  drop(rule: string): void {
    this.unlisted += 1;
    this.unlistedRules.add(rule);
  }

  /** The kept errors, then one too_many_errors error counting the others (if any). */
  list(): PackError[] {
    if (this.unlisted === 0) return [...this.kept];
    const rules = [...this.unlistedRules].join(', ');
    return [...this.kept, packError('SCHEMA_INVALID', 'too_many_errors', `${this.unlisted} more errors not listed (${rules}); only the first ${MAX_ERRORS} are kept`)];
  }
}
