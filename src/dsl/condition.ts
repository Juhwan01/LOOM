// Declarative condition DSL (DSL_AND_MAINTENANCE.md, protocol p.17): three-valued evaluation
// with the exact semantics of spec/conformance/check_dsl.py `evaluate` and `scope_matches`.

export type Scalar = string | number | boolean;

export type Condition =
  | { all: Condition[] }
  | { any: Condition[] }
  | { not: Condition }
  | ConditionLeaf;

export type ConditionLeaf =
  | { fact: string; op: 'eq' | 'ne'; value: Scalar }
  | { fact: string; op: 'in'; values: Scalar[] };

/** true authorizes the action, false skips it, 'unknown' means wait / draft / ask for confirmation. */
export type Truth = boolean | 'unknown';

/**
 * Limits from the protocol (p.17): depth 8, 128 leaves, array length 32. The schema bounds the
 * `all`/`any` arrays (maxItems 32) but not an `in` leaf's `values`, so the validator checks those.
 */
export const MAX_CONDITION_DEPTH = 8;
export const MAX_CONDITION_LEAVES = 128;
export const MAX_CONDITION_ARRAY = 32;

type ScalarType = 'string' | 'number' | 'boolean';

function scalarType(value: unknown): ScalarType | undefined {
  const t = typeof value;
  return t === 'string' || t === 'number' || t === 'boolean' ? t : undefined;
}

/**
 * Missing fact, null fact, or a type mismatch between the fact and any compared value is unknown.
 * Numbers compare across int/float; booleans are never numbers.
 */
export function evaluate(condition: Condition, facts: Readonly<Record<string, unknown>>): Truth {
  if ('all' in condition) {
    const values = condition.all.map((c) => evaluate(c, facts));
    if (values.includes(false)) return false;
    return values.includes('unknown') ? 'unknown' : true;
  }
  if ('any' in condition) {
    const values = condition.any.map((c) => evaluate(c, facts));
    if (values.includes(true)) return true;
    return values.includes('unknown') ? 'unknown' : false;
  }
  if ('not' in condition) {
    const value = evaluate(condition.not, facts);
    return value === 'unknown' ? 'unknown' : !value;
  }
  if (!Object.hasOwn(facts, condition.fact)) return 'unknown';
  const actual = facts[condition.fact];
  if (actual === null || actual === undefined) return 'unknown';
  const actualType = scalarType(actual);
  const compared = condition.op === 'in' ? condition.values : [condition.value];
  if (actualType === undefined || !compared.every((v) => scalarType(v) === actualType)) return 'unknown';
  if (condition.op === 'in') return condition.values.some((v) => v === actual);
  return condition.op === 'eq' ? actual === condition.value : actual !== condition.value;
}

/** Leaves in document order, and whether any node is nested deeper than MAX_CONDITION_DEPTH (root = 0). */
export function conditionLeaves(condition: Condition): { leaves: ConditionLeaf[]; tooDeep: boolean } {
  const leaves: ConditionLeaf[] = [];
  let tooDeep = false;
  const walk = (c: Condition, depth: number): void => {
    if (depth > MAX_CONDITION_DEPTH) {
      tooDeep = true;
      return;
    }
    if ('all' in c) c.all.forEach((x) => walk(x, depth + 1));
    else if ('any' in c) c.any.forEach((x) => walk(x, depth + 1));
    else if ('not' in c) walk(c.not, depth + 1);
    else leaves.push(c);
  };
  walk(condition, 0);
  return { leaves, tooDeep };
}

export interface ScopeFilter {
  teams?: string[];
  projects?: string[];
  roles?: string[];
}

/**
 * The confirmed facts of the current work: owning team id, project module id and the actor's
 * role module id (not the recipients' roles).
 */
export interface ScopeFilterContext {
  team?: string;
  project?: string;
  role?: string;
}

/** OR inside each dimension, AND across dimensions. An unknown dimension that is filtered never matches. */
export function scopeFilterMatches(filter: ScopeFilter, context: ScopeFilterContext): boolean {
  const dimensions: Array<[string[] | undefined, string | undefined]> = [
    [filter.teams, context.team],
    [filter.projects, context.project],
    [filter.roles, context.role],
  ];
  return dimensions.every(([allowed, actual]) => allowed === undefined || (actual !== undefined && allowed.includes(actual)));
}
