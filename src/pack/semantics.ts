// Semantic checks. Ports every rule of spec/conformance/check_dsl.py `check_modules` and adds the
// protocol rules the reference does not check (team catalog, channel provider, project team and
// owners, override chains, scopes and control weakening, same-scope conflicts, reference scope,
// template syntax, response/template contract per resolution context).
import { createHash } from 'node:crypto';
import { conditionLeaves, MAX_CONDITION_ARRAY, MAX_CONDITION_DEPTH, MAX_CONDITION_LEAVES } from '../dsl/condition.ts';
import { clip, ErrorList, MAX_LISTED_ERRORS, MAX_QUOTED } from './errors.ts';
import {
  applies,
  buildOverrideIndex,
  changedFields,
  contextLayers,
  jsonEqual,
  mergeSamePriority,
  roleConflicts,
  teamOfProject,
  type Layer,
  type LayerOf,
  type OverrideIndex,
  type ResolveContext,
} from './override.ts';
import {
  packError,
  type ConnectionData,
  type MappingData,
  type ModuleKind,
  type NotificationData,
  type OrganizationData,
  type PackError,
  type PackModule,
  type PolicyData,
  type ProcessData,
  type ProjectData,
  type ResponseData,
  type SpecialistData,
  type TemplateData,
} from './types.ts';

const FIELD_NAME = /^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$/;

/**
 * Implementation limit (not from the protocol): pack-wide work units of the response/template
 * contract check, so that its time stays bounded (about a second) whatever the pack's shape within
 * the loader limits. One unit is one candidate context examined, one per-context variant lookup,
 * or one template token or required field compared; a reported contract error costs
 * CONTRACT_ERROR_WORK units, which also bounds the size of the error list. Work outside the budget
 * is done once per module or value (diffs, fingerprints, tokenizing, per-module variants), so it is
 * bounded by the pack bytes and module count. Exceeding it rejects the pack
 * (response_context_limit); no check is silently skipped.
 */
export const MAX_CONTRACT_WORK = 10_000_000;
const CONTRACT_ERROR_WORK = 100;

/** Override ids listed in a message before "and N more" (implementation limit). */
const MAX_LISTED_IDS = 3;

/** A list of pack strings for a message: the first MAX_LISTED_IDS, clipped, then how many more. */
function listed(items: readonly string[]): string {
  const shown = items
    .slice(0, MAX_LISTED_IDS)
    .map((item) => clip(item))
    .join(', ');
  return items.length > MAX_LISTED_IDS ? `${shown} and ${items.length - MAX_LISTED_IDS} more` : shown;
}

type ById = ReadonlyMap<string, PackModule>;

function dataOf<T>(m: PackModule): T {
  return m.data as unknown as T;
}

/** JSON with sorted object keys: jsonEqual values have equal canonical text. */
function canonicalJson(value: unknown): string {
  if (typeof value !== 'object' || value === null) return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const o = value as Record<string, unknown>;
  return `{${Object.keys(o)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`)
    .join(',')}}`;
}

/**
 * One resolution variant of a base module: the override layers that apply (team then project, or
 * role) and their merged changes, as value ids. Variants of one module are interned by `applied`.
 */
interface Variant {
  id: number;
  applied: string[];
  /** undefined: two layers of one priority conflict, so resolveModule rejects every context with it. */
  changes: ReadonlyMap<string, unknown> | undefined;
}

/** resolveModule's verdict for a base variant combined with a role variant. */
function resolves(base: Variant, role: Variant): boolean {
  return base.changes !== undefined && role.changes !== undefined && roleConflicts(base.changes, role.changes).length === 0;
}

/**
 * Resolution variants of one base module, built once per validation from contextLayers and
 * mergeSamePriority (the functions resolveModule is built on), without cloning any data. A context
 * resolves the module exactly when its base variant (team/project) and role variant `resolves`.
 */
class ModuleVariants {
  /** Teams, projects and roles for which some layer exists; any other one resolves like none. */
  private readonly teams = new Set<string>();
  private readonly projects = new Set<string>();
  private readonly roles = new Set<string>();
  private readonly byApplied = new Map<string, Variant>();
  private readonly baseCache = new Map<string, Variant>();
  private readonly roleCache = new Map<string, Variant>();
  private readonly compatibleCache = new Map<number, ReadonlySet<number>>();
  private readonly ownValues = new Map<string, number>();
  private allBases: Variant[] | undefined;
  readonly module: PackModule;
  readonly none: Variant;
  private readonly byId: ById;
  private readonly index: OverrideIndex;
  private readonly layerOf: LayerOf;
  private readonly valueId: (value: unknown) => number;

  constructor(module: PackModule, byId: ById, index: OverrideIndex, layerOf: LayerOf, valueId: (value: unknown) => number) {
    this.module = module;
    this.byId = byId;
    this.index = index;
    this.layerOf = layerOf;
    this.valueId = valueId;
    const children = (id: string): PackModule[] => (index.get(id) ?? []).filter((c) => c.kind === module.kind);
    for (const c of children(module.id)) {
      if (c.scope.type === 'role' && c.scope.ref !== undefined) this.roles.add(c.scope.ref);
      if (c.scope.type === 'project' && c.scope.ref !== undefined) this.projects.add(c.scope.ref);
      if (c.scope.type !== 'team' || c.scope.ref === undefined) continue;
      this.teams.add(c.scope.ref);
      for (const p of children(c.id)) if (p.scope.type === 'project' && p.scope.ref !== undefined) this.projects.add(p.scope.ref);
    }
    this.none = this.intern([], new Map());
  }

  private intern(layers: Layer[], changes: ReadonlyMap<string, unknown> | undefined): Variant {
    const applied = layers.map((l) => l.override.id);
    const key = applied.join(',');
    let v = this.byApplied.get(key);
    if (v === undefined) {
      v = { id: this.byApplied.size, applied, changes };
      this.byApplied.set(key, v);
    }
    return v;
  }

  /** Team/project variant; `team` is the owning team (the project's team_ref for a project context). */
  base(team: string | undefined, project: string | undefined): Variant {
    const t = team !== undefined && this.teams.has(team) ? team : undefined;
    const p = project !== undefined && this.projects.has(project) ? project : undefined;
    const key = `${t ?? ''}\u0000${p ?? ''}`;
    let v = this.baseCache.get(key);
    if (v === undefined) {
      const layers = contextLayers(this.module, t, p, [], this.index, this.layerOf);
      const errors: PackError[] = [];
      const ordered = mergeSamePriority(layers.team, this.module.id, 'team', errors);
      for (const [field, value] of mergeSamePriority(layers.project, this.module.id, 'project', errors)) ordered.set(field, value);
      v = this.intern([...layers.team, ...layers.project], errors.length > 0 ? undefined : ordered);
      this.baseCache.set(key, v);
    }
    return v;
  }

  role(role: string | undefined): Variant {
    if (role === undefined || !this.roles.has(role)) return this.none;
    let v = this.roleCache.get(role);
    if (v === undefined) {
      const layers = contextLayers(this.module, undefined, undefined, [role], this.index, this.layerOf).role;
      const errors: PackError[] = [];
      const changes = mergeSamePriority(layers, this.module.id, 'role', errors);
      v = this.intern(layers, errors.length > 0 ? undefined : changes);
      this.roleCache.set(role, v);
    }
    return v;
  }

  /** Ids of the base variants that resolve together with `role` (cached per role variant). */
  compatibleBases(role: Variant): ReadonlySet<number> {
    let ids = this.compatibleCache.get(role.id);
    if (ids === undefined) {
      this.allBases ??= [
        ...new Set([
          this.base(undefined, undefined),
          ...[...this.teams].map((t) => this.base(t, undefined)),
          ...[...this.projects].flatMap((p) => {
            const team = teamOfProject(this.byId, p);
            return team === undefined ? [] : [this.base(team, p)];
          }),
        ]),
      ];
      ids = new Set(this.allBases.filter((b) => resolves(b, role)).map((b) => b.id));
      this.compatibleCache.set(role.id, ids);
    }
    return ids;
  }

  /** Value id of `field` in the data resolved from a base and a role variant that resolve together. */
  valueAt(field: string, base: Variant, role: Variant): number {
    if (role.changes?.has(field) === true) return role.changes.get(field) as number;
    if (base.changes?.has(field) === true) return base.changes.get(field) as number;
    let id = this.ownValues.get(field);
    if (id === undefined) {
      id = this.valueId(own(this.module.data, field));
      this.ownValues.set(field, id);
    }
    return id;
  }
}

interface ContractResult {
  undeclared: string[];
  undeclaredMore: number;
  missing: string[];
  missingMore: number;
}

/** The shared result of every (fields, text) pair that agrees, so the cache stays small. */
const NO_CONTRACT_ERRORS: ContractResult = Object.freeze({ undeclared: [], undeclaredMore: 0, missing: [], missingMore: 0 });

/**
 * Every `{{` must open exactly `{{field-name}}` (p.10: only {{field-name}} tokens; no template
 * functions, partials, conditionals or padding).
 */
export function templateTokens(text: string): { tokens: string[]; unsupported: string[] } {
  const tokens: string[] = [];
  const unsupported: string[] = [];
  scanTemplate(
    text,
    (name) => tokens.push(name),
    (construct) => unsupported.push(construct),
  );
  return { tokens, unsupported };
}

/** templateTokens as callbacks; an unsupported construct is quoted with at most MAX_QUOTED inner characters. */
function scanTemplate(text: string, token: (name: string) => void, unsupported: (construct: string) => void): void {
  let at = text.indexOf('{{');
  while (at !== -1) {
    const end = text.indexOf('}}', at + 2);
    if (end === -1) {
      unsupported(text.slice(at, at + 24));
      break;
    }
    const inner = text.slice(at + 2, end);
    if (FIELD_NAME.test(inner)) token(inner);
    else unsupported(inner.length <= MAX_QUOTED ? `{{${inner}}}` : `{{${inner.slice(0, MAX_QUOTED)}…`);
    at = text.indexOf('{{', end + 2);
  }
}

function own(data: Record<string, unknown>, field: string): unknown {
  return Object.hasOwn(data, field) ? data[field] : undefined;
}

/** Fields of a process override that select what runs, when and how it is announced: fixed. */
const PROCESS_FIXED_FIELDS = ['trigger', 'condition', 'fact_bindings', 'scope_filter', 'notification_ref', 'response_ref', 'specialist_ref', 'mapping_ref', 'automation_ref'];

/**
 * Effective failure handling of a capability: the explicit fallback value; otherwise `block` for a
 * required capability ("미정의 필수 기능 실패는 block", p.9) and `limit` (proceed with limited
 * function) for an optional or absent one.
 */
function effectiveFallback(d: Record<string, unknown>, cap: string): string {
  const fallback = (own(d, 'fallback') ?? {}) as Record<string, unknown>;
  if (Object.hasOwn(fallback, cap)) return String(fallback[cap]);
  return ((own(d, 'required_capabilities') ?? []) as string[]).includes(cap) ? 'block' : 'limit';
}

function capabilities(d: Record<string, unknown>): string[] {
  return [...((own(d, 'required_capabilities') ?? []) as string[]), ...((own(d, 'optional_capabilities') ?? []) as string[])];
}

/**
 * Direction-aware checks of an override against its direct parent, for p.6 "mandatory 정책, 권한,
 * 승인 하향은 금지". The protocol gives no list; this exact rule set is the reviewer's reading of
 * that sentence ("권한, 승인 하향"), adopted as an interpretation:
 *  - process: trigger, condition, fact_bindings, scope_filter, notification_ref, response_ref,
 *    specialist_ref, mapping_ref, automation_ref may not change; mode may change only to human_review.
 *  - process, specialist-agent: no capability outside the parent's required ∪ optional; where the
 *    parent's effective fallback (see effectiveFallback) is block, the child's must be block.
 *  - notification: approval per_action -> preapproved_policy and missing_recipient block -> draft
 *    are forbidden; response_ref and channel_ref may not change.
 *  - response: missing_policy block -> draft is forbidden; a field required in the parent may not
 *    become optional or disappear.
 *  - connection: required true -> false and allow_deferred false -> true are forbidden;
 *    auth_modes and capabilities may not gain entries; provider, resource and credential_ref may
 *    not change.
 *  - project: team_ref and slack_channel may not change; owners may not change except in order.
 *  - mapping: provider may not change.
 * Rules that need pack context are checked by Checker.weakenedInTree against the override tree's
 * root: a notification override may not lose a recipient role of the root (adding is allowed); a
 * mapping whose root is a process mapping_ref may not change, add or remove the entry keys that
 * process selects by (trigger.status_ref, trigger.field_ref, fact_bindings[*].field_ref); a mapping
 * whose root is a notification channel_ref may not change its entries at all (a notification has
 * no entry selector, so every entry is a potential destination).
 * Mandatory policies are covered separately: every policy override is rejected.
 */
export function weakenedControls(kind: ModuleKind, parent: Record<string, unknown>, child: Record<string, unknown>): string[] {
  const out: string[] = [];
  const changed = (field: string): boolean => !jsonEqual(own(parent, field), own(child, field));
  const gained = (field: string): string[] => {
    const before = new Set((own(parent, field) ?? []) as string[]);
    return ((own(child, field) ?? []) as string[]).filter((x) => !before.has(x));
  };
  if (kind === 'process') {
    for (const field of PROCESS_FIXED_FIELDS) if (changed(field)) out.push(`${field} changed`);
    if (changed('mode') && child['mode'] !== 'human_review') out.push(`mode ${String(parent['mode'])} -> ${String(child['mode'])} (only human_review is allowed)`);
  }
  if (kind === 'process' || kind === 'specialist-agent') {
    const allowed = new Set(capabilities(parent));
    const added = capabilities(child).filter((c) => !allowed.has(c));
    if (added.length > 0) out.push(`adds capabilities ${added.join(', ')}`);
    for (const cap of allowed) {
      const before = effectiveFallback(parent, cap);
      const after = effectiveFallback(child, cap);
      if (before === 'block' && after !== 'block') out.push(`${cap} failure handling block -> ${after}`);
    }
  }
  if (kind === 'notification') {
    if (parent['approval'] === 'per_action' && child['approval'] === 'preapproved_policy') out.push('approval per_action -> preapproved_policy');
    if (parent['missing_recipient'] === 'block' && child['missing_recipient'] === 'draft') out.push('missing_recipient block -> draft');
    for (const field of ['response_ref', 'channel_ref']) if (changed(field)) out.push(`${field} changed`);
  }
  if (kind === 'response') {
    if (parent['missing_policy'] === 'block' && child['missing_policy'] === 'draft') out.push('missing_policy block -> draft');
    const childFields = new Map((child as unknown as ResponseData).fields.map((f) => [f.name, f]));
    for (const f of (parent as unknown as ResponseData).fields) {
      if (!f.required) continue;
      const c = childFields.get(f.name);
      if (c === undefined) out.push(`required field ${f.name} removed`);
      else if (!c.required) out.push(`required field ${f.name} made optional`);
    }
  }
  if (kind === 'connection') {
    if (parent['required'] === true && child['required'] === false) out.push('required true -> false');
    if (parent['allow_deferred'] === false && child['allow_deferred'] === true) out.push('allow_deferred false -> true');
    for (const field of ['auth_modes', 'capabilities']) {
      const added = gained(field);
      if (added.length > 0) out.push(`${field} gains ${added.join(', ')}`);
    }
    for (const field of ['provider', 'resource', 'credential_ref']) if (changed(field)) out.push(`${field} changed`);
  }
  if (kind === 'project') {
    for (const field of ['team_ref', 'slack_channel']) if (changed(field)) out.push(`${field} changed`);
    // owners compared as a multiset: canonical JSON equality is jsonEqual for each entry
    const owners = (d: Record<string, unknown>): string[] => ((own(d, 'owners') ?? []) as unknown[]).map(canonicalJson).sort();
    if (!jsonEqual(owners(parent), owners(child))) out.push('owners changed');
  }
  if (kind === 'mapping' && changed('provider')) out.push('provider changed');
  return out;
}

function contextLabel(ctx: ResolveContext): string {
  const parts = [
    ctx.team !== undefined ? `team ${clip(ctx.team)}` : '',
    ctx.project !== undefined ? `project ${clip(ctx.project)}` : '',
    ...(ctx.roles ?? []).map((r) => `role ${clip(r)}`),
  ];
  const label = parts.filter((p) => p !== '').join(' + ');
  return label === '' ? 'company' : label;
}

class Checker {
  readonly errors: ErrorList;
  readonly teams = new Set<string>();
  readonly byId: ById;
  /** Built once per validation; resolution and tree walks never re-scan all modules. */
  readonly index: OverrideIndex;
  // Per-validation caches: each override is diffed against its parent once, each distinct value
  // fingerprinted once and each distinct template text tokenized once.
  private readonly diffs = new Map<string, string[]>();
  private readonly changing = new Map<string, PackModule[]>();
  private readonly layers = new Map<string, Layer>();
  private readonly values: unknown[] = [undefined];
  private readonly valueBuckets = new Map<string, number[]>();
  private readonly tokens = new Map<number, { tokens: Set<string>; unsupported: string[]; unsupportedMore: number }>();
  private readonly fieldInfo = new Map<number, { names: Set<string>; required: string[] }>();
  private readonly contracts = new Map<number, ContractResult>();
  private readonly variants = new Map<string, ModuleVariants>();
  private mappingUse: Map<string, { keys: Map<string, string>; channelOf?: string }> | undefined;
  private contractWork = 0;
  private contractStopped = false;

  constructor(byId: ById, errors: ErrorList) {
    this.byId = byId;
    this.errors = errors;
    this.index = buildOverrideIndex(byId);
  }

  fail(...args: Parameters<typeof packError>): void {
    this.errors.add(packError(...args));
  }

  /** changedFields of an override against its direct parent, computed once per validation. */
  diff(m: PackModule, parent: PackModule): string[] {
    let fields = this.diffs.get(m.id);
    if (fields === undefined) {
      fields = changedFields(parent.data, m.data);
      this.diffs.set(m.id, fields);
    }
    return fields;
  }

  /**
   * Interned values: equal ids exactly when jsonEqual. Values are bucketed by their canonical JSON
   * (a SHA-256 of it when long) and confirmed with jsonEqual, so a collision cannot merge values.
   */
  valueId(value: unknown): number {
    if (value === undefined) return 0;
    const text = typeof value === 'string' ? `s${value}` : `j${canonicalJson(value)}`;
    const key = text.length <= 64 ? text : `h${createHash('sha256').update(text).digest('base64')}`;
    const bucket = this.valueBuckets.get(key);
    for (const id of bucket ?? []) if (jsonEqual(this.values[id], value)) return id;
    const id = this.values.length;
    this.values.push(value);
    if (bucket === undefined) this.valueBuckets.set(key, [id]);
    else bucket.push(id);
    return id;
  }

  /** The cached Layer of an override, with value ids as changes (for ModuleVariants). */
  readonly layerOf: LayerOf = (override, parent) => {
    let l = this.layers.get(override.id);
    if (l === undefined) {
      l = { override, changes: new Map(this.diff(override, parent).map((f) => [f, this.valueId(own(override.data, f))])) };
      this.layers.set(override.id, l);
    }
    return l;
  };

  variantsOf(m: PackModule): ModuleVariants {
    let v = this.variants.get(m.id);
    if (v === undefined) {
      v = new ModuleVariants(m, this.byId, this.index, this.layerOf, (value) => this.valueId(value));
      this.variants.set(m.id, v);
    }
    return v;
  }

  /** Distinct tokens of a text value, and its first MAX_LISTED_ERRORS unsupported constructs plus how many more. */
  templateTokensOf(textId: number): { tokens: Set<string>; unsupported: string[]; unsupportedMore: number } {
    let t = this.tokens.get(textId);
    if (t === undefined) {
      const found = { tokens: new Set<string>(), unsupported: [] as string[], unsupportedMore: 0 };
      scanTemplate(
        this.values[textId] as string,
        (name) => found.tokens.add(name),
        (construct) => {
          if (found.unsupported.length < MAX_LISTED_ERRORS) found.unsupported.push(construct);
          else found.unsupportedMore += 1;
        },
      );
      t = found;
      this.tokens.set(textId, t);
    }
    return t;
  }

  /**
   * Consumes contract-check work units (see MAX_CONTRACT_WORK). The first time the budget is
   * exceeded the pack is rejected and every further contract check stops.
   */
  spend(units: number, response: PackModule): boolean {
    if (this.contractStopped) return false;
    this.contractWork += units;
    if (this.contractWork <= MAX_CONTRACT_WORK) return true;
    this.contractStopped = true;
    this.fail(
      'SCHEMA_INVALID',
      'response_context_limit',
      `the response/template contract check of this pack needs more than ${MAX_CONTRACT_WORK} work units (exceeded at response "${clip(response.id)}"); reduce the overrides of responses and templates`,
      { module: response.id },
    );
    return false;
  }

  /** Team catalog across the root organization modules; a team id may be defined only once. */
  collectTeams(): void {
    for (const m of this.byId.values()) {
      // An organization override restates its parent's teams; the catalog comes from the roots.
      if (m.kind !== 'organization' || m.override_of !== undefined) continue;
      dataOf<OrganizationData>(m).teams.forEach((t, i) => {
        if (this.teams.has(t.id)) {
          this.fail('SCHEMA_INVALID', 'team_id_duplicate', `team id "${t.id}" is defined more than once across organization modules`, {
            module: m.id,
            path: `/data/teams/${i}/id`,
          });
        }
        this.teams.add(t.id);
      });
    }
  }

  /**
   * check_dsl.py `target`: a typed reference must be declared in `required`, present and of the
   * expected kind. An absent required target is reported once by the graph check.
   */
  ref(m: PackModule, targetId: string, kind: ModuleKind | undefined, path: string): PackModule | undefined {
    if (!m.required.includes(targetId)) {
      this.fail('REF_MISSING', 'ref_not_required', `${path} references "${targetId}", which must be declared in required`, { module: m.id, path });
      return undefined;
    }
    const target = this.byId.get(targetId);
    if (target === undefined) return undefined;
    if (kind !== undefined && target.kind !== kind) {
      this.fail('SCHEMA_INVALID', 'ref_kind_mismatch', `${path} must reference a ${kind} module; "${targetId}" is a ${target.kind}`, { module: m.id, path });
      return undefined;
    }
    // p.7: overrides are resolved through the original id, so a data reference names the root
    // module; resolveModule rejects an override id. (The override_of edge does not use ref().)
    if (target.override_of !== undefined) {
      this.fail('SCHEMA_INVALID', 'ref_targets_override', `${path} references "${targetId}", an override of "${target.override_of}"; reference the original module`, {
        module: m.id,
        path,
      });
      return undefined;
    }
    return target;
  }

  present(ids: string[]): PackModule[] {
    return ids.flatMap((i) => {
      const t = this.byId.get(i);
      return t === undefined ? [] : [t];
    });
  }

  /** The same-kind parent of an override, if present. */
  parentOf(m: PackModule): PackModule | undefined {
    if (m.override_of === undefined) return undefined;
    const parent = this.byId.get(m.override_of);
    return parent !== undefined && parent.kind === m.kind ? parent : undefined;
  }

  /** The base module at the top of an override chain (undefined for a broken or cyclic chain). */
  rootOf(m: PackModule): PackModule | undefined {
    const seen = new Set<string>();
    let cur: PackModule | undefined = m;
    while (cur !== undefined && cur.override_of !== undefined) {
      if (seen.has(cur.id)) return undefined;
      seen.add(cur.id);
      cur = this.parentOf(cur);
    }
    return cur;
  }

  /** Fields a child of `m` may change: the intersection of overridable_fields up to the root. */
  allowedFields(m: PackModule): Set<string> {
    let allowed = new Set(m.overridable_fields ?? []);
    const seen = new Set([m.id]);
    let cur = this.parentOf(m);
    while (cur !== undefined && !seen.has(cur.id)) {
      seen.add(cur.id);
      const ownFields = new Set(cur.overridable_fields ?? []);
      allowed = new Set([...allowed].filter((f) => ownFields.has(f)));
      cur = this.parentOf(cur);
    }
    return allowed;
  }

  /** Every override below `rootId` (breadth first, cycle-safe). */
  overrideTree(rootId: string): PackModule[] {
    const out: PackModule[] = [];
    const seen = new Set([rootId]);
    const queue = [rootId];
    for (let i = 0; i < queue.length; i += 1) {
      for (const m of this.index.get(queue[i] as string) ?? []) {
        if (seen.has(m.id)) continue;
        seen.add(m.id);
        out.push(m);
        queue.push(m.id);
      }
    }
    return out;
  }

  checkScopeRef(m: PackModule): void {
    const { type, ref } = m.scope;
    if (type === 'team' && ref !== undefined && !this.teams.has(ref)) {
      this.fail('REF_MISSING', 'scope_ref_unknown', `scope team "${ref}" is not a team of the organization`, { module: m.id, path: '/scope/ref' });
    }
    if ((type === 'project' || type === 'role') && ref !== undefined) {
      const target = this.byId.get(ref);
      if (target === undefined) {
        this.fail('REF_MISSING', 'scope_ref_unknown', `scope ${type} "${ref}" is not in the pack`, { module: m.id, path: '/scope/ref' });
      } else if (target.kind !== type) {
        this.fail('SCHEMA_INVALID', 'scope_ref_kind_mismatch', `scope ${type} "${ref}" is a ${target.kind} module`, { module: m.id, path: '/scope/ref' });
      }
    }
  }

  checkOverride(m: PackModule): void {
    const parentId = m.override_of;
    if (parentId === undefined) return;
    if (m.scope.type === 'company') {
      this.fail('OVERRIDE_FORBIDDEN', 'override_company_scope', 'a company-scoped module cannot override another module', { module: m.id, path: '/override_of' });
    }
    if (!m.required.includes(parentId)) {
      this.fail('REF_MISSING', 'ref_not_required', `override_of "${parentId}" must be declared in required`, { module: m.id, path: '/override_of' });
      return;
    }
    const parent = this.byId.get(parentId);
    if (parent === undefined) return;
    if (parent.kind !== m.kind) {
      this.fail('OVERRIDE_FORBIDDEN', 'override_kind_mismatch', `override_of "${parentId}" is a ${parent.kind}; an override must have the same kind (${m.kind})`, {
        module: m.id,
        path: '/override_of',
      });
      return;
    }
    const allowed = this.allowedFields(parent);
    const forbidden = this.diff(m, parent).filter((f) => !allowed.has(`/data/${f}`));
    if (forbidden.length > 0) {
      this.fail(
        'OVERRIDE_FORBIDDEN',
        'override_field_not_overridable',
        `override of "${parentId}" changes ${forbidden.map((f) => `/data/${f}`).join(', ')}, not overridable along its override chain`,
        { module: m.id, path: `/data/${forbidden[0]}` },
      );
    }
    const widened = (m.overridable_fields ?? []).filter((f) => !allowed.has(f));
    if (widened.length > 0) {
      this.fail('OVERRIDE_FORBIDDEN', 'overridable_fields_widened', `overridable_fields ${widened.join(', ')} are not overridable in "${parentId}"`, {
        module: m.id,
        path: '/overridable_fields',
      });
    }
    const weakened = [...weakenedControls(m.kind, parent.data, m.data), ...this.weakenedInTree(m, parent)];
    if (weakened.length > 0) {
      this.fail('OVERRIDE_FORBIDDEN', 'override_weakens_control', `override of "${parentId}" weakens controls: ${weakened.join('; ')}`, { module: m.id, path: '/data' });
    }
    // The team catalog comes from the root organization modules only (collectTeams).
    if (m.kind === 'organization' && this.diff(m, parent).includes('teams')) {
      this.fail('OVERRIDE_FORBIDDEN', 'organization_teams_override', `an organization override cannot change /data/teams of "${parentId}"; teams are defined by the root organization module`, {
        module: m.id,
        path: '/data/teams',
      });
    }
    if (m.kind === 'policy') {
      const mandatory = dataOf<PolicyData>(parent).mandatory ? 'mandatory ' : '';
      this.fail('OVERRIDE_FORBIDDEN', 'policy_override', `${mandatory}policy "${parentId}" cannot be overridden`, { module: m.id, path: '/override_of' });
    }
    const ps = parent.scope;
    let scopeAllowed = false;
    if (m.scope.type === 'team' || m.scope.type === 'role') scopeAllowed = ps.type === 'company';
    if (m.scope.type === 'project') {
      const ownTeam = m.scope.ref !== undefined ? teamOfProject(this.byId, m.scope.ref) : undefined;
      scopeAllowed = ps.type === 'company' || (ps.type === 'team' && ownTeam !== undefined && ps.ref === ownTeam);
    }
    if (m.scope.type !== 'company' && !scopeAllowed) {
      this.fail(
        'SCOPE_CONFLICT',
        'override_parent_scope',
        `a ${m.scope.type}-scoped override cannot target "${parentId}" (scope ${ps.type}${ps.ref !== undefined ? ` ${ps.ref}` : ''})`,
        { module: m.id, path: '/override_of' },
      );
    }
  }

  /**
   * The weakenedControls rules that need pack context (see there), judged through the root of the
   * override's tree: recipient roles of the root notification, entry keys a process selects by in
   * the root mapping, and mappings that are a notification channel.
   */
  weakenedInTree(m: PackModule, parent: PackModule): string[] {
    const root = this.rootOf(m);
    if (m.kind === 'notification') {
      // A broken or cyclic chain has no root; then the direct parent's recipients are kept instead.
      const kept = new Set(dataOf<NotificationData>(m).recipient_roles);
      const lost = dataOf<NotificationData>(root ?? parent).recipient_roles.filter((r) => !kept.has(r));
      return lost.length > 0 ? [`recipient_roles loses ${listed(lost)} of "${clip((root ?? parent).id)}"`] : [];
    }
    if (m.kind !== 'mapping' || root === undefined) return [];
    if (this.mappingUse === undefined) {
      const uses = new Map<string, { keys: Map<string, string>; channelOf?: string }>();
      const use = (id: string): { keys: Map<string, string>; channelOf?: string } => {
        let u = uses.get(id);
        if (u === undefined) {
          u = { keys: new Map() };
          uses.set(id, u);
        }
        return u;
      };
      for (const x of this.byId.values()) {
        if (x.kind === 'process') {
          const d = dataOf<ProcessData>(x);
          if (d.mapping_ref === undefined) continue;
          const keys = use(d.mapping_ref).keys;
          const selected = [d.trigger.status_ref, d.trigger.field_ref, ...Object.values(d.fact_bindings ?? {}).map((b) => b.field_ref)];
          for (const key of selected) if (key !== undefined && !keys.has(key)) keys.set(key, x.id);
        }
        if (x.kind === 'notification') use(dataOf<NotificationData>(x).channel_ref).channelOf ??= x.id;
      }
      this.mappingUse = uses;
    }
    const usage = this.mappingUse.get(root.id);
    if (usage === undefined) return [];
    const before = dataOf<MappingData>(parent).entries;
    const after = dataOf<MappingData>(m).entries;
    const out: string[] = [];
    if (usage.channelOf !== undefined && !jsonEqual(before, after)) out.push(`entries changed (the mapping is the channel of notification "${clip(usage.channelOf)}")`);
    for (const [key, processId] of usage.keys) {
      if (own(before, key) !== own(after, key)) out.push(`entries.${clip(key)} changed (process "${clip(processId)}" selects by it)`);
    }
    return out;
  }

  checkOrganization(m: PackModule): void {
    dataOf<OrganizationData>(m).role_refs.forEach((r, i) => this.ref(m, r, 'role', `/data/role_refs/${i}`));
  }

  checkProject(m: PackModule): void {
    const d = dataOf<ProjectData>(m);
    if (!this.teams.has(d.team_ref)) {
      this.fail('REF_MISSING', 'project_team_unknown', `team_ref "${d.team_ref}" is not a team of the organization`, { module: m.id, path: '/data/team_ref' });
    }
    d.owners.forEach((o, i) => this.ref(m, o.role_ref, 'role', `/data/owners/${i}/role_ref`));
  }

  checkSpecialist(m: PackModule): void {
    const d = dataOf<SpecialistData>(m);
    this.ref(m, d.role_ref, 'role', '/data/role_ref');
    d.skill_refs.forEach((s, i) => this.ref(m, s, 'skill', `/data/skill_refs/${i}`));
    this.ref(m, d.input_contract_ref, 'response', '/data/input_contract_ref');
    this.ref(m, d.output_contract_ref, 'response', '/data/output_contract_ref');
    const required = this.present(m.required);
    const reachable = this.present([...m.required, ...m.optional]);
    if (!required.some((t) => t.kind === 'policy' && dataOf<PolicyData>(t).mandatory === true)) {
      this.fail('REF_MISSING', 'specialist_policy_missing', 'a specialist-agent must declare a mandatory policy in required', { module: m.id, path: '/required' });
    }
    const requiredCaps = new Set(d.required_capabilities);
    d.optional_capabilities.forEach((cap, i) => {
      if (requiredCaps.has(cap)) {
        this.fail('SCHEMA_INVALID', 'capability_duplicate', `capability "${cap}" is both required and optional`, { module: m.id, path: `/data/optional_capabilities/${i}` });
      }
    });
    const provides = (targets: PackModule[], cap: string): boolean =>
      targets.some((t) => t.kind === 'connection' && dataOf<ConnectionData>(t).capabilities.includes(cap));
    d.required_capabilities.forEach((cap, i) => {
      if (!provides(required, cap)) {
        this.fail('REF_MISSING', 'specialist_capability_uncovered', `required capability "${cap}" is not provided by a connection in required`, {
          module: m.id,
          path: `/data/required_capabilities/${i}`,
        });
      }
    });
    d.optional_capabilities.forEach((cap, i) => {
      if (!provides(reachable, cap)) {
        this.fail('REF_MISSING', 'specialist_optional_capability_uncovered', `optional capability "${cap}" is not provided by a connection in required or optional`, {
          module: m.id,
          path: `/data/optional_capabilities/${i}`,
        });
      }
    });
    for (const t of reachable) {
      if (t.kind === 'specialist-agent') {
        this.fail('SCHEMA_INVALID', 'specialist_nesting', `a specialist-agent cannot depend on another specialist-agent ("${t.id}")`, { module: m.id });
      }
    }
  }

  checkTemplate(m: PackModule): void {
    const { unsupported, unsupportedMore } = this.templateTokensOf(this.valueId(dataOf<TemplateData>(m).text));
    for (const construct of unsupported) {
      this.fail('SCHEMA_INVALID', 'template_token_unsupported', `template text contains ${JSON.stringify(construct)}; only {{field-name}} tokens are supported`, {
        module: m.id,
        path: '/data/text',
      });
    }
    if (unsupportedMore > 0) {
      this.fail('SCHEMA_INVALID', 'template_token_unsupported', `template text contains ${unsupportedMore} more unsupported constructs; only {{field-name}} tokens are supported`, {
        module: m.id,
        path: '/data/text',
      });
    }
  }

  checkResponse(m: PackModule): void {
    const d = dataOf<ResponseData>(m);
    const seen = new Set<string>();
    d.fields.forEach((f, i) => {
      if (seen.has(f.name)) {
        this.fail('SCHEMA_INVALID', 'response_field_duplicate', `field name "${f.name}" is declared more than once`, { module: m.id, path: `/data/fields/${i}/name` });
      }
      seen.add(f.name);
    });
    this.ref(m, d.template_ref, 'template', '/data/template_ref');
  }

  /** Overrides below `rootId` that change one of `fields` relative to their direct parent (cached). */
  overridesChanging(rootId: string, fields: string[]): PackModule[] {
    const key = `${rootId}\u0000${fields.join(',')}`;
    let out = this.changing.get(key);
    if (out === undefined) {
      out = this.overrideTree(rootId).filter((o) => {
        const parent = this.parentOf(o);
        return parent !== undefined && this.diff(o, parent).some((f) => fields.includes(f));
      });
      this.changing.set(key, out);
    }
    return out;
  }

  /**
   * p.10/p.13: the response fields and the template tokens must agree in every resolution context.
   * Contexts come only from scopes that change what the contract depends on: the response and its
   * templates themselves, response overrides that change `fields` or `template_ref`, and template
   * overrides that change `text`. They are company, each team, each project, each role, and
   * team/project x one role. Combinations of several roles held at once are not enumerated: that
   * is a resolve/render-time concern. A context in which the response or its template does not
   * resolve (a resolve-time conflict, reported by resolveModule at runtime) is skipped.
   *
   * Exactly the contexts resolveModule resolves are checked, without resolving each: per role,
   * only base contexts whose module variants resolve with that role's variants are examined, and
   * each resolution variant (the response and template overrides applied) is checked once, in its
   * first context. There is no per-response context limit; all work is metered pack-wide by spend
   * (MAX_CONTRACT_WORK).
   */
  checkResponseContracts(response: PackModule): void {
    if (this.contractStopped) return;
    const scoped: PackModule[] = [response];
    const templateIds = new Set([dataOf<ResponseData>(response).template_ref]);
    for (const o of this.overridesChanging(response.id, ['fields', 'template_ref'])) {
      scoped.push(o);
      templateIds.add(dataOf<ResponseData>(o).template_ref);
    }
    const R = this.variantsOf(response);
    const templates: ModuleVariants[] = [];
    for (const id of templateIds) {
      const t = this.byId.get(id);
      // An override id here is already rejected by ref() as ref_targets_override.
      if (t === undefined || t.kind !== 'template' || t.override_of !== undefined) continue;
      scoped.push(t, ...this.overridesChanging(t.id, ['text']));
      templates.push(this.variantsOf(t));
    }
    const teams = new Set<string>();
    const projects = new Set<string>();
    const roles = new Set<string>();
    for (const m of scoped) {
      const { type, ref } = m.scope;
      if (ref === undefined) continue;
      if (type === 'team') teams.add(ref);
      if (type === 'project') projects.add(ref);
      if (type === 'role') roles.add(ref);
    }
    const bases: ResolveContext[] = [{}, ...[...teams].map((team) => ({ team })), ...[...projects].map((project) => ({ project }))];
    const roleRefs: Array<string | undefined> = [undefined, ...roles];
    if (!this.spend(scoped.length + (1 + templates.length) * (bases.length + roleRefs.length), response)) return;

    // Owning team per base context; a project that is not a project module rejects the context.
    const owner = bases.map((b) => (b.project !== undefined ? teamOfProject(this.byId, b.project) : b.team));
    // Per module: its base variant at each base context, and the usable base indices (ascending) by variant id.
    const view = (X: ModuleVariants): { X: ModuleVariants; base: Variant[]; groups: Map<number, number[]> } => {
      const base = bases.map((b, i) => X.base(owner[i], b.project));
      const groups = new Map<number, number[]>();
      base.forEach((v, i) => {
        if (bases[i]?.project !== undefined && owner[i] === undefined) return;
        const group = groups.get(v.id);
        if (group === undefined) groups.set(v.id, [i]);
        else group.push(i);
      });
      return { X, base, groups };
    };
    /** The usable base indices at which the view's module resolves together with `role`. */
    const candidates = (v: ReturnType<typeof view>, role: Variant): { lists: number[][]; size: number } | undefined => {
      const ok = v.X.compatibleBases(role);
      if (!this.spend(Math.min(ok.size, v.groups.size), response)) return undefined;
      const lists: number[][] = [];
      if (ok.size < v.groups.size) {
        for (const id of ok) {
          const group = v.groups.get(id);
          if (group !== undefined) lists.push(group);
        }
      } else {
        for (const [id, group] of v.groups) if (ok.has(id)) lists.push(group);
      }
      return { lists, size: lists.reduce((n, l) => n + l.length, 0) };
    };
    const r = view(R);
    const ts = templates.map(view);
    const templateOf = new Map(templates.map((T, j) => [this.valueId(T.module.id), j]));

    // Variants already checked, per (role variants, template): base variant ids as one number.
    const seen = new Map<string, Set<number>>();
    for (const role of roleRefs) {
      const actorRoles = role === undefined ? [] : [role];
      const rr = R.role(role);
      const fromResponse = candidates(r, rr);
      if (fromResponse === undefined) return;
      const found: Array<{ i: number; j: number; tr: Variant; checked: Set<number> }> = [];
      for (const [j, t] of ts.entries()) {
        const tr = t.X.role(role);
        const fromTemplate = candidates(t, tr);
        if (fromTemplate === undefined) return;
        const group = `${rr.id},${j},${tr.id}`;
        let checked = seen.get(group);
        if (checked === undefined) {
          checked = new Set();
          seen.set(group, checked);
        }
        // Walk the smaller candidate set; each index is then checked against both modules.
        const source = fromTemplate.size <= fromResponse.size ? fromTemplate : fromResponse;
        if (!this.spend(source.size, response)) return;
        for (const list of source.lists) {
          for (const i of list) {
            const rb = r.base[i] as Variant;
            const tb = t.base[i] as Variant;
            if (!resolves(rb, rr) || !resolves(tb, tr)) continue;
            const project = bases[i]?.project;
            if (!applies(R.module, owner[i], project, actorRoles) || !applies(t.X.module, owner[i], project, actorRoles)) continue;
            if (templateOf.get(R.valueAt('template_ref', rb, rr)) === j) found.push({ i, j, tr, checked });
          }
        }
      }
      // Context order as enumerated: roles outer, base contexts inner. Each resolution variant is
      // checked and reported once, in its first context.
      found.sort((a, b) => a.i - b.i);
      for (const { i, j, tr, checked } of found) {
        const t = ts[j] as ReturnType<typeof view>;
        const rb = r.base[i] as Variant;
        const tb = t.base[i] as Variant;
        const key = rb.id * 2 ** 20 + tb.id;
        if (checked.has(key)) continue;
        checked.add(key);
        const result = this.contract(R.valueAt('fields', rb, rr), t.X.valueAt('text', tb, tr), response);
        if (result === undefined) return;
        if (result.undeclared.length === 0 && result.missing.length === 0) continue;
        const ctx = role === undefined ? (bases[i] as ResolveContext) : { ...bases[i], roles: [role] };
        const variant = [...rb.applied, ...rr.applied, ...tb.applied, ...tr.applied];
        const via = `template "${clip(t.X.module.id)}"${variant.length > 0 ? ` with overrides ${listed(variant)}` : ''} in context ${contextLabel(ctx)}`;
        const report = (rule: string, message: string, path: string): boolean => {
          if (!this.spend(CONTRACT_ERROR_WORK, response)) return false;
          this.fail('SCHEMA_INVALID', rule, message, { module: response.id, path });
          return true;
        };
        for (const token of result.undeclared) if (!report('template_token_undeclared', `${via} uses {{${clip(token)}}}, which is not a response field`, '/data/template_ref')) return;
        if (result.undeclaredMore > 0 && !report('template_token_undeclared', `${via} uses ${result.undeclaredMore} more tokens that are not response fields`, '/data/template_ref')) return;
        for (const name of result.missing) if (!report('template_required_field_missing', `required field "${clip(name)}" does not appear in ${via}`, '/data/fields')) return;
        if (result.missingMore > 0 && !report('template_required_field_missing', `${result.missingMore} more required fields do not appear in ${via}`, '/data/fields')) return;
      }
    }
  }

  /**
   * Template tokens that are not fields, and required fields that are not tokens, for one fields
   * value and one text value (by value id; cached). At most MAX_LISTED_ERRORS of each are kept,
   * in text and field order; the rest are counted.
   */
  contract(fieldsId: number, textId: number, response: PackModule): ContractResult | undefined {
    // Value ids stay far below 2^26 (a few per module data field), so the key is exact.
    const key = fieldsId * 2 ** 26 + textId;
    const cached = this.contracts.get(key);
    if (cached !== undefined) return cached;
    let info = this.fieldInfo.get(fieldsId);
    if (info === undefined) {
      const fields = (this.values[fieldsId] ?? []) as ResponseData['fields'];
      info = { names: new Set(fields.map((f) => f.name)), required: [...new Set(fields.filter((f) => f.required).map((f) => f.name))] };
      this.fieldInfo.set(fieldsId, info);
    }
    const { tokens } = this.templateTokensOf(textId);
    if (!this.spend(tokens.size + info.required.length, response)) return undefined;
    const result: ContractResult = { undeclared: [], undeclaredMore: 0, missing: [], missingMore: 0 };
    for (const token of tokens) {
      if (info.names.has(token)) continue;
      if (result.undeclared.length < MAX_LISTED_ERRORS) result.undeclared.push(token);
      else result.undeclaredMore += 1;
    }
    for (const name of info.required) {
      if (tokens.has(name)) continue;
      if (result.missing.length < MAX_LISTED_ERRORS) result.missing.push(name);
      else result.missingMore += 1;
    }
    const kept = result.undeclared.length === 0 && result.missing.length === 0 ? NO_CONTRACT_ERRORS : result;
    this.contracts.set(key, kept);
    return kept;
  }

  checkNotification(m: PackModule): void {
    const d = dataOf<NotificationData>(m);
    this.ref(m, d.response_ref, 'response', '/data/response_ref');
    const channel = this.ref(m, d.channel_ref, 'mapping', '/data/channel_ref');
    if (channel !== undefined && dataOf<MappingData>(channel).provider !== 'slack') {
      this.fail('SCHEMA_INVALID', 'channel_mapping_not_slack', `channel_ref "${d.channel_ref}" is a ${dataOf<MappingData>(channel).provider} mapping; it must be a slack mapping`, {
        module: m.id,
        path: '/data/channel_ref',
      });
    }
    d.recipient_roles.forEach((r, i) => this.ref(m, r, 'role', `/data/recipient_roles/${i}`));
  }

  checkProcess(m: PackModule): void {
    const d = dataOf<ProcessData>(m);
    const typed: Array<[keyof ProcessData, ModuleKind]> = [
      ['skill_ref', 'skill'],
      ['response_ref', 'response'],
      ['notification_ref', 'notification'],
      ['mapping_ref', 'mapping'],
      ['specialist_ref', 'specialist-agent'],
    ];
    const resolved = new Map<string, PackModule | undefined>();
    for (const [field, kind] of typed) {
      const value = d[field];
      if (typeof value === 'string') resolved.set(field, this.ref(m, value, kind, `/data/${field}`));
    }
    const requiredCaps = new Set(d.required_capabilities);
    d.optional_capabilities.forEach((cap, i) => {
      if (requiredCaps.has(cap)) {
        this.fail('SCHEMA_INVALID', 'capability_duplicate', `capability "${cap}" is both required and optional`, { module: m.id, path: `/data/optional_capabilities/${i}` });
      }
    });
    const declared = new Set([...d.required_capabilities, ...d.optional_capabilities]);
    for (const cap of Object.keys(d.fallback)) {
      if (!declared.has(cap)) {
        this.fail('SCHEMA_INVALID', 'fallback_undeclared_capability', `fallback for "${cap}", which is neither a required nor an optional capability`, {
          module: m.id,
          path: `/data/fallback/${cap}`,
        });
      }
    }
    const filter = d.scope_filter;
    (filter?.teams ?? []).forEach((t, i) => {
      if (!this.teams.has(t)) {
        this.fail('REF_MISSING', 'scope_filter_team_unknown', `scope_filter team "${t}" is not a team of the organization`, { module: m.id, path: `/data/scope_filter/teams/${i}` });
      }
    });
    (filter?.projects ?? []).forEach((p, i) => this.ref(m, p, 'project', `/data/scope_filter/projects/${i}`));
    (filter?.roles ?? []).forEach((r, i) => this.ref(m, r, 'role', `/data/scope_filter/roles/${i}`));

    const mappingModule = resolved.get('mapping_ref');
    const mapping = mappingModule !== undefined ? dataOf<MappingData>(mappingModule) : undefined;
    let jiraEntries: Record<string, string> | undefined;
    if (d.trigger.type.startsWith('jira_') || d.condition !== undefined) {
      if (mapping !== undefined && mapping.provider !== 'jira') {
        this.fail('SCHEMA_INVALID', 'mapping_provider_mismatch', `mapping_ref "${d.mapping_ref}" is a ${mapping.provider} mapping; Jira triggers and conditions need a jira mapping`, {
          module: m.id,
          path: '/data/mapping_ref',
        });
      } else if (mapping !== undefined) {
        jiraEntries = mapping.entries;
        for (const f of ['status_ref', 'field_ref'] as const) {
          const key = d.trigger[f];
          if (key !== undefined && !Object.hasOwn(mapping.entries, key)) {
            this.fail('REF_MISSING', 'trigger_ref_unknown', `trigger.${f} "${key}" is not an entry of mapping "${d.mapping_ref}"`, { module: m.id, path: `/data/trigger/${f}` });
          }
        }
      }
    }
    if (d.condition !== undefined) {
      const bindings = d.fact_bindings ?? {};
      const { leaves, tooDeep } = conditionLeaves(d.condition);
      if (tooDeep) {
        this.fail('SCHEMA_INVALID', 'condition_too_deep', `condition nests deeper than ${MAX_CONDITION_DEPTH} levels`, { module: m.id, path: '/data/condition' });
        return;
      }
      if (leaves.length > MAX_CONDITION_LEAVES) {
        this.fail('SCHEMA_INVALID', 'condition_too_large', `condition has ${leaves.length} leaves; the limit is ${MAX_CONDITION_LEAVES}`, { module: m.id, path: '/data/condition' });
      }
      if (jiraEntries !== undefined) {
        for (const [fact, binding] of Object.entries(bindings)) {
          if (!Object.hasOwn(jiraEntries, binding.field_ref)) {
            this.fail('REF_MISSING', 'fact_binding_field_unknown', `fact "${fact}" binds field_ref "${binding.field_ref}", which is not an entry of mapping "${d.mapping_ref}"`, {
              module: m.id,
              path: `/data/fact_bindings/${fact}/field_ref`,
            });
          }
        }
      }
      const expected = { string: 'string', boolean: 'boolean', number: 'number' } as const;
      for (const leaf of leaves) {
        const values = leaf.op === 'in' ? leaf.values : [leaf.value];
        if (leaf.op === 'in' && leaf.values.length > MAX_CONDITION_ARRAY) {
          this.fail('SCHEMA_INVALID', 'condition_in_too_large', `"in" for fact "${leaf.fact}" lists ${leaf.values.length} values; the limit is ${MAX_CONDITION_ARRAY}`, {
            module: m.id,
            path: '/data/condition',
          });
        }
        for (const v of values) {
          if (typeof v === 'number' && (!Number.isFinite(v) || (Number.isInteger(v) && !Number.isSafeInteger(v)))) {
            this.fail('SCHEMA_INVALID', 'condition_number_unsafe', `condition value ${String(v)} for fact "${leaf.fact}" is not a finite number or safe integer`, {
              module: m.id,
              path: '/data/condition',
            });
          }
        }
        if (!Object.hasOwn(bindings, leaf.fact)) {
          this.fail('REF_MISSING', 'condition_fact_unbound', `condition uses fact "${leaf.fact}", which has no fact_binding`, { module: m.id, path: '/data/condition' });
          continue;
        }
        const valueType = (bindings[leaf.fact] as { value_type: keyof typeof expected }).value_type;
        for (const v of values) {
          if (typeof v !== expected[valueType]) {
            this.fail('SCHEMA_INVALID', 'condition_fact_type_mismatch', `fact "${leaf.fact}" is a ${valueType}; compared value ${JSON.stringify(v)} is not`, {
              module: m.id,
              path: '/data/condition',
            });
          }
        }
      }
    }
  }

  /**
   * Where a module applies, per dimension; undefined = unrestricted. A project scope or a
   * process scope_filter.projects also restricts the team to the projects' team_ref.
   */
  region(m: PackModule): { teams?: string[]; projects?: string[]; roles?: string[] } {
    let teams: string[] | undefined;
    let projects: string[] | undefined;
    let roles: string[] | undefined;
    const { type, ref } = m.scope;
    if (type === 'team' && ref !== undefined) teams = [ref];
    if (type === 'project' && ref !== undefined) projects = [ref];
    if (type === 'role' && ref !== undefined) roles = [ref];
    const intersect = (current: string[] | undefined, narrowing: string[] | undefined): string[] | undefined =>
      narrowing === undefined ? current : current === undefined ? [...narrowing] : current.filter((x) => narrowing.includes(x));
    if (m.kind === 'process') {
      const filter = dataOf<ProcessData>(m).scope_filter;
      teams = intersect(teams, filter?.teams);
      projects = intersect(projects, filter?.projects);
      roles = intersect(roles, filter?.roles);
    }
    if (projects !== undefined) {
      const projectTeams = projects.map((p) => teamOfProject(this.byId, p));
      if (projectTeams.every((t) => t !== undefined)) teams = intersect(teams, projectTeams as string[]);
    }
    return { ...(teams ? { teams } : {}), ...(projects ? { projects } : {}), ...(roles ? { roles } : {}) };
  }

  /**
   * p.6-7: a required target must apply wherever the referencing module applies; a present
   * optional target is checked the same way ("존재하면 kind/Scope/graph 검증").
   */
  checkReferenceScope(m: PackModule): void {
    let region: ReturnType<Checker['region']> | undefined;
    for (const field of ['required', 'optional'] as const) {
      m[field].forEach((targetId, i) => {
        if (targetId === m.override_of) return;
        const target = this.byId.get(targetId);
        if (target === undefined || target.scope.type === 'company') return;
        region ??= this.region(m);
        const { type, ref } = target.scope;
        const dimension = type === 'team' ? region.teams : type === 'project' ? region.projects : region.roles;
        if (dimension !== undefined && dimension.every((x) => x === ref)) return;
        this.fail(
          'SCOPE_CONFLICT',
          field === 'required' ? 'required_scope_mismatch' : 'optional_scope_mismatch',
          `${field} "${targetId}" (scope ${type} ${ref}) does not apply everywhere this module (scope ${m.scope.type}${m.scope.ref !== undefined ? ` ${m.scope.ref}` : ''}) applies`,
          { module: m.id, path: `/${field}/${i}` },
        );
      });
    }
  }

  /**
   * p.6 "같은 우선순위에서 동일 필드에 다른 값이면 거부": every override in one base module's
   * tree is grouped by scope (type + ref); two members that change the same field (relative to
   * their own parent, exactly as resolveModule merges them) to different values conflict.
   *
   * Role-vs-team/project and role-vs-role conflicts are deliberately NOT checked here: they are
   * resolve-time only, because rejecting them statically would forbid legitimate per-role and
   * per-team variants that only clash for a user who holds both. resolveModule reports them.
   */
  checkSameScopeOverrides(): void {
    const groups = new Map<string, { rootId: string; members: Array<{ m: PackModule; parent: PackModule }> }>();
    for (const m of this.byId.values()) {
      const parent = this.parentOf(m);
      const root = this.rootOf(m);
      if (parent === undefined || root === undefined) continue;
      const key = `${root.id}\u0000${m.scope.type}\u0000${m.scope.ref ?? ''}`;
      const group = groups.get(key);
      if (group === undefined) groups.set(key, { rootId: root.id, members: [{ m, parent }] });
      else group.members.push({ m, parent });
    }
    for (const { rootId, members } of groups.values()) {
      if (members.length < 2) continue;
      // First value set per field; any member setting a different value conflicts (linear scan).
      const first = new Map<string, { owner: PackModule; value: unknown }>();
      const reported = new Set<string>();
      for (const { m, parent } of members) {
        for (const f of this.diff(m, parent)) {
          const value = own(m.data, f);
          const seen = first.get(f);
          if (seen === undefined) {
            first.set(f, { owner: m, value });
          } else if (!reported.has(f) && !jsonEqual(seen.value, value)) {
            reported.add(f);
            this.fail(
              'SCOPE_CONFLICT',
              'override_same_scope_conflict',
              `"${seen.owner.id}" and "${m.id}" both override /data/${f} of "${rootId}" at scope ${m.scope.type} ${m.scope.ref ?? ''} with different values`,
              { module: m.id, path: `/data/${f}` },
            );
          }
        }
      }
    }
  }
}

/**
 * Semantic validation of schema-valid modules whose graph is already checked. Errors go to
 * `errors` (shared with the earlier stages of one evaluation); the bounded list is returned.
 */
export function checkSemantics(byId: ById, errors = new ErrorList()): PackError[] {
  const c = new Checker(byId, errors);
  c.collectTeams();
  for (const m of byId.values()) {
    c.checkScopeRef(m);
    c.checkOverride(m);
    if (m.kind === 'organization') c.checkOrganization(m);
    if (m.kind === 'project') c.checkProject(m);
    if (m.kind === 'specialist-agent') c.checkSpecialist(m);
    if (m.kind === 'template') c.checkTemplate(m);
    if (m.kind === 'response') c.checkResponse(m);
    if (m.kind === 'response' && m.override_of === undefined) c.checkResponseContracts(m);
    if (m.kind === 'notification') c.checkNotification(m);
    if (m.kind === 'process') c.checkProcess(m);
    c.checkReferenceScope(m);
  }
  c.checkSameScopeOverrides();
  return errors.list();
}
