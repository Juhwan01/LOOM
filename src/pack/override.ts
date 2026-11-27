// Scope resolution with overrides (protocol p.6): Company -> Team -> Project merge of permitted
// field differences; Role overrides are independent of that order and may not conflict with it.
import { packError, type PackError, type PackModule, type ProjectData } from './types.ts';

export function jsonEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((x, i) => jsonEqual(x, b[i]));
  }
  const ak = Object.keys(a);
  const bk = Object.keys(b);
  if (ak.length !== bk.length) return false;
  const bo = b as Record<string, unknown>;
  return ak.every((k) => Object.hasOwn(bo, k) && jsonEqual((a as Record<string, unknown>)[k], bo[k]));
}

function own(data: Record<string, unknown>, field: string): unknown {
  return Object.hasOwn(data, field) ? data[field] : undefined;
}

/** Top-level data fields whose values differ between a parent and its override (check_dsl.py semantics). */
export function changedFields(parent: Record<string, unknown>, child: Record<string, unknown>): string[] {
  const fields = new Set([...Object.keys(parent), ...Object.keys(child)]);
  return [...fields].filter((f) => !jsonEqual(own(parent, f), own(child, f))).sort();
}

export function teamOfProject(byId: ReadonlyMap<string, PackModule>, projectId: string): string | undefined {
  const project = byId.get(projectId);
  return project !== undefined && project.kind === 'project' ? (project.data as unknown as ProjectData).team_ref : undefined;
}

/** Context of the current work: owning team id, project module id, actor role module ids. */
export interface ResolveContext {
  team?: string;
  project?: string;
  roles?: string[];
}

export type ResolveResult =
  | { status: 'resolved'; id: string; data: Record<string, unknown>; applied: string[] }
  | { status: 'not_applicable'; id: string }
  | { status: 'rejected'; errors: PackError[] };

/** An override and the fields it changes relative to its direct parent (undefined value = removed). */
export interface Layer {
  override: PackModule;
  changes: ReadonlyMap<string, unknown>;
}

/**
 * Turns an override and its direct parent into a Layer. Validation passes a cached variant whose
 * values are interned ids, so that equal ids mean jsonEqual values.
 */
export type LayerOf = (override: PackModule, parent: PackModule) => Layer;

export const diffLayer: LayerOf = (override, parent) => {
  const changes = new Map<string, unknown>();
  for (const f of changedFields(parent.data, override.data)) changes.set(f, own(override.data, f));
  return { override, changes };
};

/** Same-priority layers must agree on every field they both change. */
export function mergeSamePriority(layers: Layer[], base: string, level: string, errors: PackError[]): Map<string, unknown> {
  const merged = new Map<string, unknown>();
  const owner = new Map<string, string>();
  for (const l of layers) {
    for (const [field, value] of l.changes) {
      if (merged.has(field) && !jsonEqual(merged.get(field), value)) {
        errors.push(
          packError(
            'SCOPE_CONFLICT',
            'override_conflict',
            `${level} overrides "${owner.get(field)}" and "${l.override.id}" of "${base}" set /data/${field} to different values`,
            { module: l.override.id, path: `/data/${field}` },
          ),
        );
        continue;
      }
      merged.set(field, value);
      owner.set(field, l.override.id);
    }
  }
  return merged;
}

/** Fields that both the role layers and the team/project layers set, to different values. */
export function roleConflicts(ordered: ReadonlyMap<string, unknown>, role: ReadonlyMap<string, unknown>): string[] {
  const out: string[] = [];
  for (const [field, value] of role) if (ordered.has(field) && !jsonEqual(ordered.get(field), value)) out.push(field);
  return out;
}

export function applies(module: PackModule, team: string | undefined, project: string | undefined, roles: readonly string[]): boolean {
  const { type, ref } = module.scope;
  if (type === 'company') return true;
  if (type === 'team') return ref === team;
  if (type === 'project') return ref === project;
  return ref !== undefined && roles.includes(ref);
}

/** Override modules by the id they override, in pack order. */
export type OverrideIndex = ReadonlyMap<string, readonly PackModule[]>;

export function buildOverrideIndex(byId: ReadonlyMap<string, PackModule>): OverrideIndex {
  const children = new Map<string, PackModule[]>();
  for (const m of byId.values()) {
    if (m.override_of === undefined) continue;
    const list = children.get(m.override_of);
    if (list === undefined) children.set(m.override_of, [m]);
    else list.push(m);
  }
  return children;
}

/**
 * Effective data of base module `id` in `context`. Expects a pack that passed validation.
 * When `context.project` is given and `context.team` is not, the owning team is the project's team_ref.
 * Callers resolving many contexts pass a prebuilt `index` (buildOverrideIndex) to avoid re-scanning.
 */
export function resolveModule(byId: ReadonlyMap<string, PackModule>, id: string, context: ResolveContext, index?: OverrideIndex): ResolveResult {
  const base = byId.get(id);
  if (base === undefined) {
    return { status: 'rejected', errors: [packError('REF_MISSING', 'resolve_unknown_module', `module "${id}" is not in the pack`, { module: id })] };
  }
  if (base.override_of !== undefined) {
    return {
      status: 'rejected',
      errors: [
        packError('REF_MISSING', 'resolve_override_module', `"${id}" is an override of "${base.override_of}"; resolve the original id`, { module: id }),
      ],
    };
  }
  const roles = context.roles ?? [];
  let team = context.team;
  if (context.project !== undefined) {
    const projectTeam = teamOfProject(byId, context.project);
    if (projectTeam === undefined) {
      return {
        status: 'rejected',
        errors: [packError('REF_MISSING', 'resolve_unknown_project', `project "${context.project}" is not a project module`, { module: id })],
      };
    }
    if (team !== undefined && team !== projectTeam) {
      return {
        status: 'rejected',
        errors: [
          packError(
            'SCOPE_CONFLICT',
            'context_team_mismatch',
            `context team "${team}" is not the owning team "${projectTeam}" of project "${context.project}"`,
            { module: id },
          ),
        ],
      };
    }
    team = projectTeam;
  }
  if (!applies(base, team, context.project, roles)) return { status: 'not_applicable', id };

  const layers = contextLayers(base, team, context.project, roles, index ?? buildOverrideIndex(byId));
  const errors: PackError[] = [];
  const teamChanges = mergeSamePriority(layers.team, base.id, 'team', errors);
  const projectChanges = mergeSamePriority(layers.project, base.id, 'project', errors);
  const roleChanges = mergeSamePriority(layers.role, base.id, 'role', errors);

  const ordered = new Map<string, unknown>(teamChanges);
  for (const [field, value] of projectChanges) ordered.set(field, value);
  for (const field of roleConflicts(ordered, roleChanges)) {
    errors.push(
      packError('SCOPE_CONFLICT', 'role_override_conflict', `role override and team/project override of "${base.id}" set /data/${field} to different values`, {
        module: base.id,
        path: `/data/${field}`,
      }),
    );
  }
  if (errors.length > 0) return { status: 'rejected', errors };

  const data = structuredClone(base.data);
  for (const changes of [teamChanges, projectChanges, roleChanges]) {
    for (const [field, value] of changes) {
      if (value === undefined) delete data[field];
      else data[field] = structuredClone(value);
    }
  }
  const applied = [...layers.team, ...layers.project, ...layers.role].map((l) => l.override.id);
  return { status: 'resolved', id: base.id, data, applied };
}

/**
 * The override layers of base module `base` for a context, by priority (resolution order): team
 * overrides of `team`, project overrides of `project` whose parent is the base or one of those team
 * overrides, and role overrides of `roles`. Nothing is cloned; resolveModule and validation share it.
 */
export function contextLayers(
  base: PackModule,
  team: string | undefined,
  project: string | undefined,
  roles: readonly string[],
  index: OverrideIndex,
  layerOf: LayerOf = diffLayer,
): { team: Layer[]; project: Layer[]; role: Layer[] } {
  const overridesOf = (parentId: string): PackModule[] => (index.get(parentId) ?? []).filter((m) => m.kind === base.kind);
  const teamOverrides = team === undefined ? [] : overridesOf(base.id).filter((m) => m.scope.type === 'team' && m.scope.ref === team);
  const out = { team: teamOverrides.map((t) => layerOf(t, base)), project: [] as Layer[], role: [] as Layer[] };
  if (project !== undefined) {
    for (const parent of [base, ...teamOverrides]) {
      for (const p of overridesOf(parent.id)) if (p.scope.type === 'project' && p.scope.ref === project) out.project.push(layerOf(p, parent));
    }
  }
  if (roles.length > 0) {
    for (const r of overridesOf(base.id)) if (r.scope.type === 'role' && r.scope.ref !== undefined && roles.includes(r.scope.ref)) out.role.push(layerOf(r, base));
  }
  return out;
}
