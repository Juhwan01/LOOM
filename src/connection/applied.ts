// The connection and process modules as they apply to the user's work. Every reader of connection
// state (connections status and record, setup and its completion, capability show) goes through
// here and never reads a root module alone: a team, project or role override may narrow a
// connection (semantics.ts weakenedControls: required false -> true, allow_deferred true -> false,
// fewer auth_modes or capabilities) and change a process's capabilities and fallback.
//
// Scopes:
//   contexts       resolveModule for each context: every context a valid profile works in (each of
//                  its teams and assigned projects, with its primary and secondary roles, built as
//                  workScope builds one), or exactly one work scope (capability show --team/--project)
//   all_overrides  no usable profile: the root together with every override in its tree
// Several results merge strictly. A connection: required OR, allow_deferred AND, reuse_existing
// AND, auth_modes and capabilities intersected (in root order); provider, resource and
// credential_ref must agree (the validator pins them), otherwise the connection cannot be
// configured. A process: required = union, optional = union minus required, and per capability
// the most restrictive fallback in FALLBACKS order (a required capability without an entry is block).
// A rejected resolution (e.g. a role override that conflicts with a team override) is a problem:
// the connection then cannot be configured either (its state is INVALID), and nothing silently
// falls back to the root module.
import { workScope } from '../context/scope.ts';
import { buildOverrideIndex, jsonEqual, resolveModule, type OverrideIndex, type ResolveContext } from '../pack/override.ts';
import { isPlainObject, type PackModule } from '../pack/types.ts';
import type { Catalog, ConnectionOption } from '../profile/catalog.ts';
import type { Problem } from '../profile/files.ts';
import type { Profile } from '../profile/profile.ts';
import { clip } from '../text.ts';
import { FALLBACKS, type ProcessCapabilities } from './capability.ts';

export type Scopes = { kind: 'contexts'; contexts: ResolveContext[] } | { kind: 'all_overrides' };

export interface AppliedConnection extends ConnectionOption {
  /** Set when the connection cannot be resolved for the scope: its state is INVALID whatever is recorded. */
  unresolved?: { reason: 'resolution_rejected' | 'resolution_inconsistent'; problem: Problem };
}

/** The scopes of a valid profile (null: no usable profile, so every override counts). */
export function scopesFor(profile: Profile | null, catalog: Catalog): Scopes {
  if (profile === null) return { kind: 'all_overrides' };
  const works = [...[profile.primary_team, ...profile.collaborating_teams].map((team) => ({ team })), ...profile.assigned_projects.map((project) => ({ project }))];
  const contexts: ResolveContext[] = [];
  for (const work of works) {
    const scope = workScope(profile, work, catalog);
    if (scope.status === 'resolved') contexts.push(scope.context);
  }
  return { kind: 'contexts', contexts };
}

/** Every override below `root` (any depth, same kind), breadth first. */
function overrideTree(index: OverrideIndex, root: PackModule): PackModule[] {
  const out: PackModule[] = [];
  const seen = new Set([root.id]);
  for (let i = -1; i < out.length; i += 1) {
    const parent = i < 0 ? root : (out[i] as PackModule);
    for (const m of index.get(parent.id) ?? []) {
      if (m.kind !== root.kind || seen.has(m.id)) continue;
      seen.add(m.id);
      out.push(m);
    }
  }
  return out;
}

interface Variants {
  /** Data of every resolution that applies. */
  datas: Array<Record<string, unknown>>;
  /** Messages of rejected resolutions (deduplicated). */
  rejected: string[];
}

function variants(modules: ReadonlyMap<string, PackModule>, index: OverrideIndex, root: PackModule, scopes: Scopes): Variants {
  if (scopes.kind === 'all_overrides') return { datas: [root.data, ...overrideTree(index, root).map((m) => m.data)], rejected: [] };
  const datas: Array<Record<string, unknown>> = [];
  const rejected = new Set<string>();
  for (const context of scopes.contexts) {
    const r = resolveModule(modules, root.id, context, index);
    if (r.status === 'resolved') datas.push(r.data);
    else if (r.status === 'rejected') for (const e of r.errors) rejected.add(e.message);
  }
  return { datas, rejected: [...rejected] };
}

const list = (d: Record<string, unknown>, field: string): string[] => (Array.isArray(d[field]) ? (d[field] as string[]) : []);
const rejectedText = (messages: string[]): string => clip(messages.join('; '), 600);
const PINNED = ['provider', 'resource', 'credential_ref'] as const;

function mergeConnection(root: ConnectionOption, datas: ReadonlyArray<Record<string, unknown>>): AppliedConnection {
  return {
    ...root,
    required: datas.some((d) => d['required'] === true),
    allow_deferred: datas.every((d) => d['allow_deferred'] === true),
    reuse_existing: datas.every((d) => d['reuse_existing'] === true),
    auth_modes: root.auth_modes.filter((m) => datas.every((d) => list(d, 'auth_modes').includes(m))),
    capabilities: root.capabilities.filter((c) => datas.every((d) => list(d, 'capabilities').includes(c))),
  };
}

/** The pack's root connections as they apply in `scopes`, in catalog order. */
export function appliedConnections(modules: ReadonlyMap<string, PackModule>, catalog: Catalog, scopes: Scopes): AppliedConnection[] {
  const index = buildOverrideIndex(modules);
  return catalog.connections.map((root): AppliedConnection => {
    const module = modules.get(root.id) as PackModule;
    const v = variants(modules, index, module, scopes);
    if (v.rejected.length > 0) {
      // The strictest declaration the pack has for it, never the root alone; the state is INVALID anyway.
      const strictest = mergeConnection(root, [module.data, ...overrideTree(index, module).map((m) => m.data)]);
      const message = `${root.id} cannot be resolved for your work scope (${rejectedText(v.rejected)}); it cannot be configured until the administrator fixes the pack`;
      return { ...strictest, unresolved: { reason: 'resolution_rejected', problem: { rule: 'connection_resolution_rejected', message } } };
    }
    // A connection no context applies to keeps its root declaration (no override can apply either).
    const datas = v.datas.length > 0 ? v.datas : [module.data];
    const merged = mergeConnection(root, datas);
    const differs = PINNED.filter((f) => datas.some((d) => !jsonEqual(d[f], module.data[f])));
    if (differs.length === 0) return merged;
    const message = `${root.id} resolves to a different ${differs.join(', ')} for your work scope; it cannot be configured until the administrator fixes the pack`;
    return { ...merged, unresolved: { reason: 'resolution_inconsistent', problem: { rule: 'connection_resolution_inconsistent', message } } };
  });
}

/** The problems of connections that cannot be resolved. */
export function unresolvedProblems(connections: readonly AppliedConnection[]): Problem[] {
  return connections.flatMap((c) => (c.unresolved !== undefined ? [c.unresolved.problem] : []));
}

export type AppliedProcess = { status: 'resolved'; id: string; process: ProcessCapabilities } | { status: 'rejected'; problems: Problem[] };

const rank = (fallback: string): number => (FALLBACKS as readonly string[]).indexOf(fallback);

function mergeProcess(datas: ReadonlyArray<Record<string, unknown>>): ProcessCapabilities {
  const union = (field: string): string[] => [...new Set(datas.flatMap((d) => list(d, field)))];
  const required = union('required_capabilities');
  const optional = union('optional_capabilities').filter((c) => !required.includes(c));
  const fallback: Record<string, string> = {};
  for (const cap of [...required, ...optional]) {
    const values = datas.flatMap((d) => {
      const declared = isPlainObject(d['fallback']) ? d['fallback'] : {};
      if (Object.hasOwn(declared, cap)) return [String(declared[cap])];
      return list(d, 'required_capabilities').includes(cap) ? ['block'] : [];
    });
    if (values.length > 0) fallback[cap] = values.reduce((a, b) => (rank(b) > rank(a) ? b : a));
  }
  return { required_capabilities: required, optional_capabilities: optional, fallback };
}

/** Root process `id` as it applies in `scopes`; an override id, another kind or a rejected resolution is refused. */
export function appliedProcess(modules: ReadonlyMap<string, PackModule>, id: string, scopes: Scopes): AppliedProcess {
  const reject = (rule: string, message: string): AppliedProcess => ({ status: 'rejected', problems: [{ rule, message, field: 'process' }] });
  const m = modules.get(id);
  if (m === undefined) return reject('process_unknown', `"${clip(id, 128)}" is not a module of the active Process Pack`);
  if (m.kind !== 'process') return reject('not_a_process', `${id} is a ${m.kind} module, not a process`);
  if (m.override_of !== undefined) return reject('process_is_override', `${id} is an override of ${clip(m.override_of, 128)}; name the process itself: its overrides apply through it`);
  const v = variants(modules, buildOverrideIndex(modules), m, scopes);
  if (v.rejected.length > 0) return reject('process_resolution_rejected', `${id} cannot be resolved for your work scope (${rejectedText(v.rejected)})`);
  if (v.datas.length === 0) return reject('process_not_applicable', `${id} does not apply to your work scope`);
  return { status: 'resolved', id, process: mergeProcess(v.datas) };
}
