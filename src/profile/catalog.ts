// Onboarding options, built only from the ACTIVE pack after full re-verification (pointer,
// layout, hashes, schema/semantics, signature). Only root modules (no override_of) are options.
import { activeStatus, type ActivePointer } from '../pack/activate.ts';
import type { ConnectionData, OrganizationData, PackError, PackModule, ProjectData, Scope } from '../pack/types.ts';

export const COMMUNICATION_STYLES = ['summary', 'conceptual', 'technical', 'adaptive'] as const;
export type CommunicationStyle = (typeof COMMUNICATION_STYLES)[number];
export const DEFAULT_STYLE: CommunicationStyle = 'adaptive';

export interface StyleOption {
  id: CommunicationStyle;
  name: string;
  description: string;
  /** The same question answered in this style; users pick by comparing these, never by skill level. */
  example: string;
  /** One-line instruction injected into the session context. */
  instruction: string;
  default: boolean;
}

export const STYLE_QUESTION = 'Why connect all work tools through one shared integration server (MCP) instead of one per tool?';

export const STYLES: readonly StyleOption[] = [
  {
    id: 'summary',
    name: 'Key points',
    description: 'The conclusion first, in a few short sentences.',
    example: 'One shared server that exposes only the tools you need is simpler to install and maintain. Keep a separate adapter per service.',
    instruction: 'lead with the conclusion in a few short sentences; add detail only when asked.',
    default: false,
  },
  {
    id: 'conceptual',
    name: 'Concept first',
    description: 'Explains the idea and the reason behind it in plain words.',
    example: 'An integration server is the doorway an assistant uses to reach outside services. With one shared doorway, you do not have to manage each connection yourself.',
    instruction: 'explain the idea and the reason behind it in plain words before details; avoid unexplained jargon.',
    default: false,
  },
  {
    id: 'technical',
    name: 'Technical detail',
    description: 'Precise components, interfaces and trade-offs.',
    example: 'Run one modular server with separate GitHub, Jira and Slack adapters over stdio. Tool schemas stay uniform, at the cost of maintaining the direct integrations.',
    instruction: 'be precise and detailed: name components, interfaces and trade-offs.',
    default: false,
  },
  {
    id: 'adaptive',
    name: 'Adapts to the situation',
    description: 'Matches depth to the task and the audience (default).',
    example: 'For a local setup like yours, one shared server fits best: reuse the existing tools first and build only what is specific to your company.',
    instruction: 'match depth and wording to the task and the audience; summarize first and expand when the task needs it.',
    default: true,
  },
];

export interface TeamOption {
  id: string;
  name: string;
  description: string;
}
export interface RoleOption {
  id: string;
  name: string;
  description: string;
  mission: string;
}
export interface ProjectOption {
  id: string;
  name: string;
  team_ref: string;
  jira_issue_key: string;
}
export interface GuideOption {
  id: string;
  scope: Scope;
  title: string;
  description: string;
  examples: string[];
  steps: string[];
}
/** A connection module as the pack declares it (no state: see completion.ts). */
export interface ConnectionOption {
  id: string;
  provider: string;
  required: boolean;
  allow_deferred: boolean;
  reuse_existing: boolean;
  resource: string;
  auth_modes: string[];
  capabilities: string[];
  credential_ref?: string;
}

export interface PackInfo {
  pack_id: string;
  organization_id: string;
  title: string;
  release_sequence: number;
  digest: string;
}

export interface Catalog {
  pack: PackInfo;
  organization: { name: string };
  teams: TeamOption[];
  roles: RoleOption[];
  projects: ProjectOption[];
  guides: GuideOption[];
  connections: ConnectionOption[];
  styles: readonly StyleOption[];
  style_question: string;
}

export type ActivePack =
  | { status: 'none' }
  | { status: 'invalid'; errors: PackError[] }
  | { status: 'active'; pointer: ActivePointer; modules: ReadonlyMap<string, PackModule>; catalog: Catalog };

/** The verified active pack and its catalog; `invalid` when the pointer or snapshot fails re-verification. */
export async function loadActivePack(dataDir: string): Promise<ActivePack> {
  const s = await activeStatus(dataDir);
  if (s.status === 'none') return { status: 'none' };
  const loaded = s.evaluation?.loaded;
  const summary = s.evaluation?.pack;
  if (s.status !== 'activated' || loaded === undefined || summary === undefined || s.pointer === undefined) return { status: 'invalid', errors: s.errors };
  // The evaluation validated exactly these module objects with zero errors; ids match the manifest.
  const modules = new Map(loaded.modules.map((m) => [(m.json as PackModule).id, m.json as PackModule]));
  const pack: PackInfo = {
    pack_id: summary.pack_id,
    organization_id: summary.organization_id,
    title: summary.title,
    release_sequence: summary.release_sequence,
    digest: summary.digest,
  };
  return { status: 'active', pointer: s.pointer, modules, catalog: buildCatalog(modules, pack) };
}

export function buildCatalog(modules: ReadonlyMap<string, PackModule>, pack: PackInfo): Catalog {
  const roots = [...modules.values()].filter((m) => m.override_of === undefined);
  const ofKind = (kind: PackModule['kind']): PackModule[] => roots.filter((m) => m.kind === kind);
  const orgs = ofKind('organization').map((m) => m.data as unknown as OrganizationData);
  const teams = new Map<string, TeamOption>();
  for (const org of orgs) for (const t of org.teams) if (!teams.has(t.id)) teams.set(t.id, { id: t.id, name: t.name, description: t.description });
  const roleIds = [...new Set(orgs.flatMap((o) => o.role_refs))];
  const roles = roleIds.flatMap((id): RoleOption[] => {
    const m = modules.get(id);
    if (m === undefined || m.kind !== 'role' || m.override_of !== undefined) return [];
    const d = m.data as { name: string; description: string; mission: string };
    return [{ id, name: d.name, description: d.description, mission: d.mission }];
  });
  return {
    pack,
    organization: { name: orgs[0]?.name ?? pack.organization_id },
    teams: [...teams.values()],
    roles,
    projects: ofKind('project').map((m) => {
      const d = m.data as unknown as ProjectData & { jira_issue_key: string };
      return { id: m.id, name: d.name, team_ref: d.team_ref, jira_issue_key: d.jira_issue_key };
    }),
    guides: ofKind('guide').map((m) => {
      const d = m.data as { title: string; description: string; examples: string[]; steps: string[] };
      return { id: m.id, scope: m.scope, title: d.title, description: d.description, examples: d.examples, steps: d.steps };
    }),
    connections: ofKind('connection').map((m) => {
      const d = m.data as unknown as ConnectionData;
      return {
        id: m.id,
        provider: d.provider,
        required: d.required,
        allow_deferred: d.allow_deferred,
        reuse_existing: d.reuse_existing,
        resource: d.resource,
        auth_modes: [...d.auth_modes],
        capabilities: [...d.capabilities],
        ...(d.credential_ref !== undefined ? { credential_ref: d.credential_ref } : {}),
      };
    }),
    styles: STYLES,
    style_question: STYLE_QUESTION,
  };
}

export function styleOf(id: CommunicationStyle): StyleOption {
  return STYLES.find((s) => s.id === id) as StyleOption;
}
