// resolveBaseContext (design 7.1): the minimal context injected at session start, built from the
// verified active pack and a valid profile ONLY:
//   1. the minimal company rules: rules of company-scoped policies with mandatory: true
//   2. the primary role's core perspective (name, mission, perspectives, decision_criteria,
//      boundaries), resolved for {team: primary_team, roles: [primary_role]}
//   3. the minimal profile (name, team, roles, project ids, style, language)
// Guides, examples, other role fields and secondary role perspectives are never loaded here.
// Every pack- or profile-derived string becomes one plain line (no breaks, controls, invisible or
// bidi characters, no angle brackets), so one item cannot forge another line, section or tag.
// All lengths are UTF-16 units, the unit the host's limit is checked in.
import { resolveModule } from '../pack/override.ts';
import type { PackModule, PolicyData } from '../pack/types.ts';
import { loadActivePack, styleOf, type ActivePack, type Catalog } from '../profile/catalog.ts';
import { PROFILE_FILE, readDataFile, type DataFile } from '../profile/files.ts';
import { parseProfile, validateProfile, type Profile, type Reselect } from '../profile/profile.ts';
import { clip, contextText } from '../text.ts';

/** Hard cap of the whole text (the host caps additionalContext at 10,000 characters). */
export const MAX_CONTEXT_CHARS = 8000;
/** Characters of the session-start context reserved for mandatory company rules. */
export const RULES_BUDGET = 3000;
const MAX_ITEM = 300;
const MAX_NAME = 80;
const MAX_DISPLAY_NAME = 160;
const ROLE_LINE = 500;
const PROFILE_LINE = 400;
/** An item is shortened into the remaining room only when at least this much is left; otherwise it is counted as not loaded. */
const MIN_ROOM = 24;

const RULES_MORE = (n: number): string => `- … ${n} more mandatory company rules are not loaded in this session (they still apply); /loom:help lists them all.`;
const ROLE_MORE = (n: number): string => `… ${n} more not loaded now (/loom:help shows the full role perspective)`;
const PROFILE_MORE = (n: number): string => `… ${n} more not loaded now (/loom:help shows the full profile)`;

export const NO_PACK_TEXT = 'LOOM: no company Process Pack is installed, so no company context is loaded. To install the pack your administrator approved, use /loom:pack-import.';
export const PACK_INVALID_TEXT =
  'LOOM: the installed company Process Pack failed verification, so nothing from it is loaded. Use /loom:pack-import to check or reinstall the approved pack.';
export const FALLBACK_TEXT = 'LOOM: the company context could not be prepared for this session. Use /loom:help to check the installation.';

const item = (text: string, max = MAX_ITEM): string => clip(contextText(text), max);
const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : []);

/**
 * Joins items with "; " while the line stays within `max`; an item that does not fit is shortened
 * into the remaining room, and what is left out is counted with `more`.
 */
function joinWithin(prefix: string, items: string[], max: number, more: (n: number) => string): string {
  let line = prefix;
  for (let i = 0; i < items.length; i += 1) {
    const sep = i === 0 ? '' : '; ';
    const rest = items.length - i - 1;
    const tail = rest > 0 ? `; ${more(rest)}` : '';
    const room = max - line.length - sep.length - tail.length;
    const value = items[i] as string;
    if (value.length <= room) {
      line += sep + value;
    } else if (room >= MIN_ROOM) {
      return line + sep + clip(value, room) + tail;
    } else {
      return `${line}${sep}${more(items.length - i)}`;
    }
  }
  return line;
}

export interface RulesSection {
  lines: string[];
  /** Mandatory company rules in the pack. */
  total: number;
  /** Rules (fully or shortened) in the session-start context. */
  loaded: number;
  /** Loaded rules that were shortened (per-item cap or remaining room). */
  shortened: number;
}

/** Sanitized texts of the rules of company-scoped mandatory policies, in pack order. */
export function mandatoryRules(modules: ReadonlyMap<string, PackModule>): string[] {
  const rules: string[] = [];
  for (const m of modules.values()) {
    if (m.kind !== 'policy' || m.scope.type !== 'company' || m.override_of !== undefined) continue;
    const d = m.data as unknown as PolicyData;
    if (d.mandatory === true) rules.push(...strings(d.rules));
  }
  return rules.map(contextText).filter((r) => r.length > 0);
}

/** The rules part of the session-start context, within RULES_BUDGET (line breaks included). */
export function rulesSection(modules: ReadonlyMap<string, PackModule>): RulesSection {
  const rules = mandatoryRules(modules);
  const lines: string[] = [];
  let used = 0;
  let shortened = 0;
  const reserve = RULES_MORE(rules.length).length + 1;
  for (let i = 0; i < rules.length; i += 1) {
    const full = rules[i] as string;
    const rest = rules.length - i - 1;
    const room = RULES_BUDGET - used - (rest > 0 ? reserve : 0) - 3;
    let text = clip(full, MAX_ITEM);
    const fitsWhole = text.length <= room;
    if (!fitsWhole) {
      if (room < MIN_ROOM) {
        lines.push(RULES_MORE(rules.length - i));
        return { lines, total: rules.length, loaded: i, shortened };
      }
      text = clip(text, room);
    }
    if (text !== full) shortened += 1;
    lines.push(`- ${text}`);
    used += text.length + 3;
    if (!fitsWhole) {
      if (rest > 0) lines.push(RULES_MORE(rest));
      return { lines, total: rules.length, loaded: i + 1, shortened };
    }
  }
  return { lines, total: rules.length, loaded: rules.length, shortened };
}

/** Output limits of the full rule listing (`loom guide show`): generous, but bounded. */
export const MAX_LISTED_RULE = 1000;
export const MAX_LISTED_RULES_CHARS = 100_000;

export interface RulesListing {
  total: number;
  loaded_at_session_start: number;
  shortened_at_session_start: number;
  /** Every mandatory rule (sanitized, each at most MAX_LISTED_RULE), within MAX_LISTED_RULES_CHARS in total. */
  listed: string[];
  /** Rules left out of `listed` by the output limit. */
  not_listed: number;
}

export function listMandatoryRules(modules: ReadonlyMap<string, PackModule>): RulesListing {
  const all = mandatoryRules(modules);
  const listed: string[] = [];
  let used = 0;
  for (const rule of all) {
    const text = clip(rule, MAX_LISTED_RULE);
    if (used + text.length > MAX_LISTED_RULES_CHARS) break;
    listed.push(text);
    used += text.length;
  }
  const section = rulesSection(modules);
  return { total: all.length, loaded_at_session_start: section.loaded, shortened_at_session_start: section.shortened, listed, not_listed: all.length - listed.length };
}

/** Administrator-facing warning when the mandatory rules do not fit the session-start context unchanged. */
export function rulesBudgetWarning(modules: ReadonlyMap<string, PackModule>): string | undefined {
  const s = rulesSection(modules);
  if (s.loaded === s.total && s.shortened === 0) return undefined;
  return (
    `the pack has ${s.total} mandatory company rules; only ${s.loaded} fit into the ${RULES_BUDGET}-character session-start context` +
    `${s.shortened > 0 ? ` (${s.shortened} of them shortened)` : ''}. The others are not loaded at session start; users can read them with /loom:help`
  );
}

const named = (name: string | undefined, id: string, max = MAX_NAME): string => {
  const shown = name !== undefined ? item(name, max) : '';
  return shown.length > 0 ? `${shown} (${id})` : id;
};

/** A role's core perspective after override resolution, every string sanitized (not shortened). */
export interface RolePerspective {
  id: string;
  name: string;
  mission: string | null;
  perspectives: string[];
  decision_criteria: string[];
  boundaries: string[];
  /** Override modules applied for the profile's scope. */
  applied: string[];
}

export type RoleResult = { ok: true; role: RolePerspective } | { ok: false; why: string };

/** Resolves `roleId` for the profile's primary team (when still valid) and that role. */
export function resolveRolePerspective(modules: ReadonlyMap<string, PackModule>, catalog: Catalog, profile: Profile, roleId: string): RoleResult {
  const teamValid = catalog.teams.some((t) => t.id === profile.primary_team);
  const resolved = resolveModule(modules, roleId, { ...(teamValid ? { team: profile.primary_team } : {}), roles: [roleId] });
  if (resolved.status !== 'resolved') return { ok: false, why: resolved.status === 'rejected' ? (resolved.errors[0]?.rule ?? 'rejected') : 'not applicable to your team' };
  const d = resolved.data;
  const list = (field: string): string[] => strings(d[field]).map(contextText).filter((v) => v.length > 0);
  const name = typeof d['name'] === 'string' ? d['name'] : (catalog.roles.find((r) => r.id === roleId)?.name ?? '');
  return {
    ok: true,
    role: {
      id: roleId,
      name: contextText(name),
      mission: typeof d['mission'] === 'string' ? contextText(d['mission']) : null,
      perspectives: list('perspectives'),
      decision_criteria: list('decision_criteria'),
      boundaries: list('boundaries'),
      applied: resolved.applied,
    },
  };
}

/** The perspective as lines: `label: name (id)` and one line per field, each within `lineMax`. */
export function roleLines(label: string, role: RolePerspective, lineMax = ROLE_LINE, itemMax = MAX_ITEM): string[] {
  const lines = [`${label}: ${named(role.name, role.id)}`];
  if (role.mission !== null && role.mission.length > 0) lines.push(joinWithin('- Mission: ', [clip(role.mission, itemMax)], lineMax, ROLE_MORE));
  for (const [title, values] of [
    ['Perspectives', role.perspectives],
    ['Decision criteria', role.decision_criteria],
    ['Boundaries', role.boundaries],
  ] as const) {
    if (values.length > 0) lines.push(joinWithin(`- ${title}: `, values.map((v) => clip(v, itemMax)), lineMax, ROLE_MORE));
  }
  return lines;
}

function profileLines(catalog: Catalog, profile: Profile, stale: ReadonlySet<string>): string[] {
  const teamName = new Map(catalog.teams.map((t) => [t.id, t.name]));
  const roleName = new Map(catalog.roles.map((r) => [r.id, r.name]));
  const projectKey = new Map(catalog.projects.map((p) => [p.id, p.jira_issue_key]));
  const lines = ['Your profile (chosen by you in /loom:setup):'];
  if (profile.display_name !== undefined) lines.push(`- Display name (as entered by the user): ${item(profile.display_name, MAX_DISPLAY_NAME)}`);
  const collaborating = profile.collaborating_teams.filter((id) => !stale.has(`collaborating_teams:${id}`)).map((id) => named(teamName.get(id), id));
  if (!stale.has(`primary_team:${profile.primary_team}`)) {
    const team = `- Team: ${named(teamName.get(profile.primary_team), profile.primary_team)}`;
    lines.push(collaborating.length > 0 ? joinWithin(`${team}; collaborating teams: `, collaborating, PROFILE_LINE, PROFILE_MORE) : team);
  }
  if (!stale.has(`primary_role:${profile.primary_role}`)) lines.push(`- Primary role: ${named(roleName.get(profile.primary_role), profile.primary_role)}`);
  const secondary = profile.secondary_roles.filter((id) => !stale.has(`secondary_roles:${id}`)).map((id) => named(roleName.get(id), id));
  if (secondary.length > 0) {
    lines.push(joinWithin('- Secondary roles (perspectives not loaded now; on request /loom:help loads one with "loom role show ROLE-ID"): ', secondary, PROFILE_LINE, PROFILE_MORE));
  }
  const projects = profile.assigned_projects.filter((id) => !stale.has(`assigned_projects:${id}`)).map((id) => named(projectKey.get(id), id));
  if (projects.length > 0) lines.push(joinWithin('- Assigned projects: ', projects, PROFILE_LINE, PROFILE_MORE));
  const style = styleOf(profile.communication_style);
  lines.push(`- Communication style: ${style.id} — ${style.instruction}`);
  lines.push(
    profile.language !== undefined
      ? `- Language: ${profile.language} — answer in this language unless the user writes in another one.`
      : '- Language: not set — answer in the language the user writes in.',
  );
  return lines;
}

function reselectLine(items: Reselect[]): string {
  const what = items.map((r) => `${r.field.replace(/_/g, ' ')} ${r.id}`);
  return joinWithin('LOOM: your profile refers to items that are no longer in the active Process Pack; re-select them with /loom:setup: ', what, PROFILE_LINE, PROFILE_MORE);
}

/** Final guard: drops whole lines from the end until the text fits, then says so. */
function capped(lines: string[]): string {
  const text = lines.join('\n');
  if (text.length <= MAX_CONTEXT_CHARS) return text;
  const marker = '… (the LOOM context is truncated here and the rest is not loaded; /loom:help shows it)';
  const kept: string[] = [];
  let used = marker.length;
  for (const line of lines) {
    if (used + line.length + 1 > MAX_CONTEXT_CHARS) break;
    kept.push(line);
    used += line.length + 1;
  }
  return [...kept, marker].join('\n');
}

export interface BaseContextInputs {
  active: ActivePack;
  profile: DataFile<Profile>;
}

export function resolveBaseContext({ active, profile }: BaseContextInputs): string {
  if (active.status === 'none') return NO_PACK_TEXT;
  if (active.status === 'invalid') return PACK_INVALID_TEXT;
  const { catalog, modules, pointer } = active;
  const lines = [
    `LOOM base context from the active company Process Pack ${pointer.pack_id} (release ${pointer.release_sequence}). Roles are work perspectives, not permissions: they grant no access. Details, guides and changes: /loom:help.`,
  ];
  const rules = rulesSection(modules);
  if (rules.total > 0) lines.push('', 'Company rules (mandatory, from the active Process Pack):', ...rules.lines);

  if (profile.kind === 'invalid') {
    lines.push('', 'LOOM: your profile file could not be read, so it is not used. Use /loom:setup to see the problem and set it up again.');
    return capped(lines);
  }
  if (profile.kind === 'missing') {
    lines.push('', 'LOOM setup is not finished: no team or role is chosen yet. Suggest /loom:setup when it would help.');
    return capped(lines);
  }
  const p = profile.value;
  const check = validateProfile(p, catalog);
  if (check.organization_changed) {
    lines.push('', 'LOOM: your profile belongs to another organization than the active Process Pack, so it is not used. Choose your team, role and projects again with /loom:setup.');
    return capped(lines);
  }
  const stale = new Set(check.reselect.map((r) => `${r.field}:${r.id}`));
  if (check.reselect.length > 0) lines.push('', reselectLine(check.reselect));
  if (!stale.has(`primary_role:${p.primary_role}`)) {
    const role = resolveRolePerspective(modules, catalog, p, p.primary_role);
    lines.push('', ...(role.ok ? roleLines('Primary role perspective', role.role) : [`LOOM: the perspective of your primary role could not be resolved for your team (${role.why}); see /loom:help.`]));
  }
  lines.push('', ...profileLines(catalog, p, stale));
  return capped(lines);
}

/** What the SessionStart hook injects for `dataDir` (no data dir: the same as no installed pack). */
export async function loadBaseContext(dataDir: string | undefined): Promise<string> {
  if (dataDir === undefined) return NO_PACK_TEXT;
  const [active, profile] = await Promise.all([loadActivePack(dataDir), readDataFile(dataDir, PROFILE_FILE, parseProfile)]);
  return resolveBaseContext({ active, profile });
}
