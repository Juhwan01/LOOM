// profile.json (protocol p.5 field names). Stable ids only, never display names; no credentials,
// service account ids or connection state; no proficiency field. A role is a work perspective,
// not a permission: nothing here grants access.
import { isPlainObject } from '../pack/types.ts';
import { codePoints, hasUnsafeChars } from '../text.ts';
import { COMMUNICATION_STYLES, type Catalog, type CommunicationStyle } from './catalog.ts';
import type { Parsed } from './files.ts';

export const SCHEMA_VERSION = '1';
const ID_PATTERN = /^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$/;
const LANGUAGE_PATTERN = /^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{1,8})*$/;
// Implementation limits (not from the protocol).
export const MAX_ID_LENGTH = 128;
export const MAX_LIST_ITEMS = 50;
export const MAX_DISPLAY_NAME = 80;
export const MAX_RESPONSIBILITY = 200;
export const MAX_LANGUAGE = 35;

export interface Responsibility {
  /** Project module id; must be one of assigned_projects. */
  project: string;
  /** Short free text entered by the user. */
  scope: string;
}

export interface Profile {
  schema_version: '1';
  pack_id: string;
  organization_id: string;
  display_name?: string;
  primary_team: string;
  collaborating_teams: string[];
  primary_role: string;
  secondary_roles: string[];
  assigned_projects: string[];
  responsibilities?: Responsibility[];
  communication_style: CommunicationStyle;
  language?: string;
  /** Optional setup steps the user skipped or never reached (kept so a re-run shows them as skipped, not done). */
  skipped_steps?: OptionalStep[];
  profile_version: number;
}

export const OPTIONAL_STEPS = ['projects', 'preferences', 'first_use'] as const;
export type OptionalStep = (typeof OPTIONAL_STEPS)[number];

/** The team/role/project part shared by the profile and the setup draft. */
export interface Selections {
  primary_team?: string;
  collaborating_teams?: string[];
  primary_role?: string;
  secondary_roles?: string[];
  assigned_projects?: string[];
  responsibilities?: Responsibility[];
}

const REQUIRED_KEYS = [
  'schema_version',
  'pack_id',
  'organization_id',
  'primary_team',
  'collaborating_teams',
  'primary_role',
  'secondary_roles',
  'assigned_projects',
  'communication_style',
  'profile_version',
];
const OPTIONAL_KEYS = ['display_name', 'responsibilities', 'language', 'skipped_steps'];

/** The reason `keys` of `value` are not exactly `required` plus some of `optional`. */
export function keysProblem(value: Record<string, unknown>, required: string[], optional: string[], what: string): string | undefined {
  const missing = required.filter((k) => !Object.hasOwn(value, k));
  if (missing.length > 0) return `${what} is missing ${missing.join(', ')}`;
  const unknown = Object.keys(value).filter((k) => !required.includes(k) && !optional.includes(k));
  return unknown.length > 0 ? `${what} has unknown keys ${unknown.map((k) => JSON.stringify(k)).join(', ')}` : undefined;
}

export function idProblem(value: unknown, label: string): string | undefined {
  if (typeof value !== 'string' || value.length > MAX_ID_LENGTH || !ID_PATTERN.test(value)) return `${label} must be an id (lowercase, e.g. "team.example")`;
  return undefined;
}

export function idListProblem(value: unknown, label: string): string | undefined {
  if (!Array.isArray(value)) return `${label} must be a list of ids`;
  if (value.length > MAX_LIST_ITEMS) return `${label} has more than ${MAX_LIST_ITEMS} entries`;
  for (const item of value) {
    const p = idProblem(item, `${label} entry`);
    if (p !== undefined) return p;
  }
  return new Set(value).size === value.length ? undefined : `${label} lists an id more than once`;
}

/** Free text entered by the user: trimmed, 1..max code points, no control/format/separator characters. */
export function textProblem(value: unknown, label: string, max: number): string | undefined {
  if (typeof value !== 'string' || value.trim() !== value || value.length === 0) return `${label} must be non-empty text without leading or trailing spaces`;
  if (codePoints(value) > max) return `${label} is longer than ${max} characters`;
  if (hasUnsafeChars(value)) return `${label} must not contain line breaks, control or invisible formatting characters`;
  return undefined;
}

export function languageProblem(value: unknown): string | undefined {
  if (typeof value !== 'string' || value.length > MAX_LANGUAGE || !LANGUAGE_PATTERN.test(value)) return 'language must be a language tag such as "en", "ko-KR" or "pt-BR"';
  return undefined;
}

export function styleProblem(value: unknown): string | undefined {
  return COMMUNICATION_STYLES.includes(value as CommunicationStyle) ? undefined : `communication_style must be one of ${COMMUNICATION_STYLES.join(', ')}`;
}

export function responsibilitiesProblem(value: unknown, assigned: readonly string[]): string | undefined {
  if (!Array.isArray(value)) return 'responsibilities must be a list';
  if (value.length > MAX_LIST_ITEMS) return `responsibilities has more than ${MAX_LIST_ITEMS} entries`;
  const seen = new Set<string>();
  for (const item of value) {
    if (!isPlainObject(item)) return 'each responsibility must be {"project": "<project id>", "scope": "<text>"}';
    const keys = keysProblem(item, ['project', 'scope'], [], 'a responsibility');
    if (keys !== undefined) return keys;
    const p = idProblem(item['project'], 'responsibility project') ?? textProblem(item['scope'], 'responsibility scope', MAX_RESPONSIBILITY);
    if (p !== undefined) return p;
    const project = item['project'] as string;
    if (!assigned.includes(project)) return `responsibility project "${project}" is not one of the assigned projects`;
    if (seen.has(project)) return `project "${project}" has more than one responsibility`;
    seen.add(project);
  }
  return undefined;
}

function skippedStepsProblem(value: unknown): string | undefined {
  if (!Array.isArray(value) || !value.every((s) => OPTIONAL_STEPS.includes(s as OptionalStep)) || new Set(value).size !== value.length) {
    return `skipped_steps must list distinct optional steps (${OPTIONAL_STEPS.join(', ')})`;
  }
  return undefined;
}

/** Structural checks of selections that do not need the catalog (lists, duplicates, primary repeated). */
export function selectionsProblem(s: Selections): string | undefined {
  const p =
    (s.primary_team !== undefined ? idProblem(s.primary_team, 'primary_team') : undefined) ??
    (s.collaborating_teams !== undefined ? idListProblem(s.collaborating_teams, 'collaborating_teams') : undefined) ??
    (s.primary_role !== undefined ? idProblem(s.primary_role, 'primary_role') : undefined) ??
    (s.secondary_roles !== undefined ? idListProblem(s.secondary_roles, 'secondary_roles') : undefined) ??
    (s.assigned_projects !== undefined ? idListProblem(s.assigned_projects, 'assigned_projects') : undefined) ??
    (s.responsibilities !== undefined ? responsibilitiesProblem(s.responsibilities, s.assigned_projects ?? []) : undefined);
  if (p !== undefined) return p;
  if (s.primary_team !== undefined && s.collaborating_teams?.includes(s.primary_team)) return `primary team "${s.primary_team}" must not also be a collaborating team`;
  if (s.primary_role !== undefined && s.secondary_roles?.includes(s.primary_role)) return `primary role "${s.primary_role}" must not also be a secondary role`;
  return undefined;
}

export function parseProfile(json: unknown): Parsed<Profile> {
  const fail = (message: string): Parsed<Profile> => ({ ok: false, message });
  if (!isPlainObject(json)) return fail('the profile must be a JSON object');
  const keys = keysProblem(json, REQUIRED_KEYS, OPTIONAL_KEYS, 'the profile');
  if (keys !== undefined) return fail(keys);
  if (json['schema_version'] !== SCHEMA_VERSION) return fail(`schema_version must be "${SCHEMA_VERSION}"`);
  const p =
    idProblem(json['pack_id'], 'pack_id') ??
    idProblem(json['organization_id'], 'organization_id') ??
    idProblem(json['primary_team'], 'primary_team') ??
    idProblem(json['primary_role'], 'primary_role') ??
    selectionsProblem(json as Selections) ??
    styleProblem(json['communication_style']) ??
    (json['display_name'] !== undefined ? textProblem(json['display_name'], 'display_name', MAX_DISPLAY_NAME) : undefined) ??
    (json['language'] !== undefined ? languageProblem(json['language']) : undefined) ??
    (json['skipped_steps'] !== undefined ? skippedStepsProblem(json['skipped_steps']) : undefined);
  if (p !== undefined) return fail(p);
  // A version that cannot be incremented exactly is rejected here, so a later save never fails on it.
  const version = json['profile_version'];
  if (!Number.isSafeInteger(version) || (version as number) < 1 || (version as number) >= Number.MAX_SAFE_INTEGER) {
    return fail(`profile_version must be an integer from 1 to ${Number.MAX_SAFE_INTEGER - 1}`);
  }
  return { ok: true, value: json as unknown as Profile };
}

export type SetupStepId = 'team' | 'role' | 'projects';
export type SelectionField = 'primary_team' | 'collaborating_teams' | 'primary_role' | 'secondary_roles' | 'assigned_projects' | 'responsibilities';

export interface Reselect {
  step: SetupStepId;
  field: SelectionField;
  id: string;
  /** removed: the id is no longer an option of the active pack; organization_changed: the active pack belongs to another organization. */
  reason: 'removed' | 'organization_changed';
}

const STEP_OF: Record<SelectionField, SetupStepId> = {
  primary_team: 'team',
  collaborating_teams: 'team',
  primary_role: 'role',
  secondary_roles: 'role',
  assigned_projects: 'projects',
  responsibilities: 'projects',
};

function selectedIds(s: Selections): Array<[SelectionField, string]> {
  return [
    ...(s.primary_team !== undefined ? ([['primary_team', s.primary_team]] as Array<[SelectionField, string]>) : []),
    ...(s.collaborating_teams ?? []).map((id): [SelectionField, string] => ['collaborating_teams', id]),
    ...(s.primary_role !== undefined ? ([['primary_role', s.primary_role]] as Array<[SelectionField, string]>) : []),
    ...(s.secondary_roles ?? []).map((id): [SelectionField, string] => ['secondary_roles', id]),
    ...(s.assigned_projects ?? []).map((id): [SelectionField, string] => ['assigned_projects', id]),
    ...(s.responsibilities ?? []).map((r): [SelectionField, string] => ['responsibilities', r.project]),
  ];
}

/** Every selected id that must be re-selected against `catalog` (protocol: deleted team/role references are resolved by re-selection). */
export function reselectionsFor(s: Selections, organizationId: string, catalog: Catalog): Reselect[] {
  const ids = selectedIds(s);
  if (organizationId !== catalog.pack.organization_id) return ids.map(([field, id]) => ({ step: STEP_OF[field], field, id, reason: 'organization_changed' }));
  const teams = new Set(catalog.teams.map((t) => t.id));
  const roles = new Set(catalog.roles.map((r) => r.id));
  const projects = new Set(catalog.projects.map((p) => p.id));
  const known: Record<SetupStepId, Set<string>> = { team: teams, role: roles, projects };
  return ids.filter(([field, id]) => !known[STEP_OF[field]].has(id)).map(([field, id]) => ({ step: STEP_OF[field], field, id, reason: 'removed' }));
}

export interface ProfileCheck {
  /** False when anything must be re-selected (or the organization changed). */
  valid: boolean;
  organization_changed: boolean;
  /** Another pack_id of the same organization: fine, updated on the next save. */
  pack_changed: boolean;
  reselect: Reselect[];
}

export function validateProfile(profile: Profile, catalog: Catalog): ProfileCheck {
  const organizationChanged = profile.organization_id !== catalog.pack.organization_id;
  const reselect = reselectionsFor(profile, profile.organization_id, catalog);
  return { valid: !organizationChanged && reselect.length === 0, organization_changed: organizationChanged, pack_changed: profile.pack_id !== catalog.pack.pack_id, reselect };
}
