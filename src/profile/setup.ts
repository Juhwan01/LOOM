// Resumable setup. setup-state.json holds per-step progress and the draft selections (never
// secrets: unknown keys are rejected on read). It exists only while a setup is in progress;
// `finish` writes profile.json and removes it. Steps, in order:
//   pack (derived: a verified active pack), team, role, projects, preferences, first_use,
//   connections (derived: the state recorded in credential-index.json for the connections as they
//   apply to the saved profile's work, see completion.ts and connection/applied.ts).
import { jsonEqual } from '../pack/override.ts';
import { isPlainObject, type PackError } from '../pack/types.ts';
import { DEFAULT_STYLE, loadActivePack, type ActivePack, type Catalog, type CommunicationStyle, type PackInfo } from './catalog.ts';
import { appliedConnections, scopesFor, unresolvedProblems } from '../connection/applied.ts';
import { readCredentialIndex, type CredentialIndex } from '../connection/index.ts';
import { completionState, currentConnections, type Completion, type ConnectionStatus } from './completion.ts';
import { PROFILE_FILE, readDataFile, removeDataFile, SETUP_STATE_FILE, writeDataFile, type DataFile, type Parsed, type Problem } from './files.ts';
import {
  idProblem,
  keysProblem,
  languageProblem,
  MAX_DISPLAY_NAME,
  OPTIONAL_STEPS,
  parseProfile,
  reselectionsFor,
  responsibilitiesProblem,
  SCHEMA_VERSION,
  selectionsProblem,
  styleProblem,
  textProblem,
  validateProfile,
  type OptionalStep,
  type Profile,
  type ProfileCheck,
  type Reselect,
  type Responsibility,
  type Selections,
} from './profile.ts';

export const ANSWER_STEPS = ['team', 'role', 'projects', 'preferences', 'first_use'] as const;
export type AnswerStep = (typeof ANSWER_STEPS)[number];
export type StepState = 'pending' | 'done' | 'skipped';
const REQUIRED_STEPS: readonly AnswerStep[] = ['team', 'role'];

export interface Draft extends Selections {
  communication_style?: CommunicationStyle;
  language?: string;
  display_name?: string;
}

export interface SetupState {
  schema_version: '1';
  /** The pack the draft was made against. */
  pack_id: string;
  organization_id: string;
  steps: Record<AnswerStep, StepState>;
  draft: Draft;
  started_at: string;
  updated_at: string;
}

const STATE_KEYS = ['schema_version', 'pack_id', 'organization_id', 'steps', 'draft', 'started_at', 'updated_at'];
const DRAFT_KEYS = ['primary_team', 'collaborating_teams', 'primary_role', 'secondary_roles', 'assigned_projects', 'responsibilities', 'communication_style', 'language', 'display_name'];
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;

export function parseSetupState(json: unknown): Parsed<SetupState> {
  const fail = (message: string): Parsed<SetupState> => ({ ok: false, message });
  if (!isPlainObject(json)) return fail('the setup state must be a JSON object');
  const keys = keysProblem(json, STATE_KEYS, [], 'the setup state');
  if (keys !== undefined) return fail(keys);
  if (json['schema_version'] !== SCHEMA_VERSION) return fail(`schema_version must be "${SCHEMA_VERSION}"`);
  const ids = idProblem(json['pack_id'], 'pack_id') ?? idProblem(json['organization_id'], 'organization_id');
  if (ids !== undefined) return fail(ids);
  for (const k of ['started_at', 'updated_at']) {
    if (typeof json[k] !== 'string' || !TIMESTAMP.test(json[k] as string)) return fail(`${k} must be an ISO-8601 UTC timestamp`);
  }
  const steps = json['steps'];
  if (!isPlainObject(steps)) return fail('steps must be an object');
  const stepKeys = keysProblem(steps, [...ANSWER_STEPS], [], 'steps');
  if (stepKeys !== undefined) return fail(stepKeys);
  for (const step of ANSWER_STEPS) {
    const s = steps[step];
    if (s !== 'pending' && s !== 'done' && s !== 'skipped') return fail(`steps.${step} must be pending, done or skipped`);
    if (s === 'skipped' && REQUIRED_STEPS.includes(step)) return fail(`steps.${step} is required and cannot be skipped`);
  }
  const draft = json['draft'];
  if (!isPlainObject(draft)) return fail('draft must be an object');
  const draftKeys = keysProblem(draft, [], DRAFT_KEYS, 'draft');
  if (draftKeys !== undefined) return fail(draftKeys);
  const p =
    selectionsProblem(draft as Selections) ??
    (draft['communication_style'] !== undefined ? styleProblem(draft['communication_style']) : undefined) ??
    (draft['language'] !== undefined ? languageProblem(draft['language']) : undefined) ??
    (draft['display_name'] !== undefined ? textProblem(draft['display_name'], 'display_name', MAX_DISPLAY_NAME) : undefined);
  if (p !== undefined) return fail(`draft ${p}`);
  if (steps['team'] === 'done' && draft['primary_team'] === undefined) return fail('steps.team is done but draft has no primary_team');
  if (steps['role'] === 'done' && draft['primary_role'] === undefined) return fail('steps.role is done but draft has no primary_role');
  return { ok: true, value: json as unknown as SetupState };
}

export interface Inputs {
  active: ActivePack;
  profile: DataFile<Profile>;
  state: DataFile<SetupState>;
  /** Connection states; an invalid index is reported in `errors` and counts as no entries. */
  index: DataFile<CredentialIndex>;
  /** The time connection states are judged at. */
  now: Date;
}

export async function readInputs(dataDir: string, now = new Date()): Promise<Inputs> {
  const [active, profile, state, index] = await Promise.all([
    loadActivePack(dataDir),
    readDataFile(dataDir, PROFILE_FILE, parseProfile),
    readDataFile(dataDir, SETUP_STATE_FILE, parseSetupState),
    readCredentialIndex(dataDir),
  ]);
  return { active, profile, state, index, now };
}

function allSteps(state: StepState): Record<AnswerStep, StepState> {
  return { team: state, role: state, projects: state, preferences: state, first_use: state };
}

function emptyState(pack: PackInfo, now: string): SetupState {
  return { schema_version: SCHEMA_VERSION, pack_id: pack.pack_id, organization_id: pack.organization_id, steps: allSteps('pending'), draft: {}, started_at: now, updated_at: now };
}

function draftOf(p: Profile): Draft {
  return {
    primary_team: p.primary_team,
    collaborating_teams: [...p.collaborating_teams],
    primary_role: p.primary_role,
    secondary_roles: [...p.secondary_roles],
    assigned_projects: [...p.assigned_projects],
    ...(p.responsibilities !== undefined && p.responsibilities.length > 0 ? { responsibilities: p.responsibilities.map((r) => ({ ...r })) } : {}),
    communication_style: p.communication_style,
    ...(p.language !== undefined ? { language: p.language } : {}),
    ...(p.display_name !== undefined ? { display_name: p.display_name } : {}),
  };
}

/** A re-run of setup starts from the saved profile, so nothing personal is lost; skipped optional steps stay skipped. */
function seedFromProfile(p: Profile, now: string): SetupState {
  const steps = allSteps('done');
  for (const s of p.skipped_steps ?? []) steps[s] = 'skipped';
  return { schema_version: SCHEMA_VERSION, pack_id: p.pack_id, organization_id: p.organization_id, steps, draft: draftOf(p), started_at: now, updated_at: now };
}

/**
 * Aligns a state with the active pack. Ids removed from the pack stay in the draft (their steps are
 * shown as pending until re-selected); after an organization change every team/role/project
 * selection is dropped and those steps start again, while personal preferences are kept.
 */
function rebase(state: SetupState, catalog: Catalog): { state: SetupState; reselect: Reselect[] } {
  const reselect = reselectionsFor(state.draft, state.organization_id, catalog);
  const pack = { pack_id: catalog.pack.pack_id, organization_id: catalog.pack.organization_id };
  if (state.organization_id === catalog.pack.organization_id) return { state: { ...state, ...pack }, reselect };
  const { communication_style, language, display_name } = state.draft;
  const draft: Draft = {
    ...(communication_style !== undefined ? { communication_style } : {}),
    ...(language !== undefined ? { language } : {}),
    ...(display_name !== undefined ? { display_name } : {}),
  };
  return { state: { ...state, ...pack, steps: { ...state.steps, team: 'pending', role: 'pending', projects: 'pending' }, draft }, reselect };
}

export type NextStep = 'pack' | AnswerStep | 'finish' | null;

export interface StepView {
  id: 'pack' | AnswerStep | 'connections';
  state: StepState;
  required: boolean;
  /** Derived steps are not answered: pack comes from /loom:pack-import, connections from the recorded connection states. */
  derived?: true;
  reselect?: Reselect[];
  connections?: ConnectionStatus[];
}

export type SetupStatus = 'ok' | 'no_pack' | 'pack_invalid' | 'file_invalid';

export interface SetupView {
  status: SetupStatus;
  pack: PackInfo | null;
  /** complete: a valid profile for the active pack and no setup in progress. */
  phase: 'in_progress' | 'complete';
  /** A setup re-run is in progress while the saved (valid) profile stays in effect; `setup cancel` abandons the re-run. */
  rerun: boolean;
  next_step: NextStep;
  steps: StepView[];
  /** The selections setup would save (the draft, or the saved profile when no setup is in progress). */
  selections: Draft;
  reselect: Reselect[];
  profile: Profile | null;
  profile_check: ProfileCheck | null;
  /** Completion of the saved profile in effect: present whenever a valid saved profile exists (also during a re-run). */
  completion?: Completion;
  errors: Array<PackError | Problem>;
}

export function setupView(inputs: Inputs): SetupView {
  const errors: Array<PackError | Problem> = [];
  if (inputs.active.status === 'invalid') errors.push(...inputs.active.errors);
  if (inputs.profile.kind === 'invalid') errors.push(inputs.profile.problem);
  if (inputs.state.kind === 'invalid') errors.push(inputs.state.problem);
  if (inputs.index.kind === 'invalid') errors.push(inputs.index.problem);
  const active = inputs.active.status === 'active' ? inputs.active : undefined;
  const fileInvalid = inputs.profile.kind === 'invalid' || inputs.state.kind === 'invalid';
  const status: SetupStatus = inputs.active.status === 'none' ? 'no_pack' : inputs.active.status === 'invalid' ? 'pack_invalid' : fileInvalid ? 'file_invalid' : 'ok';
  const profile = inputs.profile.kind === 'ok' ? inputs.profile.value : null;
  const view: SetupView = {
    status,
    pack: active?.catalog.pack ?? null,
    phase: 'in_progress',
    rerun: false,
    next_step: null,
    steps: [],
    selections: {},
    reselect: [],
    profile,
    profile_check: null,
    errors,
  };
  if (fileInvalid) return view;
  const stateFile = inputs.state.kind === 'ok' ? inputs.state.value : undefined;
  const epoch = new Date(0).toISOString();
  const base = stateFile ?? (profile !== null ? seedFromProfile(profile, epoch) : undefined);

  if (active === undefined) {
    const steps = base?.steps ?? allSteps('pending');
    view.steps = [
      { id: 'pack', state: 'pending', required: true, derived: true },
      ...ANSWER_STEPS.map((id): StepView => ({ id, state: steps[id], required: REQUIRED_STEPS.includes(id) })),
    ];
    view.next_step = 'pack';
    view.selections = base?.draft ?? {};
    return view;
  }

  const catalog = active.catalog;
  const { state, reselect } = rebase(base ?? emptyState(catalog.pack, epoch), catalog);
  const forced = new Set(reselect.map((r) => r.step));
  view.profile_check = profile !== null ? validateProfile(profile, catalog) : null;
  // Connections as they apply to the saved profile's work; without a valid one, every override counts.
  const applied = appliedConnections(active.modules, catalog, scopesFor(view.profile_check?.valid === true ? profile : null, catalog));
  errors.push(...unresolvedProblems(applied));
  const connections = currentConnections(applied, inputs.index, catalog.pack.organization_id, inputs.now);
  view.steps = [
    { id: 'pack', state: 'done', required: true, derived: true },
    ...ANSWER_STEPS.map((id): StepView => {
      const items = reselect.filter((r) => r.step === id);
      return { id, state: forced.has(id as Reselect['step']) ? 'pending' : state.steps[id], required: REQUIRED_STEPS.includes(id), ...(items.length > 0 ? { reselect: items } : {}) };
    }),
    // Done when no required connection is outstanding; optional ones never hold it back.
    { id: 'connections', state: connections.every((c) => !c.required || c.state === 'verified') ? 'done' : 'pending', required: connections.some((c) => c.required), derived: true, connections },
  ];
  view.selections = state.draft;
  view.reselect = reselect;
  const pending = view.steps.find((s) => !s.derived && s.state === 'pending');
  if (pending !== undefined) view.next_step = pending.id as AnswerStep;
  else if (stateFile !== undefined) view.next_step = 'finish';
  if (view.profile_check?.valid === true) {
    view.completion = completionState(connections);
    if (stateFile === undefined) view.phase = 'complete';
    else view.rerun = true;
  }
  return view;
}

export type StepAnswer =
  | { step: 'team'; primary_team: string; collaborating_teams: string[] }
  | { step: 'role'; primary_role: string; secondary_roles: string[] }
  | { step: 'projects'; skip: true }
  | { step: 'projects'; skip: false; assigned_projects: string[]; responsibilities: Responsibility[] }
  | { step: 'preferences'; skip: true }
  | { step: 'preferences'; skip: false; communication_style?: string; language?: string; display_name?: string }
  | { step: 'first_use'; skip: boolean };

export type OperationStatus = 'saved' | 'unchanged' | 'finished' | 'rejected' | 'no_pack' | 'pack_invalid' | 'file_invalid';

export interface OperationResult {
  status: OperationStatus;
  errors: Array<PackError | Problem>;
  /** Changes made on the user's behalf that they should hear about. */
  notes: string[];
  view: SetupView;
}

const problem = (rule: string, message: string, field?: string): Problem => ({ rule, message, ...(field !== undefined ? { field } : {}) });

function unknownIds(ids: readonly string[], known: ReadonlyArray<{ id: string }>, what: string, field: string): Problem[] {
  const set = new Set(known.map((k) => k.id));
  return ids
    .filter((id) => !set.has(id))
    .map((id) => problem('selection_unknown', `"${id}" is not a ${what} of the active Process Pack; choose one listed by \`loom setup options\``, field));
}

function duplicates(ids: readonly string[], field: string): Problem[] {
  return new Set(ids).size === ids.length ? [] : [problem('selection_duplicate', `${field} lists an id more than once`, field)];
}

/** Catalog and consistency checks of one answer. */
function answerProblems(a: StepAnswer, catalog: Catalog): Problem[] {
  switch (a.step) {
    case 'team':
      return [
        ...unknownIds([a.primary_team, ...a.collaborating_teams], catalog.teams, 'team', 'team'),
        ...duplicates(a.collaborating_teams, 'collaborating_teams'),
        ...(a.collaborating_teams.includes(a.primary_team) ? [problem('selection_repeated', `primary team "${a.primary_team}" must not also be a collaborating team`, 'collaborating_teams')] : []),
      ];
    case 'role':
      return [
        ...unknownIds([a.primary_role, ...a.secondary_roles], catalog.roles, 'role', 'role'),
        ...duplicates(a.secondary_roles, 'secondary_roles'),
        ...(a.secondary_roles.includes(a.primary_role) ? [problem('selection_repeated', `primary role "${a.primary_role}" must not also be a secondary role`, 'secondary_roles')] : []),
      ];
    case 'projects': {
      if (a.skip) return [];
      const p = responsibilitiesProblem(a.responsibilities, a.assigned_projects);
      return [
        ...unknownIds(a.assigned_projects, catalog.projects, 'project', 'assigned_projects'),
        ...duplicates(a.assigned_projects, 'assigned_projects'),
        ...(p !== undefined ? [problem('responsibility_invalid', p, 'responsibilities')] : []),
      ];
    }
    case 'preferences': {
      if (a.skip) return [];
      const p =
        (a.communication_style !== undefined ? styleProblem(a.communication_style) : undefined) ??
        (a.language !== undefined ? languageProblem(a.language) : undefined) ??
        (a.display_name !== undefined ? textProblem(a.display_name, 'display_name', MAX_DISPLAY_NAME) : undefined);
      return p !== undefined ? [problem('preference_invalid', p, 'preferences')] : [];
    }
    case 'first_use':
      return [];
  }
}

function applyAnswer(draft: Draft, a: StepAnswer, catalog: Catalog): Draft {
  const next: Draft = structuredClone(draft);
  switch (a.step) {
    case 'team':
      next.primary_team = a.primary_team;
      next.collaborating_teams = [...a.collaborating_teams];
      break;
    case 'role':
      next.primary_role = a.primary_role;
      next.secondary_roles = [...a.secondary_roles];
      break;
    case 'projects': {
      // Skipping keeps earlier selections but drops ids the active pack no longer has.
      const known = new Set(catalog.projects.map((p) => p.id));
      next.assigned_projects = a.skip ? (next.assigned_projects ?? []).filter((id) => known.has(id)) : [...a.assigned_projects];
      const kept = (a.skip ? (next.responsibilities ?? []) : a.responsibilities).filter((r) => next.assigned_projects?.includes(r.project));
      if (kept.length > 0) next.responsibilities = kept.map((r) => ({ ...r }));
      else delete next.responsibilities;
      break;
    }
    case 'preferences':
      // Values the answer does not mention keep their current value (a re-run never drops them).
      if (a.skip) break;
      next.communication_style = (a.communication_style as CommunicationStyle | undefined) ?? next.communication_style ?? DEFAULT_STYLE;
      if (a.language !== undefined) next.language = a.language;
      if (a.display_name !== undefined) next.display_name = a.display_name;
      break;
    case 'first_use':
      break;
  }
  return next;
}

type Ready = { ok: true; inputs: Inputs; active: Extract<ActivePack, { status: 'active' }> } | { ok: false; result: OperationResult };

/** Every write needs a verified active pack and readable data files (a broken file is reported, never replaced). */
function requireUsable(inputs: Inputs): Ready {
  const view = setupView(inputs);
  if (inputs.active.status !== 'active') {
    const status = inputs.active.status === 'none' ? 'no_pack' : 'pack_invalid';
    const errors = inputs.active.status === 'none' ? [problem('no_active_pack', 'no Process Pack is active; install the approved pack first (/loom:pack-import)')] : view.errors;
    return { ok: false, result: { status, errors, notes: [], view } };
  }
  if (view.status === 'file_invalid') return { ok: false, result: { status: 'file_invalid', errors: view.errors, notes: [], view } };
  return { ok: true, inputs, active: inputs.active };
}

function rejected(inputs: Inputs, errors: Problem[]): OperationResult {
  return { status: 'rejected', errors, notes: [], view: setupView(inputs) };
}

/** A failed write (permissions, full disk, a directory in the way) is a reported problem, not a crash. */
function writeFailed(inputs: Inputs, name: string, err: unknown): OperationResult {
  return rejected(inputs, [problem('write_failed', `${name} could not be written: ${(err as Error).message}; nothing else was changed`)]);
}

export async function answerStep(dataDir: string, answer: StepAnswer, now = new Date()): Promise<OperationResult> {
  const ready = requireUsable(await readInputs(dataDir));
  if (!ready.ok) return ready.result;
  const { inputs, active } = ready;
  const catalog = active.catalog;
  const problems = answerProblems(answer, catalog);
  if (problems.length > 0) return rejected(inputs, problems);
  const stamp = now.toISOString();
  const existing = inputs.state.kind === 'ok' ? inputs.state.value : inputs.profile.kind === 'ok' ? seedFromProfile(inputs.profile.value, stamp) : emptyState(catalog.pack, stamp);
  const base = rebase(existing, catalog).state;
  const draft = applyAnswer(base.draft, answer, catalog);
  const structural = selectionsProblem(draft);
  if (structural !== undefined) return rejected(inputs, [problem('selection_invalid', structural)]);
  const skipped = 'skip' in answer && answer.skip;
  const state: SetupState = { ...base, draft, steps: { ...base.steps, [answer.step]: skipped ? 'skipped' : 'done' }, updated_at: stamp };
  try {
    await writeDataFile(dataDir, SETUP_STATE_FILE, state);
  } catch (err) {
    return writeFailed(inputs, SETUP_STATE_FILE, err);
  }
  return { status: 'saved', errors: [], notes: [], view: setupView({ ...inputs, state: { kind: 'ok', value: state } }) };
}

function comparable(p: Profile): Record<string, unknown> {
  const { profile_version: _version, ...rest } = p;
  if (rest.responsibilities !== undefined && rest.responsibilities.length === 0) delete rest.responsibilities;
  return rest;
}

/** Writes `next` unless it equals `current` (apart from profile_version); the version grows by one per saved change. */
async function saveProfile(dataDir: string, current: Profile | undefined, next: Omit<Profile, 'profile_version'>): Promise<{ profile: Profile; changed: boolean }> {
  if (current !== undefined && jsonEqual(comparable({ ...next, profile_version: current.profile_version }), comparable(current))) return { profile: current, changed: false };
  const profile: Profile = { ...next, profile_version: (current?.profile_version ?? 0) + 1 };
  const parsed = parseProfile(profile);
  if (!parsed.ok) throw new Error(`refusing to write an invalid profile: ${parsed.message}`);
  await writeDataFile(dataDir, PROFILE_FILE, profile);
  return { profile, changed: true };
}

function reselectProblems(items: Reselect[]): Problem[] {
  return items.map((r) =>
    problem(
      'reselect_required',
      r.reason === 'organization_changed'
        ? `${r.field} "${r.id}" belongs to another organization; re-select the ${r.step} step for the active pack`
        : `${r.field} "${r.id}" is no longer in the active Process Pack; re-select the ${r.step} step`,
      r.field,
    ),
  );
}

export async function finishSetup(dataDir: string): Promise<OperationResult> {
  const ready = requireUsable(await readInputs(dataDir));
  if (!ready.ok) return ready.result;
  const { inputs, active } = ready;
  const catalog = active.catalog;
  const current = inputs.profile.kind === 'ok' ? inputs.profile.value : undefined;
  if (inputs.state.kind !== 'ok') {
    if (current === undefined) return rejected(inputs, [problem('setup_incomplete', 'setup has not started: answer the team and role steps first')]);
    const check = validateProfile(current, catalog);
    if (!check.valid) return rejected(inputs, reselectProblems(check.reselect));
    return { status: 'unchanged', errors: [], notes: [], view: setupView(inputs) };
  }
  const { state, reselect } = rebase(inputs.state.value, catalog);
  const missing = REQUIRED_STEPS.filter((s) => (s === 'team' ? state.draft.primary_team : state.draft.primary_role) === undefined);
  const problems = [
    ...missing.map((s) => problem('required_step_missing', `the ${s} step is required before finishing`, s)),
    ...reselectProblems(state.organization_id === inputs.state.value.organization_id ? reselect : []),
  ];
  if (problems.length > 0) return rejected(inputs, problems);
  const d = state.draft;
  const next: Omit<Profile, 'profile_version'> = {
    schema_version: SCHEMA_VERSION,
    pack_id: catalog.pack.pack_id,
    organization_id: catalog.pack.organization_id,
    ...(d.display_name !== undefined ? { display_name: d.display_name } : {}),
    primary_team: d.primary_team as string,
    collaborating_teams: d.collaborating_teams ?? [],
    primary_role: d.primary_role as string,
    secondary_roles: d.secondary_roles ?? [],
    assigned_projects: d.assigned_projects ?? [],
    ...(d.responsibilities !== undefined && d.responsibilities.length > 0 ? { responsibilities: d.responsibilities } : {}),
    communication_style: d.communication_style ?? DEFAULT_STYLE,
    ...(d.language !== undefined ? { language: d.language } : {}),
  };
  // Optional steps the user skipped or never reached stay skipped in later re-runs.
  const skipped = OPTIONAL_STEPS.filter((s) => state.steps[s] !== 'done');
  if (skipped.length > 0) next.skipped_steps = skipped;
  let saved: { profile: Profile; changed: boolean };
  try {
    saved = await saveProfile(dataDir, current, next);
  } catch (err) {
    return writeFailed(inputs, PROFILE_FILE, err);
  }
  const removed = await removeDataFile(dataDir, SETUP_STATE_FILE);
  const left = typeof removed === 'object';
  return {
    status: saved.changed ? 'finished' : 'unchanged',
    errors: left ? [removed] : [],
    notes: left ? ['the profile was saved, but the setup progress file could not be removed (see errors)'] : [],
    view: setupView({ ...inputs, profile: { kind: 'ok', value: saved.profile }, state: left ? inputs.state : { kind: 'missing' } }),
  };
}

/** Removes profile.json and setup-state.json only; never the pack, the trust store or anything else. */
export async function resetSetup(dataDir: string): Promise<{ removed: string[]; problems: Problem[] }> {
  const removed: string[] = [];
  const problems: Problem[] = [];
  for (const name of [PROFILE_FILE, SETUP_STATE_FILE]) {
    const r = await removeDataFile(dataDir, name);
    if (r === 'removed') removed.push(name);
    else if (r !== 'missing') problems.push(r);
  }
  return { removed, problems };
}

/** Abandons a running setup (removes setup-state.json only); a saved profile stays in effect unchanged. */
export async function cancelSetup(dataDir: string): Promise<{ removed: string[]; problems: Problem[] }> {
  const r = await removeDataFile(dataDir, SETUP_STATE_FILE);
  return { removed: r === 'removed' ? [SETUP_STATE_FILE] : [], problems: typeof r === 'object' ? [r] : [] };
}

export const CLEARABLE = ['collaborating_teams', 'secondary_roles', 'assigned_projects', 'responsibilities', 'language', 'display_name'] as const;
export type Clearable = (typeof CLEARABLE)[number];

export interface ProfileChanges {
  primary_team?: string;
  collaborating_teams?: string[];
  primary_role?: string;
  secondary_roles?: string[];
  assigned_projects?: string[];
  responsibilities?: Responsibility[];
  communication_style?: string;
  language?: string;
  display_name?: string;
  clear?: Clearable[];
}

/**
 * Partial update of a finished profile (team move, role or project change, style): validated
 * against the active pack; the pack is not re-imported. profile_version grows by one per change.
 */
export async function setProfile(dataDir: string, changes: ProfileChanges): Promise<OperationResult> {
  const ready = requireUsable(await readInputs(dataDir));
  if (!ready.ok) return ready.result;
  const { inputs, active } = ready;
  const catalog = active.catalog;
  if (inputs.state.kind === 'ok') return rejected(inputs, [problem('setup_in_progress', 'a setup is in progress; finish it (or answer the step there) before changing the profile')]);
  if (inputs.profile.kind !== 'ok') return rejected(inputs, [problem('no_profile', 'there is no profile yet; finish setup first (/loom:setup)')]);
  const current = inputs.profile.value;
  if (current.organization_id !== catalog.pack.organization_id) {
    return rejected(inputs, [problem('organization_changed', 'the profile belongs to another organization than the active pack; choose team, role and projects again with /loom:setup')]);
  }
  const next: Profile = { ...structuredClone(current), pack_id: catalog.pack.pack_id };
  const notes: string[] = [];
  for (const field of changes.clear ?? []) {
    if (field === 'language' || field === 'display_name' || field === 'responsibilities') delete next[field];
    else next[field] = [];
  }
  const { clear: _clear, ...values } = changes;
  for (const [key, value] of Object.entries(values)) if (value !== undefined) (next as unknown as Record<string, unknown>)[key] = value;
  const assigned = next.assigned_projects;
  const dropped = (next.responsibilities ?? []).filter((r) => !assigned.includes(r.project));
  if (dropped.length > 0 && changes.responsibilities === undefined) {
    next.responsibilities = (next.responsibilities ?? []).filter((r) => assigned.includes(r.project));
    notes.push(`removed the responsibilities of projects that are no longer assigned: ${dropped.map((r) => r.project).join(', ')}`);
  }
  if (next.responsibilities !== undefined && next.responsibilities.length === 0) delete next.responsibilities;
  // Setting projects or preferences here answers that optional step.
  const touched = (fields: Array<keyof ProfileChanges>): boolean => fields.some((f) => changes[f] !== undefined) || (changes.clear ?? []).some((c) => fields.includes(c));
  const answered = new Set<OptionalStep>([
    ...(touched(['assigned_projects', 'responsibilities']) ? (['projects'] as const) : []),
    ...(touched(['communication_style', 'language', 'display_name']) ? (['preferences'] as const) : []),
  ]);
  const skippedSteps = (next.skipped_steps ?? []).filter((s) => !answered.has(s));
  if (skippedSteps.length > 0) next.skipped_steps = skippedSteps;
  else delete next.skipped_steps;
  const parsed = parseProfile(next);
  if (!parsed.ok) return rejected(inputs, [problem('profile_invalid', parsed.message)]);
  const stale = reselectionsFor(next, next.organization_id, catalog);
  if (stale.length > 0) return rejected(inputs, reselectProblems(stale));
  const { profile_version: _v, ...rest } = next;
  let saved: { profile: Profile; changed: boolean };
  try {
    saved = await saveProfile(dataDir, current, rest);
  } catch (err) {
    return writeFailed(inputs, PROFILE_FILE, err);
  }
  return { status: saved.changed ? 'saved' : 'unchanged', errors: [], notes, view: setupView({ ...inputs, profile: { kind: 'ok', value: saved.profile } }) };
}

