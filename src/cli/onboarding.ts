// loom setup|profile|context|guide: onboarding and context commands. Every option comes from the
// verified active pack; JSON output carries everything the setup/help skills need.
import { applies } from '../pack/override.ts';
import type { PackModule } from '../pack/types.ts';
import { listMandatoryRules, resolveBaseContext, resolveRolePerspective, roleLines } from '../context/base.ts';
import { workScope, type WorkScope } from '../context/scope.ts';
import { COMMUNICATION_STYLES, type Catalog, type GuideOption } from '../profile/catalog.ts';
import { validateProfile, type Profile, type Responsibility, type Selections } from '../profile/profile.ts';
import {
  ANSWER_STEPS,
  answerStep,
  cancelSetup,
  CLEARABLE,
  finishSetup,
  readInputs,
  resetSetup,
  setProfile,
  setupView,
  type AnswerStep,
  type Clearable,
  type Inputs,
  type OperationResult,
  type ProfileChanges,
  type SetupView,
  type StepAnswer,
} from '../profile/setup.ts';
import { humanText, jsonText } from '../text.ts';
import { allowOnly, resolveDataDir, UsageError, type Flag, type Values } from './args.ts';
import { formatList } from './pack.ts';

type Result = { text: string; code: number };

function out(json: boolean, value: unknown, lines: string[], ok: boolean): Result {
  return { text: json ? jsonText(value) : humanText(lines), code: ok ? 0 : 1 };
}

function packLine(view: SetupView): string {
  const p = view.pack;
  if (p === null) return view.status === 'pack_invalid' ? 'Pack: the active Process Pack failed verification' : 'Pack: none installed (use /loom:pack-import)';
  return `Pack: ${p.pack_id} "${p.title}" (organization ${p.organization_id}, release ${p.release_sequence})`;
}

function setupLines(view: SetupView): string[] {
  const lines = [packLine(view)];
  if (view.status === 'file_invalid') lines.push('Setup: a LOOM data file is damaged; nothing was changed');
  else lines.push(`Setup: ${view.phase === 'complete' ? 'complete' : 'in progress'}${view.next_step !== null ? ` — next step: ${view.next_step}` : ''}`);
  if (view.steps.length > 0) lines.push(`Steps: ${view.steps.map((s) => `${s.id} ${s.state}`).join(', ')}`);
  const connections = view.steps.find((s) => s.id === 'connections')?.connections ?? [];
  if (connections.length > 0) {
    lines.push('Connections:', ...connections.map((c) => `  - ${c.id} (${c.provider}, ${c.required ? 'required' : 'optional'}): ${c.connection_state}${c.stale ? ' (stale)' : ''}; next: ${c.next_action}`));
  }
  for (const r of view.reselect) lines.push(`Re-select (${r.step}): ${r.field} ${r.id} — ${r.reason === 'removed' ? 'no longer in the active pack' : 'belongs to another organization'}`);
  if (view.completion !== undefined) {
    lines.push(`Completion: ${view.completion.state}`);
    lines.push(...view.completion.reasons.map((r) => `  - ${r}`), ...view.completion.limitations.map((l) => `  - limitation: ${l}`));
  }
  lines.push(...formatList('Errors', view.errors));
  return lines;
}

function operationOutput(json: boolean, command: string, r: OperationResult, extra: Record<string, unknown> = {}): Result {
  const ok = r.status === 'saved' || r.status === 'unchanged' || r.status === 'finished';
  const value = { status: r.status, errors: r.errors, notes: r.notes, ...extra, setup: r.view };
  const lines = [`${command}: ${r.status}`, ...r.notes.map((n) => `Note: ${n}`), ...formatList('Errors', r.errors), ...setupLines(r.view)];
  return out(json, value, lines, ok);
}

function parseResponsibility(raw: string): Responsibility {
  const at = raw.indexOf('=');
  if (at <= 0) throw new UsageError(`--responsibility must be <project-id>=<text>, got "${raw}"`);
  return { project: raw.slice(0, at).trim(), scope: raw.slice(at + 1).trim() };
}

function single(values: string[] | undefined, flag: string): string | undefined {
  if (values !== undefined && values.length > 1) throw new UsageError(`--${flag} can be given only once here`);
  return values?.[0];
}

function stepAnswer(step: AnswerStep, v: Values): StepAnswer {
  const command = `setup answer ${step}`;
  switch (step) {
    case 'team':
      allowOnly(v, ['primary-team', 'collaborating-team'], command);
      if (v['primary-team'] === undefined) throw new UsageError('setup answer team needs --primary-team <team-id>');
      return { step, primary_team: v['primary-team'], collaborating_teams: v['collaborating-team'] ?? [] };
    case 'role':
      allowOnly(v, ['primary-role', 'secondary-role'], command);
      if (v['primary-role'] === undefined) throw new UsageError('setup answer role needs --primary-role <role-id>');
      return { step, primary_role: v['primary-role'], secondary_roles: v['secondary-role'] ?? [] };
    case 'projects':
      allowOnly(v, ['project', 'responsibility', 'skip'], command);
      if (v.skip) {
        if (v.project !== undefined || v.responsibility !== undefined) throw new UsageError('--skip cannot be combined with --project or --responsibility');
        return { step, skip: true };
      }
      return { step, skip: false, assigned_projects: v.project ?? [], responsibilities: (v.responsibility ?? []).map(parseResponsibility) };
    case 'preferences':
      allowOnly(v, ['style', 'language', 'display-name', 'skip'], command);
      if (v.skip) {
        if (v.style !== undefined || v.language !== undefined || v['display-name'] !== undefined) throw new UsageError('--skip cannot be combined with preference values');
        return { step, skip: true };
      }
      return {
        step,
        skip: false,
        ...(v.style !== undefined ? { communication_style: v.style } : {}),
        ...(v.language !== undefined ? { language: v.language } : {}),
        ...(v['display-name'] !== undefined ? { display_name: v['display-name'].trim() } : {}),
      };
    case 'first_use':
      allowOnly(v, ['shown', 'skip'], command);
      if (v.shown === v.skip) throw new UsageError('setup answer first_use needs exactly one of --shown or --skip');
      return { step, skip: v.skip };
  }
}

const CLEAR_FLAG: Record<Clearable, Flag> = {
  collaborating_teams: 'collaborating-team',
  secondary_roles: 'secondary-role',
  assigned_projects: 'project',
  responsibilities: 'responsibility',
  language: 'language',
  display_name: 'display-name',
};

function profileChanges(v: Values): ProfileChanges {
  allowOnly(v, ['primary-team', 'collaborating-team', 'primary-role', 'secondary-role', 'project', 'responsibility', 'style', 'language', 'display-name', 'clear'], 'profile set');
  const clear = (v.clear ?? []).map((field) => {
    if (!CLEARABLE.includes(field as Clearable)) throw new UsageError(`--clear accepts ${CLEARABLE.join(', ')}; got "${field}"`);
    const flag = CLEAR_FLAG[field as Clearable];
    if (v[flag] !== undefined) throw new UsageError(`--clear ${field} cannot be combined with --${flag}`);
    return field as Clearable;
  });
  const changes: ProfileChanges = {
    ...(v['primary-team'] !== undefined ? { primary_team: v['primary-team'] } : {}),
    ...(v['collaborating-team'] !== undefined ? { collaborating_teams: v['collaborating-team'] } : {}),
    ...(v['primary-role'] !== undefined ? { primary_role: v['primary-role'] } : {}),
    ...(v['secondary-role'] !== undefined ? { secondary_roles: v['secondary-role'] } : {}),
    ...(v.project !== undefined ? { assigned_projects: v.project } : {}),
    ...(v.responsibility !== undefined ? { responsibilities: v.responsibility.map(parseResponsibility) } : {}),
    ...(v.style !== undefined ? { communication_style: v.style } : {}),
    ...(v.language !== undefined ? { language: v.language } : {}),
    ...(v['display-name'] !== undefined ? { display_name: v['display-name'].trim() } : {}),
    ...(clear.length > 0 ? { clear } : {}),
  };
  if (Object.keys(changes).length === 0) throw new UsageError('profile set needs at least one change (see --help)');
  return changes;
}

function catalogOf(inputs: Inputs): Catalog | undefined {
  return inputs.active.status === 'active' ? inputs.active.catalog : undefined;
}

/** Guides that concern the user: company-wide ones plus those of their teams, roles and projects (company-wide only without selections). */
function guidesFor(catalog: Catalog, s: Selections | null): GuideOption[] {
  const one = (id: string | undefined): string[] => (id === undefined ? [] : [id]);
  const teams = s === null ? [] : [...one(s.primary_team), ...(s.collaborating_teams ?? [])];
  const roles = s === null ? [] : [...one(s.primary_role), ...(s.secondary_roles ?? [])];
  const projects = s === null ? [] : (s.assigned_projects ?? []);
  return catalog.guides.filter((g) => {
    const m = { scope: g.scope } as PackModule;
    return applies(m, undefined, undefined, roles) || teams.some((t) => applies(m, t, undefined, [])) || projects.some((pr) => applies(m, undefined, pr, []));
  });
}

function profileSummary(catalog: Catalog, p: Profile): Record<string, unknown> {
  const team = (id: string) => ({ id, name: catalog.teams.find((t) => t.id === id)?.name ?? null });
  const role = (id: string) => ({ id, name: catalog.roles.find((r) => r.id === id)?.name ?? null });
  const project = (id: string) => {
    const found = catalog.projects.find((x) => x.id === id);
    return { id, name: found?.name ?? null, jira_issue_key: found?.jira_issue_key ?? null, team_ref: found?.team_ref ?? null };
  };
  const style = catalog.styles.find((s) => s.id === p.communication_style);
  return {
    display_name: p.display_name ?? null,
    primary_team: team(p.primary_team),
    collaborating_teams: p.collaborating_teams.map(team),
    primary_role: role(p.primary_role),
    secondary_roles: p.secondary_roles.map(role),
    assigned_projects: p.assigned_projects.map(project),
    responsibilities: p.responsibilities ?? [],
    communication_style: { id: p.communication_style, name: style?.name ?? null },
    language: p.language ?? null,
    profile_version: p.profile_version,
  };
}

function scopeLines(scope: WorkScope | null): string[] {
  if (scope === null) return ['Work scope: not available (no valid profile for the active pack)'];
  if (scope.status === 'resolved') return [`Work scope: team ${scope.team}${scope.project !== undefined ? ` (owner of project ${scope.project})` : ' (given explicitly)'}; roles ${scope.roles.join(', ') || '-'}`];
  if (scope.status === 'needs_confirmation') return [`Work scope: needs confirmation — which team owns the current work? candidates: ${scope.candidates.join(', ') || '-'}`];
  return ['Work scope: rejected', ...formatList('Errors', scope.errors)];
}

export const ONBOARDING_GROUPS = new Set(['setup', 'profile', 'context', 'guide', 'role']);

export async function runOnboarding(group: string, command: string | undefined, args: string[], v: Values): Promise<Result> {
  const name = `${group} ${command ?? ''}`.trim();
  const json = v.json;
  const noArgs = (): void => {
    if (args.length > 0) throw new UsageError(`unexpected argument "${args[0]}"`);
  };

  if (group === 'setup' && command === 'answer') {
    const raw = args[0];
    const step = raw === 'first-use' ? 'first_use' : raw;
    if (step === undefined || !ANSWER_STEPS.includes(step as AnswerStep)) throw new UsageError(`setup answer needs a step: ${ANSWER_STEPS.join(', ')}`);
    if (args.length > 1) throw new UsageError(`unexpected argument "${args[1]}"`);
    const answer = stepAnswer(step as AnswerStep, v);
    const dataDir = resolveDataDir(v['data-dir'], true) as string;
    return operationOutput(json, `setup answer ${step}`, await answerStep(dataDir, answer), { step });
  }

  if (group === 'role' && command === 'show') {
    if (args[0] === undefined) throw new UsageError('role show needs a role id (the primary or a secondary role of the profile)');
    if (args.length > 1) throw new UsageError(`unexpected argument "${args[1]}"`);
    allowOnly(v, [], 'role show');
    return roleShow(json, resolveDataDir(v['data-dir'], true) as string, args[0]);
  }

  noArgs();
  const key = `${group} ${command}`;
  const known = ['setup status', 'setup options', 'setup finish', 'setup reset', 'setup cancel', 'profile show', 'profile set', 'context show', 'guide show'];
  if (!known.includes(key)) throw new UsageError(`unknown command "${name}"`);
  if (key === 'profile set') {
    const changes = profileChanges(v);
    const dataDir = resolveDataDir(v['data-dir'], true) as string;
    const r = await setProfile(dataDir, changes);
    return operationOutput(json, 'profile set', r, { profile: r.view.profile, check: r.view.profile_check });
  }
  allowOnly(v, key === 'setup reset' ? ['confirm'] : key === 'context show' ? ['project', 'team'] : [], key);
  const dataDir = resolveDataDir(v['data-dir'], true) as string;

  if (key === 'setup reset' || key === 'setup cancel') {
    if (key === 'setup reset' && !v.confirm) throw new UsageError('setup reset removes your profile and setup progress (never the pack or trust store); pass --confirm to do it');
    const r = key === 'setup reset' ? await resetSetup(dataDir) : await cancelSetup(dataDir);
    const ok = r.problems.length === 0;
    const done = key === 'setup reset' ? 'reset' : 'cancelled';
    const lines = [`${key}: ${ok ? done : 'not completed'}; removed ${r.removed.length > 0 ? r.removed.join(', ') : 'nothing'}`, ...formatList('Errors', r.problems)];
    return out(json, { status: ok ? done : 'rejected', removed: r.removed, errors: r.problems }, lines, ok);
  }
  if (key === 'setup finish') {
    const r = await finishSetup(dataDir);
    return operationOutput(json, 'setup finish', r, { profile: r.view.profile, completion: r.view.completion ?? null });
  }

  const inputs = await readInputs(dataDir);
  const view = setupView(inputs);
  const catalog = catalogOf(inputs);
  const packOk = catalog !== undefined;

  if (key === 'setup status') return out(json, view, setupLines(view), view.status === 'ok');

  if (key === 'setup options') {
    // first_use shows only the guides that concern the current selections (as guide show does).
    const options = catalog !== undefined ? { ...catalog, guides: guidesFor(catalog, view.selections) } : null;
    const value = { status: packOk ? 'ok' : view.status, pack: catalog?.pack ?? null, options, errors: view.errors };
    const lines = [packLine(view)];
    if (catalog !== undefined) {
      lines.push('Teams:', ...catalog.teams.map((t) => `  - ${t.id}: ${t.name} — ${t.description}`));
      lines.push('Roles:', ...catalog.roles.map((r) => `  - ${r.id}: ${r.name} — ${r.description}`));
      lines.push('Projects:', ...catalog.projects.map((p) => `  - ${p.id}: ${p.jira_issue_key} ${p.name} (team ${p.team_ref})`));
      lines.push(`Communication styles (example question: ${catalog.style_question}):`, ...catalog.styles.map((s) => `  - ${s.id}${s.default ? ' (default)' : ''}: ${s.name} — ${s.example}`));
      lines.push('Connections:', ...catalog.connections.map((c) => `  - ${c.id}: ${c.provider}${c.required ? ' (required)' : ' (optional)'}`));
    }
    lines.push(...formatList('Errors', view.errors));
    return out(json, value, lines, packOk);
  }

  const profile = inputs.profile.kind === 'ok' ? inputs.profile.value : null;
  if (key === 'profile show') {
    const check = profile !== null && catalog !== undefined ? validateProfile(profile, catalog) : null;
    const status = inputs.profile.kind === 'invalid' ? 'file_invalid' : profile === null ? 'none' : 'ok';
    const errors = inputs.profile.kind === 'invalid' ? [inputs.profile.problem] : [];
    const lines = profile === null ? [status === 'none' ? 'No profile yet (use /loom:setup)' : 'The profile file is damaged', ...formatList('Errors', errors)] : [
      `Profile version ${profile.profile_version} for pack ${profile.pack_id} (organization ${profile.organization_id})`,
      `Team: ${profile.primary_team}${profile.collaborating_teams.length > 0 ? `; collaborating: ${profile.collaborating_teams.join(', ')}` : ''}`,
      `Role: ${profile.primary_role}${profile.secondary_roles.length > 0 ? `; secondary: ${profile.secondary_roles.join(', ')}` : ''}`,
      `Projects: ${profile.assigned_projects.join(', ') || '-'}`,
      ...(profile.responsibilities ?? []).map((r) => `  - ${r.project}: ${r.scope}`),
      `Style: ${profile.communication_style}; language: ${profile.language ?? '-'}; display name: ${profile.display_name ?? '-'}`,
      ...(check !== null && !check.valid ? ['Needs re-selection: ' + check.reselect.map((r) => `${r.field} ${r.id}`).join(', ')] : []),
    ];
    return out(json, { status, profile, check, summary: profile !== null && catalog !== undefined ? profileSummary(catalog, profile) : null, errors }, lines, status === 'ok');
  }

  if (key === 'context show') {
    const baseContext = resolveBaseContext({ active: inputs.active, profile: inputs.profile });
    const project = single(v.project, 'project');
    const usable = profile !== null && catalog !== undefined && !validateProfile(profile, catalog).organization_changed;
    const scope = usable ? workScope(profile, { ...(project !== undefined ? { project } : {}), ...(v.team !== undefined ? { team: v.team } : {}) }, catalog) : null;
    const rejected = scope?.status === 'rejected';
    const value = { status: rejected ? 'rejected' : 'ok', base_context: baseContext, base_context_chars: baseContext.length, scope, errors: rejected ? scope.errors : [] };
    return out(json, value, [...baseContext.split('\n'), '', ...scopeLines(scope)], !rejected);
  }

  // guide show: what LOOM does for this user, the pack's guides and rules, and how to change things (help skill).
  const guides = catalog !== undefined ? guidesFor(catalog, view.profile_check?.organization_changed === false ? profile : null) : [];
  const rules = inputs.active.status === 'active' ? listMandatoryRules(inputs.active.modules) : null;
  const value = {
    status: packOk ? 'ok' : view.status,
    pack: catalog?.pack ?? null,
    guides,
    profile: profile !== null && catalog !== undefined ? profileSummary(catalog, profile) : null,
    setup: { status: view.status, phase: view.phase, rerun: view.rerun, next_step: view.next_step, reselect: view.reselect },
    completion: view.completion ?? null,
    styles: COMMUNICATION_STYLES,
    mandatory_rules: rules,
    errors: view.errors,
  };
  const lines = [...setupLines(view)];
  if (rules !== null) {
    lines.push(`Mandatory company rules: ${rules.total} (${rules.loaded_at_session_start} loaded at session start${rules.shortened_at_session_start > 0 ? `, ${rules.shortened_at_session_start} of them shortened` : ''})`);
    lines.push(...rules.listed.map((r) => `  - ${r}`), ...(rules.not_listed > 0 ? [`  ... and ${rules.not_listed} more not listed (output limit)`] : []));
  }
  for (const g of guides) {
    lines.push(`Guide: ${g.title} — ${g.description}`, ...g.steps.map((s, i) => `  ${i + 1}. ${s}`), ...g.examples.map((e) => `  example: ${e}`));
  }
  return out(json, value, lines, packOk);
}

/** loom role show <role-id>: the core perspective of one of the profile's roles, resolved and sanitized like the base context. */
async function roleShow(json: boolean, dataDir: string, roleId: string): Promise<Result> {
  const inputs = await readInputs(dataDir);
  const view = setupView(inputs);
  const fail = (status: string, errors: Array<{ rule: string; message: string }>): Result =>
    out(json, { status, role: null, text: null, errors }, [`role show: ${status}`, ...formatList('Errors', errors)], false);
  if (inputs.active.status !== 'active') return fail(view.status, view.errors);
  if (inputs.profile.kind === 'invalid') return fail('file_invalid', [inputs.profile.problem]);
  if (inputs.profile.kind === 'missing') return fail('no_profile', [{ rule: 'no_profile', message: 'there is no profile yet; finish setup first (/loom:setup)' }]);
  const { catalog, modules } = inputs.active;
  const profile = inputs.profile.value;
  const check = validateProfile(profile, catalog);
  if (check.organization_changed) return fail('rejected', [{ rule: 'organization_changed', message: 'the profile belongs to another organization than the active pack; run /loom:setup again' }]);
  const primary = roleId === profile.primary_role;
  if (!primary && !profile.secondary_roles.includes(roleId)) {
    return fail('rejected', [{ rule: 'role_not_selected', message: `"${roleId}" is not the primary or a secondary role of the profile; only those perspectives are shown` }]);
  }
  if (!catalog.roles.some((r) => r.id === roleId)) return fail('rejected', [{ rule: 'reselect_required', message: `"${roleId}" is no longer in the active Process Pack; re-select it with /loom:setup` }]);
  const r = resolveRolePerspective(modules, catalog, profile, roleId);
  if (!r.ok) return fail('rejected', [{ rule: 'role_unresolved', message: `the perspective of "${roleId}" could not be resolved for your team (${r.why})` }]);
  const lines = roleLines(primary ? 'Primary role perspective' : 'Secondary role perspective', r.role, 4000, 1000);
  return out(json, { status: 'ok', role: r.role, text: lines.join('\n'), errors: [] }, lines, true);
}
