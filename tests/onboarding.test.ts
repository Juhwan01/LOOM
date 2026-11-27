// Onboarding: catalog from the verified active pack, resumable setup, strict user data files,
// re-selection after pack changes, profile updates and the completion state.
import assert from 'node:assert/strict';
import { chmod, lstat, lutimes, mkdir, readFile, readdir, rm, stat, symlink, utimes, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { loadActivePack } from '../src/profile/catalog.ts';
import { completionState, type ConnectionStatus } from '../src/profile/completion.ts';
import { MAX_DATA_FILE_BYTES, PROFILE_FILE, SETUP_STATE_FILE, writeDataFile } from '../src/profile/files.ts';
import { validateProfile, type Profile } from '../src/profile/profile.ts';
import { answerStep, cancelSetup, finishSetup, readInputs, resetSetup, setProfile, setupView, type OperationResult } from '../src/profile/setup.ts';
import {
  activatablePack,
  activatableVariant,
  installPack,
  mkfifo,
  mutateManifest,
  mutateModule,
  newSigner,
  readJson,
  readModule,
  removeModule,
  tempDir,
  treeDigest,
  trustedDataDir,
  writeModule,
} from './helpers.ts';

const signer = newSigner('onboarding-key');

async function activeDataDir(t: TestContext, pack?: string): Promise<string> {
  const dataDir = await trustedDataDir(t, [signer]);
  await installPack(pack ?? (await activatablePack(t, signer, 1)), dataDir);
  return dataDir;
}

async function view(dataDir: string) {
  return setupView(await readInputs(dataDir));
}

function rules(r: OperationResult): string[] {
  return r.errors.map((e) => e.rule);
}

function ok(r: OperationResult, status = 'saved'): OperationResult {
  assert.equal(r.status, status, JSON.stringify(r.errors));
  return r;
}

async function finishedProfile(dataDir: string, extra: { style?: string; language?: string } = {}): Promise<Profile> {
  ok(await answerStep(dataDir, { step: 'team', primary_team: 'product', collaborating_teams: ['engineering'] }));
  ok(await answerStep(dataDir, { step: 'role', primary_role: 'role.qa', secondary_roles: ['role.backend-engineer'] }));
  ok(await answerStep(dataDir, { step: 'projects', skip: false, assigned_projects: ['project.example'], responsibilities: [{ project: 'project.example', scope: 'Checkout QA' }] }));
  ok(
    await answerStep(dataDir, {
      step: 'preferences',
      skip: false,
      ...(extra.style !== undefined ? { communication_style: extra.style } : {}),
      ...(extra.language !== undefined ? { language: extra.language } : {}),
    }),
  );
  ok(await answerStep(dataDir, { step: 'first_use', skip: false }));
  const r = ok(await finishSetup(dataDir), 'finished');
  assert.ok(r.view.profile !== null);
  return r.view.profile;
}

/** Release 1 adds project.extra (team engineering); release 2 removes it, team engineering and role.ai-engineer. */
async function extraProjectPack(t: TestContext): Promise<string> {
  return activatableVariant(t, signer, 1, async (dir) => {
    const project = await readModule(dir, 'project.example');
    await writeModule(dir, { ...project, id: 'project.extra', data: { ...project.data, name: 'Extra Project', team_ref: 'engineering', jira_issue_key: 'ENG-7' } });
  });
}

async function shrunkPack(t: TestContext): Promise<string> {
  return activatableVariant(t, signer, 2, async (dir) => {
    await mutateModule(dir, 'org.example', (m) => {
      const d = m.data as { teams: Array<{ id: string }>; role_refs: string[] };
      d.teams = d.teams.filter((x) => x.id !== 'engineering');
      d.role_refs = d.role_refs.filter((r) => r !== 'role.ai-engineer');
      m.required = m.required.filter((r) => r !== 'role.ai-engineer');
    });
    await removeModule(dir, 'role.ai-engineer');
  });
}

test('the catalog comes only from a verified active pack: options, root modules only, fixed styles', async (t) => {
  const empty = await tempDir(t, 'data');
  assert.deepEqual(await loadActivePack(empty), { status: 'none' });
  assert.equal((await view(empty)).status, 'no_pack');
  assert.equal((await view(empty)).next_step, 'pack');

  const dataDir = await activeDataDir(t);
  const active = await loadActivePack(dataDir);
  assert.equal(active.status, 'active');
  if (active.status !== 'active') return;
  const c = active.catalog;
  assert.deepEqual(c.pack.pack_id, 'example-company');
  assert.deepEqual(
    c.teams.map((x) => [x.id, x.name]),
    [
      ['product', 'Product'],
      ['engineering', 'Engineering'],
    ],
  );
  assert.deepEqual(
    c.roles.map((r) => r.id),
    ['role.designer', 'role.product-planner', 'role.backend-engineer', 'role.frontend-engineer', 'role.ai-engineer', 'role.qa'],
  );
  assert.deepEqual(c.roles.find((r) => r.id === 'role.qa'), { id: 'role.qa', name: 'QA 엔지니어', description: '변경 영향 및 테스트 품질', mission: '재현 가능한 품질 근거 확보' });
  assert.deepEqual(c.projects, [{ id: 'project.example', name: 'Example Project', team_ref: 'product', jira_issue_key: 'PAY-100' }]);
  assert.deepEqual(
    c.guides.map((g) => g.id),
    ['guide.start'],
  );
  assert.deepEqual(
    c.connections.filter((x) => x.required).map((x) => x.id),
    ['connection.jira', 'connection.slack'],
  );
  assert.equal(c.connections.length, 5);
  assert.deepEqual(
    c.styles.map((s) => s.id),
    ['summary', 'conceptual', 'technical', 'adaptive'],
  );
  assert.deepEqual(
    c.styles.filter((s) => s.default).map((s) => s.id),
    ['adaptive'],
  );
  for (const s of c.styles) assert.ok(s.example.length > 20 && s.description.length > 0);
  assert.ok(!JSON.stringify(c).includes('template.handoff.product'), 'override modules are never options');
  assert.ok(!/proficien|skill.level|seniority/i.test(JSON.stringify(c)), 'no skill-level option');

  // A tampered snapshot is not a catalog.
  const pointer = await readJson<{ digest: string }>(join(dataDir, 'active-pack.json'));
  await writeFile(join(dataDir, 'process-packs', 'example-company', pointer.digest, 'modules', 'org.example.json'), '{}');
  assert.equal((await loadActivePack(dataDir)).status, 'invalid');
  const v = await view(dataDir);
  assert.equal(v.status, 'pack_invalid');
  assert.equal(v.pack, null);
  assert.equal(v.next_step, 'pack');
});

test('full setup with a restart in the middle, skipped optional steps and an idempotent finish', async (t) => {
  const dataDir = await activeDataDir(t);
  let v = await view(dataDir);
  assert.equal(v.status, 'ok');
  assert.equal(v.phase, 'in_progress');
  assert.equal(v.next_step, 'team');
  assert.equal(v.completion, undefined);
  assert.deepEqual(
    v.steps.map((s) => [s.id, s.state, s.required]),
    [
      ['pack', 'done', true],
      ['team', 'pending', true],
      ['role', 'pending', true],
      ['projects', 'pending', false],
      ['preferences', 'pending', false],
      ['first_use', 'pending', false],
      ['connections', 'pending', true],
    ],
  );

  ok(await answerStep(dataDir, { step: 'team', primary_team: 'product', collaborating_teams: ['engineering'] }));
  // Restart: nothing is kept in memory, everything comes back from setup-state.json.
  v = await view(dataDir);
  assert.equal(v.next_step, 'role');
  assert.equal(v.selections.primary_team, 'product');
  assert.deepEqual(v.selections.collaborating_teams, ['engineering']);
  const state = await readJson<Record<string, unknown>>(join(dataDir, SETUP_STATE_FILE));
  assert.deepEqual(Object.keys(state).sort(), ['draft', 'organization_id', 'pack_id', 'schema_version', 'started_at', 'steps', 'updated_at']);
  assert.equal((await stat(join(dataDir, SETUP_STATE_FILE))).mode & 0o777, 0o600);

  ok(await answerStep(dataDir, { step: 'role', primary_role: 'role.qa', secondary_roles: [] }));
  assert.equal((await view(dataDir)).next_step, 'projects');
  ok(await answerStep(dataDir, { step: 'projects', skip: true }));
  ok(await answerStep(dataDir, { step: 'preferences', skip: true }));
  v = await view(dataDir);
  assert.equal(v.next_step, 'first_use');
  assert.deepEqual(
    v.steps.filter((s) => ['projects', 'preferences'].includes(s.id)).map((s) => s.state),
    ['skipped', 'skipped'],
  );
  ok(await answerStep(dataDir, { step: 'first_use', skip: true }));
  assert.equal((await view(dataDir)).next_step, 'finish');

  const finished = ok(await finishSetup(dataDir), 'finished');
  const profile = await readJson<Profile>(join(dataDir, PROFILE_FILE));
  assert.deepEqual(profile, {
    schema_version: '1',
    pack_id: 'example-company',
    organization_id: 'example-company',
    primary_team: 'product',
    collaborating_teams: ['engineering'],
    primary_role: 'role.qa',
    secondary_roles: [],
    assigned_projects: [],
    communication_style: 'adaptive',
    skipped_steps: ['projects', 'preferences', 'first_use'],
    profile_version: 1,
  });
  assert.equal((await stat(join(dataDir, PROFILE_FILE))).mode & 0o777, 0o600);
  assert.ok(!(await readdir(dataDir)).includes(SETUP_STATE_FILE), 'setup state is removed after finish');
  assert.equal(finished.view.phase, 'complete');
  assert.equal(finished.view.next_step, null);
  // The example-shaped pack has required, non-deferrable connections that nothing has recorded yet:
  // NEEDS_REQUIRED_CONNECTION, never READY.
  assert.equal(finished.view.completion?.state, 'NEEDS_REQUIRED_CONNECTION');
  assert.ok(finished.view.completion?.reasons.some((r) => r.includes('connection.jira') && r.includes('is not connected')));

  const again = ok(await finishSetup(dataDir), 'unchanged');
  assert.equal(again.view.profile?.profile_version, 1);
  assert.deepEqual(await readJson(join(dataDir, PROFILE_FILE)), profile);

  // Skipped optional steps stay skipped after finish.
  assert.deepEqual(
    finished.view.steps.filter((s) => !s.derived).map((s) => s.state),
    ['done', 'done', 'skipped', 'skipped', 'skipped'],
  );

  // Re-running setup starts from the saved profile: nothing personal is lost.
  ok(await answerStep(dataDir, { step: 'preferences', skip: false, communication_style: 'technical', language: 'ko-KR' }));
  v = await view(dataDir);
  assert.equal(v.selections.primary_role, 'role.qa');
  assert.equal(v.next_step, 'finish');
  assert.equal(v.rerun, true, 'the saved profile stays in effect during a re-run');
  assert.equal(v.phase, 'in_progress');
  assert.equal(v.completion?.state, 'NEEDS_REQUIRED_CONNECTION', 'completion of the saved profile is reported during a re-run');
  assert.equal((await readJson<Profile>(join(dataDir, PROFILE_FILE))).profile_version, 1, 'the saved profile is untouched until finish');
  const rerun = ok(await finishSetup(dataDir), 'finished');
  assert.equal(rerun.view.profile?.profile_version, 2);
  assert.equal(rerun.view.profile?.communication_style, 'technical');
  assert.deepEqual(rerun.view.profile?.skipped_steps, ['projects', 'first_use']);
  ok(await answerStep(dataDir, { step: 'preferences', skip: false, communication_style: 'summary' }));
  const third = ok(await finishSetup(dataDir), 'finished');
  assert.equal(third.view.profile?.language, 'ko-KR', 'values the answer does not mention are kept');
  assert.equal(third.view.profile?.communication_style, 'summary');
});

test('invalid answers are rejected with a reason and nothing is saved', async (t) => {
  const dataDir = await activeDataDir(t);
  const cases: Array<[Parameters<typeof answerStep>[1], string]> = [
    [{ step: 'team', primary_team: 'marketing', collaborating_teams: [] }, 'selection_unknown'],
    [{ step: 'team', primary_team: 'product', collaborating_teams: ['product'] }, 'selection_repeated'],
    [{ step: 'team', primary_team: 'product', collaborating_teams: ['engineering', 'engineering'] }, 'selection_duplicate'],
    [{ step: 'team', primary_team: 'Product', collaborating_teams: [] }, 'selection_unknown'],
    [{ step: 'role', primary_role: 'role.ceo', secondary_roles: [] }, 'selection_unknown'],
    [{ step: 'role', primary_role: 'role.qa', secondary_roles: ['role.qa'] }, 'selection_repeated'],
    [{ step: 'projects', skip: false, assigned_projects: ['project.nope'], responsibilities: [] }, 'selection_unknown'],
    [{ step: 'projects', skip: false, assigned_projects: [], responsibilities: [{ project: 'project.example', scope: 'x' }] }, 'responsibility_invalid'],
    [{ step: 'projects', skip: false, assigned_projects: ['project.example'], responsibilities: [{ project: 'project.example', scope: 'a\nb' }] }, 'responsibility_invalid'],
    [{ step: 'preferences', skip: false, communication_style: 'expert' }, 'preference_invalid'],
    [{ step: 'preferences', skip: false, language: 'korean language' }, 'preference_invalid'],
    [{ step: 'preferences', skip: false, display_name: 'Kim‮evil' }, 'preference_invalid'],
    [{ step: 'preferences', skip: false, display_name: 'x'.repeat(81) }, 'preference_invalid'],
    [{ step: 'preferences', skip: false, display_name: 'Kim\uFE0F' }, 'preference_invalid'],
    [{ step: 'preferences', skip: false, display_name: 'Kim\u{E0100}' }, 'preference_invalid'],
    [{ step: 'preferences', skip: false, display_name: 'Kim\u{E0041}' }, 'preference_invalid'],
    [{ step: 'projects', skip: false, assigned_projects: ['project.example'], responsibilities: [{ project: 'project.example', scope: 'QA\u{E0101}' }] }, 'responsibility_invalid'],
  ];
  for (const [answer, rule] of cases) {
    const r = await answerStep(dataDir, answer);
    assert.equal(r.status, 'rejected', JSON.stringify(answer));
    assert.deepEqual(rules(r), [rule], JSON.stringify(answer));
  }
  assert.ok(!(await readdir(dataDir)).includes(SETUP_STATE_FILE));
  assert.deepEqual(rules(await finishSetup(dataDir)), ['setup_incomplete']);
  ok(await answerStep(dataDir, { step: 'team', primary_team: 'product', collaborating_teams: [] }));
  const missingRole = await finishSetup(dataDir);
  assert.deepEqual(rules(missingRole), ['required_step_missing']);
  assert.ok(!(await readdir(dataDir)).includes(PROFILE_FILE));

  const noPack = await tempDir(t, 'data');
  assert.equal((await answerStep(noPack, { step: 'team', primary_team: 'product', collaborating_teams: [] })).status, 'no_pack');
  assert.deepEqual(await readdir(noPack), []);
});

test('profile.json and setup-state.json: unknown keys, oversized, symlinks and corrupt JSON are reported, never replaced', async (t) => {
  const dataDir = await activeDataDir(t);
  const outside = join(await tempDir(t, 'outside'), 'target.json');
  await writeFile(outside, '{"secret":"keep"}');
  const validState = {
    schema_version: '1',
    pack_id: 'example-company',
    organization_id: 'example-company',
    steps: { team: 'pending', role: 'pending', projects: 'pending', preferences: 'pending', first_use: 'pending' },
    draft: {},
    started_at: '2026-11-27T10:00:00.000Z',
    updated_at: '2026-11-27T10:00:00.000Z',
  };
  const validProfile = {
    schema_version: '1',
    pack_id: 'example-company',
    organization_id: 'example-company',
    primary_team: 'product',
    collaborating_teams: [],
    primary_role: 'role.qa',
    secondary_roles: [],
    assigned_projects: [],
    communication_style: 'adaptive',
    profile_version: 1,
  };
  const broken: Array<[string, (path: string) => Promise<void>, string]> = [
    [SETUP_STATE_FILE, (p) => writeFile(p, JSON.stringify({ ...validState, draft: { api_token: 'x' } })), 'unknown keys'],
    [SETUP_STATE_FILE, (p) => writeFile(p, JSON.stringify({ ...validState, password: 'x' })), 'unknown keys'],
    [SETUP_STATE_FILE, (p) => writeFile(p, '{"schema_version": "1",'), 'cannot be parsed'],
    [SETUP_STATE_FILE, (p) => writeFile(p, JSON.stringify({ ...validState, steps: { ...validState.steps, team: 'skipped' } })), 'cannot be skipped'],
    [SETUP_STATE_FILE, (p) => symlink(outside, p), 'symbolic link'],
    [PROFILE_FILE, (p) => writeFile(p, JSON.stringify({ ...validProfile, proficiency: 'senior' })), 'unknown keys'],
    [PROFILE_FILE, (p) => writeFile(p, JSON.stringify({ ...validProfile, credentials: { jira: 'token' } })), 'unknown keys'],
    [PROFILE_FILE, (p) => writeFile(p, JSON.stringify({ ...validProfile, secondary_roles: ['role.qa'] })), 'must not also be a secondary role'],
    [PROFILE_FILE, (p) => writeFile(p, JSON.stringify({ ...validProfile, display_name: 'a\nb' })), 'line breaks'],
    [PROFILE_FILE, (p) => writeFile(p, JSON.stringify({ ...validProfile, profile_version: 0 })), 'profile_version'],
    [PROFILE_FILE, (p) => writeFile(p, JSON.stringify({ ...validProfile, profile_version: Number.MAX_SAFE_INTEGER })), 'profile_version must be an integer from 1'],
    [PROFILE_FILE, (p) => writeFile(p, JSON.stringify({ ...validProfile, skipped_steps: ['team'] })), 'skipped_steps'],
    [PROFILE_FILE, async (p) => mkfifo(p), 'not a regular file'],
    [PROFILE_FILE, (p) => writeFile(p, `{"pad":"${'x'.repeat(MAX_DATA_FILE_BYTES)}"}`), 'file_too_large'],
    [PROFILE_FILE, (p) => writeFile(p, 'not json'), 'cannot be parsed'],
    [PROFILE_FILE, (p) => symlink(outside, p), 'symbolic link'],
    [PROFILE_FILE, (p) => mkdir(p), 'not a regular file'],
  ];
  for (const [name, make, expected] of broken) {
    const path = join(dataDir, name);
    await make(path);
    const before = await lstat(path);
    const v = await view(dataDir);
    assert.equal(v.status, 'file_invalid', `${name}: ${expected}`);
    assert.ok(v.errors.some((e) => e.rule === 'data_file_invalid' && e.message.includes(expected)), `${name}: ${JSON.stringify(v.errors)}`);
    assert.equal(v.next_step, null);
    for (const r of [
      await answerStep(dataDir, { step: 'team', primary_team: 'product', collaborating_teams: [] }),
      await finishSetup(dataDir),
      await setProfile(dataDir, { communication_style: 'summary' }),
    ]) {
      assert.equal(r.status, 'file_invalid', name);
    }
    const after = await lstat(path);
    assert.equal(after.mtimeMs, before.mtimeMs, `${name} was not replaced`);
    assert.equal(after.ino, before.ino, `${name} was not replaced`);
    const reset = await resetSetup(dataDir);
    if (after.isDirectory()) {
      assert.deepEqual(reset.removed, []);
      assert.deepEqual(
        reset.problems.map((x) => x.rule),
        ['remove_failed'],
      );
      assert.ok(reset.problems[0]?.message.includes('is a directory'));
      assert.ok((await lstat(path)).isDirectory(), 'a directory is never removed recursively');
      await rm(path, { recursive: true });
    } else {
      assert.deepEqual(reset, { removed: [name], problems: [] });
    }
  }
  assert.equal(await readFile(outside, 'utf8'), '{"secret":"keep"}', 'a symlink target is never written or removed');
  assert.deepEqual((await view(dataDir)).status, 'ok');
});

test('writeDataFile creates a missing data dir 0700 and files 0600, atomically', async (t) => {
  const dataDir = join(await tempDir(t, 'fresh'), 'nested', 'data');
  await writeDataFile(dataDir, PROFILE_FILE, { a: 1 });
  assert.equal((await stat(dataDir)).mode & 0o777, 0o700);
  assert.equal((await stat(join(dataDir, PROFILE_FILE))).mode & 0o777, 0o600);
  assert.deepEqual(await readdir(dataDir), [PROFILE_FILE], 'no temp file is left behind');
  await assert.rejects(writeDataFile(dataDir, PROFILE_FILE, { pad: 'x'.repeat(MAX_DATA_FILE_BYTES) }), /limit/);
  assert.deepEqual(await readJson(join(dataDir, PROFILE_FILE)), { a: 1 });
});

test('a newer release that removed a team, role and project asks for exactly those to be re-selected', async (t) => {
  const dataDir = await activeDataDir(t, await extraProjectPack(t));
  ok(await answerStep(dataDir, { step: 'team', primary_team: 'product', collaborating_teams: ['engineering'] }));
  ok(await answerStep(dataDir, { step: 'role', primary_role: 'role.ai-engineer', secondary_roles: ['role.qa'] }));
  ok(await answerStep(dataDir, { step: 'projects', skip: false, assigned_projects: ['project.example', 'project.extra'], responsibilities: [{ project: 'project.extra', scope: 'API work' }] }));
  ok(await finishSetup(dataDir), 'finished');

  await installPack(await shrunkPack(t), dataDir);
  const active = await loadActivePack(dataDir);
  assert.ok(active.status === 'active');
  const profile = await readJson<Profile>(join(dataDir, PROFILE_FILE));
  const check = validateProfile(profile, active.catalog);
  assert.equal(check.valid, false);
  assert.equal(check.organization_changed, false);
  assert.deepEqual(
    check.reselect.map((r) => `${r.step}/${r.field}/${r.id}/${r.reason}`),
    [
      'team/collaborating_teams/engineering/removed',
      'role/primary_role/role.ai-engineer/removed',
      'projects/assigned_projects/project.extra/removed',
      'projects/responsibilities/project.extra/removed',
    ],
  );
  let v = await view(dataDir);
  assert.equal(v.phase, 'in_progress');
  assert.equal(v.completion, undefined);
  assert.equal(v.next_step, 'team');
  assert.deepEqual(
    v.steps.filter((s) => s.state === 'pending' && !s.derived).map((s) => s.id),
    ['team', 'role', 'projects'],
  );

  // A partial profile update cannot leave stale references behind.
  const partial = await setProfile(dataDir, { collaborating_teams: [] });
  assert.equal(partial.status, 'rejected');
  assert.deepEqual(new Set(rules(partial)), new Set(['reselect_required']));
  assert.ok(partial.errors.some((e) => e.message.includes('role.ai-engineer')));

  ok(await answerStep(dataDir, { step: 'team', primary_team: 'product', collaborating_teams: [] }));
  ok(await answerStep(dataDir, { step: 'role', primary_role: 'role.qa', secondary_roles: [] }));
  assert.deepEqual(rules(await finishSetup(dataDir)), ['reselect_required', 'reselect_required']);
  ok(await answerStep(dataDir, { step: 'projects', skip: true }));
  v = await view(dataDir);
  assert.deepEqual(v.selections.assigned_projects, ['project.example'], 'skip drops only the removed project');
  assert.equal(v.selections.responsibilities, undefined);
  const done = ok(await finishSetup(dataDir), 'finished');
  assert.equal(done.view.profile?.profile_version, 2);
  assert.equal(done.view.phase, 'complete');
  assert.equal(done.view.profile?.communication_style, 'adaptive');
});

test('an organization change makes the whole profile stale; personal preferences are kept', async (t) => {
  const dataDir = await activeDataDir(t);
  await finishedProfile(dataDir, { style: 'technical', language: 'ko-KR' });
  const other = await activatableVariant(t, signer, 1, (dir) => mutateManifest(dir, (m) => void (m.organization_id = 'other-company')));
  await installPack(other, dataDir, { allowOrganizationChange: true });
  const active = await loadActivePack(dataDir);
  assert.ok(active.status === 'active');
  const check = validateProfile(await readJson<Profile>(join(dataDir, PROFILE_FILE)), active.catalog);
  assert.equal(check.valid, false);
  assert.equal(check.organization_changed, true);
  assert.ok(check.reselect.every((r) => r.reason === 'organization_changed'));
  assert.equal(check.reselect.length, 6, 'every team/role/project reference, even ids the new pack happens to have');

  const v = await view(dataDir);
  assert.equal(v.next_step, 'team');
  assert.deepEqual(
    v.steps.filter((s) => !s.derived).map((s) => [s.id, s.state]),
    [
      ['team', 'pending'],
      ['role', 'pending'],
      ['projects', 'pending'],
      ['preferences', 'done'],
      ['first_use', 'done'],
    ],
  );
  assert.equal(v.selections.primary_team, undefined);
  assert.equal(v.selections.communication_style, 'technical');
  assert.deepEqual(rules(await setProfile(dataDir, { communication_style: 'summary' })), ['organization_changed']);
  assert.deepEqual(rules(await finishSetup(dataDir)), Array(6).fill('reselect_required'));

  ok(await answerStep(dataDir, { step: 'team', primary_team: 'engineering', collaborating_teams: [] }));
  assert.deepEqual(rules(await finishSetup(dataDir)), ['required_step_missing']);
  ok(await answerStep(dataDir, { step: 'role', primary_role: 'role.designer', secondary_roles: [] }));
  ok(await answerStep(dataDir, { step: 'projects', skip: true }));
  const done = ok(await finishSetup(dataDir), 'finished');
  assert.equal(done.view.profile?.organization_id, 'other-company');
  assert.equal(done.view.profile?.communication_style, 'technical');
  assert.equal(done.view.profile?.language, 'ko-KR');
  assert.deepEqual(done.view.profile?.assigned_projects, []);
  assert.equal(done.view.profile?.profile_version, 2);
});

test('another pack_id of the same organization keeps the profile valid; the next save records it', async (t) => {
  const dataDir = await activeDataDir(t);
  await finishedProfile(dataDir);
  await installPack(await activatableVariant(t, signer, 1, (dir) => mutateManifest(dir, (m) => void (m.pack_id = 'example-company-next'))), dataDir);
  const v = await view(dataDir);
  assert.equal(v.profile_check?.valid, true);
  assert.equal(v.profile_check?.pack_changed, true);
  assert.equal(v.phase, 'complete');
  const r = ok(await setProfile(dataDir, { communication_style: 'summary' }));
  assert.equal(r.view.profile?.pack_id, 'example-company-next');
  assert.equal(r.view.profile?.profile_version, 2);
  assert.equal(r.view.profile_check?.pack_changed, false);
});

test('profile set: partial validated update, version +1 per change, unchanged when equal, no re-import', async (t) => {
  const dataDir = await activeDataDir(t);
  assert.deepEqual(rules(await setProfile(dataDir, { communication_style: 'summary' })), ['no_profile']);
  await finishedProfile(dataDir);
  const pointer = await readFile(join(dataDir, 'active-pack.json'), 'utf8');
  const packs = await treeDigest(join(dataDir, 'process-packs'));

  assert.deepEqual(rules(await setProfile(dataDir, { primary_team: 'engineering' })), ['profile_invalid'], 'engineering is still a collaborating team');
  const moved = ok(await setProfile(dataDir, { primary_team: 'engineering', clear: ['collaborating_teams'] }));
  assert.equal(moved.view.profile?.primary_team, 'engineering');
  assert.deepEqual(moved.view.profile?.collaborating_teams, []);
  assert.equal(moved.view.profile?.profile_version, 2);
  assert.equal(ok(await setProfile(dataDir, { primary_team: 'engineering' }), 'unchanged').view.profile?.profile_version, 2);
  assert.deepEqual(rules(await setProfile(dataDir, { primary_role: 'role.backend-engineer' })), ['profile_invalid'], 'primary role repeated as secondary');
  assert.deepEqual(rules(await setProfile(dataDir, { secondary_roles: ['role.nope'] })), ['reselect_required']);
  assert.deepEqual(rules(await setProfile(dataDir, { communication_style: 'expert' })), ['profile_invalid']);

  const cleared = ok(await setProfile(dataDir, { clear: ['assigned_projects'] }));
  assert.deepEqual(cleared.view.profile?.assigned_projects, []);
  assert.equal(cleared.view.profile?.responsibilities, undefined);
  assert.ok(cleared.notes.some((n) => n.includes('project.example')));
  assert.equal(cleared.view.profile?.profile_version, 3);

  ok(await answerStep(dataDir, { step: 'first_use', skip: true }));
  assert.deepEqual(rules(await setProfile(dataDir, { communication_style: 'summary' })), ['setup_in_progress']);

  assert.equal(await readFile(join(dataDir, 'active-pack.json'), 'utf8'), pointer, 'the pack is not re-imported');
  assert.deepEqual(await treeDigest(join(dataDir, 'process-packs')), packs);
});

test('setup reset removes only profile.json and setup-state.json', async (t) => {
  const dataDir = await activeDataDir(t);
  await finishedProfile(dataDir);
  ok(await answerStep(dataDir, { step: 'first_use', skip: true }));
  const before = await treeDigest(dataDir);
  assert.deepEqual(await resetSetup(dataDir), { removed: [PROFILE_FILE, SETUP_STATE_FILE], problems: [] });
  const after = await treeDigest(dataDir);
  const expected = Object.fromEntries(Object.entries(before).filter(([k]) => k !== PROFILE_FILE && k !== SETUP_STATE_FILE));
  assert.deepEqual(after, expected);
  assert.deepEqual(await resetSetup(dataDir), { removed: [], problems: [] });
  assert.equal((await view(dataDir)).next_step, 'team');
});

test('completion: NEEDS_REQUIRED_CONNECTION, PARTIAL and READY', () => {
  const STATE = { verified: 'CONNECTED', unverified: 'UNAVAILABLE', missing: 'UNCONFIGURED' } as const;
  const c = (id: string, required: boolean, state: ConnectionStatus['state'], allowDeferred = false): ConnectionStatus => ({
    id,
    provider: id.split('.')[1] as string,
    required,
    allow_deferred: allowDeferred,
    reuse_existing: true,
    resource: 'EXAMPLE',
    auth_modes: ['user_oauth'],
    capabilities: [],
    state,
    connection_state: STATE[state],
    stale: false,
    granted_capabilities: [],
    limitations: [],
    reasons: [],
    next_action: 'none',
  });
  const missing = completionState([c('connection.jira', true, 'missing'), c('connection.slack', true, 'unverified'), c('connection.figma', false, 'verified')]);
  assert.equal(missing.state, 'NEEDS_REQUIRED_CONNECTION');
  assert.equal(missing.reasons.length, 2);
  assert.equal(completionState([c('connection.jira', true, 'unverified')]).state, 'PARTIAL');
  // A required connection the pack lets the user defer does not block (CPS/06 PARTIAL: limits stated).
  const deferred = completionState([c('connection.jira', true, 'missing', true)]);
  assert.deepEqual([deferred.state, deferred.reasons.length, deferred.limitations.length], ['PARTIAL', 1, 0]);
  // CPS/06 READY: optional services may stay unconnected; they are stated as limitations.
  const unconnected = completionState([c('connection.jira', true, 'verified'), c('connection.figma', false, 'missing')]);
  assert.deepEqual([unconnected.state, unconnected.reasons, unconnected.limitations.length], ['READY', [], 1]);
  const optional = completionState([c('connection.jira', true, 'verified'), c('connection.figma', false, 'unverified')]);
  assert.equal(optional.state, 'READY', 'an unchecked optional connection does not lower READY');
  assert.deepEqual(optional.reasons, []);
  assert.equal(optional.limitations.length, 1);
  const allVerified = completionState([c('connection.jira', true, 'verified'), c('connection.figma', false, 'verified')]);
  assert.deepEqual([allVerified.state, allVerified.reasons, allVerified.limitations], ['READY', [], []]);
  assert.equal(completionState([]).state, 'READY');
});

test('only optional connections: READY with limitations; no connection modules at all: READY', async (t) => {
  const optionalOnly = await activatableVariant(t, signer, 1, async (dir) => {
    for (const id of ['connection.jira', 'connection.slack']) await mutateModule(dir, id, (m) => void ((m.data as { required: boolean }).required = false));
  });
  let dataDir = await activeDataDir(t, optionalOnly);
  await finishedProfile(dataDir);
  let v = await view(dataDir);
  assert.equal(v.completion?.state, 'READY');
  assert.deepEqual(v.completion?.reasons, []);
  assert.equal(v.completion?.limitations.length, 5);
  // Nothing is recorded in credential-index.json, so every connection is missing (UNCONFIGURED).
  assert.ok(v.completion?.connections.every((x) => x.state === 'missing' && x.connection_state === 'UNCONFIGURED'));

  // Without connections nothing needs checking. Modules that depend on a connection go too.
  const none = await activatableVariant(t, signer, 1, async (dir) => {
    for (const id of ['process.handoff', 'specialist.qa-review', 'notification.handoff', 'mapping.jira', 'mapping.slack']) await removeModule(dir, id);
    await mutateModule(dir, 'project.example', (m) => void (m.required = m.required.filter((r) => !r.startsWith('connection.'))));
    for (const id of ['connection.jira', 'connection.slack', 'connection.github', 'connection.figma', 'connection.docs']) await removeModule(dir, id);
  });
  dataDir = await activeDataDir(t, none);
  await finishedProfile(dataDir);
  v = await view(dataDir);
  assert.deepEqual([v.completion?.state, v.completion?.reasons, v.completion?.limitations], ['READY', [], []]);
  assert.equal(v.steps.find((s) => s.id === 'connections')?.state, 'done');
});

test('setup cancel abandons a re-run; the saved profile stays in effect unchanged', async (t) => {
  const dataDir = await activeDataDir(t);
  await finishedProfile(dataDir);
  const saved = await readFile(join(dataDir, PROFILE_FILE), 'utf8');
  ok(await answerStep(dataDir, { step: 'team', primary_team: 'engineering', collaborating_teams: [] }));
  assert.deepEqual(rules(await setProfile(dataDir, { communication_style: 'summary' })), ['setup_in_progress']);
  assert.deepEqual(await cancelSetup(dataDir), { removed: [SETUP_STATE_FILE], problems: [] });
  assert.equal(await readFile(join(dataDir, PROFILE_FILE), 'utf8'), saved);
  const v = await view(dataDir);
  assert.equal(v.phase, 'complete');
  assert.equal(v.rerun, false);
  assert.equal(v.selections.primary_team, 'product');
  assert.deepEqual(await cancelSetup(dataDir), { removed: [], problems: [] });
  ok(await setProfile(dataDir, { communication_style: 'summary' }));
});

test('finishing after team and role only keeps the optional steps skipped; answering one later clears it', async (t) => {
  const dataDir = await activeDataDir(t);
  ok(await answerStep(dataDir, { step: 'team', primary_team: 'product', collaborating_teams: [] }));
  ok(await answerStep(dataDir, { step: 'role', primary_role: 'role.qa', secondary_roles: [] }));
  const done = ok(await finishSetup(dataDir), 'finished');
  assert.deepEqual(done.view.profile?.skipped_steps, ['projects', 'preferences', 'first_use']);
  assert.deepEqual(
    done.view.steps.filter((s) => !s.derived).map((s) => `${s.id}:${s.state}`),
    ['team:done', 'role:done', 'projects:skipped', 'preferences:skipped', 'first_use:skipped'],
  );
  const set = ok(await setProfile(dataDir, { assigned_projects: ['project.example'] }));
  assert.deepEqual(set.view.profile?.skipped_steps, ['preferences', 'first_use']);
  const style = ok(await setProfile(dataDir, { communication_style: 'technical' }));
  assert.deepEqual(style.view.profile?.skipped_steps, ['first_use']);
});

test('a version that cannot be incremented is rejected on read; profile set reports it instead of crashing', async (t) => {
  const dataDir = await activeDataDir(t);
  await finishedProfile(dataDir);
  const profile = await readJson<Record<string, unknown>>(join(dataDir, PROFILE_FILE));
  await writeFile(join(dataDir, PROFILE_FILE), JSON.stringify({ ...profile, profile_version: Number.MAX_SAFE_INTEGER }));
  const r = await setProfile(dataDir, { communication_style: 'summary' });
  assert.equal(r.status, 'file_invalid');
  assert.ok(r.errors.some((e) => e.message.includes('profile_version must be an integer from 1')));
});

test('a write that fails is a reported problem, not a crash', async (t) => {
  const dataDir = await activeDataDir(t);
  await chmod(dataDir, 0o500);
  try {
    const r = await answerStep(dataDir, { step: 'team', primary_team: 'product', collaborating_teams: [] });
    assert.equal(r.status, 'rejected');
    assert.deepEqual(rules(r), ['write_failed']);
  } finally {
    await chmod(dataDir, 0o700);
  }
});

test('temp files an interrupted write left behind are removed on the next write; nothing else is touched', async (t) => {
  const dataDir = await activeDataDir(t);
  const outside = join(await tempDir(t, 'outside'), 'keep.txt');
  await writeFile(outside, 'keep');
  const uuid = (n: number) => `0000000${n}-0000-4000-8000-000000000000`;
  const old = new Date(Date.now() - 10 * 60_000);
  const stale = join(dataDir, `.profile.json.${uuid(1)}.tmp`);
  const staleLink = join(dataDir, `.profile.json.${uuid(2)}.tmp`);
  const fresh = join(dataDir, `.profile.json.${uuid(3)}.tmp`);
  const dir = join(dataDir, `.profile.json.${uuid(4)}.tmp`);
  const otherFile = join(dataDir, `.setup-state.json.${uuid(5)}.tmp`);
  const unrelated = join(dataDir, '.profile.json.backup.tmp');
  for (const f of [stale, fresh, otherFile, unrelated]) await writeFile(f, 'x');
  await symlink(outside, staleLink);
  await mkdir(dir);
  for (const f of [stale, otherFile, unrelated, dir]) await utimes(f, old, old);
  await lutimes(staleLink, old, old);
  await finishedProfile(dataDir);
  const names = await readdir(dataDir);
  assert.ok(!names.includes(`.profile.json.${uuid(1)}.tmp`), 'stale temp file removed');
  assert.ok(!names.includes(`.profile.json.${uuid(2)}.tmp`), 'stale temp symlink removed');
  assert.equal(await readFile(outside, 'utf8'), 'keep', 'the symlink target is untouched');
  for (const kept of [fresh, dir, unrelated]) assert.ok(names.includes(kept.slice(dataDir.length + 1)), kept);
  assert.ok(!names.includes(`.setup-state.json.${uuid(5)}.tmp`), 'setup-state temp files are cleaned by setup-state writes');
});
