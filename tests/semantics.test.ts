// Protocol rules beyond the Python reference: notification channel provider, project team and
// owners, override rules (p.6) and required-reference scope (p.6-7).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { PackError, PackModule } from '../src/pack/types.ts';
import { validateModules } from '../src/pack/validate.ts';
import { byId, fixtureModules, hasError, rules } from './helpers.ts';

async function withChanges(change: (ms: PackModule[]) => void): Promise<PackError[]> {
  const modules = await fixtureModules();
  change(modules);
  return validateModules(modules).errors;
}

function expect(errors: PackError[], code: string, rule: string, module?: string): void {
  assert.ok(hasError(errors, code, rule, module), `expected ${code}/${rule}${module ? ` on ${module}` : ''}, got ${JSON.stringify(rules(errors))}`);
}

function data(m: PackModule): Record<string, any> {
  return m.data as Record<string, any>;
}

/** A template override module derived from template.handoff. */
function templateOverride(ms: PackModule[], id: string, scope: PackModule['scope'], parent: string, text: string): PackModule {
  const base = structuredClone(byId(ms, 'template.handoff'));
  delete base.overridable_fields;
  return { ...base, id, scope, required: [parent], override_of: parent, data: { ...base.data, text } };
}

const PRODUCT_TEXT = '## [Product] {{work-id}}\n목적: {{objective}}\n완료 조건: {{acceptance-criteria}}\n근거: {{references}}\n미확인: {{open-questions}}';
const OTHER_TEXT = '## [Other] {{work-id}} {{objective}} {{acceptance-criteria}} {{references}} {{open-questions}}';

test('notification.channel_ref must be a slack mapping', async () => {
  const errors = await withChanges((ms) => {
    const n = byId(ms, 'notification.handoff');
    data(n)['channel_ref'] = 'mapping.jira';
    n.required.push('mapping.jira');
  });
  expect(errors, 'SCHEMA_INVALID', 'channel_mapping_not_slack', 'notification.handoff');
});

test('project.team_ref must be an organization team', async () => {
  const errors = await withChanges((ms) => void (data(byId(ms, 'project.example'))['team_ref'] = 'marketing'));
  expect(errors, 'REF_MISSING', 'project_team_unknown', 'project.example');
});

test('project.owners[].role_ref must be a declared, existing role module', async () => {
  const notDeclared = await withChanges((ms) => void (data(byId(ms, 'project.example'))['owners'][0].role_ref = 'role.qa'));
  expect(notDeclared, 'REF_MISSING', 'ref_not_required', 'project.example');
  const absent = await withChanges((ms) => {
    const p = byId(ms, 'project.example');
    data(p)['owners'][0].role_ref = 'role.absent';
    p.required.push('role.absent');
  });
  expect(absent, 'REF_MISSING', 'required_missing', 'project.example');
  const wrongKind = await withChanges((ms) => void (data(byId(ms, 'project.example'))['owners'][0].role_ref = 'connection.jira'));
  expect(wrongKind, 'SCHEMA_INVALID', 'ref_kind_mismatch', 'project.example');
});

test('override_of must be declared in required, same kind, not from company scope', async () => {
  const T = 'template.handoff.product';
  expect(await withChanges((ms) => void (byId(ms, T).required = [])), 'REF_MISSING', 'ref_not_required', T);
  expect(await withChanges((ms) => void (byId(ms, T).scope = { type: 'company' })), 'OVERRIDE_FORBIDDEN', 'override_company_scope', T);
  const kind = await withChanges((ms) => {
    const t = byId(ms, T);
    t.override_of = 'response.handoff';
    t.required = ['response.handoff'];
  });
  expect(kind, 'OVERRIDE_FORBIDDEN', 'override_kind_mismatch', T);
});

test('override of an undeclared field is forbidden', async () => {
  const errors = await withChanges((ms) => void (data(byId(ms, 'template.handoff.product'))['format'] = 'plain_text'));
  expect(errors, 'OVERRIDE_FORBIDDEN', 'override_field_not_overridable', 'template.handoff.product');
});

test('override of a mandatory policy is forbidden, even if the field is declared overridable', async () => {
  const policyOverride = (ms: PackModule[]): PackModule => {
    const base = structuredClone(byId(ms, 'policy.common'));
    const o: PackModule = { ...base, id: 'policy.common.product', scope: { type: 'team', ref: 'product' }, required: ['policy.common'], override_of: 'policy.common', data: { ...base.data, rules: ['팀 규칙'] } };
    ms.push(o);
    return o;
  };
  const undeclared = await withChanges((ms) => void policyOverride(ms));
  expect(undeclared, 'OVERRIDE_FORBIDDEN', 'override_field_not_overridable', 'policy.common.product');
  expect(undeclared, 'OVERRIDE_FORBIDDEN', 'policy_override', 'policy.common.product');
  const declared = await withChanges((ms) => {
    byId(ms, 'policy.common').overridable_fields = ['/data/rules'];
    policyOverride(ms);
  });
  assert.deepEqual(rules(declared), ['OVERRIDE_FORBIDDEN/policy_override']);
});

test('same-scope overrides of one target that set a field to different values conflict', async () => {
  const conflict = await withChanges((ms) => void ms.push(templateOverride(ms, 'template.handoff.product2', { type: 'team', ref: 'product' }, 'template.handoff', OTHER_TEXT)));
  expect(conflict, 'SCOPE_CONFLICT', 'override_same_scope_conflict');
  const agree = await withChanges((ms) => void ms.push(templateOverride(ms, 'template.handoff.product2', { type: 'team', ref: 'product' }, 'template.handoff', PRODUCT_TEXT)));
  assert.deepEqual(agree, []);
  const otherTeam = await withChanges((ms) => void ms.push(templateOverride(ms, 'template.handoff.engineering', { type: 'team', ref: 'engineering' }, 'template.handoff', OTHER_TEXT)));
  assert.deepEqual(otherTeam, []);
});

test('override parent scope: team->company, project->company or own team, role->company', async () => {
  const teamOfTeam = await withChanges((ms) => {
    byId(ms, 'template.handoff.product').overridable_fields = ['/data/text'];
    ms.push(templateOverride(ms, 'template.handoff.product.v2', { type: 'team', ref: 'product' }, 'template.handoff.product', OTHER_TEXT));
  });
  expect(teamOfTeam, 'SCOPE_CONFLICT', 'override_parent_scope', 'template.handoff.product.v2');

  const projectOfOwnTeam = await withChanges((ms) => {
    byId(ms, 'template.handoff.product').overridable_fields = ['/data/text'];
    ms.push(templateOverride(ms, 'template.handoff.project', { type: 'project', ref: 'project.example' }, 'template.handoff.product', OTHER_TEXT));
  });
  assert.deepEqual(projectOfOwnTeam, []);

  const projectOfOtherTeam = await withChanges((ms) => {
    const eng = templateOverride(ms, 'template.handoff.engineering', { type: 'team', ref: 'engineering' }, 'template.handoff', OTHER_TEXT);
    eng.overridable_fields = ['/data/text'];
    ms.push(eng, templateOverride(ms, 'template.handoff.project', { type: 'project', ref: 'project.example' }, 'template.handoff.engineering', PRODUCT_TEXT));
  });
  expect(projectOfOtherTeam, 'SCOPE_CONFLICT', 'override_parent_scope', 'template.handoff.project');

  const roleOfCompany = await withChanges((ms) => void ms.push(templateOverride(ms, 'template.handoff.qa', { type: 'role', ref: 'role.qa' }, 'template.handoff', OTHER_TEXT)));
  assert.deepEqual(roleOfCompany, []);
  const roleOfTeam = await withChanges((ms) => {
    byId(ms, 'template.handoff.product').overridable_fields = ['/data/text'];
    ms.push(templateOverride(ms, 'template.handoff.qa', { type: 'role', ref: 'role.qa' }, 'template.handoff.product', OTHER_TEXT));
  });
  expect(roleOfTeam, 'SCOPE_CONFLICT', 'override_parent_scope', 'template.handoff.qa');
});

test('an override template must keep the response token contract', async () => {
  const errors = await withChanges((ms) => void (data(byId(ms, 'template.handoff.product'))['text'] = '## [Product] {{work-id}} {{objective}}'));
  expect(errors, 'SCHEMA_INVALID', 'template_required_field_missing', 'response.handoff');
});

test('required-reference scope: a required target must apply wherever the referrer applies', async () => {
  const companyNeedsTeam = await withChanges((ms) => void byId(ms, 'guide.start').required.push('template.handoff.product'));
  expect(companyNeedsTeam, 'SCOPE_CONFLICT', 'required_scope_mismatch', 'guide.start');

  const projectGuide = (ms: PackModule[], required: string[]): void => {
    const g = structuredClone(byId(ms, 'guide.start'));
    ms.push({ ...g, id: 'guide.project', scope: { type: 'project', ref: 'project.example' }, required });
  };
  assert.deepEqual(await withChanges((ms) => projectGuide(ms, ['template.handoff.product'])), []);
  const otherTeam = await withChanges((ms) => {
    ms.push(templateOverride(ms, 'template.handoff.engineering', { type: 'team', ref: 'engineering' }, 'template.handoff', OTHER_TEXT));
    projectGuide(ms, ['template.handoff.engineering']);
  });
  expect(otherTeam, 'SCOPE_CONFLICT', 'required_scope_mismatch', 'guide.project');

  const teamNeedsProject = await withChanges((ms) => {
    projectGuide(ms, []);
    const g = structuredClone(byId(ms, 'guide.start'));
    ms.push({ ...g, id: 'guide.team', scope: { type: 'team', ref: 'product' }, required: ['guide.project'] });
  });
  expect(teamNeedsProject, 'SCOPE_CONFLICT', 'required_scope_mismatch', 'guide.team');

  const sameScope = await withChanges((ms) => {
    const g = structuredClone(byId(ms, 'guide.start'));
    ms.push({ ...g, id: 'guide.team', scope: { type: 'team', ref: 'product' }, required: ['template.handoff.product'] });
  });
  assert.deepEqual(sameScope, []);
});

test('required-reference scope: process scope_filter narrows the referrer', async () => {
  const filtered = await withChanges((ms) => void byId(ms, 'process.handoff').required.push('template.handoff.product'));
  assert.deepEqual(filtered, []);
  const teamsOnly = await withChanges((ms) => {
    const p = byId(ms, 'process.handoff');
    p.required.push('template.handoff.product');
    p.required = p.required.filter((r) => r !== 'project.example');
    data(p)['scope_filter'] = { teams: ['product'] };
  });
  assert.deepEqual(teamsOnly, []);
  const unfiltered = await withChanges((ms) => {
    const p = byId(ms, 'process.handoff');
    p.required.push('template.handoff.product');
    delete data(p)['scope_filter'];
  });
  expect(unfiltered, 'SCOPE_CONFLICT', 'required_scope_mismatch', 'process.handoff');
  const twoTeams = await withChanges((ms) => {
    const p = byId(ms, 'process.handoff');
    p.required.push('template.handoff.product');
    p.required = p.required.filter((r) => r !== 'project.example');
    data(p)['scope_filter'] = { teams: ['product', 'engineering'] };
  });
  expect(twoTeams, 'SCOPE_CONFLICT', 'required_scope_mismatch', 'process.handoff');
});

test('scope.ref of a project or role scope must name a module of that kind', async () => {
  const wrongKind = await withChanges((ms) => void (byId(ms, 'guide.start').scope = { type: 'role', ref: 'policy.common' }));
  expect(wrongKind, 'SCHEMA_INVALID', 'scope_ref_kind_mismatch', 'guide.start');
  const absent = await withChanges((ms) => void (byId(ms, 'guide.start').scope = { type: 'project', ref: 'project.absent' }));
  expect(absent, 'REF_MISSING', 'scope_ref_unknown', 'guide.start');
});
