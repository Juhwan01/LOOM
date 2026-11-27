// Scope resolution: Company -> Team -> Project merge, independent Role overrides, conflicts.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { resolveModule, type ResolveResult } from '../src/pack/override.ts';
import type { PackModule } from '../src/pack/types.ts';
import { validateModules } from '../src/pack/validate.ts';
import { byId, fixtureModules, rejectedRules } from './helpers.ts';

async function validPack(change: (ms: PackModule[]) => void = () => {}): Promise<Map<string, PackModule>> {
  const modules = await fixtureModules();
  change(modules);
  const { errors, byId: map } = validateModules(modules);
  assert.deepEqual(errors, []);
  return map;
}

function override(ms: PackModule[], id: string, scope: PackModule['scope'], parent: string, text: string): PackModule {
  const base = structuredClone(byId(ms, 'template.handoff'));
  delete base.overridable_fields;
  return { ...base, id, scope, required: [parent], override_of: parent, data: { ...base.data, text } };
}

const TOKENS = '{{work-id}} {{objective}} {{acceptance-criteria}} {{references}} {{open-questions}}';

function text(result: ResolveResult): string {
  assert.equal(result.status, 'resolved', JSON.stringify(result));
  return (result as Extract<ResolveResult, { status: 'resolved' }>).data['text'] as string;
}

test('allowed team template override resolves only for the correct team', async () => {
  const pack = await validPack();
  const common = (pack.get('template.handoff') as PackModule).data['text'];
  const product = resolveModule(pack, 'template.handoff', { team: 'product' });
  assert.match(text(product), /^## \[Product\]/);
  assert.deepEqual((product as { applied: string[] }).applied, ['template.handoff.product']);
  assert.equal(text(resolveModule(pack, 'template.handoff', { team: 'engineering' })), common);
  assert.equal(text(resolveModule(pack, 'template.handoff', {})), common);
  assert.match(text(resolveModule(pack, 'template.handoff', { project: 'project.example' })), /^## \[Product\]/);
  // the base module data is not mutated by resolution
  assert.equal((pack.get('template.handoff') as PackModule).data['text'], common);
});

test('the owning team of a project must match the context team', async () => {
  const pack = await validPack();
  const r = resolveModule(pack, 'template.handoff', { team: 'engineering', project: 'project.example' });
  assert.equal(r.status, 'rejected');
  assert.deepEqual(rejectedRules(r), ['SCOPE_CONFLICT/context_team_mismatch']);
});

test('Company -> Team -> Project: the project override wins over the team override', async () => {
  const pack = await validPack((ms) => {
    byId(ms, 'template.handoff.product').overridable_fields = ['/data/text'];
    ms.push(override(ms, 'template.handoff.project', { type: 'project', ref: 'project.example' }, 'template.handoff.product', `[Project] ${TOKENS}`));
  });
  const r = resolveModule(pack, 'template.handoff', { project: 'project.example' });
  assert.equal(text(r), `[Project] ${TOKENS}`);
  assert.deepEqual((r as { applied: string[] }).applied, ['template.handoff.product', 'template.handoff.project']);
  assert.match(text(resolveModule(pack, 'template.handoff', { team: 'product' })), /^## \[Product\]/);
});

test('a project override of another project does not apply', async () => {
  const pack = await validPack((ms) => {
    const project = structuredClone(byId(ms, 'project.example'));
    ms.push({ ...project, id: 'project.other' });
    ms.push(override(ms, 'template.handoff.other', { type: 'project', ref: 'project.other' }, 'template.handoff', `[Other] ${TOKENS}`));
  });
  assert.match(text(resolveModule(pack, 'template.handoff', { project: 'project.example' })), /^## \[Product\]/);
  assert.equal(text(resolveModule(pack, 'template.handoff', { project: 'project.other' })), `[Other] ${TOKENS}`);
});

test('role overrides apply for the matching role; a role-vs-team conflict passes validation and is a resolve-time SCOPE_CONFLICT', async () => {
  const pack = await validPack((ms) => void ms.push(override(ms, 'template.handoff.qa', { type: 'role', ref: 'role.qa' }, 'template.handoff', `[QA] ${TOKENS}`)));
  assert.equal(text(resolveModule(pack, 'template.handoff', { roles: ['role.qa'] })), `[QA] ${TOKENS}`);
  assert.equal(text(resolveModule(pack, 'template.handoff', { roles: ['role.designer'] })), (pack.get('template.handoff') as PackModule).data['text']);
  const conflict = resolveModule(pack, 'template.handoff', { team: 'product', roles: ['role.qa'] });
  assert.equal(conflict.status, 'rejected');
  assert.deepEqual(rejectedRules(conflict), ['SCOPE_CONFLICT/role_override_conflict']);
});

test('a role override that agrees with the team override is not a resolve-time conflict', async () => {
  const pack = await validPack((ms) => {
    const productText = byId(ms, 'template.handoff.product').data['text'] as string;
    ms.push(override(ms, 'template.handoff.qa', { type: 'role', ref: 'role.qa' }, 'template.handoff', productText));
  });
  assert.match(text(resolveModule(pack, 'template.handoff', { team: 'product', roles: ['role.qa'] })), /^## \[Product\]/);
});

test('role-vs-role: overrides for two of the actor roles that disagree pass validation and conflict at resolve-time', async () => {
  const pack = await validPack((ms) => {
    ms.push(override(ms, 'template.handoff.qa', { type: 'role', ref: 'role.qa' }, 'template.handoff', `[QA] ${TOKENS}`));
    ms.push(override(ms, 'template.handoff.designer', { type: 'role', ref: 'role.designer' }, 'template.handoff', `[Design] ${TOKENS}`));
  });
  const r = resolveModule(pack, 'template.handoff', { roles: ['role.qa', 'role.designer'] });
  assert.deepEqual(rejectedRules(r), ['SCOPE_CONFLICT/override_conflict']);
});

test('resolving an override id, an unknown id, or a module outside the context', async () => {
  const pack = await validPack((ms) => {
    const g = structuredClone(byId(ms, 'guide.start'));
    ms.push({ ...g, id: 'guide.engineering', scope: { type: 'team', ref: 'engineering' } });
  });
  assert.deepEqual(rejectedRules(resolveModule(pack, 'template.handoff.product', {})), ['REF_MISSING/resolve_override_module']);
  assert.deepEqual(rejectedRules(resolveModule(pack, 'guide.absent', {})), ['REF_MISSING/resolve_unknown_module']);
  assert.deepEqual(resolveModule(pack, 'guide.engineering', { team: 'product' }), { status: 'not_applicable', id: 'guide.engineering' });
  assert.equal(resolveModule(pack, 'guide.engineering', { team: 'engineering' }).status, 'resolved');
});
