// Every negative case of spec/conformance/check_dsl.py and check_specialists.py, asserting the
// specific code/rule, run in memory on fresh copies of the fixture modules.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { PackModule } from '../src/pack/types.ts';
import { validateModules } from '../src/pack/validate.ts';
import { byId, fixtureModules, hasError, rules } from './helpers.ts';

type Mutation = (modules: PackModule[], target: PackModule) => PackModule[] | void;

async function run(targetId: string, mutate: Mutation) {
  const modules = await fixtureModules();
  const result = mutate(modules, byId(modules, targetId));
  return validateModules(result ?? modules).errors;
}

function expect(errors: ReturnType<typeof validateModules>['errors'], code: string, rule: string, module?: string): void {
  assert.ok(hasError(errors, code, rule, module), `expected ${code}/${rule}${module ? ` on ${module}` : ''}, got ${JSON.stringify(rules(errors))}`);
}

function data(m: PackModule): Record<string, any> {
  return m.data as Record<string, any>;
}

test('fixture modules pass schema, graph and semantics', async () => {
  assert.deepEqual(validateModules(await fixtureModules()).errors, []);
});

const P = 'process.handoff';

test('check_dsl: missing module', async () => {
  const errors = await run(P, (ms) => ms.filter((m) => m.id !== 'skill.handoff'));
  expect(errors, 'REF_MISSING', 'required_missing', P);
});

test('check_dsl: cycle (self reference)', async () => {
  const errors = await run(P, (_, p) => void p.required.push(p.id));
  expect(errors, 'DEP_CYCLE', 'self_reference', P);
});

test('check_dsl: duplicate id', async () => {
  const errors = await run(P, (ms, p) => void ms.push(structuredClone(p)));
  expect(errors, 'PACK_FORMAT', 'duplicate_id', P);
});

test('check_dsl: missing automation', async () => {
  const errors = await run(P, (_, p) => void delete data(p)['automation_ref']);
  expect(errors, 'SCHEMA_INVALID', 'schema_required', P);
});

test('check_dsl: unknown fact', async () => {
  const errors = await run(P, (_, p) => void (data(p)['condition'].all[0].fact = 'unknown'));
  expect(errors, 'REF_MISSING', 'condition_fact_unbound', P);
});

test('check_dsl: wrong fact type', async () => {
  const errors = await run(P, (_, p) => void (data(p)['condition'].all[0].value = 'true'));
  expect(errors, 'SCHEMA_INVALID', 'condition_fact_type_mismatch', P);
});

test('check_dsl: unknown mapping (fact binding field_ref)', async () => {
  const errors = await run(P, (_, p) => void (data(p)['fact_bindings'].urgent.field_ref = 'absent'));
  expect(errors, 'REF_MISSING', 'fact_binding_field_unknown', P);
});

test('check_dsl: wrong team (scope_filter)', async () => {
  const errors = await run(P, (_, p) => void (data(p)['scope_filter'].teams = ['unknown']));
  expect(errors, 'REF_MISSING', 'scope_filter_team_unknown', P);
});

test('check_dsl: unknown action', async () => {
  const errors = await run(P, (_, p) => void (data(p)['action'] = 'exec'));
  expect(errors, 'SCHEMA_INVALID', 'schema_additionalProperties', P);
});

test('check_dsl: empty condition', async () => {
  const errors = await run(P, (_, p) => void (data(p)['condition'] = { all: [] }));
  expect(errors, 'SCHEMA_INVALID', 'schema_minItems', P);
});

test('check_dsl: assignee and field change trigger shapes are accepted', async () => {
  for (const trigger of [{ type: 'jira_assignee_changed' }, { type: 'jira_field_changed', field_ref: 'urgent-field' }]) {
    assert.deepEqual(await run(P, (_, p) => void (data(p)['trigger'] = trigger)), [], JSON.stringify(trigger));
  }
});

test('check_dsl: trigger refs must be own mapping entries (no prototype keys)', async () => {
  const errors = await run(P, (_, p) => void (data(p)['trigger'] = { type: 'jira_field_changed', field_ref: 'constructor' }));
  expect(errors, 'REF_MISSING', 'trigger_ref_unknown', P);
});

test('check_dsl: condition deeper than 8 and more than 128 leaves are rejected', async () => {
  const leaf = { fact: 'urgent', op: 'eq', value: true };
  let deep: object = leaf;
  for (let i = 0; i < 9; i += 1) deep = { not: deep };
  expect(await run(P, (_, p) => void (data(p)['condition'] = deep)), 'SCHEMA_INVALID', 'condition_too_deep', P);
  const wide = { all: Array.from({ length: 5 }, () => ({ any: Array.from({ length: 30 }, () => leaf) })) };
  expect(await run(P, (_, p) => void (data(p)['condition'] = wide)), 'SCHEMA_INVALID', 'condition_too_large', P);
});

test('check_dsl: capability duplication and fallback keys', async () => {
  expect(await run(P, (_, p) => void data(p)['optional_capabilities'].push('jira.read')), 'SCHEMA_INVALID', 'capability_duplicate', P);
  expect(await run(P, (_, p) => void (data(p)['fallback']['github.read'] = 'block')), 'SCHEMA_INVALID', 'fallback_undeclared_capability', P);
});

test('check_dsl: jira trigger needs a jira mapping', async () => {
  const errors = await run(P, (_, p) => {
    data(p)['mapping_ref'] = 'mapping.slack';
    p.required.push('mapping.slack');
  });
  expect(errors, 'SCHEMA_INVALID', 'mapping_provider_mismatch', P);
});

test('check_dsl: typed process refs must be declared in required with the right kind', async () => {
  expect(await run(P, (_, p) => void (p.required = p.required.filter((r) => r !== 'skill.handoff'))), 'REF_MISSING', 'ref_not_required', P);
  const errors = await run(P, (_, p) => {
    data(p)['skill_ref'] = 'policy.common';
    p.required.push('policy.common');
  });
  expect(errors, 'SCHEMA_INVALID', 'ref_kind_mismatch', P);
});

test('check_dsl: response/template token contract', async () => {
  const R = 'response.handoff';
  expect(await run(R, (_, r) => void data(r)['fields'].push(structuredClone(data(r)['fields'][0]))), 'SCHEMA_INVALID', 'response_field_duplicate', R);
  expect(await run(R, (_, r) => void (data(r)['fields'] = data(r)['fields'].filter((f: { name: string }) => f.name !== 'objective'))), 'SCHEMA_INVALID', 'template_token_undeclared', R);
  const missing = await run('template.handoff', (_, t) => void (data(t)['text'] = data(t)['text'].replace('{{references}}', '')));
  expect(missing, 'SCHEMA_INVALID', 'template_required_field_missing', R);
});

const S = 'specialist.qa-review';

test('check_specialists: missing role', async () => {
  const errors = await run(S, (ms) => ms.filter((m) => m.id !== 'role.qa'));
  expect(errors, 'REF_MISSING', 'required_missing', S);
  expect(errors, 'REF_MISSING', 'required_missing', 'org.example');
});

test('check_specialists: wrong role kind', async () => {
  expect(await run(S, (_, a) => void (data(a)['role_ref'] = 'skill.qa-review')), 'SCHEMA_INVALID', 'ref_kind_mismatch', S);
});

test('check_specialists: missing input contract', async () => {
  expect(await run(S, (_, a) => void delete data(a)['input_contract_ref']), 'SCHEMA_INVALID', 'schema_required', S);
});

test('check_specialists: write capability', async () => {
  expect(await run(S, (_, a) => void data(a)['required_capabilities'].push('github.write')), 'SCHEMA_INVALID', 'schema_enum', S);
});

test('check_specialists: unapproved tool field', async () => {
  expect(await run(S, (_, a) => void (data(a)['tools'] = ['Bash'])), 'SCHEMA_INVALID', 'schema_additionalProperties', S);
});

test('check_specialists: missing connection dependency', async () => {
  const errors = await run(S, (_, a) => void (a.required = a.required.filter((r) => r !== 'connection.github')));
  expect(errors, 'REF_MISSING', 'specialist_capability_uncovered', S);
});

test('check_specialists: recursive dependency', async () => {
  expect(await run(S, (_, a) => void a.required.push(a.id)), 'DEP_CYCLE', 'self_reference', S);
});

test('check_specialists: removed skill', async () => {
  expect(await run(S, (ms) => ms.filter((m) => m.id !== 'skill.qa-review')), 'REF_MISSING', 'required_missing', S);
});

test('check_specialists: wrong scope', async () => {
  expect(await run(S, (_, a) => void (a.scope = { type: 'team', ref: 'nonexistent' })), 'REF_MISSING', 'scope_ref_unknown', S);
});

test('check_specialists: native automation delegation is rejected by the schema', async () => {
  const errors = await run(S, (ms, a) => void (data(byId(ms, P))['specialist_ref'] = a.id));
  expect(errors, 'SCHEMA_INVALID', 'schema_enum', P);
  assert.ok(errors.some((e) => e.path === '/data/mode'), JSON.stringify(errors));
});

test('check_specialists: specialist_ref is accepted for agent_guided + user_request when declared in required', async () => {
  const errors = await run(S, (ms, a) => {
    const p = byId(ms, P);
    const d = data(p);
    d['mode'] = 'agent_guided';
    d['trigger'] = { type: 'user_request' };
    delete d['condition'];
    delete d['fact_bindings'];
    d['specialist_ref'] = a.id;
    p.required.push(a.id);
  });
  assert.deepEqual(errors, []);
});

test('check_specialists: specialist needs a mandatory policy, covered optional capabilities, no nesting', async () => {
  expect(await run(S, (_, a) => void (a.required = a.required.filter((r) => r !== 'policy.common'))), 'REF_MISSING', 'specialist_policy_missing', S);
  expect(await run(S, (_, a) => void (a.optional = [])), 'REF_MISSING', 'specialist_optional_capability_uncovered', S);
  expect(await run(S, (_, a) => void data(a)['optional_capabilities'].push('github.read')), 'SCHEMA_INVALID', 'capability_duplicate', S);
  const nested = await run(S, (ms, a) => {
    const other = structuredClone(a);
    other.id = 'specialist.other';
    ms.push(other);
    a.optional.push('specialist.other');
  });
  expect(nested, 'SCHEMA_INVALID', 'specialist_nesting', S);
});

test('organization role_refs and notification refs are typed', async () => {
  expect(await run('org.example', (_, o) => void (o.required = o.required.filter((r) => r !== 'role.qa'))), 'REF_MISSING', 'ref_not_required', 'org.example');
  const N = 'notification.handoff';
  expect(await run(N, (_, n) => void (data(n)['recipient_roles'] = ['response.handoff'])), 'SCHEMA_INVALID', 'ref_kind_mismatch', N);
});
