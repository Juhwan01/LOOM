// Follow-up rules: control weakening and override chains (M1, M2), same-priority conflicts per base
// module (M3), response/template contract per resolution context (M4), template syntax (L5), team
// catalog (L6), condition limits (L1, L11) and optional-reference scope.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { MAX_ERRORS, MAX_LISTED_ERRORS } from '../src/pack/errors.ts';
import { MAX_CONTRACT_WORK, templateTokens, weakenedControls } from '../src/pack/semantics.ts';
import type { PackError, PackModule } from '../src/pack/types.ts';
import { MAX_FULL_SCHEMA_REPORTS, validateModules } from '../src/pack/validate.ts';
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

/**
 * Adds a full-copy override of `baseId` (same required refs plus the parent) with `change` applied
 * to its data, after declaring `overridable` on the parent.
 */
function addOverride(
  ms: PackModule[],
  baseId: string,
  id: string,
  scope: PackModule['scope'],
  overridable: string[],
  change: (d: Record<string, any>) => void,
): PackModule {
  const base = byId(ms, baseId);
  base.overridable_fields = overridable;
  const copy = structuredClone(base);
  delete copy.overridable_fields;
  const o: PackModule = { ...copy, id, scope, required: [...copy.required, baseId], override_of: baseId };
  change(o.data as Record<string, any>);
  ms.push(o);
  return o;
}

const TEAM = { type: 'team', ref: 'product' } as const;
const PROJECT = { type: 'project', ref: 'project.example' } as const;
const TOKENS = '{{work-id}} {{objective}} {{acceptance-criteria}} {{references}} {{open-questions}}';

test('M1: notification approval per_action -> preapproved_policy weakens a control; the reverse is allowed', async () => {
  const weaker = await withChanges((ms) => void addOverride(ms, 'notification.handoff', 'notification.handoff.product', TEAM, ['/data/approval'], (d) => (d['approval'] = 'preapproved_policy')));
  expect(weaker, 'OVERRIDE_FORBIDDEN', 'override_weakens_control', 'notification.handoff.product');
  const stronger = await withChanges((ms) => {
    data(byId(ms, 'notification.handoff'))['approval'] = 'preapproved_policy';
    addOverride(ms, 'notification.handoff', 'notification.handoff.product', TEAM, ['/data/approval'], (d) => (d['approval'] = 'per_action'));
  });
  assert.deepEqual(stronger, []);
});

test('M1: missing_recipient and missing_policy block -> draft weaken a control', async () => {
  const recipient = await withChanges((ms) => {
    data(byId(ms, 'notification.handoff'))['missing_recipient'] = 'block';
    addOverride(ms, 'notification.handoff', 'notification.handoff.product', TEAM, ['/data/missing_recipient'], (d) => (d['missing_recipient'] = 'draft'));
  });
  assert.deepEqual(rules(recipient), ['OVERRIDE_FORBIDDEN/override_weakens_control']);
  const policy = await withChanges((ms) => void addOverride(ms, 'response.qa-review', 'response.qa-review.product', TEAM, ['/data/missing_policy'], (d) => (d['missing_policy'] = 'draft')));
  assert.deepEqual(rules(policy), ['OVERRIDE_FORBIDDEN/override_weakens_control']);
  const draftToBlock = await withChanges((ms) => void addOverride(ms, 'response.handoff', 'response.handoff.product', TEAM, ['/data/missing_policy'], (d) => (d['missing_policy'] = 'block')));
  assert.deepEqual(draftToBlock, []);
});

test('M1: process overrides may not add capabilities, unblock a fallback or change mode', async () => {
  const P = 'process.handoff';
  const added = await withChanges((ms) => void addOverride(ms, P, 'process.handoff.product', TEAM, ['/data/optional_capabilities'], (d) => d['optional_capabilities'].push('github.read')));
  assert.deepEqual(rules(added), ['OVERRIDE_FORBIDDEN/override_weakens_control']);
  const unblocked = await withChanges((ms) => void addOverride(ms, P, 'process.handoff.product', TEAM, ['/data/fallback'], (d) => (d['fallback']['jira.read'] = 'draft')));
  assert.deepEqual(rules(unblocked), ['OVERRIDE_FORBIDDEN/override_weakens_control']);
  const dropped = await withChanges((ms) => void addOverride(ms, P, 'process.handoff.product', TEAM, ['/data/fallback'], (d) => delete d['fallback']['jira.read']));
  assert.deepEqual(dropped, []);
  const other = await withChanges((ms) => void addOverride(ms, P, 'process.handoff.product', TEAM, ['/data/fallback'], (d) => (d['fallback']['figma.read'] = 'draft')));
  assert.deepEqual(other, []);
  const mode = await withChanges((ms) => {
    const p = byId(ms, P);
    const d = data(p);
    d['mode'] = 'agent_guided';
    d['trigger'] = { type: 'user_request' };
    delete d['condition'];
    delete d['fact_bindings'];
    addOverride(ms, P, 'process.handoff.product', TEAM, ['/data/mode'], (od) => (od['mode'] = 'agent_action'));
  });
  assert.deepEqual(rules(mode), ['OVERRIDE_FORBIDDEN/override_weakens_control']);
  assert.match(mode[0]!.message, /mode agent_guided -> agent_action/);
});

test('M1: connection overrides may not add capabilities; narrowing is fine', async () => {
  const conn = await withChanges((ms) => void addOverride(ms, 'connection.github', 'connection.github.product', TEAM, ['/data/capabilities'], (d) => d['capabilities'].push('docs.read')));
  assert.deepEqual(rules(conn), ['OVERRIDE_FORBIDDEN/override_weakens_control']);
  const narrower = await withChanges((ms) => void addOverride(ms, 'connection.github', 'connection.github.product', TEAM, ['/data/capabilities'], (d) => (d['capabilities'] = ['github.read'])));
  assert.deepEqual(narrower, []);
});

test('specialist-agent overrides are always rejected by specialist_nesting (check_dsl.py parity), even when harmless', async () => {
  const harmless = await withChanges((ms) => void addOverride(ms, 'specialist.qa-review', 'specialist.qa-review.product', TEAM, ['/data/title'], (d) => (d['title'] = 'QA 검토 (Product)')));
  assert.deepEqual(rules(harmless), ['SCHEMA_INVALID/specialist_nesting']);
});

test('weakenedControls for specialist-agent capabilities (unit: the rule is unreachable through validation)', async () => {
  const base = byId(await fixtureModules(), 'specialist.qa-review').data as Record<string, any>;
  const child = (change: (d: Record<string, any>) => void): Record<string, any> => {
    const d = structuredClone(base);
    change(d);
    return d;
  };
  assert.deepEqual(weakenedControls('specialist-agent', base, child(() => {})), []);
  assert.match(weakenedControls('specialist-agent', base, child((d) => d['optional_capabilities'].push('docs.read'))).join(), /adds capabilities docs\.read/);
  const demoted = child((d) => {
    d['required_capabilities'] = [];
    d['optional_capabilities'].push('github.read');
  });
  assert.match(weakenedControls('specialist-agent', base, demoted).join(), /github\.read failure handling block -> limit/);
  assert.deepEqual(weakenedControls('specialist-agent', base, child((d) => d['optional_capabilities'].splice(0))), []);
});

/** Fixture modules with one product-team override of `baseId` (fields declared overridable). */
async function overrideErrors(baseId: string, overridable: string[], change: (d: Record<string, any>) => void, prepare: (ms: PackModule[]) => void = () => {}): Promise<string[]> {
  return rules(
    await withChanges((ms) => {
      prepare(ms);
      addOverride(ms, baseId, `${baseId}.product`, TEAM, overridable, change);
    }),
  );
}

const WEAKENS = ['OVERRIDE_FORBIDDEN/override_weakens_control'];

test('N2: process overrides may not change references, condition, scope_filter or trigger; mode only to human_review', async () => {
  const P = 'process.handoff';
  assert.deepEqual(
    await overrideErrors(P, ['/data/notification_ref'], (d) => (d['notification_ref'] = 'notification.handoff.alt'), (ms) => {
      const n = structuredClone(byId(ms, 'notification.handoff'));
      ms.push({ ...n, id: 'notification.handoff.alt', data: { ...n.data, approval: 'preapproved_policy' } });
      byId(ms, P).required.push('notification.handoff.alt');
    }),
    WEAKENS,
  );
  assert.deepEqual(
    await overrideErrors(P, ['/data/condition', '/data/fact_bindings'], (d) => {
      delete d['condition'];
      delete d['fact_bindings'];
    }),
    WEAKENS,
  );
  assert.deepEqual(await overrideErrors(P, ['/data/scope_filter'], (d) => delete d['scope_filter']), WEAKENS);
  assert.deepEqual(await overrideErrors(P, ['/data/trigger'], (d) => (d['trigger'] = { type: 'jira_assignee_changed' })), WEAKENS);
  assert.deepEqual(await overrideErrors(P, ['/data/automation_ref'], (d) => (d['automation_ref'] = 'OTHER_RULE')), WEAKENS);
  const userRequest = (ms: PackModule[]): void => {
    const d = data(byId(ms, P));
    d['mode'] = 'agent_action';
    d['trigger'] = { type: 'user_request' };
    delete d['condition'];
    delete d['fact_bindings'];
  };
  assert.deepEqual(await overrideErrors(P, ['/data/mode'], (d) => (d['mode'] = 'human_review'), userRequest), []);
  assert.deepEqual(await overrideErrors(P, ['/data/mode'], (d) => (d['mode'] = 'agent_guided'), userRequest), WEAKENS);
});

test('N2: effective fallback: explicit value, else block for required and limit for optional capabilities', async () => {
  const P = 'process.handoff';
  // an explicit block on an optional capability may not be dropped
  assert.deepEqual(
    await overrideErrors(P, ['/data/fallback'], (d) => delete d['fallback']['figma.read'], (ms) => void (data(byId(ms, P))['fallback']['figma.read'] = 'block')),
    WEAKENS,
  );
  // a required capability without a fallback key (block) may not be demoted to optional
  assert.deepEqual(
    await overrideErrors(
      P,
      ['/data/required_capabilities', '/data/optional_capabilities'],
      (d) => {
        d['required_capabilities'] = ['slack.notify'];
        d['optional_capabilities'].push('jira.read');
      },
      (ms) => void delete data(byId(ms, P))['fallback']['jira.read'],
    ),
    WEAKENS,
  );
  // adding approved_documents for an optional capability that had no fallback (limit) is fine
  assert.deepEqual(
    await overrideErrors(P, ['/data/fallback'], (d) => (d['fallback']['figma.read'] = 'approved_documents'), (ms) => void delete data(byId(ms, P))['fallback']['figma.read']),
    [],
  );
});

test('N2: notification references, response required fields and connection access may not be weakened', async () => {
  const N = 'notification.handoff';
  assert.deepEqual(await overrideErrors(N, ['/data/channel_ref'], (d) => (d['channel_ref'] = 'mapping.slack.alt'), (ms) => {
    const m = structuredClone(byId(ms, 'mapping.slack'));
    ms.push({ ...m, id: 'mapping.slack.alt' });
    byId(ms, N).required.push('mapping.slack.alt');
  }), WEAKENS);
  assert.deepEqual(await overrideErrors(N, ['/data/response_ref'], (d) => (d['response_ref'] = 'response.qa-review'), (ms) => void byId(ms, N).required.push('response.qa-review')), WEAKENS);

  const R = 'response.handoff';
  assert.deepEqual(await overrideErrors(R, ['/data/fields'], (d) => (d['fields'][0].required = false)), WEAKENS);
  // removing work-id also leaves {{work-id}} undeclared in the product context
  assert.deepEqual(await overrideErrors(R, ['/data/fields'], (d) => d['fields'].splice(0, 1)), ['SCHEMA_INVALID/template_token_undeclared', ...WEAKENS]);
  assert.deepEqual(await overrideErrors(R, ['/data/fields'], (d) => d['fields'].push({ name: 'extra', type: 'string', required: false, description: '추가' })), []);

  const C = 'connection.jira';
  assert.deepEqual(await overrideErrors(C, ['/data/required'], (d) => (d['required'] = false)), WEAKENS);
  assert.deepEqual(await overrideErrors(C, ['/data/allow_deferred'], (d) => (d['allow_deferred'] = true)), WEAKENS);
  assert.deepEqual(await overrideErrors(C, ['/data/auth_modes'], (d) => d['auth_modes'].push('api_key')), WEAKENS);
  assert.deepEqual(await overrideErrors(C, ['/data/auth_modes'], (d) => (d['auth_modes'] = ['user_oauth'])), []);
});

test('N2: jira mapping entries a process selects by and the provider may not change; other entries may', async () => {
  const J = 'mapping.jira';
  assert.deepEqual(await overrideErrors(J, ['/data/entries'], (d) => (d['entries']['requirement-ready'] = 'OTHER_STATUS')), WEAKENS);
  assert.deepEqual(await overrideErrors(J, ['/data/entries'], (d) => (d['entries']['requirement-approved-field'] = 'FIELD_ALWAYS_TRUE')), WEAKENS);
  assert.deepEqual(await overrideErrors(J, ['/data/entries'], (d) => delete d['entries']['urgent-field']), WEAKENS);
  assert.deepEqual(await overrideErrors(J, ['/data/provider'], (d) => (d['provider'] = 'github')), WEAKENS);
  const unused = await overrideErrors(
    J,
    ['/data/entries'],
    (d) => {
      d['entries']['extra-field'] = 'EXAMPLE_FIELD_10';
      d['entries']['new-field'] = 'EXAMPLE_FIELD_11';
    },
    (ms) => void (data(byId(ms, J))['entries']['extra-field'] = 'EXAMPLE_FIELD_9'),
  );
  assert.deepEqual(unused, []);
  // deeper in the mapping's override tree, too
  const chain = await withChanges((ms) => {
    addOverride(ms, J, 'mapping.jira.product', TEAM, ['/data/entries'], () => {});
    addOverride(ms, 'mapping.jira.product', 'mapping.jira.project', PROJECT, ['/data/entries'], (d) => (d['entries']['requirement-ready'] = 'OTHER_STATUS'));
  });
  assert.deepEqual(rules(chain), WEAKENS);
  assert.equal(chain[0]!.module, 'mapping.jira.project');
  assert.match(chain[0]!.message, /entries\.requirement-ready changed \(process "process\.handoff" selects by it\)/);
});

test('N2: a notification channel mapping, connection targets, project ownership and recipients may not be redirected', async () => {
  const S = 'mapping.slack';
  assert.deepEqual(await overrideErrors(S, ['/data/entries'], (d) => (d['entries']['project-channel'] = 'PUBLIC_CHANNEL')), WEAKENS);
  assert.deepEqual(await overrideErrors(S, ['/data/entries'], (d) => (d['entries']['other-channel'] = 'OTHER_CHANNEL')), WEAKENS);
  const C = 'connection.slack';
  assert.deepEqual(await overrideErrors(C, ['/data/resource'], (d) => (d['resource'] = 'OTHER_WORKSPACE')), WEAKENS);
  assert.deepEqual(await overrideErrors(C, ['/data/credential_ref'], (d) => (d['credential_ref'] = 'cred.other')), WEAKENS);
  assert.deepEqual(await overrideErrors(C, ['/data/provider'], (d) => (d['provider'] = 'docs')), WEAKENS);
  const P = 'project.example';
  assert.deepEqual(await overrideErrors(P, ['/data/owners'], (d) => (d['owners'][0].service_user_id = 'SOMEONE_ELSE')), WEAKENS);
  assert.deepEqual(await overrideErrors(P, ['/data/slack_channel'], (d) => (d['slack_channel'] = 'OTHER_CHANNEL')), WEAKENS);
  assert.deepEqual(await overrideErrors(P, ['/data/team_ref'], (d) => (d['team_ref'] = 'engineering')), WEAKENS);
  assert.deepEqual(await overrideErrors(P, ['/data/repositories'], (d) => d['repositories'].push('example/other')), []);
  const N = 'notification.handoff';
  const dropped = await overrideErrors(N, ['/data/recipient_roles'], (d) => (d['recipient_roles'] = ['role.designer']));
  assert.deepEqual(dropped, WEAKENS);
  const added = await overrideErrors(N, ['/data/recipient_roles'], (d) => d['recipient_roles'].push('role.qa'), (ms) => void byId(ms, N).required.push('role.qa'));
  assert.deepEqual(added, []);
});

test('N2: owners may be reordered; recipients are judged against the root notification', async () => {
  const P = 'project.example';
  const reordered = await overrideErrors(P, ['/data/owners'], (d) => d['owners'].reverse(), (ms) => {
    const p = byId(ms, P);
    data(p)['owners'].push({ role_ref: 'role.qa', service_user_id: 'EXAMPLE_USER_2' });
    p.required.push('role.qa');
  });
  assert.deepEqual(reordered, []);
  const N = 'notification.handoff';
  // team adds role.qa, a project override of that team override drops it again: no root recipient lost
  const chain = (drop: string) =>
    withChanges((ms) => {
      const team = addOverride(ms, N, 'notification.handoff.product', TEAM, ['/data/recipient_roles'], (d) => d['recipient_roles'].push('role.qa'));
      team.required.push('role.qa');
      addOverride(ms, 'notification.handoff.product', 'notification.handoff.project', PROJECT, ['/data/recipient_roles'], (d) => {
        d['recipient_roles'] = d['recipient_roles'].filter((r: string) => r !== drop);
      });
    });
  assert.deepEqual(await chain('role.qa'), []);
  const lost = await chain('role.designer');
  assert.deepEqual(rules(lost), WEAKENS);
  assert.equal(lost[0]!.module, 'notification.handoff.project');
  assert.match(lost[0]!.message, /recipient_roles loses role\.designer of "notification\.handoff"/);
});

test('M2: overridable_fields are intersected along the chain and may not be widened', async () => {
  const errors = await withChanges((ms) => {
    byId(ms, 'template.handoff.product').overridable_fields = ['/data/text', '/data/format'];
    const copy = structuredClone(byId(ms, 'template.handoff.product'));
    delete copy.overridable_fields;
    ms.push({ ...copy, id: 'template.handoff.project', scope: PROJECT, required: ['template.handoff.product'], override_of: 'template.handoff.product', data: { ...copy.data, format: 'plain_text' } });
  });
  expect(errors, 'OVERRIDE_FORBIDDEN', 'overridable_fields_widened', 'template.handoff.product');
  expect(errors, 'OVERRIDE_FORBIDDEN', 'override_field_not_overridable', 'template.handoff.project');
  const narrowed = await withChanges((ms) => void (byId(ms, 'template.handoff.product').overridable_fields = ['/data/text']));
  assert.deepEqual(narrowed, []);
});

test('M3: same-scope overrides with different direct parents in one base tree conflict', async () => {
  const build = (ms: PackModule[], second: string): void => {
    byId(ms, 'template.handoff.product').overridable_fields = ['/data/text'];
    const base = structuredClone(byId(ms, 'template.handoff'));
    delete base.overridable_fields;
    ms.push({ ...base, id: 'template.handoff.project-a', scope: PROJECT, required: ['template.handoff'], override_of: 'template.handoff', data: { ...base.data, text: `[A] ${TOKENS}` } });
    ms.push({ ...base, id: 'template.handoff.project-b', scope: PROJECT, required: ['template.handoff.product'], override_of: 'template.handoff.product', data: { ...base.data, text: second } });
  };
  const conflict = await withChanges((ms) => build(ms, `[B] ${TOKENS}`));
  assert.deepEqual(rules(conflict), ['SCOPE_CONFLICT/override_same_scope_conflict']);
  const agree = await withChanges((ms) => build(ms, `[A] ${TOKENS}`));
  assert.deepEqual(agree, []);
});

test('M4: per-context contract accepts a consistent team variant of response fields and template', async () => {
  const errors = await withChanges((ms) => {
    addOverride(ms, 'response.handoff', 'response.handoff.engineering', { type: 'team', ref: 'engineering' }, ['/data/fields'], (d) =>
      d['fields'].push({ name: 'component', type: 'string', required: true, description: '구성 요소' }),
    );
    const base = structuredClone(byId(ms, 'template.handoff'));
    delete base.overridable_fields;
    ms.push({ ...base, id: 'template.handoff.engineering', scope: { type: 'team', ref: 'engineering' }, required: ['template.handoff'], override_of: 'template.handoff', data: { ...base.data, text: `${TOKENS} {{component}}` } });
  });
  assert.deepEqual(errors, []);
});

test('M4: per-context contract checks the merged result of a fields layer and a template_ref layer', async () => {
  const errors = await withChanges((ms) => {
    const response = byId(ms, 'response.handoff');
    response.overridable_fields = ['/data/fields', '/data/template_ref'];
    const copy = structuredClone(response);
    delete copy.overridable_fields;
    const fields = [...structuredClone(data(copy)['fields']), { name: 'component', type: 'string', required: true, description: '구성 요소' }];
    ms.push({ ...copy, id: 'response.handoff.product', scope: TEAM, required: [...copy.required, 'response.handoff'], override_of: 'response.handoff', data: { ...copy.data, fields } });
    data(byId(ms, 'template.handoff.product'))['text'] = `${TOKENS} {{component}}`;
    const alt = structuredClone(byId(ms, 'template.qa-review'));
    ms.push({ ...alt, id: 'template.alt', data: { ...alt.data, text: TOKENS } });
    ms.push({ ...copy, id: 'response.handoff.project', scope: PROJECT, required: ['response.handoff', 'template.alt'], override_of: 'response.handoff', data: { ...copy.data, template_ref: 'template.alt' } });
  });
  assert.deepEqual(rules(errors), ['SCHEMA_INVALID/template_required_field_missing']);
  assert.match(errors[0]!.message, /required field "component" .*template "template.alt".*context project project\.example/);
});

test('L5: only exact {{field-name}} tokens are allowed in template text', async () => {
  for (const construct of ['{{#if objective}}', '{{ objective }}', '{{> partial}}', '{{Objective}}', '{{{objective}}}', '{{objective']) {
    const errors = await withChanges((ms) => void (data(byId(ms, 'template.qa-review'))['text'] += ` ${construct}`));
    expect(errors, 'SCHEMA_INVALID', 'template_token_unsupported', 'template.qa-review');
  }
  assert.deepEqual(templateTokens('a {{x}} b {{y-z}}'), { tokens: ['x', 'y-z'], unsupported: [] });
});

test('L5: unsupported constructs are listed up to the cap per template and quoted with bounded length', async () => {
  const errors = await withChanges((ms) => {
    const d = data(byId(ms, 'template.qa-review'));
    d['text'] += ` {{ ${'x'.repeat(100_000)} }}${' {{A}}'.repeat(30_000)}`;
  });
  const unsupported = errors.filter((e) => e.rule === 'template_token_unsupported');
  assert.equal(unsupported.length, MAX_LISTED_ERRORS + 1);
  assert.ok(unsupported.every((e) => e.message.length < 300), JSON.stringify(unsupported.map((e) => e.message.length)));
  assert.match(unsupported.at(-1)!.message, new RegExp(`contains ${30_001 - MAX_LISTED_ERRORS} more unsupported constructs`));
});

test('L6: team ids must be unique across organization modules', async () => {
  const twice = await withChanges((ms) => void data(byId(ms, 'org.example'))['teams'].push({ id: 'product', name: 'Again', description: '중복' }));
  assert.deepEqual(rules(twice), ['SCHEMA_INVALID/team_id_duplicate']);
  const across = await withChanges((ms) => {
    const org = structuredClone(byId(ms, 'org.example'));
    ms.push({ ...org, id: 'org.other', data: { ...org.data, teams: [{ id: 'product', name: 'Other', description: '다른 조직' }] } });
  });
  expect(across, 'SCHEMA_INVALID', 'team_id_duplicate', 'org.other');
});

test('L6: an organization override restates its parent teams without a duplicate team id', async () => {
  const renamed = await withChanges((ms) => void addOverride(ms, 'org.example', 'org.example.product', TEAM, ['/data/name'], (d) => (d['name'] = 'Example Product')));
  assert.deepEqual(renamed, []);
});

test('L6: an organization override may not change the team catalog, even where /data/teams is declared overridable', async () => {
  const OVERRIDABLE = ['/data/teams', '/data/name'];
  const duplicated = await withChanges((ms) =>
    void addOverride(ms, 'org.example', 'org.example.product', TEAM, OVERRIDABLE, (d) => d['teams'].push({ id: 'product', name: 'Again', description: '중복' })),
  );
  assert.deepEqual(rules(duplicated), ['OVERRIDE_FORBIDDEN/organization_teams_override']);
  const dropped = await withChanges((ms) =>
    void addOverride(ms, 'org.example', 'org.example.product', TEAM, OVERRIDABLE, (d) => (d['teams'] = d['teams'].filter((t: { id: string }) => t.id !== 'product'))),
  );
  assert.deepEqual(rules(dropped), ['OVERRIDE_FORBIDDEN/organization_teams_override']);
  const renamed = await withChanges((ms) => void addOverride(ms, 'org.example', 'org.example.product', TEAM, OVERRIDABLE, (d) => (d['name'] = 'Example Product')));
  assert.deepEqual(renamed, []);
});

test('L1: an "in" leaf may list at most 32 values', async () => {
  const withValues = (n: number) =>
    withChanges((ms) => {
      const d = data(byId(ms, 'process.handoff'));
      d['fact_bindings']['urgent'].value_type = 'string';
      d['condition'] = { fact: 'urgent', op: 'in', values: Array.from({ length: n }, (_, i) => `v${i}`) };
    });
  assert.deepEqual(await withValues(32), []);
  assert.deepEqual(rules(await withValues(33)), ['SCHEMA_INVALID/condition_in_too_large']);
});

test('L11: condition numbers must be finite and, if integral, safe integers', async () => {
  const withValue = (value: number) =>
    withChanges((ms) => {
      const d = data(byId(ms, 'process.handoff'));
      d['fact_bindings']['urgent'].value_type = 'number';
      d['condition'] = { fact: 'urgent', op: 'eq', value };
    });
  assert.deepEqual(await withValue(1.5), []);
  assert.deepEqual(await withValue(Number.MAX_SAFE_INTEGER), []);
  assert.deepEqual(rules(await withValue(1e300)), ['SCHEMA_INVALID/condition_number_unsafe']);
  assert.deepEqual(rules(await withValue(9007199254740993)), ['SCHEMA_INVALID/condition_number_unsafe']);
  expect(await withValue(Number.POSITIVE_INFINITY), 'SCHEMA_INVALID', 'schema_type');
});

test('a present optional target gets the same scope check as a required one', async () => {
  const errors = await withChanges((ms) => void byId(ms, 'guide.start').optional.push('template.handoff.product'));
  assert.deepEqual(rules(errors), ['SCOPE_CONFLICT/optional_scope_mismatch']);
  assert.deepEqual(await withChanges((ms) => void byId(ms, 'guide.start').optional.push('template.absent')), []);
});

test('N6: a typed data reference may not name an override module (the override_of edge is exempt)', async () => {
  const errors = await withChanges((ms) => {
    const r = structuredClone(byId(ms, 'response.handoff'));
    ms.push({ ...r, id: 'response.handoff.product', scope: TEAM, required: [...r.required, 'response.handoff'], override_of: 'response.handoff' });
    const p = byId(ms, 'process.handoff');
    data(p)['response_ref'] = 'response.handoff.product';
    p.required.push('response.handoff.product');
  });
  expect(errors, 'SCHEMA_INVALID', 'ref_targets_override', 'process.handoff');
  assert.ok(!errors.some((e) => e.module === 'response.handoff.product'), JSON.stringify(rules(errors)));
});

/** The fixture plus `teams` team-scoped and `roles` role-scoped overrides of template.handoff's text. */
async function manyOverrides(teams: number, roles: number): Promise<PackModule[]> {
  const ms = await fixtureModules();
  const org = data(byId(ms, 'org.example'));
  const base = byId(ms, 'template.handoff');
  const role = byId(ms, 'role.qa');
  const variant = (id: string, scope: PackModule['scope'], label: string): PackModule => {
    const copy = structuredClone(base);
    delete copy.overridable_fields;
    return { ...copy, id, scope, required: ['template.handoff'], override_of: 'template.handoff', data: { ...copy.data, text: `[${label}] ${TOKENS}` } };
  };
  for (let i = 0; i < teams; i += 1) {
    org['teams'].push({ id: `t${i}`, name: `T${i}`, description: '팀' });
    ms.push(variant(`template.handoff.t${i}`, { type: 'team', ref: `t${i}` }, `t${i}`));
  }
  for (let i = 0; i < roles; i += 1) {
    ms.push({ ...structuredClone(role), id: `role.r${i}` });
    ms.push(variant(`template.handoff.r${i}`, { type: 'role', ref: `role.r${i}` }, `r${i}`));
  }
  return ms;
}

test('N1: ~1000 overrides of one template validate quickly and, being consistent, are accepted', async () => {
  const BOUND_MS = 5000;
  const teamsOnly = await manyOverrides(1000, 0);
  let started = performance.now();
  assert.deepEqual(validateModules(teamsOnly).errors, []);
  const teamsMs = performance.now() - started;
  assert.ok(teamsMs < BOUND_MS, `1000 team overrides took ${teamsMs.toFixed(0)} ms`);

  // company + 600 new teams + the fixture's product team + 600 roles = 1202 contexts (every
  // team x role pair is a text conflict, so it is not one); well within the work budget
  const teamsAndRoles = await manyOverrides(600, 600);
  started = performance.now();
  assert.deepEqual(validateModules(teamsAndRoles).errors, []);
  const mixedMs = performance.now() - started;
  assert.ok(mixedMs < BOUND_MS, `600 team + 600 role overrides took ${mixedMs.toFixed(0)} ms`);
});

test('N1: team text variants of the template x role fields variants of the response are all checked and accepted', async () => {
  // 32 team variants x 31 role variants (different modules never conflict): 33 x 32 = 1056 contexts
  const ms = await fixtureModules();
  const org = data(byId(ms, 'org.example'));
  const response = byId(ms, 'response.handoff');
  response.overridable_fields = ['/data/fields'];
  const role = byId(ms, 'role.qa');
  for (let i = 0; i < 32; i += 1) {
    org['teams'].push({ id: `t${i}`, name: `T${i}`, description: '팀' });
    ms.push(templateOverride(ms, `template.handoff.t${i}`, { type: 'team', ref: `t${i}` }, `[t${i}] ${TOKENS} {{note}}`));
  }
  for (let i = 0; i < 31; i += 1) {
    ms.push({ ...structuredClone(role), id: `role.r${i}` });
    const r = structuredClone(response);
    delete r.overridable_fields;
    data(r)['fields'].push({ name: 'note', type: 'string', required: false, description: `r${i}` }, { name: `r${i}`, type: 'string', required: false, description: '역할' });
    ms.push({ ...r, id: `response.handoff.r${i}`, scope: { type: 'role', ref: `role.r${i}` }, required: [...r.required, 'response.handoff'], override_of: 'response.handoff' });
  }
  data(response)['fields'].push({ name: 'note', type: 'string', required: false, description: '메모' });
  assert.deepEqual(validateModules(ms).errors, []);
});

test('N1: overrides that do not change fields, template_ref or text add no contexts', async () => {
  const ms = await manyOverrides(0, 0);
  const base = byId(ms, 'template.handoff');
  base.overridable_fields = ['/data/text', '/data/format'];
  const org = data(byId(ms, 'org.example'));
  for (let i = 0; i < 1100; i += 1) {
    org['teams'].push({ id: `f${i}`, name: `F${i}`, description: '팀' });
    const copy = structuredClone(base);
    delete copy.overridable_fields;
    ms.push({ ...copy, id: `template.handoff.f${i}`, scope: { type: 'team', ref: `f${i}` }, required: ['template.handoff'], override_of: 'template.handoff', data: { ...copy.data, format: 'plain_text' } });
  }
  assert.deepEqual(validateModules(ms).errors, []);
});

/**
 * `responses` copies of response.handoff sharing template.handoff, whose text (about `textBytes`
 * long) gets `teams` team-scoped and `roles` role-scoped overrides that differ only near the end.
 */
async function sharedTemplate(responses: number, textBytes: number, teams: number, roles: number): Promise<PackModule[]> {
  const ms = await fixtureModules();
  const unit = `${TOKENS}\n`;
  const text = unit.repeat(Math.max(1, Math.floor(textBytes / unit.length)));
  const base = byId(ms, 'template.handoff');
  data(base)['text'] = text;
  const org = data(byId(ms, 'org.example'));
  const variant = (id: string, scope: PackModule['scope'], label: string): PackModule => ({
    id,
    kind: 'template',
    scope,
    owner: base.owner,
    required: ['template.handoff'],
    optional: [],
    override_of: 'template.handoff',
    data: { format: data(base)['format'], text: `${text.slice(0, -unit.length)}[${label}]${unit}` },
  });
  for (let i = 0; i < teams; i += 1) {
    org['teams'].push({ id: `t${i}`, name: `T${i}`, description: '팀' });
    ms.push(variant(`template.handoff.t${i}`, { type: 'team', ref: `t${i}` }, `t${i}`));
  }
  const role = byId(ms, 'role.qa');
  for (let i = 0; i < roles; i += 1) {
    ms.push({ ...structuredClone(role), id: `role.r${i}` });
    ms.push(variant(`template.handoff.r${i}`, { type: 'role', ref: `role.r${i}` }, `r${i}`));
  }
  const response = byId(ms, 'response.handoff');
  for (let k = 0; k < responses; k += 1) ms.push({ ...structuredClone(response), id: `response.k${k}` });
  return ms;
}

test('N1: many responses sharing one heavily overridden template validate in bounded time', async () => {
  const BOUND_MS = 10_000;
  // the review repro shapes: 30 team + 31 role overrides (1024 contexts before conflicts are dropped)
  for (const [responses, textBytes] of [
    [1800, 200],
    [40, 1_000_000],
    [150, 1_000_000],
  ] as const) {
    const ms = await sharedTemplate(responses, textBytes, 30, 31);
    const started = performance.now();
    const errors = validateModules(ms).errors;
    const elapsed = performance.now() - started;
    assert.deepEqual(errors, [], `${responses} responses, ${textBytes} B text`);
    assert.ok(elapsed < BOUND_MS, `${responses} responses with a ${textBytes} B template took ${elapsed.toFixed(0)} ms`);
  }
});

test('N1: the pack-wide contract work budget rejects deterministically', async () => {
  const build = async (): Promise<PackModule[]> => {
    const ms = await sharedTemplate(0, 0, 30, 0);
    // 20k undeclared tokens per text variant, 20 responses with distinct fields: ~12M work units
    const extra = Array.from({ length: 20_000 }, (_, i) => `{{w${i}}}`).join(' ');
    for (const m of ms) if (m.id.startsWith('template.handoff')) data(m)['text'] += extra;
    const response = byId(ms, 'response.handoff');
    for (let k = 0; k < 20; k += 1) {
      const r = structuredClone(response);
      data(r)['fields'].push({ name: `x${k}`, type: 'string', required: false, description: '추가' });
      ms.push({ ...r, id: `response.k${k}` });
    }
    return ms;
  };
  const first = validateModules(await build()).errors;
  const limit = first.filter((e) => e.rule === 'response_context_limit');
  assert.equal(limit.length, 1, JSON.stringify(rules(first).slice(-3)));
  assert.match(limit[0]!.message, new RegExp(`needs more than ${MAX_CONTRACT_WORK} work units`));
  assert.ok(first.some((e) => e.rule === 'template_token_undeclared'));
  assert.deepEqual(validateModules(await build()).errors, first);
});

test('N1: contract errors per variant are capped; the rest are counted in one more error', async () => {
  const errors = await withChanges((ms) => void (data(byId(ms, 'template.qa-review'))['text'] += Array.from({ length: 15 }, (_, i) => ` {{u${i}}}`).join('')));
  const undeclared = errors.filter((e) => e.rule === 'template_token_undeclared');
  assert.equal(undeclared.length, MAX_LISTED_ERRORS + 1);
  assert.match(undeclared[0]!.message, /uses \{\{u0\}\}/);
  assert.match(undeclared.at(-1)!.message, new RegExp(`uses ${15 - MAX_LISTED_ERRORS} more tokens that are not response fields`));
});

test('N1: contract messages list at most 3 applied overrides and clip long names', async () => {
  const errors = await withChanges((ms) => {
    for (let i = 0; i < 5; i += 1) ms.push(templateOverride(ms, `template.handoff.e${i}`, { type: 'team', ref: 'engineering' }, `${TOKENS} {{${'z'.repeat(5000)}}}`));
  });
  assert.deepEqual(rules(errors), ['SCHEMA_INVALID/template_token_undeclared']);
  assert.match(errors[0]!.message, /with overrides template\.handoff\.e0, template\.handoff\.e1, template\.handoff\.e2 and 2 more in context team engineering/);
  assert.ok(errors[0]!.message.length < 400, errors[0]!.message);
});

test('N1: the semantic error list is capped in count and size; one too_many_errors error counts the rest', async () => {
  // 990 identical team overrides with 11 undeclared tokens, ~980 responses with 11 extra required fields
  const ms = await fixtureModules();
  data(byId(ms, 'org.example'))['teams'].push({ id: 'tt', name: 'TT', description: '팀' });
  const bad = `${TOKENS} ${Array.from({ length: 11 }, (_, i) => `{{bad${i}}}`).join(' ')}`;
  for (let i = 0; i < 990; i += 1) ms.push(templateOverride(ms, `template.handoff.long-override-identifier-${i}`, { type: 'team', ref: 'tt' }, bad));
  const response = byId(ms, 'response.handoff');
  const fields = [...data(response)['fields'], ...Array.from({ length: 11 }, (_, i) => ({ name: `req${i}`, type: 'string', required: true, description: '필수' }))];
  for (let k = 0; ms.length < 2000; k += 1) ms.push({ ...structuredClone(response), id: `response.k${k}`, data: { ...structuredClone(response.data), fields } });
  const started = performance.now();
  const errors = validateModules(ms).errors;
  const elapsed = performance.now() - started;
  assert.equal(errors.length, MAX_ERRORS + 1);
  assert.equal(errors.at(-1)!.rule, 'too_many_errors');
  assert.match(errors.at(-1)!.message, /^\d+ more errors not listed/);
  assert.ok(JSON.stringify(errors).length < 5_000_000, `${JSON.stringify(errors).length} bytes of errors`);
  assert.ok(elapsed < 10_000, `took ${elapsed.toFixed(0)} ms`);
});

test('graph errors share the bounded error list: ~5M absent required ids keep 10000 and count the rest', async () => {
  // the review shape at full size, in memory: 62 guides naming 80k absent modules each
  const ms = await fixtureModules();
  const guide = byId(ms, 'guide.start');
  for (let i = 0; i < 62; i += 1) ms.push({ ...structuredClone(guide), id: `guide.g${i}`, required: Array.from({ length: 80_000 }, (_, k) => `m${i}x${k}`) });
  const started = performance.now();
  const errors = validateModules(ms).errors;
  const elapsed = performance.now() - started;
  assert.equal(errors.length, MAX_ERRORS + 1);
  assert.ok(errors.slice(0, -1).every((e) => e.rule === 'required_missing'));
  assert.equal(errors.at(-1)!.message, `${62 * 80_000 - MAX_ERRORS} more errors not listed (required_missing); only the first ${MAX_ERRORS} are kept`);
  assert.ok(JSON.stringify(errors).length < 5_000_000);
  assert.ok(elapsed < 15_000, `took ${elapsed.toFixed(0)} ms`);
});

test('schema errors: listed up to the cap per module; after MAX_FULL_SCHEMA_REPORTS failing modules, the first error only', async () => {
  const ms = await fixtureModules();
  const guide = byId(ms, 'guide.start');
  // each fails on 20 items (type) and once more (uniqueItems): 21 errors, more than are listed
  for (let i = 0; i < MAX_FULL_SCHEMA_REPORTS + 1; i += 1) ms.push({ ...structuredClone(guide), id: `guide.b${i}`, required: Array.from({ length: 20 }, () => 1) } as unknown as PackModule);
  ms.push({ ...structuredClone(guide), id: 'guide.key', ['x'.repeat(100_000)]: true } as unknown as PackModule);
  const started = performance.now();
  const errors = validateModules(ms).errors;
  const elapsed = performance.now() - started;
  const of = (id: string): PackError[] => errors.filter((e) => e.module === id);
  for (let i = 0; i < MAX_FULL_SCHEMA_REPORTS; i += 1) {
    const listed = of(`guide.b${i}`);
    assert.equal(listed.length, MAX_LISTED_ERRORS + 1, `guide.b${i}`);
    assert.equal(listed.at(-1)!.rule, 'schema_more_errors');
    assert.match(listed.at(-1)!.message, /^\d+ more schema errors in this document are not listed$/);
  }
  for (const id of [`guide.b${MAX_FULL_SCHEMA_REPORTS}`, 'guide.key']) {
    assert.equal(of(id).length, 1, id);
    assert.match(of(id)[0]!.message, /\(only the first schema error of this module is reported\)$/);
  }
  assert.ok(errors.every((e) => e.message.length < 400 && (e.path ?? '').length < 400), JSON.stringify(errors.map((e) => e.message.length)));
  assert.ok(elapsed < 10_000, `took ${elapsed.toFixed(0)} ms`);
});

test('schema errors: a module too large for a full report gets its first error only, fast (allErrors is quadratic there)', async () => {
  // the review shape: ~1 MB connection whose capabilities are 110k distinct invalid strings (a full
  // report took ~60 s); five of them, then a small failing module that still gets a full report
  const ms = await fixtureModules();
  const connection = byId(ms, 'connection.jira');
  for (let i = 0; i < 5; i += 1) {
    const c = structuredClone(connection);
    data(c)['capabilities'] = Array.from({ length: 110_000 }, (_, k) => `c${k}`);
    ms.push({ ...c, id: `connection.slow${i}` });
  }
  ms.push({ ...structuredClone(byId(ms, 'guide.start')), id: 'guide.small', required: Array.from({ length: 20 }, () => 1) } as unknown as PackModule);
  const started = performance.now();
  const errors = validateModules(ms).errors;
  const elapsed = performance.now() - started;
  for (let i = 0; i < 5; i += 1) {
    const own = errors.filter((e) => e.module === `connection.slow${i}`);
    assert.equal(own.length, 1);
    assert.equal(own[0]!.rule, 'schema_enum');
    assert.match(own[0]!.message, /\(only the first schema error of this module is reported\)$/);
  }
  // the five large modules used the full-report slots: the small one reports its first error too
  assert.equal(errors.filter((e) => e.module === 'guide.small').length, 1);
  assert.ok(elapsed < 5_000, `took ${elapsed.toFixed(0)} ms`);

  const one = await fixtureModules();
  one.push({ ...structuredClone(byId(one, 'guide.start')), id: 'guide.small', required: Array.from({ length: 20 }, () => 1) } as unknown as PackModule);
  assert.equal(validateModules(one).errors.length, MAX_LISTED_ERRORS + 1);
});

test('N1: team x role combinations that conflict are not contexts: 40 team and 25 role text variants are accepted', async () => {
  // the fixture's product override + 39 teams, 25 roles: (1 + 40) x (1 + 25) = 1066 > 1024 combinations
  const ms = await manyOverrides(39, 25);
  assert.deepEqual(validateModules(ms).errors, []);
});

test('N1: a violation reachable only in a team + role combination is still reported', async () => {
  const component = { name: 'component', type: 'string', required: true, description: '구성 요소' };
  // team engineering switches the response to template.alt; role qa adds a required field that only
  // its own template variant uses: team engineering + role qa resolves (different fields) and breaks
  const errors = await withChanges((ms) => {
    const alt = structuredClone(byId(ms, 'template.qa-review'));
    ms.push({ ...alt, id: 'template.alt', data: { ...alt.data, text: TOKENS } });
    addOverride(ms, 'response.handoff', 'response.handoff.engineering', { type: 'team', ref: 'engineering' }, ['/data/fields', '/data/template_ref'], (d) => (d['template_ref'] = 'template.alt'));
    byId(ms, 'response.handoff.engineering').required.push('template.alt');
    addOverride(ms, 'response.handoff', 'response.handoff.qa', { type: 'role', ref: 'role.qa' }, ['/data/fields', '/data/template_ref'], (d) => d['fields'].push(component));
    ms.push(templateOverride(ms, 'template.handoff.qa', { type: 'role', ref: 'role.qa' }, `${TOKENS} {{component}}`));
  });
  assert.deepEqual(rules(errors), ['SCHEMA_INVALID/template_required_field_missing']);
  assert.match(errors[0]!.message, /required field "component" .*template "template.alt".*context team engineering \+ role role\.qa/);
});

test('N1: team and role layers that set a field to equal values resolve and are still checked', async () => {
  const errors = await withChanges((ms) => {
    const productText = data(byId(ms, 'template.handoff.product'))['text'] as string;
    ms.push(templateOverride(ms, 'template.handoff.qa', { type: 'role', ref: 'role.qa' }, productText));
    addOverride(ms, 'response.handoff', 'response.handoff.qa', { type: 'role', ref: 'role.qa' }, ['/data/fields'], (d) =>
      d['fields'].push({ name: 'component', type: 'string', required: true, description: '구성 요소' }),
    );
  });
  assert.ok(
    errors.some((e) => e.rule === 'template_required_field_missing' && /context team product \+ role role\.qa/.test(e.message)),
    JSON.stringify(errors.map((e) => e.message)),
  );
});

/** A template override of template.handoff with `text`. */
function templateOverride(ms: PackModule[], id: string, scope: PackModule['scope'], text: string): PackModule {
  const base = structuredClone(byId(ms, 'template.handoff'));
  delete base.overridable_fields;
  return { ...base, id, scope, required: ['template.handoff'], override_of: 'template.handoff', data: { ...base.data, text } };
}
