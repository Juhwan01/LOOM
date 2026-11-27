import assert from 'node:assert/strict';
import { test } from 'node:test';
import { conditionLeaves, evaluate, scopeFilterMatches, type Condition } from '../src/dsl/condition.ts';
import { byId, fixtureModules } from './helpers.ts';
import type { ProcessData } from '../src/pack/types.ts';

async function handoff(): Promise<ProcessData> {
  return byId(await fixtureModules(), 'process.handoff').data as unknown as ProcessData;
}

test('fixture condition: all 8 boolean combinations equal a && (b || u)', async () => {
  const condition = (await handoff()).condition as Condition;
  for (const a of [true, false]) {
    for (const b of [true, false]) {
      for (const u of [true, false]) {
        const facts = { 'requirement-approved': a, 'design-approved': b, urgent: u };
        assert.equal(evaluate(condition, facts), a && (b || u), JSON.stringify(facts));
      }
    }
  }
});

test('fixture condition: protocol p.18 table including unknown', async () => {
  const c = (await handoff()).condition as Condition;
  assert.equal(evaluate(c, { 'requirement-approved': true, 'design-approved': true, urgent: false }), true);
  assert.equal(evaluate(c, { 'requirement-approved': true, 'design-approved': false, urgent: true }), true);
  assert.equal(evaluate(c, { 'requirement-approved': true, 'design-approved': false, urgent: false }), false);
  assert.equal(evaluate(c, { 'requirement-approved': true, urgent: false }), 'unknown');
  assert.equal(evaluate(c, { 'requirement-approved': false, 'design-approved': true, urgent: true }), false);
  // all: false wins over unknown
  assert.equal(evaluate(c, { 'requirement-approved': false }), false);
  // any: true wins over unknown
  assert.equal(evaluate(c, { 'requirement-approved': true, urgent: true }), true);
});

test('unknown: missing fact, null fact, NOT unknown, type mismatch', () => {
  const leaf: Condition = { fact: 'x', op: 'eq', value: true };
  assert.equal(evaluate({ not: leaf }, {}), 'unknown');
  assert.equal(evaluate(leaf, { x: null }), 'unknown');
  assert.equal(evaluate({ fact: 'x', op: 'ne', value: true }, { x: 'true' }), 'unknown');
  assert.equal(evaluate({ not: leaf }, { x: true }), false);
  assert.equal(evaluate({ not: leaf }, { x: false }), true);
  assert.equal(evaluate({ any: [leaf, { fact: 'y', op: 'eq', value: 1 }] }, { x: false }), 'unknown');
  assert.equal(evaluate({ all: [leaf, { fact: 'y', op: 'eq', value: 1 }] }, { x: true }), 'unknown');
});

test('numbers compare across int/float; booleans are not numbers; facts must be own properties', () => {
  assert.equal(evaluate({ fact: 'n', op: 'eq', value: 1 }, { n: 1.0 }), true);
  assert.equal(evaluate({ fact: 'n', op: 'ne', value: 2.5 }, { n: 2 }), true);
  assert.equal(evaluate({ fact: 'n', op: 'eq', value: 1 }, { n: true }), 'unknown');
  assert.equal(evaluate({ fact: 'b', op: 'eq', value: true }, { b: 1 }), 'unknown');
  assert.equal(evaluate({ fact: 'o', op: 'eq', value: 'x' }, { o: ['x'] }), 'unknown');
  assert.equal(evaluate({ fact: 'toString', op: 'eq', value: 'x' }, {}), 'unknown');
});

test('in: any match is true; a type mismatch with any listed value is unknown', () => {
  assert.equal(evaluate({ fact: 's', op: 'in', values: ['a', 'b'] }, { s: 'b' }), true);
  assert.equal(evaluate({ fact: 's', op: 'in', values: ['a', 'b'] }, { s: 'c' }), false);
  assert.equal(evaluate({ fact: 's', op: 'in', values: ['a', 1] }, { s: 'a' }), 'unknown');
  assert.equal(evaluate({ fact: 'n', op: 'in', values: [1, 2.5] }, { n: 2.5 }), true);
});

test('condition depth and leaves follow check_dsl.py (root depth 0, depth > 8 rejected)', () => {
  const leaf: Condition = { fact: 'x', op: 'eq', value: true };
  let c: Condition = leaf;
  for (let i = 0; i < 8; i += 1) c = { not: c };
  assert.deepEqual(conditionLeaves(c), { leaves: [leaf], tooDeep: false });
  assert.equal(conditionLeaves({ not: c }).tooDeep, true);
  assert.equal(conditionLeaves({ all: [leaf, { any: [leaf, leaf] }] }).leaves.length, 3);
});

test('scope filter: OR inside a dimension, AND across dimensions, unknown dimension never matches', async () => {
  const filter = (await handoff()).scope_filter ?? {};
  assert.equal(scopeFilterMatches(filter, { team: 'product', project: 'project.example' }), true);
  assert.equal(scopeFilterMatches(filter, { team: 'engineering', project: 'project.example' }), false);
  assert.equal(scopeFilterMatches(filter, { team: 'product' }), false);
  assert.equal(scopeFilterMatches({ teams: ['a', 'b'] }, { team: 'b' }), true);
  assert.equal(scopeFilterMatches({ roles: ['role.qa'] }, { team: 'x' }), false);
  assert.equal(scopeFilterMatches({ roles: ['role.qa'] }, { role: 'role.qa' }), true);
});
