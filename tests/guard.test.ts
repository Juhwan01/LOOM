// tests/guard.ts itself: in-process, a refused binary or fetch looks like a missing binary or a
// network error, so a test could take it for `not_found` and pass. A refusal no test took
// (takeGuardRefusals) must fail the test process even when every test in it passed. Each case runs
// a small test file in a child node process; nothing real is ever run or fetched.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { GUARD, GUARD_MARKER, tempDir } from './helpers.ts';

/** Runs a test file whose body is `body` (spawn, fetch and takeGuardRefusals in scope). */
async function child(t: TestContext, body: string): Promise<{ status: number | null; stderr: string }> {
  const file = join(await tempDir(t, 'guard'), 'child.test.mjs');
  await writeFile(file, [`import { spawn } from 'node:child_process';`, `import { test } from 'node:test';`, `import { takeGuardRefusals } from ${JSON.stringify(GUARD)};`, body].join('\n'));
  const env: Record<string, string | undefined> = { ...process.env };
  // The child is a test run of its own, not a part of this one.
  delete env['NODE_TEST_CONTEXT'];
  const r = spawnSync(process.execPath, [file], { env, encoding: 'utf8', timeout: 30_000 });
  return { status: r.status, stderr: r.stderr };
}

const MISTAKEN_SPAWN = `test('takes a refused binary for a missing one', () => { try { spawn('/usr/bin/security', ['-h']); } catch { /* "not found" */ } });`;

test('a refusal no test expected fails the test process although its test passed (spawn and fetch)', async (t) => {
  const spawned = await child(t, MISTAKEN_SPAWN);
  assert.notEqual(spawned.status, 0, spawned.stderr);
  assert.ok(spawned.stderr.includes(`${GUARD_MARKER}: 1 refusal(s) no test expected: to run /usr/bin/security`), spawned.stderr);
  const fetched = await child(t, `test('takes a refused fetch for a network error', async () => { await fetch('https://example.invalid/').catch(() => undefined); });`);
  assert.notEqual(fetched.status, 0, fetched.stderr);
  assert.ok(fetched.stderr.includes('to fetch from example.invalid'), fetched.stderr);
});

test('a test that expects a refusal takes it, and the process then passes', async (t) => {
  const expected = await child(t, `${MISTAKEN_SPAWN}\ntest('it was refused', () => { if (takeGuardRefusals().length !== 1) throw new Error('expected one refusal'); });`);
  assert.equal(expected.status, 0, expected.stderr);
  const clean = await child(t, `test('nothing refused', () => {});`);
  assert.equal(clean.status, 0, clean.stderr);
});
