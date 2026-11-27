// Test-only guard, imported by the test helpers and preloaded (--import) into every CLI subprocess a
// test starts (helpers.runLoom): the real secure store, dialog and GitHub CLI binaries are never
// run from a test, and nothing is fetched from anywhere but 127.0.0.1/::1/localhost. A refused
// attempt fails like a missing binary or a network error and leaves GUARD_MARKER on stderr, which
// runLoom turns into a test failure. In-process that failure is indistinguishable from a missing
// binary, so a test could take it for `not_found` and pass: every refusal is also recorded, and a
// process that ends with a refusal no test took (takeGuardRefusals) exits non-zero, which fails the
// test run. Production code knows nothing of this (no seam, no variable).
import childProcess from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';

export const GUARD_MARKER = 'LOOM-TEST-GUARD';
const FORBIDDEN_BINARY = /^\/(?:.+\/)?(?:security|osascript|secret-tool|gh)$/;
const LOOPBACK = new Set(['127.0.0.1', '[::1]', 'localhost']);
const flag = Symbol.for('loom.test.guard');
const recorded = Symbol.for('loom.test.guard.refusals');
const state = globalThis as typeof globalThis & { [flag]?: true; [recorded]?: string[] };

/** Returns and clears the refusals of this process so far: for a test that expects one. */
export function takeGuardRefusals(): string[] {
  const list = state[recorded] ?? [];
  return list.splice(0, list.length);
}

if (state[flag] !== true) {
  state[flag] = true;
  const refusals: string[] = [];
  state[recorded] = refusals;
  const refuse = (what: string): Error => {
    refusals.push(what);
    process.stderr.write(`${GUARD_MARKER}: refused ${what}\n`);
    return new Error(`${GUARD_MARKER}: refused ${what}`);
  };
  process.on('exit', () => {
    if (refusals.length === 0) return;
    process.stderr.write(`${GUARD_MARKER}: ${refusals.length} refusal(s) no test expected: ${refusals.join('; ')}\n`);
    process.exitCode = 1;
  });
  const spawn = childProcess.spawn;
  childProcess.spawn = function guardedSpawn(this: unknown, file: string, ...rest: unknown[]) {
    if (typeof file === 'string' && FORBIDDEN_BINARY.test(file)) throw refuse(`to run ${file}`);
    return (spawn as (...a: unknown[]) => unknown).call(this, file, ...rest);
  } as typeof childProcess.spawn;
  syncBuiltinESMExports();
  const fetch = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (!LOOPBACK.has(url.hostname)) throw refuse(`to fetch from ${url.hostname}`);
    return fetch(input, init);
  };
}
