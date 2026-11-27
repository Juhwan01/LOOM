// The OS secure store and the secure prompt, with fake command runners and a fake terminal only:
// no test runs the real /usr/bin/security, /usr/bin/osascript or secret-tool. nodeRunner itself is
// exercised with the node binary only.
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { test } from 'node:test';
import { createSecretPrompt, DIALOG_SCRIPT, OSASCRIPT, type PromptInput } from '../src/secret/prompt.ts';
import {
  accountOf,
  formatStoreRef,
  keychainAddLine,
  keychainStore,
  MAX_COMMAND_OUTPUT,
  MAX_KEYCHAIN_LINE,
  MAX_SECRET_LENGTH,
  nodeRunner,
  parseStoreRef,
  secretProblem,
  secretRefProblem,
  secretServiceStore,
  storeFor,
} from '../src/secret/store.ts';
import { FAKE_SECRET, fakeRunner, fakeSecurity } from './fakes.ts';

const REF = { organization_id: 'example-company', connection_id: 'connection.github' };
const ACCOUNT = 'example-company/connection.github';
const PRINTABLE = Array.from({ length: 94 }, (_, i) => String.fromCharCode(0x21 + i)).join('');
const always = async (): Promise<boolean> => true;

test('secretProblem: 1..2048 printable ASCII characters without spaces; the message never quotes the input', () => {
  assert.equal(secretProblem(PRINTABLE), undefined);
  assert.equal(secretProblem('x'.repeat(MAX_SECRET_LENGTH)), undefined);
  for (const bad of ['', 'x'.repeat(MAX_SECRET_LENGTH + 1), 'has space', 'line\nbreak', 'tab\there', 'caf\u00e9', 'bidi\u202e', 'nul\u0000', 'del\u007f', `${FAKE_SECRET} `]) {
    const p = secretProblem(bad);
    assert.ok(p !== undefined, JSON.stringify(bad));
    assert.ok(!p.includes(FAKE_SECRET) && (bad.length < 3 || !p.includes(bad)), p);
  }
});

test('store refs: three formats, ids checked again, anything else rejected', () => {
  assert.equal(formatStoreRef('keychain', REF), `keychain:${ACCOUNT}`);
  assert.deepEqual(parseStoreRef(`keychain:${ACCOUNT}`), { kind: 'secure', scheme: 'keychain', ref: REF });
  assert.deepEqual(parseStoreRef(`secret-service:${ACCOUNT}`), { kind: 'secure', scheme: 'secret-service', ref: REF });
  assert.deepEqual(parseStoreRef('gh-cli:github.com'), { kind: 'gh-cli', host: 'github.com' });
  for (const bad of ['', 'keychain:', `keychain:${ACCOUNT}/x`, 'keychain:Example/connection', `keychain:${'a'.repeat(129)}/c`, 'gh-cli:example.com', `wincred:${ACCOUNT}`, `keychain:${ACCOUNT}\n`]) {
    assert.equal(parseStoreRef(bad), undefined, bad);
  }
  assert.equal(secretRefProblem(REF), undefined);
  assert.match(secretRefProblem({ organization_id: 'Org With Space', connection_id: 'c' }) ?? '', /organization id cannot name a secure store entry/);
  assert.match(secretRefProblem({ organization_id: 'org', connection_id: `c${'x'.repeat(128)}` }) ?? '', /connection id/);
});

test('keychain set: one line on stdin of /usr/bin/security -i (no secret in argv), then a read-back; get and delete by argv', async () => {
  const security = fakeSecurity();
  const store = keychainStore(security, always);
  assert.deepEqual(await store.set(REF, FAKE_SECRET), { status: 'ok' });
  assert.deepEqual(
    security.calls.map((c) => [c.file, c.args, c.stdin ?? null]),
    [
      ['/usr/bin/security', ['-i'], `add-generic-password -a "${ACCOUNT}" -s "loom-credential" -l "LOOM credential" -U -w "${FAKE_SECRET}"\n`],
      ['/usr/bin/security', ['find-generic-password', '-a', ACCOUNT, '-s', 'loom-credential', '-w'], null],
    ],
  );
  for (const c of security.calls) assert.ok(!c.args.join(' ').includes(FAKE_SECRET), 'never in argv');
  assert.deepEqual(await store.get(REF), { status: 'ok', secret: FAKE_SECRET });
  assert.deepEqual(await store.delete(REF), { status: 'ok' });
  assert.deepEqual(security.calls.at(-1)?.args, ['delete-generic-password', '-a', ACCOUNT, '-s', 'loom-credential']);
  assert.deepEqual(await store.get(REF), { status: 'not_found' }, 'exit 44');
  assert.deepEqual(await store.delete(REF), { status: 'not_found' }, 'exit 44');
});

test('keychain escaping: only \\ and " are escaped inside the quotes; all 94 printable characters round-trip', async () => {
  assert.equal(keychainAddLine(REF, 'a"b\\c$`\'d'), `add-generic-password -a "${ACCOUNT}" -s "loom-credential" -l "LOOM credential" -U -w "a\\"b\\\\c$\`'d"\n`);
  const security = fakeSecurity();
  const store = keychainStore(security, always);
  for (const secret of [PRINTABLE, '\\', '"', '\\"', '""\\\\', `${'"'.repeat(10)}x`]) {
    assert.deepEqual(await store.set(REF, secret), { status: 'ok' }, secret);
    assert.deepEqual(await store.get(REF), { status: 'ok', secret });
  }
});

test('keychain: a line longer than 3800 bytes is refused before running; the bound is exact', async () => {
  const base = Buffer.byteLength(keychainAddLine(REF, ''));
  // 2048 characters: m quotes (2 bytes each once escaped) and p plain ones, the line exactly at the bound.
  const m = MAX_KEYCHAIN_LINE - base - MAX_SECRET_LENGTH;
  const atBound = `${'"'.repeat(m)}${'x'.repeat(MAX_SECRET_LENGTH - m)}`;
  assert.equal(Buffer.byteLength(keychainAddLine(REF, atBound)), MAX_KEYCHAIN_LINE);
  const security = fakeSecurity();
  const store = keychainStore(security, always);
  assert.deepEqual(await store.set(REF, atBound), { status: 'ok' });
  const before = security.calls.length;
  const over = `${'"'.repeat(m + 1)}${'x'.repeat(MAX_SECRET_LENGTH - m - 1)}`;
  assert.deepEqual(await store.set(REF, over), { status: 'failed', reason: 'secret_unstorable' });
  assert.deepEqual(await store.set(REF, '"'.repeat(MAX_SECRET_LENGTH)), { status: 'failed', reason: 'secret_unstorable' });
  assert.equal(security.calls.length, before, 'nothing was run');
  assert.deepEqual(await store.set(REF, 'has space'), { status: 'failed', reason: 'secret_invalid' });
  assert.deepEqual(await store.set({ organization_id: 'Bad Org', connection_id: 'c' }, FAKE_SECRET), { status: 'failed', reason: 'ref_invalid' });
  assert.deepEqual(await store.get({ organization_id: 'Bad Org', connection_id: 'c' }), { status: 'failed', reason: 'ref_invalid' });
  assert.equal(security.calls.length, before, 'nothing was run for an invalid secret or ref');
});

test('keychain: the exit status of -i is never trusted; a read-back mismatch fails and deletes nothing (the caller restores)', async () => {
  // A truncated value is stored (what the real tool does with a split line) and exit status is 0.
  const truncating = fakeSecurity({ mangle: (s) => s.slice(0, 5), stderrEcho: true });
  const store = keychainStore(truncating, always);
  const r = await store.set(REF, FAKE_SECRET);
  assert.deepEqual(r, { status: 'failed', reason: 'read_back_mismatch' });
  assert.deepEqual(truncating.calls.map((c) => c.args[0]), ['-i', 'find-generic-password'], 'only read back, never deleted');
  assert.ok(!JSON.stringify(r).includes(FAKE_SECRET));

  // The write never landed (killed by the timeout): the previous value must survive the read-back.
  const items = new Map([[`loom-credential\u0000${ACCOUNT}`, 'FAKE-PREVIOUS-1234']]);
  const slow = fakeRunner((c) => {
    if (c.args[0] === '-i') return { code: null, timedOut: true };
    const v = items.get(`loom-credential\u0000${ACCOUNT}`);
    if (c.args[0] === 'find-generic-password') return v === undefined ? { code: 44 } : { code: 0, stdout: `${v}\n` };
    return { code: items.delete(`loom-credential\u0000${ACCOUNT}`) ? 0 : 44 };
  });
  assert.deepEqual(await keychainStore(slow, always).set(REF, FAKE_SECRET), { status: 'failed', reason: 'timed_out' });
  assert.deepEqual([...items.values()], ['FAKE-PREVIOUS-1234'], 'the working credential is still there');
  assert.ok(!slow.calls.some((c) => c.args[0] === 'delete-generic-password'));

  // Exit 0 but nothing stored (a malformed line): read-back finds nothing.
  const ignoring = fakeRunner((c) => (c.args[0] === 'find-generic-password' ? { code: 44 } : { code: 0 }));
  assert.deepEqual(await keychainStore(ignoring, always).set(REF, FAKE_SECRET), { status: 'failed', reason: 'read_back_mismatch' });
  assert.deepEqual(ignoring.calls.map((c) => c.args[0]), ['-i', 'find-generic-password']);
  // The same for secret-tool: a failed read-back deletes nothing.
  const tool = fakeRunner((c) => (c.args[0] === 'lookup' ? { code: 0, stdout: 'FAKE-PREVIOUS-1234' } : { code: 0 }));
  assert.deepEqual(await secretServiceStore(tool, always).set(REF, FAKE_SECRET), { status: 'failed', reason: 'read_back_mismatch' });
  assert.deepEqual(tool.calls.map((c) => c.args[0]), ['store', 'lookup']);
});

test('keychain get: exactly one trailing newline stripped; other exits, timeouts and a missing binary', async () => {
  const answer = (r: { code?: number | null; stdout?: string; timedOut?: boolean; failedToStart?: boolean }) => keychainStore(fakeRunner(() => r), always);
  assert.deepEqual(await answer({ stdout: `${FAKE_SECRET}\n` }).get(REF), { status: 'ok', secret: FAKE_SECRET });
  assert.deepEqual(await answer({ stdout: FAKE_SECRET }).get(REF), { status: 'ok', secret: FAKE_SECRET });
  assert.deepEqual(await answer({ stdout: `${FAKE_SECRET}\n\n` }).get(REF), { status: 'failed', reason: 'unexpected_output' });
  assert.deepEqual(await answer({ code: 44 }).get(REF), { status: 'not_found' });
  assert.deepEqual(await answer({ code: 51, stdout: FAKE_SECRET }).get(REF), { status: 'failed', reason: 'command_failed' });
  assert.deepEqual(await answer({ code: null, timedOut: true }).get(REF), { status: 'failed', reason: 'timed_out' });
  assert.deepEqual(await answer({ code: null, failedToStart: true }).get(REF), { status: 'unavailable' });
  assert.deepEqual(await answer({ code: null, failedToStart: true }).set(REF, FAKE_SECRET), { status: 'unavailable' });
  assert.deepEqual(await answer({ code: 1 }).delete(REF), { status: 'failed', reason: 'command_failed' });
  const failing = answer({ code: 1, stdout: '', failedToStart: false });
  for (const r of [await failing.get(REF), await failing.set(REF, FAKE_SECRET), await failing.delete(REF)]) assert.equal(r.status, 'failed');
});

test('secret-tool (Linux, emulated): store via stdin without a newline, lookup, clear after a lookup; not found vs error', async () => {
  const items = new Map<string, string>();
  const tool = fakeRunner((c) => {
    const account = c.args[c.args.indexOf('account') + 1] as string;
    if (c.args[0] === 'store') {
      items.set(account, c.stdin ?? '');
      return { code: 0 };
    }
    if (c.args[0] === 'lookup') return items.has(account) ? { code: 0, stdout: items.get(account) as string } : { code: 1 };
    if (c.args[0] === 'clear') {
      items.delete(account);
      return { code: 0 };
    }
    return { code: 2 };
  });
  const store = secretServiceStore(tool, always);
  assert.equal(store.scheme, 'secret-service');
  assert.deepEqual(await store.set(REF, FAKE_SECRET), { status: 'ok' });
  assert.deepEqual(tool.calls[0], { file: '/usr/bin/secret-tool', args: ['store', '--label=LOOM credential', 'service', 'loom-credential', 'account', ACCOUNT], stdin: FAKE_SECRET, timeoutMs: 5000 });
  assert.deepEqual(tool.calls[1]?.args, ['lookup', 'service', 'loom-credential', 'account', ACCOUNT]);
  assert.deepEqual(await store.get(REF), { status: 'ok', secret: FAKE_SECRET });
  assert.deepEqual(await store.delete(REF), { status: 'ok' });
  assert.deepEqual(tool.calls.slice(-2).map((c) => c.args[0]), ['lookup', 'clear']);
  assert.deepEqual(await store.delete(REF), { status: 'not_found' });
  assert.equal(tool.calls.at(-1)?.args[0], 'lookup', 'nothing to clear');
  assert.deepEqual(await store.get(REF), { status: 'not_found' });
  const erroring = secretServiceStore(fakeRunner(() => ({ code: 1, stderr: 'secret-tool: Cannot autolaunch D-Bus without X11 $DISPLAY' })), always);
  assert.deepEqual(await erroring.get(REF), { status: 'failed', reason: 'command_failed' });
  const mismatching = secretServiceStore(fakeRunner((c) => (c.args[0] === 'lookup' ? { code: 0, stdout: 'other' } : { code: 0 })), always);
  assert.deepEqual(await mismatching.set(REF, FAKE_SECRET), { status: 'failed', reason: 'read_back_mismatch' });
});

test('storeFor: darwin keychain, linux secret-service, anything else unsupported (never a file); available() only checks the binary', async () => {
  const runner = fakeRunner(() => ({ code: 0 }));
  const checked: string[] = [];
  const executable = async (path: string): Promise<boolean> => {
    checked.push(path);
    return false;
  };
  assert.equal(storeFor('darwin', runner, executable).scheme, 'keychain');
  assert.equal(await storeFor('darwin', runner, executable).available(), false);
  assert.equal(await storeFor('linux', runner, executable).available(), false);
  assert.deepEqual(checked, ['/usr/bin/security', '/usr/bin/secret-tool']);
  for (const platform of ['win32', 'freebsd', 'aix'] as const) {
    const store = storeFor(platform, runner, executable);
    assert.equal(store.scheme, 'unsupported');
    assert.equal(await store.available(), false);
    assert.deepEqual([await store.get(REF), await store.set(REF, FAKE_SECRET), await store.delete(REF)], [{ status: 'unavailable' }, { status: 'unavailable' }, { status: 'unavailable' }]);
  }
  assert.equal(runner.calls.length, 0, 'no command was run');
  assert.equal(accountOf(REF), ACCOUNT);
});

test('nodeRunner (with the node binary only): stdin, exit code, no shell, a relative path never starts, timeout kill, output cap', async () => {
  const node = process.execPath;
  const echo = await nodeRunner(node, ['-e', 'process.stdin.pipe(process.stdout)'], { stdin: 'abc $(echo no) `x`', timeoutMs: 10_000 });
  assert.deepEqual(echo, { code: 0, stdout: 'abc $(echo no) `x`', stderr: '', timedOut: false, failedToStart: false });
  const exit = await nodeRunner(node, ['-e', 'process.stderr.write("e"); process.exit(44)'], { timeoutMs: 10_000 });
  assert.deepEqual([exit.code, exit.stderr, exit.failedToStart], [44, 'e', false]);
  assert.deepEqual(await nodeRunner('node', ['-e', '1'], { timeoutMs: 1000 }), { code: null, stdout: '', stderr: '', timedOut: false, failedToStart: true });
  const missing = await nodeRunner('/nonexistent/loom-test-binary', [], { timeoutMs: 1000 });
  assert.equal(missing.failedToStart, true);
  const started = Date.now();
  const slow = await nodeRunner(node, ['-e', 'setTimeout(() => {}, 20000)'], { timeoutMs: 200 });
  assert.deepEqual([slow.timedOut, slow.code, slow.failedToStart], [true, null, false]);
  assert.ok(Date.now() - started < 10_000);
  const big = await nodeRunner(node, ['-e', `process.stdout.write("x".repeat(${MAX_COMMAND_OUTPUT * 2}))`], { timeoutMs: 10_000 });
  assert.equal(big.stdout.length, MAX_COMMAND_OUTPUT);
});

// ---------------------------------------------------------------------------------------------
// Secure prompt

class FakeTty extends EventEmitter implements PromptInput {
  readonly isTTY = true;
  isRaw = false;
  readonly rawModes: boolean[] = [];
  paused = true;
  setRawMode(mode: boolean): this {
    this.rawModes.push(mode);
    this.isRaw = mode;
    return this;
  }
  resume(): this {
    this.paused = false;
    return this;
  }
  pause(): this {
    this.paused = true;
    return this;
  }
}

function fakeOutput(isTTY = true): { isTTY: boolean; written: string[]; write(text: string): boolean } {
  const written: string[] = [];
  return { isTTY, written, write: (text: string) => written.push(text) > 0 };
}

const REQUEST = { title: 'LOOM', message: 'LOOM needs a GitHub personal access token for connection connection.github (resource: EXAMPLE).' };
const notTty = { isTTY: false, on: () => undefined, off: () => undefined, resume: () => undefined, pause: () => undefined } satisfies PromptInput;

test('osascript dialog: a fixed script; message and title are separate process arguments after it', async () => {
  const hostile = 'LOOM needs x" & (do shell script "touch /tmp/pwned") & "';
  const runner = fakeRunner(() => ({ code: 0, stdout: `  ${FAKE_SECRET}  \n` }));
  const prompt = createSecretPrompt({ platform: 'darwin', input: notTty, output: fakeOutput(false), runner });
  assert.deepEqual(await prompt({ title: 'LOOM title', message: hostile }), { status: 'entered', secret: FAKE_SECRET }, 'surrounding whitespace trimmed');
  const call = runner.calls[0];
  assert.equal(call?.file, OSASCRIPT);
  assert.equal(call?.file, '/usr/bin/osascript');
  assert.deepEqual(call?.args, [...DIALOG_SCRIPT.flatMap((line) => ['-e', line]), hostile, 'LOOM title']);
  const script = DIALOG_SCRIPT.join('\n');
  assert.ok(!script.includes('LOOM needs') && !script.includes('LOOM title') && !script.includes('touch'), 'no text in the script source');
  assert.match(script, /^on run argv\n.*display dialog \(item 1 of argv\) with title \(item 2 of argv\) default answer "" with hidden answer .*giving up after 300/s);
  assert.equal(call?.stdin, undefined);
  // An argument osascript could take for an option is padded; control characters are neutralised.
  await prompt({ title: 'T', message: '-e do shell script\u0007\u202e' });
  assert.equal(runner.calls[1]?.args.at(-2), ' -e do shell script');
});

test('osascript dialog: cancel and give-up are cancelled; no GUI or no binary is unavailable; bad input is invalid', async () => {
  const dialog = (r: { code?: number | null; stdout?: string; stderr?: string; failedToStart?: boolean; timedOut?: boolean }) =>
    createSecretPrompt({ platform: 'darwin', input: notTty, output: fakeOutput(false), runner: fakeRunner(() => r) })(REQUEST);
  assert.deepEqual(await dialog({ code: 1, stderr: '0:312: execution error: User canceled. (-128)\n' }), { status: 'cancelled' });
  assert.deepEqual(await dialog({ code: 1, stderr: '0:312: execution error: No user interaction allowed. (-1713)\n' }), { status: 'unavailable', reason: 'dialog_unavailable' });
  assert.deepEqual(await dialog({ code: null, failedToStart: true }), { status: 'unavailable', reason: 'dialog_unavailable' });
  assert.deepEqual(await dialog({ code: null, timedOut: true }), { status: 'unavailable', reason: 'dialog_unavailable' });
  const invalid = await dialog({ code: 0, stdout: `${FAKE_SECRET} with spaces\n` });
  assert.equal(invalid.status, 'invalid');
  assert.ok(!JSON.stringify(invalid).includes(FAKE_SECRET), 'the problem never quotes the input');
  assert.equal((await dialog({ code: 0, stdout: '\n' })).status, 'invalid', 'empty');
  // Neither a terminal nor macOS: unavailable, nothing run.
  const runner = fakeRunner(() => ({ code: 0, stdout: FAKE_SECRET }));
  assert.deepEqual(await createSecretPrompt({ platform: 'linux', input: notTty, output: fakeOutput(false), runner })(REQUEST), { status: 'unavailable', reason: 'no_secure_input' });
  assert.equal(runner.calls.length, 0);
});

test('terminal prompt: raw mode without echo, backspace, Enter; raw mode always restored; the terminal wins over the dialog', async () => {
  const runner = fakeRunner(() => ({ code: 0, stdout: 'from-dialog' }));
  const run = async (chunks: Array<string | Buffer>, output = fakeOutput()) => {
    const input = new FakeTty();
    const pending = createSecretPrompt({ platform: 'darwin', input, output, runner })({ title: 'LOOM', message: 'LOOM needs\u0007 a token\u202e (resource: X)' });
    for (const c of chunks) input.emit('data', c);
    return { result: await pending, input, output };
  };
  const typed = await run([`${FAKE_SECRET.slice(0, 6)}Z`, '\u007f', Buffer.from(FAKE_SECRET.slice(6)), '\r', 'ignored after Enter']);
  assert.deepEqual(typed.result, { status: 'entered', secret: FAKE_SECRET });
  assert.deepEqual(typed.input.rawModes, [true, false]);
  assert.equal(typed.input.paused, true);
  assert.equal(typed.input.listenerCount('data'), 0);
  const shown = typed.output.written.join('');
  assert.ok(!shown.includes(FAKE_SECRET.slice(0, 6)), 'nothing typed is echoed');
  assert.match(shown, /^LOOM needs a token \(resource: X\)\nCredential \(input hidden, Enter to finish, Ctrl-C to cancel\): \n$/, 'control and bidi characters neutralised');
  assert.equal(runner.calls.length, 0, 'no dialog when a terminal is there');

  assert.deepEqual((await run(['abc', '\u0003'])).result, { status: 'cancelled' });
  const ctrlD = await run(['abc\u0004']);
  assert.deepEqual([ctrlD.result, ctrlD.input.rawModes], [{ status: 'cancelled' }, [true, false]]);
  assert.deepEqual((await run([`  ${FAKE_SECRET}\t \n`])).result, { status: 'entered', secret: FAKE_SECRET }, 'trimmed');
  assert.equal((await run(['two words\r'])).result.status, 'invalid');
  assert.equal((await run([`${'x'.repeat(MAX_SECRET_LENGTH + 50)}\r`])).result.status, 'invalid', 'too long');
  assert.equal((await run(['\u001b[A\r'])).result.status, 'invalid', 'an escape sequence is not a credential');

  // The stream ends or fails before Enter: cancelled, raw mode restored.
  const input = new FakeTty();
  const pending = createSecretPrompt({ platform: 'linux', input, output: fakeOutput(), runner })(REQUEST);
  input.emit('data', 'partial');
  input.emit('end');
  assert.deepEqual([await pending, input.rawModes], [{ status: 'cancelled' }, [true, false]]);

  // A terminal whose raw mode cannot be set: unavailable (nothing would be hidden).
  const broken = new FakeTty();
  broken.setRawMode = () => {
    throw new Error('EIO');
  };
  assert.deepEqual(await createSecretPrompt({ platform: 'linux', input: broken, output: fakeOutput(), runner })(REQUEST), { status: 'unavailable', reason: 'terminal_unusable' });
  // stdin a terminal but stderr not (output redirected): not used; on Linux that is unavailable.
  assert.deepEqual(await createSecretPrompt({ platform: 'linux', input: new FakeTty(), output: fakeOutput(false), runner })(REQUEST), { status: 'unavailable', reason: 'no_secure_input' });
});

test('nodeRunner: the timeout is a real bound even when a grandchild keeps the output pipes open; a child that exits is not held up; env replaces the environment', async () => {
  const node = process.execPath;
  // The child starts a grandchild sharing its stdout and never exits itself: settled at the timeout.
  const holding = `require('child_process').spawn(process.execPath, ['-e', 'setTimeout(() => {}, 4000)'], { stdio: 'inherit' }); setTimeout(() => {}, 60000)`;
  let started = Date.now();
  const killed = await nodeRunner(node, ['-e', holding], { timeoutMs: 300 });
  assert.deepEqual([killed.timedOut, killed.code], [true, null]);
  assert.ok(Date.now() - started < 1500, `took ${Date.now() - started} ms`);
  // The child exits at once, but the grandchild holds the pipes: the exit code is reported promptly.
  const exiting = `require('child_process').spawn(process.execPath, ['-e', 'setTimeout(() => {}, 4000)'], { stdio: 'inherit' }).unref(); process.stdout.write('done'); process.exit(7)`;
  started = Date.now();
  const exited = await nodeRunner(node, ['-e', exiting], { timeoutMs: 3000 });
  assert.deepEqual([exited.timedOut, exited.code, exited.stdout], [false, 7, 'done']);
  assert.ok(Date.now() - started < 2000, `took ${Date.now() - started} ms`);
  // env is the child's whole environment.
  const env = await nodeRunner(node, ['-e', 'process.stdout.write(JSON.stringify([process.env.LOOM_X ?? null, process.env.HOME ?? null]))'], { timeoutMs: 5000, env: { LOOM_X: 'set' } });
  assert.equal(env.stdout, '["set",null]');
});

test('terminal prompt: input that went past the limit stays invalid whatever is erased; "\\r\\n" split over two chunks submits once', async () => {
  const runner = fakeRunner(() => ({ code: 0 }));
  const run = async (chunks: string[]) => {
    const input = new FakeTty();
    const pending = createSecretPrompt({ platform: 'linux', input, output: fakeOutput(), runner })(REQUEST);
    for (const c of chunks) input.emit('data', c);
    return { result: await pending, input };
  };
  const pasted = await run([`${'A'.repeat(3000)}\u007f\r`]);
  assert.equal(pasted.result.status, 'invalid', 'not a silently shortened 2048-character credential');
  assert.match((pasted.result as { problem: string }).problem, /longer than 2048 characters/);
  const erasedBack = await run(['A'.repeat(MAX_SECRET_LENGTH + 1), '\u007f'.repeat(10), '\r']);
  assert.equal(erasedBack.result.status, 'invalid');
  assert.deepEqual((await run(['x'.repeat(MAX_SECRET_LENGTH), '\r'])).result, { status: 'entered', secret: 'x'.repeat(MAX_SECRET_LENGTH) }, 'exactly the limit is fine');
  const split = await run([`${FAKE_SECRET}\r`, '\n', 'stray']);
  assert.deepEqual(split.result, { status: 'entered', secret: FAKE_SECRET });
  assert.equal(split.input.listenerCount('data'), 0, 'nothing reads the "\\n" or later input');
  assert.deepEqual(split.input.rawModes, [true, false]);
});
