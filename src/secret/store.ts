// The OS secure store (CPS/02, /04; architecture 15.2): the only place LOOM keeps a credential. A
// secret never travels in argv, an environment variable, a file, a log or an error: it reaches the
// store's command on stdin and comes back on stdout, and nothing such a command prints is ever
// copied into a result. Every result is a discriminated union with stable codes; nothing here throws
// a child's output. The command runner is injected (tests use fakes; nodeRunner spawns without a
// shell).
//
//   darwin  /usr/bin/security (absolute path: a PATH entry could name another program)
//   linux   /usr/bin/secret-tool (libsecret); not verified on a real Linux machine yet
//   other   unsupported: every operation is `unavailable`, and a secret is never written to a file
//           instead (CPS/02: guidance, no plaintext fallback)
//
// One entry per (organization, connection): service SECRET_SERVICE, account
// "<organization_id>/<connection_id>", label SECRET_LABEL. One more per organization holds its
// Credential Pack recipient key (CPS/02): account "<organization_id>/@recipient-key", label
// RECIPIENT_KEY_LABEL. "@" is outside the id pattern, so no connection id can name that slot and
// parseStoreRef never yields it: no index entry can reference it, and forget and reset never reach it.
import { spawn } from 'node:child_process';
import { constants as fsConstants } from 'node:fs';
import { access } from 'node:fs/promises';
import { isAbsolute } from 'node:path';

export const SECRET_SERVICE = 'loom-credential';
export const SECRET_LABEL = 'LOOM credential';
export const RECIPIENT_KEY_LABEL = 'LOOM Credential Pack recipient key';
/** The account suffix of an organization's recipient-key slot; "@" can never start an id. */
export const RECIPIENT_KEY_SLOT = '@recipient-key';
/** Implementation limit (not from the design documents): real tokens and API keys are far shorter. */
export const MAX_SECRET_LENGTH = 2048;
/** Both parts of a reference are pack ids (the pattern of profile.ts and activate.ts). */
const REF_ID = /^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$/;
const MAX_REF_ID = 128;
/** Printable ASCII without space: a credential has no spaces, line breaks or other characters. */
const SECRET_CHARS = /^[\x21-\x7e]+$/;

/** A connection's slot: account "<organization_id>/<connection_id>". */
export interface SecretRef {
  organization_id: string;
  connection_id: string;
}

/** An organization's Credential Pack recipient-key slot: account "<organization_id>/@recipient-key" (never a connection's). */
export interface RecipientKeyRef {
  kind: 'recipient-key';
  organization_id: string;
}

/** Any slot of the secure store LOOM uses. */
export type StoreItemRef = SecretRef | RecipientKeyRef;

const isRecipientKey = (ref: StoreItemRef): ref is RecipientKeyRef => (ref as Partial<RecipientKeyRef>).kind === 'recipient-key';

/** Why `ref` cannot name a secure-store entry (undefined: it can). Checked again before every command. */
export function secretRefProblem(ref: StoreItemRef): string | undefined {
  const parts: Array<readonly [string, unknown]> = [['organization id', ref.organization_id]];
  if (!isRecipientKey(ref)) parts.push(['connection id', ref.connection_id]);
  for (const [label, value] of parts) {
    if (typeof value !== 'string' || value.length > MAX_REF_ID || !REF_ID.test(value)) return `the ${label} cannot name a secure store entry (an id of at most ${MAX_REF_ID} characters)`;
  }
  return undefined;
}

export const accountOf = (ref: StoreItemRef): string => `${ref.organization_id}/${isRecipientKey(ref) ? RECIPIENT_KEY_SLOT : ref.connection_id}`;
const labelOf = (ref: StoreItemRef): string => (isRecipientKey(ref) ? RECIPIENT_KEY_LABEL : SECRET_LABEL);

/** Why `secret` is not a credential LOOM accepts; the message never quotes it. */
export function secretProblem(secret: string): string | undefined {
  if (secret.length === 0) return 'the credential is empty';
  if (secret.length > MAX_SECRET_LENGTH) return `the credential is longer than ${MAX_SECRET_LENGTH} characters`;
  if (!SECRET_CHARS.test(secret)) return 'the credential may contain only printable ASCII characters, without spaces or line breaks';
  return undefined;
}

export type SecureScheme = 'keychain' | 'secret-service';
export type StoreScheme = SecureScheme | 'unsupported';

/** What the index records for a credential LOOM borrows from the GitHub CLI login: nothing is stored. */
export const GH_CLI_REF = 'gh-cli:github.com';
export const MAX_STORE_REF = 300;

export type StoreRef = { kind: 'secure'; scheme: SecureScheme; ref: SecretRef } | { kind: 'gh-cli'; host: 'github.com' };

export function formatStoreRef(scheme: SecureScheme, ref: SecretRef): string {
  return `${scheme}:${accountOf(ref)}`;
}

/** `keychain:<org>/<conn>`, `secret-service:<org>/<conn>` or `gh-cli:github.com`; anything else is undefined. */
export function parseStoreRef(text: string): StoreRef | undefined {
  if (text === GH_CLI_REF) return { kind: 'gh-cli', host: 'github.com' };
  const m = /^(keychain|secret-service):([^/]+)\/([^/]+)$/.exec(text);
  if (m === null) return undefined;
  const ref = { organization_id: m[2] as string, connection_id: m[3] as string };
  return secretRefProblem(ref) === undefined ? { kind: 'secure', scheme: m[1] as SecureScheme, ref } : undefined;
}

/** How messages name each store. */
export const STORE_NAMES: Record<StoreScheme, string> = {
  keychain: 'the macOS Keychain',
  'secret-service': 'the Secret Service (secret-tool)',
  unsupported: 'no secure store (this platform has none LOOM supports)',
};

/** Stable codes; never a child's output. */
export type StoreFailure = 'ref_invalid' | 'secret_invalid' | 'secret_unstorable' | 'timed_out' | 'command_failed' | 'read_back_mismatch' | 'unexpected_output';
export type StoreGet = { status: 'ok'; secret: string } | { status: 'not_found' } | { status: 'unavailable' } | { status: 'failed'; reason: StoreFailure };
export type StoreSet = { status: 'ok' } | { status: 'unavailable' } | { status: 'failed'; reason: StoreFailure };
export type StoreDelete = { status: 'ok' } | { status: 'not_found' } | { status: 'unavailable' } | { status: 'failed'; reason: StoreFailure };
/** `exists`: the slot holds another value (it was not replaced, as far as the store allows: see create). */
export type StoreCreate = { status: 'ok' } | { status: 'exists' } | { status: 'unavailable' } | { status: 'failed'; reason: StoreFailure };

export interface SecretStore {
  readonly scheme: StoreScheme;
  /** The store's command exists and can be run (it says nothing about a locked keychain). */
  available(): Promise<boolean>;
  get(ref: StoreItemRef): Promise<StoreGet>;
  /**
   * Stores and reads the value back; anything but an exact read-back is `failed`. It only reports:
   * nothing is deleted after a failed write, since what is there may still be the previous value.
   * The caller, which knows the previous value, decides what to put back.
   */
  set(ref: StoreItemRef, secret: string): Promise<StoreSet>;
  /**
   * Creates the slot with `secret`, never updating one that exists where the store can refuse that
   * (the keychain: an add without -U), then reads it back: `ok` only for exactly `secret`, `exists`
   * for another value. It deletes nothing: the caller removes only a value it knows is its own.
   */
  create(ref: StoreItemRef, secret: string): Promise<StoreCreate>;
  delete(ref: StoreItemRef): Promise<StoreDelete>;
}

export interface CommandResult {
  code: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  failedToStart: boolean;
}
export interface CommandOptions {
  stdin?: string;
  timeoutMs: number;
  /** The child's whole environment (default: this process's). */
  env?: Readonly<Record<string, string>>;
}
export type CommandRunner = (file: string, args: readonly string[], options: CommandOptions) => Promise<CommandResult>;

/** Implementation limit: captured output beyond this is dropped (a secret or a token is far shorter). */
export const MAX_COMMAND_OUTPUT = 64 * 1024;
/** After the child exits, output still in its pipes is awaited this long (a grandchild may hold them open). */
const EXIT_GRACE_MS = 250;

/**
 * Runs `file` (an absolute path; anything else does not start) without a shell, writes `stdin` and
 * closes it, and keeps at most MAX_COMMAND_OUTPUT characters of each output. `timeoutMs` is a real
 * bound: the child is killed then and the result settles at once, even when a grandchild still holds
 * the output pipes (the streams are destroyed); after the child exits, its pipes are read for at most
 * EXIT_GRACE_MS more. Never throws.
 */
export const nodeRunner: CommandRunner = (file, args, options) =>
  new Promise((resolve) => {
    const notStarted: CommandResult = { code: null, stdout: '', stderr: '', timedOut: false, failedToStart: true };
    if (!isAbsolute(file)) {
      resolve(notStarted);
      return;
    }
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(file, [...args], { shell: false, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, ...(options.env !== undefined ? { env: { ...options.env } } : {}) });
    } catch {
      resolve(notStarted);
      return;
    }
    let stdout = '';
    let stderr = '';
    let started = false;
    let settled = false;
    let exited = false;
    let exitCode: number | null = null;
    let grace: ReturnType<typeof setTimeout> | undefined;
    const keep = (sofar: string, chunk: string): string => (sofar.length >= MAX_COMMAND_OUTPUT ? sofar : (sofar + chunk).slice(0, MAX_COMMAND_OUTPUT));
    const settle = (result: CommandResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(grace);
      child.stdin?.destroy();
      child.stdout?.destroy();
      child.stderr?.destroy();
      resolve(result);
    };
    const finish = (timedOut: boolean): void => settle({ code: timedOut ? null : exitCode, stdout, stderr, timedOut, failedToStart: false });
    const timer = setTimeout(() => {
      if (exited) return finish(false);
      child.kill('SIGKILL');
      finish(true);
    }, options.timeoutMs);
    child.on('spawn', () => {
      started = true;
    });
    // An error before the child ran (ENOENT, EACCES) means it never started; a later one (a failed
    // kill) is followed by `exit` or the timer, which report the outcome.
    child.on('error', () => {
      if (!started) settle(notStarted);
    });
    child.on('exit', (code) => {
      exited = true;
      exitCode = code;
      grace = setTimeout(() => finish(false), EXIT_GRACE_MS);
    });
    child.on('close', (code) => {
      if (!exited) exitCode = code;
      finish(false);
    });
    child.stdout?.setEncoding('utf8').on('data', (c: string) => (stdout = keep(stdout, c)));
    child.stderr?.setEncoding('utf8').on('data', (c: string) => (stderr = keep(stderr, c)));
    child.stdout?.on('error', () => undefined);
    child.stderr?.on('error', () => undefined);
    child.stdin?.on('error', () => undefined);
    child.stdin?.end(options.stdin ?? '');
  });

export type Executable = (path: string) => Promise<boolean>;
export const isExecutable: Executable = (path) => access(path, fsConstants.X_OK).then(
  () => true,
  () => false,
);

/** Each store command is local and quick; the bound keeps an index lock (stale after 30 s) well clear. */
export const STORE_TIMEOUT_MS = 5000;
const SECURITY = '/usr/bin/security';
const SECRET_TOOL = '/usr/bin/secret-tool';
/** security(1) exit status for "the specified item could not be found in the keychain". */
const KEYCHAIN_NOT_FOUND = 44;
/**
 * Measured with fake values on macOS (2026-11-27): `security -i` splits an input line longer than
 * about 4096 bytes (a truncated secret is stored and the rest is run as another command), and it
 * exits 0 even for a line it could not parse. Lines above this bound are refused before running.
 */
export const MAX_KEYCHAIN_LINE = 3800;

const failed = (reason: StoreFailure): { status: 'failed'; reason: StoreFailure } => ({ status: 'failed', reason });
const commandFailure = (r: CommandResult): { status: 'failed'; reason: StoreFailure } => failed(r.timedOut ? 'timed_out' : 'command_failed');

/** One double-quoted word for `security -i`: inside the quotes only `\` and `"` are escaped. */
const quoted = (text: string): string => `"${text.replace(/[\\"]/g, (c) => `\\${c}`)}"`;

/**
 * The one line `security -i` reads to store `secret` (exported for tests): with -U it updates an
 * existing item; without (`create`) security(1) refuses to add a duplicate and leaves it as it is.
 */
export function keychainAddLine(ref: StoreItemRef, secret: string, update = true): string {
  return `add-generic-password -a ${quoted(accountOf(ref))} -s ${quoted(SECRET_SERVICE)} -l ${quoted(labelOf(ref))}${update ? ' -U' : ''} -w ${quoted(secret)}\n`;
}

/**
 * Never trusts a store command's exit status: the value must read back exactly. Only reports: a
 * write that never landed leaves the previous value in place, and deleting what was read would
 * destroy a working credential (the caller restores, knowing the previous value).
 */
async function readBack(get: SecretStore['get'], ref: StoreItemRef, secret: string, timedOut: boolean): Promise<StoreSet> {
  const back = await get(ref);
  if (back.status === 'ok' && back.secret === secret) return { status: 'ok' };
  return failed(timedOut ? 'timed_out' : 'read_back_mismatch');
}

/** create's read-back: exactly `secret` is ok, another value is `exists` (never deleted here). */
async function createdBack(get: SecretStore['get'], ref: StoreItemRef, secret: string, timedOut: boolean): Promise<StoreCreate> {
  const back = await get(ref);
  if (back.status === 'ok') return back.secret === secret ? { status: 'ok' } : { status: 'exists' };
  return back.status === 'not_found' ? failed(timedOut ? 'timed_out' : 'read_back_mismatch') : back;
}

export function keychainStore(runner: CommandRunner, executable: Executable = isExecutable): SecretStore {
  const item = (ref: StoreItemRef): string[] => ['-a', accountOf(ref), '-s', SECRET_SERVICE];
  const get = async (ref: StoreItemRef): Promise<StoreGet> => {
    if (secretRefProblem(ref) !== undefined) return failed('ref_invalid');
    const r = await runner(SECURITY, ['find-generic-password', ...item(ref), '-w'], { timeoutMs: STORE_TIMEOUT_MS });
    if (r.failedToStart) return { status: 'unavailable' };
    if (r.timedOut) return failed('timed_out');
    if (r.code === KEYCHAIN_NOT_FOUND) return { status: 'not_found' };
    if (r.code !== 0) return failed('command_failed');
    const secret = r.stdout.endsWith('\n') ? r.stdout.slice(0, -1) : r.stdout;
    return secretProblem(secret) === undefined ? { status: 'ok', secret } : failed('unexpected_output');
  };
  const remove = async (ref: StoreItemRef): Promise<StoreDelete> => {
    if (secretRefProblem(ref) !== undefined) return failed('ref_invalid');
    const r = await runner(SECURITY, ['delete-generic-password', ...item(ref)], { timeoutMs: STORE_TIMEOUT_MS });
    if (r.failedToStart) return { status: 'unavailable' };
    if (r.timedOut) return failed('timed_out');
    if (r.code === KEYCHAIN_NOT_FOUND) return { status: 'not_found' };
    return r.code === 0 ? { status: 'ok' } : commandFailure(r);
  };
  return {
    scheme: 'keychain',
    available: () => executable(SECURITY),
    get,
    async set(ref, secret) {
      if (secretRefProblem(ref) !== undefined) return failed('ref_invalid');
      if (secretProblem(secret) !== undefined) return failed('secret_invalid');
      const line = keychainAddLine(ref, secret);
      if (Buffer.byteLength(line, 'utf8') > MAX_KEYCHAIN_LINE) return failed('secret_unstorable');
      // The secret goes on stdin (argv is visible to every process of the machine).
      const r = await runner(SECURITY, ['-i'], { stdin: line, timeoutMs: STORE_TIMEOUT_MS });
      if (r.failedToStart) return { status: 'unavailable' };
      return readBack(get, ref, secret, r.timedOut);
    },
    async create(ref, secret) {
      if (secretRefProblem(ref) !== undefined) return failed('ref_invalid');
      if (secretProblem(secret) !== undefined) return failed('secret_invalid');
      const line = keychainAddLine(ref, secret, false);
      if (Buffer.byteLength(line, 'utf8') > MAX_KEYCHAIN_LINE) return failed('secret_unstorable');
      // Without -U a duplicate is refused; `security -i` exits 0 either way, so only the read-back tells.
      const r = await runner(SECURITY, ['-i'], { stdin: line, timeoutMs: STORE_TIMEOUT_MS });
      if (r.failedToStart) return { status: 'unavailable' };
      return createdBack(get, ref, secret, r.timedOut);
    },
    delete: remove,
  };
}

/**
 * libsecret's secret-tool. Written from its documented behaviour and source, NOT verified on a real
 * Linux machine: `store` reads the secret from stdin to EOF (no trailing newline is sent), `lookup`
 * prints exactly the secret and exits 1 without output when nothing matches (and 1 with a message
 * on stderr on an error), `clear` exits 0 whether or not something matched, so delete looks up first.
 */
export function secretServiceStore(runner: CommandRunner, executable: Executable = isExecutable): SecretStore {
  const attributes = (ref: StoreItemRef): string[] => ['service', SECRET_SERVICE, 'account', accountOf(ref)];
  const get = async (ref: StoreItemRef): Promise<StoreGet> => {
    if (secretRefProblem(ref) !== undefined) return failed('ref_invalid');
    const r = await runner(SECRET_TOOL, ['lookup', ...attributes(ref)], { timeoutMs: STORE_TIMEOUT_MS });
    if (r.failedToStart) return { status: 'unavailable' };
    if (r.timedOut) return failed('timed_out');
    if (r.code === 1 && r.stdout === '' && r.stderr === '') return { status: 'not_found' };
    if (r.code !== 0) return failed('command_failed');
    return secretProblem(r.stdout) === undefined ? { status: 'ok', secret: r.stdout } : failed('unexpected_output');
  };
  const remove = async (ref: StoreItemRef): Promise<StoreDelete> => {
    const found = await get(ref);
    if (found.status === 'not_found' || found.status === 'unavailable') return found;
    if (found.status === 'failed' && found.reason === 'ref_invalid') return found;
    // Found, or a value that fails the checks: cleared either way.
    const r = await runner(SECRET_TOOL, ['clear', ...attributes(ref)], { timeoutMs: STORE_TIMEOUT_MS });
    if (r.failedToStart) return { status: 'unavailable' };
    return r.code === 0 && !r.timedOut ? { status: 'ok' } : commandFailure(r);
  };
  return {
    scheme: 'secret-service',
    available: () => executable(SECRET_TOOL),
    get,
    async set(ref, secret) {
      if (secretRefProblem(ref) !== undefined) return failed('ref_invalid');
      if (secretProblem(secret) !== undefined) return failed('secret_invalid');
      const r = await runner(SECRET_TOOL, ['store', `--label=${labelOf(ref)}`, ...attributes(ref)], { stdin: secret, timeoutMs: STORE_TIMEOUT_MS });
      if (r.failedToStart) return { status: 'unavailable' };
      return readBack(get, ref, secret, r.timedOut);
    },
    async create(ref, secret) {
      if (secretRefProblem(ref) !== undefined) return failed('ref_invalid');
      if (secretProblem(secret) !== undefined) return failed('secret_invalid');
      // secret-tool has no create-only operation (Linux only; not exercised on a real machine): the
      // caller looked first, and a value another process stored after this store shows in the
      // read-back as `exists` (never deleted). Residual: a store of this run that lands after another
      // run's store and read-back overwrites that run's key, and both report created while one key
      // is kept; only the keychain's add without -U rules that out.
      const r = await runner(SECRET_TOOL, ['store', `--label=${labelOf(ref)}`, ...attributes(ref)], { stdin: secret, timeoutMs: STORE_TIMEOUT_MS });
      if (r.failedToStart) return { status: 'unavailable' };
      return createdBack(get, ref, secret, r.timedOut);
    },
    delete: remove,
  };
}

/** No supported store: nothing is stored anywhere (never a plaintext file instead). */
export function unsupportedStore(): SecretStore {
  const none = async (): Promise<{ status: 'unavailable' }> => ({ status: 'unavailable' });
  return { scheme: 'unsupported', available: async () => false, get: none, set: none, create: none, delete: none };
}

export function storeFor(platform: NodeJS.Platform, runner: CommandRunner, executable: Executable = isExecutable): SecretStore {
  if (platform === 'darwin') return keychainStore(runner, executable);
  if (platform === 'linux') return secretServiceStore(runner, executable);
  return unsupportedStore();
}
