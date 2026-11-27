// In-process fakes for every external effect of the credential commands: the secure store, the
// secure prompt, the GitHub CLI, provider verifiers, command runners and fake provider APIs on
// 127.0.0.1 (fakeApi). No test runs the real /usr/bin/security, /usr/bin/osascript, gh or
// secret-tool, and no test reaches the network.
import './guard.ts';
import { createServer, type IncomingHttpHeaders } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { TestContext } from 'node:test';
import { runCli } from '../src/cli/main.ts';
import type { CredentialDeps } from '../src/connection/credential.ts';
import type { GhCli, GhToken } from '../src/connection/gh.ts';
import { parseGithubResource } from '../src/connection/github.ts';
import type { ProviderVerifier, VerifyOutcome, VerifyTarget } from '../src/connection/verifier.ts';
import type { PromptResult, SecretPrompt } from '../src/secret/prompt.ts';
import { accountOf, type CommandOptions, type CommandResult, type CommandRunner, type SecretStore, type StoreCreate, type StoreDelete, type StoreGet, type StoreItemRef, type StoreScheme, type StoreSet } from '../src/secret/store.ts';

/** A recognisable fake credential: tests assert it appears nowhere but where it belongs. */
export const FAKE_SECRET = 'FAKE-SECRET-0f9e8d7c6b5a';
export const OTHER_SECRET = 'FAKE-SECRET-OTHER-1a2b3c';

export type StoreOp = 'available' | 'get' | 'set' | 'create' | 'delete';

/**
 * An in-memory secure store; `fail` makes an operation answer with the given result instead
 * (`setOnce`: the next set only, writing nothing, as a write that never landed). `create` never
 * replaces a value (as an add without -U): `exists` then.
 */
export class FakeStore implements SecretStore {
  readonly secrets = new Map<string, string>();
  readonly calls: Array<{ op: StoreOp; account?: string }> = [];
  isAvailable = true;
  fail: { get?: StoreGet; set?: StoreSet; delete?: StoreDelete; setOnce?: StoreSet; create?: StoreCreate } = {};
  /** Called inside `set` before it stores (a test can change files, or store a partial value, at that moment). */
  onSet?: (account: string) => Promise<void> | void;
  /** Called inside `create` before it stores (a test can store another value there, as another process would). */
  onCreate?: (account: string, secret: string) => Promise<void> | void;
  /** Called inside `get` first (a test can advance a clock there). */
  onGet?: (account: string) => Promise<void> | void;
  readonly scheme: StoreScheme;
  constructor(scheme: StoreScheme = 'keychain') {
    this.scheme = scheme;
  }

  async available(): Promise<boolean> {
    this.calls.push({ op: 'available' });
    return this.isAvailable;
  }
  async get(ref: StoreItemRef): Promise<StoreGet> {
    this.calls.push({ op: 'get', account: accountOf(ref) });
    await this.onGet?.(accountOf(ref));
    if (this.fail.get !== undefined) return this.fail.get;
    const secret = this.secrets.get(accountOf(ref));
    return secret === undefined ? { status: 'not_found' } : { status: 'ok', secret };
  }
  async set(ref: StoreItemRef, secret: string): Promise<StoreSet> {
    this.calls.push({ op: 'set', account: accountOf(ref) });
    await this.onSet?.(accountOf(ref));
    if (this.fail.setOnce !== undefined) {
      const r = this.fail.setOnce;
      delete this.fail.setOnce;
      return r;
    }
    if (this.fail.set !== undefined) return this.fail.set;
    this.secrets.set(accountOf(ref), secret);
    return { status: 'ok' };
  }
  async create(ref: StoreItemRef, secret: string): Promise<StoreCreate> {
    this.calls.push({ op: 'create', account: accountOf(ref) });
    await this.onCreate?.(accountOf(ref), secret);
    if (this.fail.create !== undefined) return this.fail.create;
    const held = this.secrets.get(accountOf(ref));
    if (held !== undefined) return held === secret ? { status: 'ok' } : { status: 'exists' };
    this.secrets.set(accountOf(ref), secret);
    return { status: 'ok' };
  }
  async delete(ref: StoreItemRef): Promise<StoreDelete> {
    this.calls.push({ op: 'delete', account: accountOf(ref) });
    if (this.fail.delete !== undefined) return this.fail.delete;
    return this.secrets.delete(accountOf(ref)) ? { status: 'ok' } : { status: 'not_found' };
  }
  ops(): string[] {
    return this.calls.map((c) => (c.account !== undefined ? `${c.op} ${c.account}` : c.op));
  }
}

/** A store whose use is a test failure (paths that must never reach the secure store). */
export function untouchedStore(scheme: StoreScheme = 'keychain'): SecretStore {
  const fail = async (): Promise<never> => {
    throw new Error('the secure store must not be used on this path');
  };
  return { scheme, available: fail, get: fail, set: fail, create: fail, delete: fail };
}

export interface FakePrompt {
  prompt: SecretPrompt;
  requests: Array<{ title: string; message: string }>;
}

/** Answers each call with the next result (the last one repeats); `onPrompt` runs first. */
export function fakePrompt(results: PromptResult[] = [{ status: 'entered', secret: FAKE_SECRET }], onPrompt?: () => Promise<void> | void): FakePrompt {
  const requests: Array<{ title: string; message: string }> = [];
  let i = 0;
  return {
    requests,
    prompt: async (request) => {
      requests.push(request);
      await onPrompt?.();
      const r = results[Math.min(i, results.length - 1)] as PromptResult;
      i += 1;
      return r;
    },
  };
}

export function fakeGh(result: GhToken = { status: 'ok', token: FAKE_SECRET }): GhCli & { calls: number } {
  const gh = {
    calls: 0,
    async token(): Promise<GhToken> {
      gh.calls += 1;
      return result;
    },
  };
  return gh;
}

export type FakeVerifier = ProviderVerifier & { calls: Array<{ secret: string; target: VerifyTarget }> };

/** A verifier (GitHub unless `provider` says otherwise) answering from `outcome` (a value, or a function of the secret and the call number). */
export function fakeVerifier(outcome: VerifyOutcome | ((secret: string, call: number) => VerifyOutcome | Promise<VerifyOutcome>), provider: 'github' | 'docs' = 'github', needsIdentity = false): FakeVerifier {
  const calls: Array<{ secret: string; target: VerifyTarget }> = [];
  const base = {
    provider,
    modes: provider === 'github' ? ['personal_auth' as const] : ['api_key' as const],
    calls,
    resourceProblem: (resource: string) => (provider === 'github' && parseGithubResource(resource) === undefined ? 'not owner/repo or an organization' : undefined),
    async verify(secret: string, target: VerifyTarget): Promise<VerifyOutcome> {
      calls.push({ secret, target });
      return typeof outcome === 'function' ? outcome(secret, calls.length) : outcome;
    },
  };
  // A verifier that needs an identity takes any (the real ones check theirs: jira.ts).
  return needsIdentity ? { ...base, needsIdentity: true, identityProblem: () => undefined } : { ...base, needsIdentity: false };
}

export const VERIFIED: Extract<VerifyOutcome, { status: 'verified' }> = { status: 'verified', account: 'octo-user', granted: ['github.read', 'github.write'], limitations: [] };

export interface Fakes {
  deps: CredentialDeps;
  store: FakeStore;
  prompt: FakePrompt;
  gh: ReturnType<typeof fakeGh>;
  verifier: FakeVerifier;
}

export function fakeDeps(over: { store?: FakeStore; prompt?: FakePrompt; gh?: ReturnType<typeof fakeGh>; verifier?: FakeVerifier; now?: Date } = {}): Fakes {
  const store = over.store ?? new FakeStore();
  const prompt = over.prompt ?? fakePrompt();
  const gh = over.gh ?? fakeGh();
  const verifier = over.verifier ?? fakeVerifier(VERIFIED);
  const now = over.now ?? new Date('2026-11-27T12:00:00.000Z');
  return { store, prompt, gh, verifier, deps: { store, prompt: prompt.prompt, gh, verifiers: { github: verifier }, now: () => now } };
}

/** The whole CLI (parsing, output and error handling of src/cli/main.ts) in-process, with `deps` as its credential effects. */
export async function runLoomInProcess(args: string[], deps: CredentialDeps): Promise<{ code: number; stdout: string; stderr: string; json: any }> {
  let stdout = '';
  let stderr = '';
  const code = await runCli(args, { stdout: (t) => void (stdout += t), stderr: (t) => void (stderr += t) }, deps);
  let json: unknown;
  try {
    json = JSON.parse(stdout);
  } catch {
    json = undefined;
  }
  return { code, stdout, stderr, json };
}

export interface RunnerCall {
  file: string;
  args: readonly string[];
  stdin?: string;
  timeoutMs: number;
  env?: Readonly<Record<string, string>>;
}

/** A command runner answering from `handler`; every call is recorded. */
export function fakeRunner(handler: (call: RunnerCall) => Partial<CommandResult> | Promise<Partial<CommandResult>>): CommandRunner & { calls: RunnerCall[] } {
  const calls: RunnerCall[] = [];
  const runner = async (file: string, args: readonly string[], options: CommandOptions): Promise<CommandResult> => {
    const call: RunnerCall = { file, args, timeoutMs: options.timeoutMs, ...(options.stdin !== undefined ? { stdin: options.stdin } : {}), ...(options.env !== undefined ? { env: options.env } : {}) };
    calls.push(call);
    return { code: 0, stdout: '', stderr: '', timedOut: false, failedToStart: false, ...(await handler(call)) };
  };
  return Object.assign(runner, { calls });
}

/** Splits a `security -i` line into words the way security(1) does: double quotes, backslash escapes inside them. */
export function securityWords(line: string): string[] {
  const words: string[] = [];
  let i = 0;
  while (i < line.length) {
    if (line[i] === ' ' || line[i] === '\n') {
      i += 1;
      continue;
    }
    let word = '';
    if (line[i] === '"') {
      i += 1;
      while (i < line.length && line[i] !== '"') {
        if (line[i] === '\\' && i + 1 < line.length) i += 1;
        word += line[i];
        i += 1;
      }
      i += 1;
    } else {
      while (i < line.length && line[i] !== ' ' && line[i] !== '\n') word += line[i++];
    }
    words.push(word);
  }
  return words;
}

const option = (words: readonly string[], flag: string): string | undefined => {
  const at = words.indexOf(flag);
  return at >= 0 ? words[at + 1] : undefined;
};

/**
 * An emulation of /usr/bin/security for keychainStore: `-i` with one add-generic-password line (with
 * -U it replaces an item; without, it never replaces one: the line is assumed to fail as a duplicate),
 * find-generic-password -w and delete-generic-password, exit 44 for a missing item. `mangle` can
 * change the value it stores (a truncated secret), `stderrEcho` echoes the input on stderr (as the
 * real tool does for a line it splits).
 */
export function fakeSecurity(options: { mangle?: (secret: string) => string; stderrEcho?: boolean } = {}): CommandRunner & { calls: RunnerCall[]; items: Map<string, string> } {
  const items = new Map<string, string>();
  const runner = fakeRunner((call) => {
    const key = (words: readonly string[]): string => `${option(words, '-s')}\u0000${option(words, '-a')}`;
    const echo = options.stderrEcho === true ? `security: unknown command "${call.stdin ?? call.args.join(' ')}"\n` : '';
    if (call.args[0] === '-i') {
      const words = securityWords(call.stdin ?? '');
      if (words[0] !== 'add-generic-password') return { code: 0, stderr: echo };
      // Without -U an existing item is a duplicate: kept as it is (and -i still exits 0).
      if (!words.includes('-U') && items.has(key(words))) return { code: 0, stderr: `security: SecKeychainItemCreateFromContent: The specified item already exists in the keychain.\n${echo}` };
      const secret = option(words, '-w') ?? '';
      items.set(key(words), options.mangle?.(secret) ?? secret);
      return { code: 0, stderr: echo };
    }
    const k = key(call.args);
    if (call.args[0] === 'find-generic-password') {
      const v = items.get(k);
      return v === undefined ? { code: 44, stderr: 'security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n' } : { code: 0, stdout: `${v}\n`, stderr: echo };
    }
    if (call.args[0] === 'delete-generic-password') return items.delete(k) ? { code: 0 } : { code: 44 };
    return { code: 1 };
  });
  return Object.assign(runner, { items });
}

export interface ApiRequest {
  method: string;
  path: string;
  query: URLSearchParams;
  headers: IncomingHttpHeaders;
  body: string;
}
export interface ApiReply {
  status?: number;
  headers?: Record<string, string | undefined>;
  body?: unknown;
  /** Sent as is instead of JSON of `body`. */
  raw?: string;
}
export interface FakeApi {
  base: string;
  requests: ApiRequest[];
  /** The answer to each request; tests may replace it. */
  handler: (req: ApiRequest) => ApiReply | Promise<ApiReply>;
}

/**
 * A fake provider API (Jira, Slack, ...) on 127.0.0.1 only, answering from `handler` (which may
 * hold an answer back); every request is recorded with its headers and body. Only this server ever
 * sees the Authorization header a test's credential produces.
 */
export async function fakeApi(t: TestContext, handler: FakeApi['handler'] = () => ({ status: 404, body: {} })): Promise<FakeApi> {
  const api: FakeApi = { base: '', requests: [], handler };
  const server = createServer((req, res) => {
    let body = '';
    req.setEncoding('utf8').on('data', (c: string) => (body += c));
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const recorded: ApiRequest = { method: req.method ?? '', path: url.pathname, query: url.searchParams, headers: req.headers, body };
      api.requests.push(recorded);
      void Promise.resolve(api.handler(recorded)).then((reply) => {
        const headers = Object.entries(reply.headers ?? {}).filter((h): h is [string, string] => h[1] !== undefined);
        res.writeHead(reply.status ?? 200, { 'content-type': 'application/json', ...Object.fromEntries(headers) });
        res.end(reply.raw ?? JSON.stringify(reply.body ?? {}));
      });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  t.after(() => server.closeAllConnections());
  api.base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return api;
}

/** Every form of a secret a Basic or Bearer header could carry: the secret itself, base64 of it, and base64 of `identity:secret`. */
export function secretForms(secret: string, identity?: string): string[] {
  return [secret, Buffer.from(secret).toString('base64'), ...(identity !== undefined ? [Buffer.from(`${identity}:${secret}`).toString('base64')] : [])];
}
