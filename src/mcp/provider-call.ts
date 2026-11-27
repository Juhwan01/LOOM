// The call path every provider read tool of the LOOM MCP server shares (GitHub, Jira, Slack):
//   gate (files only) -> the tool's own scope check, before any secret is read -> open (the secret,
//   only inside an authenticated client) -> run the tool's requests.
// A failed request becomes one error kind of architecture 13.2 with fixed Core text: the provider's
// display name and a few provider-specific sentences (ProviderText) are the only parts that differ.
// No message quotes a provider body, a header value or a credential. A 403 is answered as FORBIDDEN
// and nothing else is tried (15.1: never another credential or mode); a rate limit as RATE_LIMIT
// with retry_at and no repeated call. A provider refuses the credential with an HTTP 401, in its
// answer (Slack's ok:false invalid_auth, through `refused`), or by answering anonymously (Jira's
// x-seraph-loginreason, which `anonymous` recognises on every response of the call); then one
// verifyCredentials of that connection runs at a time per data directory, with the provider's own
// verifier (ProviderCall.verifier), so the index records it (CPS/07); parallel refusals wait for
// that one. The re-check only reads and never prompts.
import { verifyCredentials, type CredentialDeps } from '../connection/credential.ts';
import type { GithubOptions } from '../connection/github.ts';
import type { JiraOptions } from '../connection/jira.ts';
import type { SlackOptions } from '../connection/slack.ts';
import type { ProviderVerifier } from '../connection/verifier.ts';
import type { HttpClient, HttpErrorKind, HttpFailure, HttpResult } from '../net/http.ts';
import { errorResult, failure, type ToolFailure, type ToolResult, type ToolSource } from './contract.ts';
import { renewal, type Gated, type Opened, type ProviderTarget, type ResolverDeps } from './resolver.ts';

export interface ToolDeps extends ResolverDeps {
  /** The GitHub API base URL and HTTP options (tests: a fake server on 127.0.0.1); default api.github.com. */
  github?: GithubOptions;
  /** The Jira base URL and HTTP options (tests only); default https://<site>.atlassian.net of the pack. */
  jira?: JiraOptions;
  /** The Slack API base URL and HTTP options (tests only); default https://slack.com/api. */
  slack?: SlackOptions;
}

type Header = (name: string) => string | null;

/** The provider-specific sentences of the shared failure messages (fixed Core text). */
export interface ProviderText {
  name: string;
  /** `code`: a fixed error code of the provider's own lists, to name (never a provider's free text). */
  forbidden(id: string, header: Header, code?: string): string;
  notFound(code?: string): string;
  /** Why a redirect was not followed. */
  redirect: string;
}

export interface ProviderCall<R> {
  source: Exclude<ToolSource, 'loom'>;
  text: ProviderText;
  gate(dataDir: string, connection: string | undefined, now: Date): Promise<Gated<R>>;
  open(target: ProviderTarget<R>, deps: ToolDeps): Promise<Opened>;
  /** The verifier of the re-check after a refused credential. */
  verifier(deps: ToolDeps): ProviderVerifier;
  /** True for a response that shows the provider did not accept the credential and answered anonymously. */
  anonymous?(header: Header): boolean;
}

/** A refusal: from an HTTP status, or one the provider put in its answer (`code` from its fixed lists). */
export interface Refusal {
  kind: Exclude<HttpErrorKind, 'UPSTREAM_ERROR'>;
  retry_at: string | null;
  header: Header;
  code?: string;
}

export interface Call<R> {
  target: ProviderTarget<R>;
  http: HttpClient;
  now: Date;
  /** The tool's answer to a failed request. */
  failed(f: HttpFailure): Promise<ToolResult>;
  /** The tool's answer to a refusal the provider put in an answer HTTP did not mark (Slack's ok:false). */
  refused(r: Refusal): Promise<ToolResult>;
  error(f: ToolFailure): ToolResult;
}

/** The real verifyCredentials needs no prompt: it only re-checks what is stored. */
function credentialDeps(deps: ToolDeps, verifier: ProviderVerifier): CredentialDeps {
  return {
    store: deps.store,
    gh: deps.gh,
    now: deps.now,
    verifiers: { [verifier.provider]: verifier },
    prompt: async () => ({ status: 'unavailable', reason: 'the MCP server never asks for a credential' }),
  };
}

/** Re-checks running now, per data directory and connection: parallel refusals share one. */
const rechecks = new Map<string, Promise<void>>();

/** One verifyCredentials of the connection at a time; a caller during a running one waits for it. */
async function recheck(dataDir: string, connectionId: string, deps: CredentialDeps): Promise<void> {
  const key = `${dataDir}\u0000${connectionId}`;
  let running = rechecks.get(key);
  if (running === undefined) {
    // The answer is AUTH_REQUIRED whatever the re-check did, so its outcome and errors are not needed.
    running = verifyCredentials(dataDir, connectionId, deps).then(
      () => undefined,
      () => undefined,
    );
    rechecks.set(key, running);
    void running.then(() => rechecks.delete(key));
  }
  await running;
}

/** Retrying these may help; every other failure would only repeat itself. */
const TRANSIENT = new Set(['server_error', 'network_error', 'timeout']);

function upstreamMessage(f: HttpFailure, text: ProviderText): string {
  const name = text.name;
  if (f.reason === 'redirect_refused' || f.reason === 'too_many_redirects') return text.redirect;
  if (f.reason === 'unexpected_status' && f.status !== null && f.status >= 400 && f.status <= 499) {
    return `${name} did not accept this request (HTTP ${f.status}); repeating it unchanged will not help: change the request`;
  }
  if (f.reason === 'response_too_large') return `${name}'s answer is larger than LOOM reads (response_too_large); ask for less`;
  if (TRANSIENT.has(f.reason)) return `${name} could not be reached or answered with an error (${f.reason}); try again later`;
  return `${name} answered in a way LOOM cannot use (${f.reason})`;
}

/** The fixed text of a refusal; a refused credential first gets its one re-check. */
async function refusalFailure<R>(r: Refusal, provider: ProviderCall<R>, dataDir: string, deps: ToolDeps, target: ProviderTarget<R>): Promise<ToolFailure> {
  const text = provider.text;
  const id = target.connection_id;
  switch (r.kind) {
    case 'AUTH_REQUIRED': {
      await recheck(dataDir, id, credentialDeps(deps, provider.verifier(deps)));
      // How to reconnect follows the entry (resolver.ts renewal): a Credential Pack one from the administrator.
      const again = renewal(target.entry);
      return failure('AUTH_REQUIRED', `${text.name} did not accept the credential of ${id} (it may be expired or revoked); LOOM re-checked the connection (see loom connections status). ${again.sentence}`, { next_action: again.next_action });
    }
    case 'FORBIDDEN':
      return failure('FORBIDDEN', text.forbidden(id, r.header, r.code));
    case 'RATE_LIMIT':
      return failure('RATE_LIMIT', `${text.name} is limiting requests; try again ${r.retry_at !== null ? `after ${r.retry_at}` : 'later'}`, r.retry_at !== null ? { retry_at: r.retry_at } : {});
    case 'NOT_FOUND':
      return failure('NOT_FOUND', text.notFound(r.code));
  }
}

/** A response that shows the credential was refused, as the 401 it amounts to. */
const asRefusal = (res: HttpResult): HttpFailure => ({ ok: false, kind: 'AUTH_REQUIRED', status: res.status, retry_at: null, reason: 'unauthorized', header: res.header });

/** `http` whose every response the provider answered anonymously is that refusal (once here, for every tool of the provider). */
function checked(http: HttpClient, anonymous: (header: Header) => boolean): HttpClient {
  return {
    getJson: async (path, query) => {
      const res = await http.getJson(path, query);
      return (res.ok || res.kind !== 'AUTH_REQUIRED') && anonymous(res.header) ? asRefusal(res) : res;
    },
  };
}

/**
 * Gate, the tool's scope check (`check`: a refusal, or undefined to go on), secret, then `run`;
 * anything refused before ends the call with no request sent.
 */
export async function withProvider<R>(
  provider: ProviderCall<R>,
  dataDir: string,
  deps: ToolDeps,
  connection: string | undefined,
  check: ((target: ProviderTarget<R>) => ToolFailure | undefined) | undefined,
  run: (call: Call<R>) => Promise<ToolResult>,
): Promise<ToolResult> {
  const now = deps.now();
  const error = (f: ToolFailure): ToolResult => errorResult(provider.source, f, now);
  const gated = await provider.gate(dataDir, connection, now);
  if (!gated.ok) return error(gated.failure);
  const target = gated.target;
  const scope = check?.(target);
  if (scope !== undefined) return error(scope);
  const opened = await provider.open(target, deps);
  if (!opened.ok) return error(opened.failure);
  const id = target.connection_id;
  const refused = async (r: Refusal): Promise<ToolResult> => error(await refusalFailure(r, provider, dataDir, deps, target));
  return run({
    target,
    http: provider.anonymous !== undefined ? checked(opened.http, provider.anonymous) : opened.http,
    now,
    failed: async (f) => (f.kind === 'UPSTREAM_ERROR' ? error(failure('UPSTREAM_ERROR', upstreamMessage(f, provider.text))) : refused({ kind: f.kind, retry_at: f.retry_at, header: f.header })),
    refused,
    error,
  });
}
