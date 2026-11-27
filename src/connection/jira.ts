// Jira Cloud verification of a classic API token (auth mode api_key). Read-only: at most two GETs;
// nothing is ever written to Jira. A capability the real responses did not show is never granted
// (CPS/05, plan D1):
//   1. GET /rest/api/3/myself with Basic auth (the account's email and the token): the identity.
//      Authenticated only for a 200 with a well-formed `accountId` and no `x-seraph-loginreason`
//      saying AUTHENTICATED_FAILED (Jira can answer an unaccepted credential as an anonymous
//      request; that header then says so, and it rejects the credential). A 200 without an
//      accountId is unexpected, never taken as a refusal or as an identity.
//   2. jira.read: GET /rest/api/3/project/search?maxResults=1 must answer 200 with at least one
//      project; zero projects or a 403/404 show no read access (jira_no_visible_project).
//      jira.write is never granted in this phase (jira_write_unconfirmed): what Jira's permission
//      check means without a project context could not be confirmed from official documentation.
// The token only works together with the account's email (needsIdentity): the email is checked
// before any request (printable ASCII, no space or ":", which Basic auth would split on) and sent
// only inside the Authorization header. When Jira shows the account's email and it is another one,
// that address is reported as the account, so credential.ts refuses (account_mismatch) or records
// needs_consent; when Jira hides it, the email given is reported. A shown email that does not look
// like one (or holds the token or a form of the header) is unexpected: it would be printed.
// Resource: the site address `<site>.atlassian.net` exactly (a LOOM-chosen, conservative form); the
// base URL is built from it, never from a flag, a variable or a response. Scoped API tokens (used
// through api.atlassian.com/ex/jira/{cloudId}) are not supported.
import { createHttpClient, type HttpClient, type HttpClientOptions, type HttpFailure, type HttpResult } from '../net/http.ts';
import { isPlainObject } from '../pack/types.ts';
import { asciiFold } from '../text.ts';
import type { ProviderVerifier, VerifyOutcome, VerifyTarget } from './verifier.ts';

export const JIRA_HOST_SUFFIX = '.atlassian.net';
/** A DNS label in lowercase: letters, digits and inner hyphens, at most 63 characters. */
const SITE = /^(?:[a-z0-9][a-z0-9-]{0,61}[a-z0-9]|[a-z0-9])$/;
/** Implementation limit: the longest account LOOM records (the credential index's text limit). */
export const MAX_JIRA_IDENTITY = 200;
/** Printable ASCII without the space and ":" (0x3a). */
const IDENTITY = /^[\x21-\x39\x3b-\x7e]+$/;
/** Atlassian account ids ("5b10ac8d82e05b22cc7d4ef5", "557058:f58131cb-..."); implementation limit on length. */
const ACCOUNT_ID = /^[A-Za-z0-9:_-]{1,128}$/;

type Limitation = 'jira_no_visible_project' | 'jira_write_unconfirmed';

export interface JiraResource {
  site: string;
  /** `<site>.atlassian.net` */
  host: string;
}

/** `<site>.atlassian.net` exactly (lowercase, no scheme, port or path); anything else is undefined (and never requested). */
export function parseJiraResource(resource: string): JiraResource | undefined {
  if (!resource.endsWith(JIRA_HOST_SUFFIX)) return undefined;
  const site = resource.slice(0, -JIRA_HOST_SUFFIX.length);
  return SITE.test(site) ? { site, host: resource } : undefined;
}

const RESOURCE_TEXT =
  'LOOM can check a Jira resource only as the Jira Cloud site address <site>.atlassian.net (lowercase, without https:// or a path); scoped API tokens through api.atlassian.com are not supported; ask your administrator to fix the pack';
const REJECTED_HINT =
  'LOOM uses a classic Atlassian API token together with the email of the account it belongs to (--account) and the site address of the pack; a scoped API token (used through api.atlassian.com) does not work here';

/** Why `identity` cannot be the email of a Jira API token's account (undefined: it can). */
export function jiraIdentityProblem(identity: string): string | undefined {
  if (identity.length > MAX_JIRA_IDENTITY || !IDENTITY.test(identity)) {
    return `the account of a Jira API token is the email of the Atlassian account it belongs to: printable ASCII without spaces or ":", at most ${MAX_JIRA_IDENTITY} characters`;
  }
  return undefined;
}

export interface JiraOptions extends Omit<HttpClientOptions, 'baseUrl' | 'headers'> {
  /** Tests only (a fake server on 127.0.0.1); default https://<site>.atlassian.net. */
  baseUrl?: string;
}

/**
 * The Jira API client every LOOM request to a site goes through (the verifier here, the MCP tools):
 * Basic auth of `identity` (checked by the caller) and the token, fixed headers, nothing about the
 * user or the project. GET only, and a redirect is never followed (not even within the site: the
 * answer is UPSTREAM_ERROR). The token lives only inside the returned client.
 */
export function jiraApiClient(resource: JiraResource, identity: string, token: string, options: JiraOptions = {}): HttpClient {
  return createHttpClient({
    ...options,
    followRedirects: false,
    baseUrl: options.baseUrl ?? `https://${resource.host}`,
    headers: { Authorization: `Basic ${Buffer.from(`${identity}:${token}`, 'utf8').toString('base64')}`, Accept: 'application/json', 'User-Agent': 'loom-core' },
  });
}

const field = (value: unknown, name: string): unknown => (isPlainObject(value) ? value[name] : undefined);
const unavailable = (reason: string): VerifyOutcome => ({ status: 'unavailable', reason });
const base64 = (text: string): string => Buffer.from(text, 'utf8').toString('base64');
/** The token and what the Authorization header makes of it. */
const secretForms = (token: string, identity: string): string[] => [token, base64(token), base64(`${identity}:${token}`)];

/** Jira answered as if the request were anonymous because it did not accept the credential (the verifier here, and every response of the MCP tools). */
export const jiraLoginFailed = (header: (name: string) => string | null): boolean => (header('x-seraph-loginreason') ?? '').toUpperCase().includes('AUTHENTICATED_FAILED');

/** A failed request: 401 rejects the credential, a rate limit is one; anything else is unavailable. */
function failed(f: HttpFailure): VerifyOutcome {
  if (f.kind === 'AUTH_REQUIRED' || jiraLoginFailed(f.header)) return { status: 'rejected' };
  if (f.kind === 'RATE_LIMIT') return { status: 'rate_limited', retry_at: f.retry_at };
  return unavailable(f.reason);
}

type Probe = { status: 'shown' } | { status: 'none' } | { status: 'outcome'; outcome: VerifyOutcome };

/** jira.read: at least one project the credential can see. */
function projects(r: HttpResult): Probe {
  if (!r.ok) return (r.kind === 'FORBIDDEN' || r.kind === 'NOT_FOUND') && !jiraLoginFailed(r.header) ? { status: 'none' } : { status: 'outcome', outcome: failed(r) };
  if (jiraLoginFailed(r.header)) return { status: 'outcome', outcome: { status: 'rejected' } };
  const values = field(r.json, 'values');
  if (!Array.isArray(values)) return { status: 'outcome', outcome: unavailable('unexpected_response') };
  return values.some((p) => typeof field(p, 'key') === 'string') ? { status: 'shown' } : { status: 'none' };
}

export async function verifyJira(token: string, target: VerifyTarget, options: JiraOptions = {}): Promise<VerifyOutcome> {
  const resource = parseJiraResource(target.resource);
  if (resource === undefined) return { status: 'resource_unsupported' };
  const identity = target.identity;
  if (identity === undefined || jiraIdentityProblem(identity) !== undefined) return unavailable('identity_invalid');
  const declared = (capability: string): boolean => target.capabilities.includes(capability);
  const http = jiraApiClient(resource, identity, token, options);

  const me = await http.getJson('/rest/api/3/myself');
  if (!me.ok) return failed(me);
  if (jiraLoginFailed(me.header)) return { status: 'rejected' };
  const accountId = field(me.json, 'accountId');
  if (typeof accountId !== 'string' || !ACCOUNT_ID.test(accountId)) return unavailable('unexpected_response');
  // Shown and different: that address is the account (credential.ts then refuses or asks for consent,
  // and its message names it). So it must look like an account email, and must not hold the token or
  // a base64 form of the Authorization header (an echo would otherwise be printed).
  const email = field(me.json, 'emailAddress');
  const shown = typeof email === 'string' && email !== '' ? email : undefined;
  if (shown !== undefined && (jiraIdentityProblem(shown) !== undefined || !shown.includes('@') || secretForms(token, identity).some((f) => shown.includes(f)))) return unavailable('unexpected_response');
  const account = shown !== undefined && asciiFold(shown) !== asciiFold(identity) ? shown : identity;

  const granted: string[] = [];
  const limitations: Limitation[] = [];
  if (declared('jira.read')) {
    const probe = projects(await http.getJson('/rest/api/3/project/search', { maxResults: '1' }));
    if (probe.status === 'outcome') return probe.outcome;
    if (probe.status === 'shown') granted.push('jira.read');
    else limitations.push('jira_no_visible_project');
  }
  if (declared('jira.write')) limitations.push('jira_write_unconfirmed');
  if (granted.length > 0) return { status: 'verified', account, granted, limitations };
  return { status: 'no_access', account, limitations };
}

export function jiraVerifier(options: JiraOptions = {}): ProviderVerifier {
  return {
    provider: 'jira',
    modes: ['api_key'],
    needsIdentity: true,
    identityProblem: jiraIdentityProblem,
    rejectedHint: REJECTED_HINT,
    resourceProblem: (resource) => (parseJiraResource(resource) === undefined ? RESOURCE_TEXT : undefined),
    verify: (secret, target) => verifyJira(secret, target, options),
  };
}
