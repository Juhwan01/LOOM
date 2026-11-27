// GitHub verification of a personal credential (auth mode personal_auth). Read-only: at most two
// GETs; nothing is ever written to GitHub, and write access is judged without writing. A capability
// the real responses did not show is never granted (CPS/05, plan D1):
//   1. GET /user: the identity. A response with an `x-oauth-scopes` header (even an empty one) comes
//      from a "scoped" token (classic PAT, OAuth app) and lists its scopes; without the header the
//      token is "unscoped" (fine-grained PAT, GitHub App user token): its permissions cannot be read
//      back. Decided by the header, never by the token's prefix.
//   2. The pack's resource: `owner/repo` -> GET /repos/{owner}/{repo}; an organization -> GET
//      /user/memberships/orgs/{org}. `permissions` there describes the account's role, not what a
//      fine-grained token may do, so an unscoped token is never granted github.write. An active
//      membership shows write access to no repository at all, so an organization resource never
//      grants github.write (only the limitation github_write_unconfirmed).
// Only a 401 on /user rejects the credential: a 403 there can be GitHub's secondary rate limit
// without any rate-limit header, so it is "unavailable", never recorded as revoked.
// Scopes beyond what LOOM needs (admin:*, delete_repo, delete:packages, site_admin) are a limitation.
import { isPlainObject } from '../pack/types.ts';
import { createHttpClient, type HttpClient, type HttpClientOptions, type HttpFailure } from '../net/http.ts';
import { asciiFold } from '../text.ts';
import type { ProviderVerifier, VerifyOutcome, VerifyTarget } from './verifier.ts';

export const GITHUB_API = 'https://api.github.com';
const OWNER = /^[A-Za-z0-9][A-Za-z0-9_-]{0,38}$/;
const REPO = /^[A-Za-z0-9._-]{1,100}$/;
const EXCESS_SCOPES = new Set(['delete_repo', 'delete:packages', 'site_admin']);

type Limitation =
  | 'github_write_unconfirmed'
  | 'github_resource_not_accessible'
  | 'github_sso_authorization_required'
  | 'github_membership_pending'
  | 'github_repository_access_unconfirmed'
  | 'github_private_repositories_unconfirmed'
  | 'github_excess_scope';

export type GithubResource = { kind: 'repository'; owner: string; repo: string } | { kind: 'organization'; org: string };

/** `owner/repo` or an organization name; anything else is undefined (and never requested). */
export function parseGithubResource(resource: string): GithubResource | undefined {
  const parts = resource.split('/');
  const [owner, repo] = parts;
  if (parts.length === 1 && owner !== undefined && OWNER.test(owner)) return { kind: 'organization', org: owner };
  if (parts.length === 2 && owner !== undefined && repo !== undefined && OWNER.test(owner) && REPO.test(repo) && repo !== '.' && repo !== '..') return { kind: 'repository', owner, repo };
  return undefined;
}

const field = (value: unknown, name: string): unknown => (isPlainObject(value) ? value[name] : undefined);

const EXPIRY = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.\d+)? ?(UTC|Z|[+-]\d{2}:?\d{2})$/;

/** `github-authentication-token-expiration` ("2026-12-31 00:00:00 UTC" or with an offset) as RFC 3339 UTC. */
export function tokenExpiry(header: string | null): string | undefined {
  const m = header === null ? null : EXPIRY.exec(header.trim());
  if (m === null) return undefined;
  const [, y, mo, d, h, mi, s, zone] = m as unknown as string[];
  // Date normalises 2026-02-30 to March 2: the fields must survive a round trip in UTC first.
  const wall = new Date(`${y}-${mo}-${d}T${h}:${mi}:${s}Z`);
  if (Number.isNaN(wall.getTime()) || wall.toISOString().slice(0, 19) !== `${y}-${mo}-${d}T${h}:${mi}:${s}`) return undefined;
  const offset = zone === 'UTC' || zone === 'Z' ? 'Z' : `${(zone as string).slice(0, 3)}:${(zone as string).slice(-2)}`;
  const at = new Date(`${y}-${mo}-${d}T${h}:${mi}:${s}${offset}`);
  return Number.isNaN(at.getTime()) ? undefined : at.toISOString();
}

export interface GithubOptions extends Omit<HttpClientOptions, 'baseUrl' | 'headers'> {
  baseUrl?: string;
}

/**
 * The GitHub API client every LOOM request goes through (the verifier here, the MCP tools): the
 * token and fixed headers only, nothing about the user or the project. The token lives only inside
 * the returned client.
 */
export function githubApiClient(token: string, options: GithubOptions = {}): HttpClient {
  return createHttpClient({
    ...options,
    baseUrl: options.baseUrl ?? GITHUB_API,
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'loom-core' },
  });
}

type Probe = { status: 'shown'; granted: string[]; limitations: Limitation[] } | { status: 'none'; limitations: Limitation[] } | { status: 'outcome'; outcome: VerifyOutcome };

const unavailable = (reason: string): VerifyOutcome => ({ status: 'unavailable', reason });

/** A failed probe of the resource: 401 is the credential, 403/404 is no access to that resource. */
function probeFailure(f: HttpFailure): Probe {
  if (f.kind === 'AUTH_REQUIRED') return { status: 'outcome', outcome: { status: 'rejected' } };
  if (f.kind === 'RATE_LIMIT') return { status: 'outcome', outcome: { status: 'rate_limited', retry_at: f.retry_at } };
  if (f.kind === 'FORBIDDEN' || f.kind === 'NOT_FOUND') return { status: 'none', limitations: [f.header('x-github-sso') !== null ? 'github_sso_authorization_required' : 'github_resource_not_accessible'] };
  return { status: 'outcome', outcome: unavailable(f.reason) };
}

export async function verifyGithub(token: string, target: VerifyTarget, options: GithubOptions = {}): Promise<VerifyOutcome> {
  const resource = parseGithubResource(target.resource);
  if (resource === undefined) return { status: 'resource_unsupported' };
  const declared = (capability: string): boolean => target.capabilities.includes(capability);
  const http = githubApiClient(token, options);

  const user = await http.getJson('/user');
  if (!user.ok) {
    if (user.kind === 'AUTH_REQUIRED') return { status: 'rejected' };
    if (user.kind === 'RATE_LIMIT') return { status: 'rate_limited', retry_at: user.retry_at };
    return unavailable(user.reason);
  }
  const login = field(user.json, 'login');
  if (typeof login !== 'string' || !OWNER.test(login)) return unavailable('unexpected_response');
  const scopesHeader = user.header('x-oauth-scopes');
  const scopes = scopesHeader === null ? null : scopesHeader.split(',').map((s) => s.trim()).filter((s) => s.length > 0);
  const expires_at = tokenExpiry(user.header('github-authentication-token-expiration'));

  let probe: Probe;
  if (resource.kind === 'repository') {
    const r = await http.getJson(`/repos/${encodeURIComponent(resource.owner)}/${encodeURIComponent(resource.repo)}`);
    if (!r.ok) probe = probeFailure(r);
    else {
      const fullName = field(r.json, 'full_name');
      if (typeof fullName !== 'string') probe = { status: 'outcome', outcome: unavailable('unexpected_response') };
      else if (asciiFold(fullName) !== asciiFold(`${resource.owner}/${resource.repo}`)) probe = { status: 'none', limitations: ['github_resource_not_accessible'] };
      else {
        const granted: string[] = declared('github.read') ? ['github.read'] : [];
        const limitations: Limitation[] = [];
        if (declared('github.write')) {
          const push = field(field(r.json, 'permissions'), 'push') === true;
          const tokenWrites = scopes !== null && (scopes.includes('repo') || (scopes.includes('public_repo') && field(r.json, 'private') === false));
          if (scopes === null) limitations.push('github_write_unconfirmed');
          else if (push && tokenWrites) granted.push('github.write');
        }
        probe = { status: 'shown', granted, limitations };
      }
    }
  } else {
    const r = await http.getJson(`/user/memberships/orgs/${encodeURIComponent(resource.org)}`);
    if (!r.ok) probe = probeFailure(r);
    else {
      const state = field(r.json, 'state');
      const orgLogin = field(field(r.json, 'organization'), 'login');
      if (typeof state !== 'string' || typeof orgLogin !== 'string') probe = { status: 'outcome', outcome: unavailable('unexpected_response') };
      else if (asciiFold(orgLogin) !== asciiFold(resource.org)) probe = { status: 'none', limitations: ['github_resource_not_accessible'] };
      else if (state === 'pending') probe = { status: 'none', limitations: ['github_membership_pending'] };
      else if (state !== 'active') probe = { status: 'none', limitations: ['github_resource_not_accessible'] };
      else {
        const granted: string[] = [];
        const limitations: Limitation[] = [];
        if (declared('github.read')) {
          granted.push('github.read');
          // Membership says nothing about which repositories the token itself may read.
          if (scopes === null) limitations.push('github_repository_access_unconfirmed');
          else if (!scopes.includes('repo')) limitations.push('github_private_repositories_unconfirmed');
        }
        if (declared('github.write')) limitations.push('github_write_unconfirmed');
        probe = { status: 'shown', granted, limitations };
      }
    }
  }
  if (probe.status === 'outcome') return probe.outcome;

  const excess = scopes !== null && scopes.some((s) => s.startsWith('admin:') || EXCESS_SCOPES.has(s));
  const limitations = [...new Set<string>([...probe.limitations, ...(excess ? ['github_excess_scope'] : [])])];
  if (probe.status === 'shown' && probe.granted.length > 0) return { status: 'verified', account: login, granted: probe.granted, limitations, ...(expires_at !== undefined ? { expires_at } : {}) };
  return { status: 'no_access', account: login, limitations };
}

export function githubVerifier(options: GithubOptions = {}): ProviderVerifier {
  return {
    provider: 'github',
    // A managed read token is a fine-grained PAT checked the same way, only ever for github.read (modeCapabilities).
    modes: ['personal_auth', 'managed_read_token'],
    needsIdentity: false,
    resourceProblem: (resource) =>
      parseGithubResource(resource) === undefined ? 'LOOM can check a GitHub resource only as owner/repo or as an organization name; ask your administrator to fix the pack' : undefined,
    verify: (secret, target) => verifyGithub(secret, target, options),
  };
}
