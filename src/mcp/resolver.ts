// Credential Resolver of the MCP tools (architecture 12.1, 15.1). Per call and never cached: every
// call re-reads the verified active pack, the profile and the credential index the way the CLI does
// (manage.ts load + appliedFor: connections as they apply to the user's work, never a root module
// alone). Two steps, so a tool can refuse an out-of-scope request before any secret is read:
//   gate  (files only) picks the provider's one connection — the one named, or the only one — and
//         lets the call through only for an index entry of channel local or credential_pack (a
//         credential Core keeps; one from a Credential Pack is used exactly like a local one) whose
//         effective state is CONNECTED or LIMITED (a stale verification counts: architecture 24.1 judges by the real
//         response at run time) with the needed capability granted. Anything else is
//         CAPABILITY_UNAVAILABLE with a next_action code; a Host-channel connection is the Host's own
//         connector's job (Core holds no credential for it).
//   open  reads the secret the entry references (secure store, or for GitHub the GitHub CLI login)
//         and returns an authenticated client of the provider (GitHub, Jira, Slack). The secret
//         never leaves this module except inside that client: no result, failure, message or log
//         carries it. The client's base URL comes from the pack's resource (Jira's site) or is
//         fixed (api.github.com, slack.com/api); never from tool input or a response.
// One connection and one credential per call: nothing here ever falls back to another connection,
// credential or mode (15.1: no retry with another credential after a personal 403). A gh-cli entry
// uses whatever account `gh` is logged in as at call time; only `loom connections verify` notices a
// switched account (it records needs_consent). A credential from a Credential Pack (isPackOrigin) is
// renewed through the administrator and a new pack, so its hints never point at connections add.
import type { AppliedConnection } from '../connection/applied.ts';
import type { GhCli } from '../connection/gh.ts';
import { githubApiClient, parseGithubResource, type GithubOptions, type GithubResource } from '../connection/github.ts';
import { entriesFor, isPackOrigin, type IndexEntry } from '../connection/index.ts';
import { jiraApiClient, jiraIdentityProblem, parseJiraResource, type JiraOptions, type JiraResource } from '../connection/jira.ts';
import { appliedFor, load, type Loaded } from '../connection/manage.ts';
import { DEFAULT_POLICY, type Capability, type Policy, type Provider } from '../connection/policy.ts';
import { parseSlackAccount, parseSlackResource, slackApiClient, type SlackOptions, type SlackResource } from '../connection/slack.ts';
import { connectionState } from '../connection/state.ts';
import type { HttpClient } from '../net/http.ts';
import { parseStoreRef, STORE_NAMES, type SecretStore } from '../secret/store.ts';
import { clip } from '../text.ts';
import { failure, type ToolFailure, type ToolNextAction } from './contract.ts';

export interface ResolverDeps {
  store: SecretStore;
  gh: GhCli;
  now: () => Date;
}

const PROVIDER_NAMES: Record<Provider, string> = { github: 'GitHub', jira: 'Jira', slack: 'Slack', figma: 'Figma', docs: 'Docs' };

export type Gate = { ok: true; connection: AppliedConnection; entry: IndexEntry } | { ok: false; failure: ToolFailure };

const unavailable = (message: string, next_action?: ToolFailure['next_action']): { ok: false; failure: ToolFailure } => ({
  ok: false,
  failure: failure('CAPABILITY_UNAVAILABLE', message, next_action !== undefined ? { next_action } : {}),
});

/** Pure: the connection a call of `capability` uses, and whether it may (no secret, no I/O). `policy`: tests only. */
export function gateConnection(loaded: Loaded, provider: Provider, capability: Capability, connectionId: string | undefined, now: Date, policy: Policy = DEFAULT_POLICY): Gate {
  const name = PROVIDER_NAMES[provider];
  const { active, index, profile } = loaded;
  if (active.status === 'none') return unavailable(`no Process Pack is active, so no ${name} connection is configured; install the approved pack (/loom:pack-import)`, 'install_pack');
  if (active.status === 'invalid') return unavailable('the active Process Pack failed verification, so LOOM uses none of its connections; import the approved pack again (/loom:pack-import)', 'install_pack');
  if (index.kind === 'invalid') return unavailable("LOOM's credential index cannot be read, so no credential is used; loom connections status explains it, and loom connections reset --confirm removes it");
  const ofProvider = appliedFor(active, profile).connections.filter((c) => c.provider === provider);
  const ids = ofProvider.map((c) => c.id).join(', ');
  if (connectionId === undefined && ofProvider.length > 1) return unavailable(`the active pack has several ${name} connections (${ids}); name one with the connection argument`, 'name_connection');
  const c = connectionId !== undefined ? ofProvider.find((x) => x.id === connectionId) : ofProvider[0];
  if (c === undefined) {
    if (ofProvider.length === 0) return unavailable(`the active pack declares no ${name} connection for your work; ask your administrator`, 'ask_administrator');
    return unavailable(`"${clip(connectionId ?? '', 128)}" is not a ${name} connection of the active pack; its ${name} connections: ${ids}`, 'name_connection');
  }

  if (c.unresolved !== undefined) return unavailable(`${c.id} cannot be resolved for your work scope; ask your administrator to fix the pack`, 'ask_administrator');
  if (!c.capabilities.includes(capability)) return unavailable(`${c.id} does not declare ${capability} for your work scope; ask your administrator`, 'ask_administrator');
  const entry = entriesFor(index, active.catalog.pack.organization_id).get(c.id);
  const state = connectionState(c, entry, now, policy);
  if (entry === undefined || (state.state !== 'CONNECTED' && state.state !== 'LIMITED')) {
    return unavailable(`${c.id} is not usable now (state ${state.state}); see loom connections status`, state.next_action);
  }
  if (entry.channel === 'host') {
    return unavailable(`${c.id} is connected through the Host's own ${name} connector, not through LOOM, so LOOM holds no credential for it; use the Host's ${name} tools instead`, 'use_host_connector');
  }
  // Channel local or credential_pack: a credential Core keeps in the secure store (or borrows from gh), used the same way.
  if (!state.granted_capabilities.includes(capability)) {
    const next = state.next_action !== 'none' ? state.next_action : isPackOrigin(entry) ? 'ask_administrator' : 'reauthenticate';
    return unavailable(`${c.id} was verified without ${capability} (state ${state.state}); the credential may lack access to ${c.resource}`, next);
  }
  return { ok: true, connection: c, entry };
}

type Secret = { ok: true; secret: string } | { ok: false; failure: ToolFailure };

/** The command that connects `id` again; a Jira credential is given with its account's email. */
export function reconnectCommand(provider: Provider, id: string): string {
  return `loom connections add ${id} --replace${provider === 'jira' ? ' --account <email>' : ''}`;
}

/** How the user gets a Credential Pack credential again: from the administrator, in a new pack. */
const packRenewal = (id: string): string => `ask your administrator for a new Credential Pack and import it (loom credential-pack import --pack <dir> --replace ${id})`;

/**
 * What the user does once `entry`'s credential no longer works, chosen by the one pack-origin test
 * (isPackOrigin) for every message of the resolver and the tools: a Credential Pack credential is
 * renewed by the administrator (next_action ask_administrator, as state.ts says for it), any other
 * is connected again by the user. `text` continues a sentence; `sentence` stands on its own.
 */
export function renewal(entry: IndexEntry): { text: string; sentence: string; next_action: ToolNextAction } {
  const id = entry.connection_id;
  if (isPackOrigin(entry)) return { text: packRenewal(id), sentence: `Next: ${packRenewal(id)}`, next_action: 'ask_administrator' };
  const command = reconnectCommand(entry.provider, id);
  return { text: `connect it again (${command})`, sentence: `Connect it again: ${command}`, next_action: 'reauthenticate' };
}

/** The secret `entry` references. Module-private: the secret only ever leaves inside a client. */
async function secretOf(entry: IndexEntry, deps: ResolverDeps): Promise<Secret> {
  const id = entry.connection_id;
  const { text: again, next_action: renew } = renewal(entry);
  const ref = entry.store_ref === null ? undefined : parseStoreRef(entry.store_ref);
  if (ref === undefined) return unavailable(`the record of ${id} names no credential LOOM can use; ${again}`, renew);
  if (ref.kind === 'gh-cli') {
    const t = await deps.gh.token('github.com');
    if (t.status === 'ok') return { ok: true, secret: t.token };
    if (t.status === 'not_authenticated') {
      return { ok: false, failure: failure('AUTH_REQUIRED', `${id} uses the GitHub CLI login, and the GitHub CLI (gh) is not logged in to github.com; run gh auth login, or ${again}`, { next_action: 'reauthenticate' }) };
    }
    if (t.status === 'not_found') return unavailable(`${id} uses the GitHub CLI login, but the GitHub CLI (gh) was not found in its usual install locations; install it, or ${again}`, 'reauthenticate');
    return unavailable(`${id} uses the GitHub CLI login, but the GitHub CLI (gh) did not give a usable login; try again`);
  }
  const where = STORE_NAMES[ref.scheme];
  if (ref.scheme !== deps.store.scheme) return unavailable(`the credential of ${id} is kept in ${where}, which this computer does not use; ${again}`, renew);
  const got = await deps.store.get(ref.ref);
  if (got.status === 'ok') return { ok: true, secret: got.secret };
  if (got.status === 'not_found') return { ok: false, failure: failure('AUTH_REQUIRED', `the credential LOOM kept for ${id} is no longer in ${where}; ${again}`, { next_action: renew }) };
  return unavailable(`${where} could not be read (${got.status === 'failed' ? got.reason : 'not available'}); try again`);
}

export interface ProviderTarget<R> {
  connection_id: string;
  /** The pack's `resource` as declared, and parsed. */
  resource_text: string;
  resource: R;
  entry: IndexEntry;
}
export type GithubTarget = ProviderTarget<GithubResource>;
export type JiraTarget = ProviderTarget<JiraResource>;
export type SlackTarget = ProviderTarget<SlackResource>;
export type Gated<R> = { ok: true; target: ProviderTarget<R> } | { ok: false; failure: ToolFailure };
export type Opened = { ok: true; http: HttpClient } | { ok: false; failure: ToolFailure };

/**
 * The gate for a read of `provider` (files only: nothing is requested and no secret is read). A
 * resource `parse` cannot use is refused with `unsupported` (fixed text).
 */
async function gateProvider<R>(dataDir: string, provider: Provider, capability: Capability, connectionId: string | undefined, now: Date, parse: (resource: string) => R | undefined, unsupported: string): Promise<Gated<R>> {
  const gate = gateConnection(await load(dataDir), provider, capability, connectionId, now);
  if (!gate.ok) return gate;
  const resource = parse(gate.connection.resource);
  if (resource === undefined) return unavailable(`${gate.connection.id}: ${unsupported}; ask your administrator to fix the pack`, 'ask_administrator');
  return { ok: true, target: { connection_id: gate.connection.id, resource_text: gate.connection.resource, resource, entry: gate.entry } };
}

export const gateGithub = (dataDir: string, connectionId: string | undefined, now: Date): Promise<Gated<GithubResource>> =>
  gateProvider(dataDir, 'github', 'github.read', connectionId, now, parseGithubResource, 'LOOM can read a GitHub resource only as owner/repo or as an organization name');
export const gateJira = (dataDir: string, connectionId: string | undefined, now: Date): Promise<Gated<JiraResource>> =>
  gateProvider(dataDir, 'jira', 'jira.read', connectionId, now, parseJiraResource, 'LOOM can read a Jira resource only as a site address <site>.atlassian.net');
export const gateSlack = (dataDir: string, connectionId: string | undefined, now: Date): Promise<Gated<SlackResource>> =>
  gateProvider(dataDir, 'slack', 'slack.read', connectionId, now, parseSlackResource, 'LOOM can read a Slack resource only as a workspace (team) id or as <name>.slack.com');

/**
 * An authenticated GitHub client for a gated target. Redirects are never followed: GitHub redirects
 * a renamed or transferred repository to wherever it is now, which may be outside the resource.
 */
export async function openGithub(target: GithubTarget, deps: ResolverDeps, options: GithubOptions = {}): Promise<Opened> {
  const secret = await secretOf(target.entry, deps);
  if (!secret.ok) return secret;
  return { ok: true, http: githubApiClient(secret.secret, { ...options, followRedirects: false }) };
}

/**
 * An authenticated client of the target's Jira site. A Jira API token works only with its
 * account's email, which is the entry's recorded `account`: without a usable one, no secret is read.
 */
export async function openJira(target: JiraTarget, deps: ResolverDeps, options: JiraOptions = {}): Promise<Opened> {
  const id = target.connection_id;
  const account = target.entry.account;
  if (account === undefined || jiraIdentityProblem(account) !== undefined) {
    const again = renewal(target.entry);
    return unavailable(`the record of ${id} has no usable account (the email the Jira API token belongs to); ${again.text}`, again.next_action);
  }
  const secret = await secretOf(target.entry, deps);
  if (!secret.ok) return secret;
  return { ok: true, http: jiraApiClient(target.resource, account, secret.secret, options) };
}

/**
 * An authenticated Slack client: the token's own workspace, which verification compared with the
 * resource and recorded in the entry's account (`<team_id>/<user_id>`). A record without that form
 * (an older one) names no workspace to keep results to: no secret is read.
 */
export async function openSlack(target: SlackTarget, deps: ResolverDeps, options: SlackOptions = {}): Promise<Opened> {
  const id = target.connection_id;
  if (parseSlackAccount(target.entry.account) === undefined) {
    const again = renewal(target.entry);
    return unavailable(`the record of ${id} does not name the Slack workspace and user its token showed; ${again.text}, so LOOM records them`, again.next_action);
  }
  const secret = await secretOf(target.entry, deps);
  if (!secret.ok) return secret;
  return { ok: true, http: slackApiClient(secret.secret, options) };
}
