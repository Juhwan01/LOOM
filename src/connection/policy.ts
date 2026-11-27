// What each authentication mode of a connection module (`auth_modes`) means, in one table
// (architecture 14-15, CPS/01, plan D1):
//   user_oauth          every provider      channel host: the Host or provider authenticates directly. Core
//                                           never holds a token; verification is an observation a Skill records.
//   api_key             jira, slack, docs   channel local: Core keeps the credential in the OS secure store and
//   personal_auth       github              verifies it itself (connections add/verify, credential.ts; a provider
//                                           without a verifier yet cannot take one). An api_key may also come
//                                           from a Credential Pack (credential-pack.ts; the entry keeps its
//                                           credential_ref).
//   managed_read_token  github              channel credential_pack: only from a Credential Pack, and disabled
//                                           (policy_denied) while MANAGED_GITHUB_READ_ENABLED is false. Read
//                                           only: it is checked for and grants github.read alone (modeCapabilities).
// Every other provider/mode pair is unsupported in this Core version.

export const PROVIDERS = ['jira', 'slack', 'github', 'figma', 'docs'] as const;
export type Provider = (typeof PROVIDERS)[number];

export const AUTH_MODES = ['user_oauth', 'personal_auth', 'api_key', 'managed_read_token'] as const;
export type AuthMode = (typeof AUTH_MODES)[number];

export const CHANNELS = ['host', 'local', 'credential_pack'] as const;
export type Channel = (typeof CHANNELS)[number];

/** The fixed capability ids (protocol p.8). */
export const CAPABILITIES = ['jira.read', 'jira.write', 'slack.read', 'slack.notify', 'github.read', 'github.write', 'figma.read', 'figma.write', 'docs.read', 'docs.write'] as const;
export type Capability = (typeof CAPABILITIES)[number];

/**
 * The provider a capability id belongs to (the text before the first "."). A capability counts only
 * on a connection of that provider: figma.write declared by a slack connection grants nothing.
 */
export function capabilityProvider(capability: string): string {
  return capability.split('.', 1)[0] as string;
}

/**
 * Architecture 14.1: company-issued per-user GitHub read tokens stay off until the provider, the
 * contract and company policy explicitly allow them. Turning this on is a product-owner decision.
 */
export const MANAGED_GITHUB_READ_ENABLED = false;

export interface Policy {
  managedGithubRead: boolean;
}
export const DEFAULT_POLICY: Policy = { managedGithubRead: MANAGED_GITHUB_READ_ENABLED };

export type ModeClass = 'usable' | 'policy_denied' | 'unsupported';

export interface ModeClassification {
  mode: string;
  classification: ModeClass;
  /** null when the mode is unsupported for the provider. */
  channel: Channel | null;
}

const TABLE: Record<AuthMode, { channel: Channel; providers: readonly Provider[] }> = {
  user_oauth: { channel: 'host', providers: PROVIDERS },
  api_key: { channel: 'local', providers: ['jira', 'slack', 'docs'] },
  personal_auth: { channel: 'local', providers: ['github'] },
  managed_read_token: { channel: 'credential_pack', providers: ['github'] },
};

/** The channel a mode always uses. */
export function channelOf(mode: AuthMode): Channel {
  return TABLE[mode].channel;
}

/**
 * The capabilities a credential of `mode` may be checked for and granted, of those a connection
 * declares: a managed read token is a read-only path (plan D1) and never grants github.write.
 */
export function modeCapabilities(mode: string, capabilities: readonly string[]): string[] {
  return mode === 'managed_read_token' ? capabilities.filter((c) => c === 'github.read') : [...capabilities];
}

export function classifyMode(provider: string, mode: string, policy: Policy = DEFAULT_POLICY): ModeClassification {
  const row = (AUTH_MODES as readonly string[]).includes(mode) ? TABLE[mode as AuthMode] : undefined;
  if (row === undefined || !row.providers.includes(provider as Provider)) return { mode, classification: 'unsupported', channel: null };
  if (mode === 'managed_read_token' && !policy.managedGithubRead) return { mode, classification: 'policy_denied', channel: row.channel };
  return { mode, classification: 'usable', channel: row.channel };
}

/** Each of the connection's auth modes, in pack order. */
export function classifyModes(connection: { provider: string; auth_modes: readonly string[] }, policy: Policy = DEFAULT_POLICY): ModeClassification[] {
  return connection.auth_modes.map((mode) => classifyMode(connection.provider, mode, policy));
}
