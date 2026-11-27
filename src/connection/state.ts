// The effective state of one connection (CPS/06 names) from the pack's declaration and the index
// entry recorded for it. Pure: no I/O, the time is a parameter. Rules, in order:
//   1. no auth mode of the connection is usable                 -> POLICY_DENIED
//   2. no entry: PENDING_ISSUANCE when every usable mode comes from a Credential Pack, else UNCONFIGURED
//   3. the entry's auth_mode is no longer usable for it         -> POLICY_DENIED
//   4. the entry's provider or resource differs from the pack's -> UNCONFIGURED (resource_changed); a
//      Credential Pack entry (isPackOrigin) whose credential_ref is no longer the connection's ->
//      UNCONFIGURED (credential_ref_changed: CPS/03, /07, a new pack for the new reference is needed)
//   5. expires_at <= now -> EXPIRED; results expired, revoked, invalid, needs_consent and
//      pending_issuance -> the same-named state
//   6. verified: granted = recorded ∩ declared capabilities of the connection's own provider (a
//      declared capability of another provider is ignored); none -> INVALID; all of those granted
//      and no limitations -> CONNECTED; otherwise LIMITED
//   7. stale: a verified result older than VERIFICATION_TTL_DAYS, or dated more than CLOCK_SKEW_MS
//      in the future
// A Credential Pack entry is renewed, re-consented and replaced through the administrator and a new
// pack (ask_administrator, import_credential_pack), never by entering a credential of one's own.
// RATE_LIMITED and UNAVAILABLE are runtime observations: they are never persisted or derived here.
import { isPackOrigin, type IndexEntry } from './index.ts';
import { capabilityProvider, classifyModes, DEFAULT_POLICY, type Channel, type ModeClassification, type Policy } from './policy.ts';

export const CONNECTION_STATES = [
  'UNCONFIGURED',
  'PENDING_ISSUANCE',
  'NEEDS_CONSENT',
  'CONNECTED',
  'LIMITED',
  'EXPIRED',
  'REVOKED',
  'RATE_LIMITED',
  'UNAVAILABLE',
  'INVALID',
  'POLICY_DENIED',
] as const;
export type ConnectionStateName = (typeof CONNECTION_STATES)[number];

/** Short stable codes a Skill translates into words; never shown to users as they are. */
export const NEXT_ACTIONS = ['none', 'connect_in_host', 'enter_credential', 'import_credential_pack', 'await_issuance', 'reauthenticate', 'reverify', 'ask_administrator'] as const;
export type NextAction = (typeof NEXT_ACTIONS)[number];

/**
 * The index is a cache of a check, not a guarantee: architecture 24.1 judges by the real response at
 * run time, so a verification older than this no longer counts as verified.
 */
export const VERIFICATION_TTL_DAYS = 7;
const TTL_MS = VERIFICATION_TTL_DAYS * 24 * 60 * 60 * 1000;
/** Clock skew tolerated for a verified_at in the future. */
export const CLOCK_SKEW_MS = 5 * 60 * 1000;

/** The fields of a pack connection module the state depends on. */
export interface PackConnection {
  provider: string;
  resource: string;
  auth_modes: readonly string[];
  capabilities: readonly string[];
  credential_ref?: string;
}

export interface EffectiveState {
  state: ConnectionStateName;
  stale: boolean;
  granted_capabilities: string[];
  limitations: string[];
  /** Stable codes, optionally with a schema-enum value after a colon ("capability_not_granted:figma.write"). */
  reasons: string[];
  next_action: NextAction;
}

const CONNECT: Record<Channel, NextAction> = { host: 'connect_in_host', local: 'enter_credential', credential_pack: 'import_credential_pack' };
/** Personal authentication first (CPS/06): the Host, then a local credential, then a Credential Pack. */
const CHANNEL_ORDER: readonly Channel[] = ['host', 'local', 'credential_pack'];

function connectAction(usable: readonly ModeClassification[]): NextAction {
  const channel = CHANNEL_ORDER.find((ch) => usable.some((m) => m.channel === ch));
  return channel !== undefined ? CONNECT[channel] : 'ask_administrator';
}

export function connectionState(connection: PackConnection, entry: IndexEntry | undefined, now: Date, policy: Policy = DEFAULT_POLICY): EffectiveState {
  const modes = classifyModes(connection, policy);
  const usable = modes.filter((m) => m.classification === 'usable');
  const decided = (state: ConnectionStateName, next_action: NextAction, reasons: string[]): EffectiveState => ({ state, stale: false, granted_capabilities: [], limitations: [], reasons, next_action });

  if (usable.length === 0) {
    const reasons = modes.length === 0 ? ['no_auth_mode'] : modes.map((m) => `${m.classification === 'policy_denied' ? 'auth_mode_policy_denied' : 'auth_mode_unsupported'}:${m.mode}`);
    return decided('POLICY_DENIED', 'ask_administrator', reasons);
  }
  if (entry === undefined) {
    if (usable.every((m) => m.channel === 'credential_pack')) return decided('PENDING_ISSUANCE', 'import_credential_pack', ['not_issued']);
    return decided('UNCONFIGURED', connectAction(usable), ['not_connected']);
  }
  const viaPack = isPackOrigin(entry);
  if (!usable.some((m) => m.mode === entry.auth_mode)) return decided('POLICY_DENIED', viaPack ? 'ask_administrator' : connectAction(usable), [`recorded_auth_mode_not_usable:${entry.auth_mode}`]);
  if (entry.provider !== connection.provider || entry.resource !== connection.resource) return decided('UNCONFIGURED', viaPack ? 'import_credential_pack' : connectAction(usable), ['resource_changed']);
  if (viaPack && entry.credential_ref !== connection.credential_ref) return decided('UNCONFIGURED', 'import_credential_pack', ['credential_ref_changed']);

  // A Credential Pack credential is renewed by the administrator, the others by the user.
  const renew: NextAction = viaPack ? 'ask_administrator' : 'reauthenticate';
  if (entry.expires_at !== undefined && Date.parse(entry.expires_at) <= now.getTime()) return decided('EXPIRED', renew, ['expired']);
  switch (entry.result) {
    case 'expired':
      return decided('EXPIRED', renew, ['result_expired']);
    case 'revoked':
      return decided('REVOKED', renew, ['result_revoked']);
    case 'invalid':
      return decided('INVALID', renew, ['result_invalid']);
    case 'needs_consent':
      return decided('NEEDS_CONSENT', viaPack ? 'import_credential_pack' : CONNECT[entry.channel], ['result_needs_consent']);
    case 'pending_issuance':
      return decided('PENDING_ISSUANCE', 'await_issuance', ['result_pending_issuance']);
    case 'verified':
      break;
  }

  const age = now.getTime() - Date.parse(entry.verified_at);
  const staleReasons = age > TTL_MS ? ['verification_stale'] : -age > CLOCK_SKEW_MS ? ['verified_at_in_future'] : [];
  const stale = staleReasons.length > 0;
  const own = connection.capabilities.filter((c) => capabilityProvider(c) === connection.provider);
  const granted = own.filter((c) => (entry.granted_capabilities as readonly string[]).includes(c));
  const limitations = [...entry.limitations];
  if (granted.length === 0) return { state: 'INVALID', stale, granted_capabilities: [], limitations, reasons: ['no_capability_granted', ...staleReasons], next_action: 'ask_administrator' };
  const missing = own.filter((c) => !granted.includes(c));
  return {
    state: missing.length === 0 && limitations.length === 0 ? 'CONNECTED' : 'LIMITED',
    stale,
    granted_capabilities: granted,
    limitations,
    reasons: [...missing.map((c) => `capability_not_granted:${c}`), ...staleReasons],
    next_action: stale ? 'reverify' : 'none',
  };
}

export type Verification = 'verified' | 'unverified' | 'missing';

/**
 * How the setup completion counts a state: CONNECTED or LIMITED and not stale -> verified; stale,
 * RATE_LIMITED or UNAVAILABLE -> unverified (it may work, but that is not known now); else missing.
 */
export function verificationOf(s: Pick<EffectiveState, 'state' | 'stale'>): Verification {
  const working = s.state === 'CONNECTED' || s.state === 'LIMITED';
  if (working && !s.stale) return 'verified';
  return working || s.state === 'RATE_LIMITED' || s.state === 'UNAVAILABLE' ? 'unverified' : 'missing';
}
