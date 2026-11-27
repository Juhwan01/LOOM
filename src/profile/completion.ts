// Setup completion state (CPS/06: READY / PARTIAL / NEEDS_REQUIRED_CONNECTION). Nothing that was
// not checked is reported as a normal completion. It is computed only for a valid profile, from the
// connections as they apply to that profile's work (src/connection/applied.ts).
//
// Each connection's effective state (src/connection/state.ts) counts as verified (CONNECTED or
// LIMITED, not stale), unverified (stale, RATE_LIMITED, UNAVAILABLE) or missing (everything else).
// Rule (CPS/06: READY = profile and required connections verified, optional services may be
// unconnected; PARTIAL = work can start, with limits stated, while a required connection is not
// complete or cannot be verified; NEEDS_REQUIRED_CONNECTION = the work cannot start without it):
//   1. a required connection that is `missing` and not deferrable (allow_deferred false)
//                                                                  -> NEEDS_REQUIRED_CONNECTION
//   2. else a required connection that is not `verified` (missing but deferrable, stale,
//      unverified) or is LIMITED                                   -> PARTIAL
//   3. else                                                        -> READY
// Required connections of rules 1 and 2 are listed in `reasons`. Optional connections that are
// unconnected, not verified or LIMITED never lower READY; they are listed in `limitations` so the
// user sees what is restricted. The texts name ids, providers, capability ids and limitation codes
// only, never pack-authored text.
import type { AppliedConnection } from '../connection/applied.ts';
import { entriesFor, type CredentialIndex, type IndexEntry } from '../connection/index.ts';
import { capabilityProvider } from '../connection/policy.ts';
import { connectionState, VERIFICATION_TTL_DAYS, verificationOf, type ConnectionStateName, type EffectiveState, type NextAction, type Verification } from '../connection/state.ts';
import type { ConnectionOption } from './catalog.ts';
import type { DataFile } from './files.ts';

export type ConnectionState = Verification;
export type CompletionState = 'READY' | 'PARTIAL' | 'NEEDS_REQUIRED_CONNECTION';

export interface ConnectionStatus extends ConnectionOption {
  /** How the completion counts the connection. */
  state: ConnectionState;
  /** The effective CPS/06 state. */
  connection_state: ConnectionStateName;
  stale: boolean;
  granted_capabilities: string[];
  limitations: string[];
  reasons: string[];
  next_action: NextAction;
}

export interface Completion {
  state: CompletionState;
  /** Required connections that are not verified or work with limits. */
  reasons: string[];
  /** Optional connections that are not verified or work with limits. */
  limitations: string[];
  connections: ConnectionStatus[];
}

const NOT_WORKING: Record<ConnectionStateName, string> = {
  UNCONFIGURED: 'is not connected',
  PENDING_ISSUANCE: 'is waiting for a credential the administrator issues',
  NEEDS_CONSENT: 'needs the user to sign in or give consent',
  CONNECTED: `was last checked more than ${VERIFICATION_TTL_DAYS} days ago or at an unexpected time; check it again`,
  LIMITED: `was last checked more than ${VERIFICATION_TTL_DAYS} days ago or at an unexpected time; check it again`,
  EXPIRED: 'has expired and needs to be renewed',
  REVOKED: 'was revoked and needs to be renewed',
  RATE_LIMITED: 'is rate limited right now',
  UNAVAILABLE: 'is unavailable right now',
  INVALID: 'failed its check',
  POLICY_DENIED: 'is not allowed by the current policy',
};

function describe(c: ConnectionStatus): string {
  const head = `${c.required ? 'required' : 'optional'} connection ${c.id} (${c.provider})`;
  if (c.reasons.some((r) => r.startsWith('resolution_'))) return `${head} cannot be resolved for your work scope; ask your administrator`;
  if (c.state !== 'verified') return `${head} ${NOT_WORKING[c.connection_state]}`;
  const missing = c.capabilities.filter((cap) => capabilityProvider(cap) === c.provider && !c.granted_capabilities.includes(cap)).map((cap) => `${cap} not granted`);
  return `${head} works with limits: ${[...missing, ...c.limitations].join(', ')}`;
}

export function completionState(connections: readonly ConnectionStatus[]): Completion {
  const reasons: string[] = [];
  const limitations: string[] = [];
  let missingRequired = false;
  for (const c of connections) {
    if (c.state === 'verified' && c.connection_state !== 'LIMITED') continue;
    if (!c.required) {
      limitations.push(describe(c));
      continue;
    }
    if (c.state === 'missing' && !c.allow_deferred) missingRequired = true;
    reasons.push(describe(c));
  }
  const state: CompletionState = missingRequired ? 'NEEDS_REQUIRED_CONNECTION' : reasons.length > 0 ? 'PARTIAL' : 'READY';
  return { state, reasons, limitations, connections: [...connections] };
}

/**
 * The state of each connection (as it applies, see applied.ts) from the active organization's index
 * entries at `now`. A connection that cannot be resolved is INVALID whatever is recorded for it.
 */
export function currentConnections(options: readonly AppliedConnection[], index: DataFile<CredentialIndex>, organizationId: string, now: Date): ConnectionStatus[] {
  const entries: Map<string, IndexEntry> = entriesFor(index, organizationId);
  return options.map(({ unresolved, ...c }) => {
    const s: EffectiveState =
      unresolved !== undefined
        ? { state: 'INVALID', stale: false, granted_capabilities: [], limitations: [], reasons: [unresolved.reason], next_action: 'ask_administrator' }
        : connectionState(c, entries.get(c.id), now);
    return { ...c, state: verificationOf(s), connection_state: s.state, stale: s.stale, granted_capabilities: s.granted_capabilities, limitations: s.limitations, reasons: s.reasons, next_action: s.next_action };
  });
}
