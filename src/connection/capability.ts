// Which fixed capabilities the active pack's connections provide right now, and what that means for
// one process (protocol p.8-9: a missing capability limits only that function; a required
// capability without a fallback entry blocks). Pure. "unverified" is never reported as available.
// A capability is declared only by connections of its own provider (capabilityProvider).
import { CAPABILITIES, capabilityProvider } from './policy.ts';
import { verificationOf, type EffectiveState, type NextAction } from './state.ts';

export type Availability = 'available' | 'unverified' | 'unavailable' | 'undeclared';

export interface ConnectionWithState {
  id: string;
  provider: string;
  /** Capabilities the pack declares for the connection (as it applies to the work scope). */
  capabilities: readonly string[];
  state: EffectiveState;
}

export interface CapabilityStatus {
  capability: string;
  status: Availability;
  /** Connections that declare the capability. */
  declared_by: string[];
  /** Connections verified (and not stale) that granted it; empty unless available. */
  granted_by: string[];
  /** null when undeclared; none when available. */
  next_action: NextAction | null;
}

/** The user's own steps first, waiting and the administrator last. */
const ACTION_ORDER: readonly NextAction[] = ['reverify', 'reauthenticate', 'connect_in_host', 'enter_credential', 'import_credential_pack', 'await_issuance', 'ask_administrator'];

function bestAction(connections: readonly ConnectionWithState[], capability: string): NextAction {
  const actions = connections.map((c) =>
    // A verified connection that did not grant this capability needs more access, not a new sign-in.
    verificationOf(c.state) === 'verified' && !c.state.granted_capabilities.includes(capability) ? 'ask_administrator' : c.state.next_action,
  );
  return ACTION_ORDER.find((a) => actions.includes(a)) ?? 'none';
}

export function capabilityStatus(connections: readonly ConnectionWithState[]): CapabilityStatus[] {
  return CAPABILITIES.map((capability): CapabilityStatus => {
    const declaring = connections.filter((c) => c.provider === capabilityProvider(capability) && c.capabilities.includes(capability));
    const declared_by = declaring.map((c) => c.id);
    if (declaring.length === 0) return { capability, status: 'undeclared', declared_by, granted_by: [], next_action: null };
    const grants = (c: ConnectionWithState): boolean => c.state.granted_capabilities.includes(capability);
    const granted = declaring.filter((c) => verificationOf(c.state) === 'verified' && grants(c));
    if (granted.length > 0) return { capability, status: 'available', declared_by, granted_by: granted.map((c) => c.id), next_action: 'none' };
    const maybe = declaring.filter((c) => verificationOf(c.state) === 'unverified' && (grants(c) || c.state.state === 'RATE_LIMITED' || c.state.state === 'UNAVAILABLE'));
    if (maybe.length > 0) return { capability, status: 'unverified', declared_by, granted_by: [], next_action: bestAction(maybe, capability) };
    return { capability, status: 'unavailable', declared_by, granted_by: [], next_action: bestAction(declaring, capability) };
  });
}

export const FALLBACKS = ['draft', 'approved_documents', 'ask_owner', 'block'] as const;
export type Fallback = (typeof FALLBACKS)[number];

export interface CapabilityOutcome {
  capability: string;
  required: boolean;
  status: Availability;
  /** available; fallback (a required capability handled by its fallback); blocked; skipped (an optional one). */
  outcome: 'available' | 'fallback' | 'blocked' | 'skipped';
  /** The process's fallback for this capability when it is not available (block for a required one without an entry). */
  fallback: Fallback | null;
  next_action: NextAction | null;
}

export interface ProcessReadiness {
  /** ready: every required capability available; degraded: some handled by a fallback other than block; blocked. */
  readiness: 'ready' | 'degraded' | 'blocked';
  capabilities: CapabilityOutcome[];
  /** Optional capabilities that are not available. */
  skipped: string[];
}

export interface ProcessCapabilities {
  required_capabilities: readonly string[];
  optional_capabilities: readonly string[];
  fallback: Readonly<Record<string, string>>;
}

export function processReadiness(process: ProcessCapabilities, statuses: readonly CapabilityStatus[]): ProcessReadiness {
  const byId = new Map(statuses.map((s) => [s.capability, s]));
  const declaredFallback = (cap: string): Fallback | undefined => (Object.hasOwn(process.fallback, cap) ? (process.fallback[cap] as Fallback) : undefined);
  const outcome = (capability: string, required: boolean): CapabilityOutcome => {
    const s = byId.get(capability);
    const status: Availability = s?.status ?? 'undeclared';
    const next_action = s?.next_action ?? null;
    if (status === 'available') return { capability, required, status, outcome: 'available', fallback: null, next_action };
    if (!required) return { capability, required, status, outcome: 'skipped', fallback: declaredFallback(capability) ?? null, next_action };
    const fallback = declaredFallback(capability) ?? 'block';
    return { capability, required, status, outcome: fallback === 'block' ? 'blocked' : 'fallback', fallback, next_action };
  };
  const capabilities = [...process.required_capabilities.map((c) => outcome(c, true)), ...process.optional_capabilities.map((c) => outcome(c, false))];
  const readiness = capabilities.some((c) => c.outcome === 'blocked') ? 'blocked' : capabilities.some((c) => c.outcome === 'fallback') ? 'degraded' : 'ready';
  return { readiness, capabilities, skipped: capabilities.filter((c) => c.outcome === 'skipped').map((c) => c.capability) };
}
