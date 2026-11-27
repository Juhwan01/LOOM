// What a provider verifier tells Core about a local credential it checked in memory (plan D1:
// `verified_by: core`). One verifier per provider: GitHub (github.ts), Jira (jira.ts), Slack (slack.ts).
// A verifier only reads: it never writes to the provider, and it grants a capability only when the
// provider's real responses showed it (CPS/05: a declared permission is not trusted on its own).
import type { AuthMode, Provider } from './policy.ts';

export type VerifyOutcome =
  /** At least one declared capability was shown. */
  | { status: 'verified'; account: string; granted: string[]; limitations: string[]; expires_at?: string }
  /** The credential works for `account`, but showed no declared capability for the resource. */
  | { status: 'no_access'; account: string; limitations: string[] }
  /** The provider refused the credential itself. */
  | { status: 'rejected' }
  | { status: 'rate_limited'; retry_at: string | null }
  /** The provider could not be asked or answered unexpectedly; `reason` is a stable code. */
  | { status: 'unavailable'; reason: string }
  /** The pack's resource is not one this verifier can check (decided before any request). */
  | { status: 'resource_unsupported' };

export interface VerifyTarget {
  /** The pack's `resource` for the connection. */
  resource: string;
  /** The capabilities the connection declares (as it applies to the user's work). */
  capabilities: readonly string[];
  /**
   * The non-secret identity the credential belongs to, for a verifier that needs one (an API token
   * that only works together with the account's email, as Jira's does): `add --account`, and at
   * verify time the entry's recorded `account`. Never set for a verifier that does not need one.
   */
  identity?: string;
}

interface VerifierBase {
  readonly provider: Provider;
  /** The auth modes whose credentials it can check. */
  readonly modes: readonly AuthMode[];
  /** Fixed Core text added when the provider refused a credential: which kind of credential works. */
  readonly rejectedHint?: string;
  /** Why `resource` cannot be checked (undefined: it can); decided before any prompt or request. */
  resourceProblem(resource: string): string | undefined;
  verify(secret: string, target: VerifyTarget): Promise<VerifyOutcome>;
}

/**
 * needsIdentity is true when the secret alone cannot be checked (see VerifyTarget.identity). Such a
 * verifier must report that identity as the outcome's `account`, since verify passes the recorded
 * account back, and must say which identities it can take (identityProblem: why `identity` cannot
 * be the account of such a credential, undefined when it can; fixed Core text, decided before any
 * prompt or request). The type requires it: a verifier that needs an identity has the check.
 */
export type ProviderVerifier = VerifierBase &
  ({ readonly needsIdentity: false; identityProblem?: undefined } | { readonly needsIdentity: true; identityProblem(identity: string): string | undefined });
