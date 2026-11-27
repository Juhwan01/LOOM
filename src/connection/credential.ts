// loom connections add|verify: Core obtains, verifies, stores and re-checks a local-channel
// credential (auth modes personal_auth and api_key; plan D1, CPS/05). The order of `add` is fixed:
//   1. everything the files decide, without the lock (nothing is asked for a connection that
//      cannot take a credential; an existing record is never overwritten without --replace, CPS/01,
//      /05, /08), then a look at the secure store: an entry there without a record here is not
//      overwritten without --replace either
//   2. the secret, in memory only: the secure prompt, or the user's GitHub CLI login
//   3. the provider's check, in memory; anything but `verified` changes nothing (not the store, not
//      the index, not an existing credential)
//   4. under the index lock: the files are read and step 1 repeated, the previous secret is read
//      into memory, then the new one is stored and only then the index entry written. From the
//      store write on, anything but a written index (a failed or throwing write of either) puts the
//      store back as it was (restore).
// Step 4 is writeVerified, which loom credential-pack import (credential-pack.ts) uses as well, with
// the secret from the pack instead of the prompt. verify re-checks every credential Core keeps
// (channel local, and credential_pack entries while the policy allows their mode).
// Prompts and network calls never run under the lock (withDataLock treats a lock older than 30 s as
// stale), and the work under it is bounded (WRITE_BUDGET_MS, LOCKED_BUDGET_MS). A crash between the store write and
// the index write still leaves a secret no record points to (or, on replace, the old record pointing
// at the new secret): the next add refuses it without --replace (stored_credential_without_record),
// and forget and reset remove such entries. A secret never appears in a result, a message, a thrown
// error, the index or any file. All external effects come through CredentialDeps
// (src/cli/connections.ts builds the real one).
import type { PackError } from '../pack/types.ts';
import type { Problem, WriteOutcome } from '../profile/files.ts';
import { textProblem } from '../profile/profile.ts';
import type { SecretPrompt } from '../secret/prompt.ts';
import { accountOf, formatStoreRef, GH_CLI_REF, parseStoreRef, SECRET_SERVICE, secretRefProblem, STORE_NAMES, type SecretRef, type SecretStore, type SecureScheme, type StoreScheme } from '../secret/store.ts';
import { asciiFold, clip, plainLine } from '../text.ts';
import type { AppliedConnection } from './applied.ts';
import type { GhCli } from './gh.ts';
import { isPackOrigin, MAX_INDEX_ENTRIES, MAX_INDEX_TEXT, writeCredentialIndex, type IndexEntry, type VerificationResult } from './index.ts';
import {
  appliedFor,
  load,
  LOCKED_BUDGET_MS,
  manualRemoval,
  NO_PACK,
  ownSecret,
  problem,
  removeSecret,
  storableProblems,
  underIndexLock,
  views,
  writeFailed,
  type ConnectionView,
  type Loaded,
  type WriteOptions,
} from './manage.ts';
import { capabilityProvider, channelOf, classifyMode, DEFAULT_POLICY, modeCapabilities, type AuthMode, type Capability, type Policy, type Provider } from './policy.ts';
import { connectionState, type ConnectionStateName } from './state.ts';
import type { ProviderVerifier, VerifyOutcome, VerifyTarget } from './verifier.ts';

export interface CredentialDeps {
  store: SecretStore;
  prompt: SecretPrompt;
  gh: GhCli;
  verifiers: Readonly<Partial<Record<Provider, ProviderVerifier>>>;
  /** The clock for timestamps and for the time budget of the work under the index lock. */
  now: () => Date;
  /** Which auth modes the product allows (default DEFAULT_POLICY; tests inject another to exercise the enabled path). */
  policy?: Policy;
}

const PROVIDER_NAMES: Record<Provider, string> = { github: 'GitHub', jira: 'Jira', slack: 'Slack', figma: 'Figma', docs: 'Docs' };
export const providerName = (provider: string): string => PROVIDER_NAMES[provider as Provider] ?? provider;
export const STORE_GUIDANCE: Record<StoreScheme, string> = {
  keychain: 'the macOS Keychain tool /usr/bin/security cannot be run on this computer',
  'secret-service': 'libsecret\'s secret-tool (/usr/bin/secret-tool) is not installed; install it (e.g. the libsecret-tools package) and run a Secret Service such as GNOME Keyring',
  unsupported: 'this platform has no OS secure store LOOM supports, and LOOM never keeps a credential in a plain file instead; use a Host connection if the pack allows one, or ask your administrator',
};

const refOf = (organization_id: string, connection_id: string): SecretRef => ({ organization_id, connection_id });

/**
 * Under the index lock, add starts the store write within this much time, or refuses with nothing
 * changed (store_too_slow). From the write on nothing is skipped: the set with its read-back (2
 * store commands) and, when the set or the index write fails, the restore (a read, then a set with
 * read-back or a delete: at most 3 commands). With STORE_TIMEOUT_MS (5 s) per command that is
 * 4 + 25 = 29 s at worst, inside the 30 s after which withDataLock treats the lock as stale (a lock
 * taken over mid-restore would let another add interleave). The budget before the write is what is
 * lowered, not the store timeouts, so every store command keeps its 5 s.
 */
export const WRITE_BUDGET_MS = 4_000;

/** The earlier of two RFC 3339 instants; either may be absent. */
export function earlierOf(a: string | undefined, b: string | undefined): string | undefined {
  if (a === undefined) return b;
  if (b === undefined) return a;
  return Date.parse(b) < Date.parse(a) ? b : a;
}

/** The capabilities `c` declares for its own provider that a check showed (in declaration order). */
function grantedOf(c: { provider: string; capabilities: readonly string[] }, shown: readonly string[]): Capability[] {
  return c.capabilities.filter((cap) => capabilityProvider(cap) === c.provider && shown.includes(cap)) as Capability[];
}

// ---------------------------------------------------------------------------------------------
// add

export interface AddRequest {
  connection_id: string;
  /** One of the connection's local modes; default: the single one it has. */
  mode?: string;
  /** The non-secret identity the credential belongs to (--account), only for a verifier that needs one. */
  identity?: string;
  use_gh_cli: boolean;
  replace: boolean;
}

export interface AddResult {
  status: 'added' | 'cancelled' | 'refused' | 'no_pack' | 'pack_invalid';
  connection: ConnectionView | null;
  /** When to try again after `rate_limited` (ISO UTC), if the provider said. */
  retry_at: string | null;
  errors: Array<PackError | Problem>;
  notes: string[];
  /** Added, but a step after saving failed; or refused, and putting things back failed. */
  warnings: string[];
}

interface Plan {
  org: string;
  applied: AppliedConnection[];
  c: AppliedConnection;
  mode: AuthMode;
  verifier: ProviderVerifier;
  list: IndexEntry[];
  /** The existing entry of this connection, if any. */
  existing: IndexEntry | undefined;
}

const addResult = (status: AddResult['status'], errors: Array<PackError | Problem>, more: Partial<AddResult> = {}): AddResult => ({ status, connection: null, retry_at: null, errors, notes: [], warnings: [], ...more });
const refused = (errors: Array<PackError | Problem>, more: Partial<AddResult> = {}): AddResult => addResult('refused', errors, more);

/** The modes of `c` whose credential LOOM keeps locally (usable, channel local). */
const localModes = (c: AppliedConnection): AuthMode[] => c.auth_modes.filter((m) => classifyMode(c.provider, m).classification === 'usable' && classifyMode(c.provider, m).channel === 'local') as AuthMode[];

/** Step 1: every refusal the files decide (also repeated under the lock against the files then). */
function planAdd(loaded: Loaded, request: AddRequest, deps: CredentialDeps): { ok: true; plan: Plan } | { ok: false; result: AddResult } {
  const stop = (result: AddResult): { ok: false; result: AddResult } => ({ ok: false, result });
  const { active, index, profile } = loaded;
  if (active.status === 'none') return stop(addResult('no_pack', [NO_PACK]));
  if (active.status === 'invalid') return stop(addResult('pack_invalid', active.errors));
  const catalog = active.catalog;
  const applied = appliedFor(active, profile).connections;
  const c = applied.find((x) => x.id === request.connection_id);
  if (c === undefined) return stop(refused([problem('connection_unknown', `"${clip(request.connection_id, 128)}" is not a connection of the active Process Pack (see loom connections status)`)]));
  if (index.kind === 'invalid') return stop(refused([problem('index_invalid', index.problem.message)]));
  if (c.unresolved !== undefined) return stop(refused([c.unresolved.problem]));

  const out: Problem[] = [];
  const modes = localModes(c);
  let mode: AuthMode | undefined;
  if (request.mode !== undefined) {
    if ((modes as string[]).includes(request.mode)) mode = request.mode as AuthMode;
    else out.push(problem('auth_mode_not_allowed', `the pack does not allow "${clip(request.mode, 64)}" as a credential LOOM keeps for ${c.id} in your work scope; its modes: ${c.auth_modes.join(', ') || 'none'}`, 'mode'));
  } else if (modes.length === 1) mode = modes[0];
  else if (modes.length === 0) {
    out.push(problem('auth_mode_not_allowed', `${c.id} takes no credential LOOM keeps itself in your work scope (its modes: ${c.auth_modes.join(', ') || 'none'}); a Host connection (user_oauth) is recorded with loom connections record`, 'mode'));
  } else out.push(problem('mode_required', `${c.id} allows several local modes (${modes.join(', ')}); pass --mode`, 'mode'));
  const verifier = deps.verifiers[c.provider as Provider];
  if (mode !== undefined && (verifier === undefined || !verifier.modes.includes(mode))) {
    out.push(problem('provider_not_supported', `this LOOM version cannot verify a ${c.provider} credential itself yet; use a Host connection if the pack allows one`));
  }
  if (request.use_gh_cli && !(c.provider === 'github' && (mode ?? modes[0]) === 'personal_auth')) {
    out.push(problem('gh_cli_not_applicable', `--use-gh-cli borrows a GitHub CLI login, so it is only for a github connection in mode personal_auth; ${c.id} is ${c.provider}`, 'use-gh-cli'));
  }
  if (request.identity !== undefined) {
    const p = textProblem(request.identity, 'the account', MAX_INDEX_TEXT);
    if (p !== undefined) out.push(problem('text_invalid', p, 'account'));
  }
  if (verifier !== undefined && mode !== undefined && verifier.modes.includes(mode)) {
    if (verifier.needsIdentity && request.identity === undefined) {
      out.push(problem('identity_required', `a ${providerName(c.provider)} credential is checked together with the account it belongs to; pass --account (for example the account's email)`, 'account'));
    }
    if (!verifier.needsIdentity && request.identity !== undefined) {
      out.push(problem('identity_not_applicable', `--account is not used for a ${providerName(c.provider)} credential: LOOM reads the account from ${providerName(c.provider)} itself`, 'account'));
    }
    // The provider's own rule for the account, once it is acceptable text at all.
    const identity = verifier.needsIdentity && request.identity !== undefined && textProblem(request.identity, 'the account', MAX_INDEX_TEXT) === undefined ? verifier.identityProblem?.(request.identity) : undefined;
    if (identity !== undefined) out.push(problem('identity_invalid', identity, 'account'));
  }
  // Only where this verifier would check the connection (a mode it takes): else the mode is the problem.
  const unsupported = verifier !== undefined && mode !== undefined && verifier.modes.includes(mode) ? verifier.resourceProblem(c.resource) : undefined;
  if (unsupported !== undefined) out.push(problem('resource_unsupported', `${c.id}: ${unsupported}`, 'resource'));
  const storable = storableProblems(c);
  out.push(...storable);
  if (!storable.some((p) => p.rule === 'connection_id_unsupported') && secretRefProblem(refOf(catalog.pack.organization_id, c.id)) !== undefined) {
    out.push(problem('organization_id_unsupported', 'the organization id of the active pack cannot name a secure store entry (an id of at most 128 characters); ask your administrator'));
  }
  const org = catalog.pack.organization_id;
  const list = index.kind === 'ok' ? index.value.connections : [];
  const existing = list.find((e) => e.organization_id === org && e.connection_id === c.id);
  if (existing !== undefined && !request.replace) {
    out.push(
      problem(
        'existing_credential',
        `${c.id} already has a record (${existing.channel}, ${existing.result}${existing.account !== undefined ? `, account ${clip(existing.account, 64)}` : ''}); an existing authentication is never replaced silently. Ask the user whether to replace it, then run the command again with --replace (the current one stays until the new one is verified)`,
      ),
    );
  }
  if (existing === undefined && list.length >= MAX_INDEX_ENTRIES) out.push(problem('index_full', `the credential index already holds ${MAX_INDEX_ENTRIES} entries`));
  if (out.length > 0 || mode === undefined || verifier === undefined) return stop(refused(out));
  return { ok: true, plan: { org, applied, c, mode, verifier, list, existing } };
}

const CREDENTIAL_NAMES: Record<AuthMode, (provider: string) => string> = {
  personal_auth: (p) => `a ${providerName(p)} personal access token`,
  api_key: (p) => `a ${providerName(p)} API key`,
  user_oauth: (p) => `a ${providerName(p)} sign-in`,
  managed_read_token: (p) => `a ${providerName(p)} read token`,
};

/** Core text; the pack's resource is clipped and reduced to one plain line (no control or bidi characters). */
export function promptRequest(c: AppliedConnection, mode: AuthMode, scheme: StoreScheme): { title: string; message: string } {
  const resource = clip(plainLine(c.resource), 120);
  return {
    title: 'LOOM',
    message: `LOOM needs ${CREDENTIAL_NAMES[mode](c.provider)} for connection ${c.id} (resource: ${resource}). LOOM checks it with ${providerName(c.provider)} (read-only) and then keeps it in ${STORE_NAMES[scheme]}. It is never shown, logged or written to a file.`,
  };
}

/**
 * The OS store is shared by every LOOM data directory of this OS user; this one has no record of
 * what it holds for `ref`. `replace`: the flag that overwrites it (add's --replace, import's
 * --replace <connection_id>).
 */
export const storedWithoutRecord = (scheme: SecureScheme, ref: SecretRef, replace = '--replace'): Problem =>
  problem(
    'stored_credential_without_record',
    `${STORE_NAMES[scheme]} already holds a credential for ${ref.connection_id} (service ${SECRET_SERVICE}, account ${accountOf(ref)}) that this LOOM data directory has no record of: an interrupted earlier run, or another LOOM data directory of this OS user, left it. Run the command again with ${replace} to overwrite it (anything else that relies on it then gets the new one), or remove it first with loom connections forget ${ref.connection_id} --confirm`,
  );

/**
 * Whether the store holds a secret for `ref` (add and import ask before using a secret when nothing
 * is recorded): `held` with the stored_credential_without_record problem, `unreadable` with what
 * stopped the read, or `none`.
 */
export async function probeSlot(store: SecretStore, scheme: SecureScheme, ref: SecretRef, replace?: string): Promise<{ kind: 'none' } | { kind: 'held' | 'unreadable'; problem: Problem }> {
  const held = await store.get(ref);
  if (held.status === 'not_found') return { kind: 'none' };
  if (held.status === 'ok') return { kind: 'held', problem: storedWithoutRecord(scheme, ref, replace) };
  return { kind: 'unreadable', problem: problem('secret_not_stored', `${STORE_NAMES[scheme]} could not be read (${held.status === 'failed' ? held.reason : 'not available'}); nothing was asked for and nothing was changed`) };
}

type Obtained = { ok: true; secret: string } | { ok: false; result: AddResult };

async function obtain(plan: Plan, request: AddRequest, deps: CredentialDeps): Promise<Obtained> {
  if (request.use_gh_cli) {
    const t = await deps.gh.token('github.com');
    if (t.status === 'ok') return { ok: true, secret: t.token };
    if (t.status === 'not_found') return { ok: false, result: refused([problem('gh_not_found', 'the GitHub CLI (gh) was not found in its usual install locations; install it and run `gh auth login`, or leave out --use-gh-cli to enter a token')]) };
    if (t.status === 'not_authenticated') return { ok: false, result: refused([problem('gh_not_authenticated', 'the GitHub CLI (gh) is not logged in to github.com; run `gh auth login` first, or leave out --use-gh-cli to enter a token')]) };
    return { ok: false, result: refused([problem('gh_failed', 'the GitHub CLI (gh) did not give a usable login; nothing was changed')]) };
  }
  const entered = await deps.prompt(promptRequest(plan.c, plan.mode, deps.store.scheme));
  if (entered.status === 'entered') return { ok: true, secret: entered.secret };
  if (entered.status === 'cancelled') return { ok: false, result: addResult('cancelled', [], { notes: ['nothing was entered; nothing was changed'] }) };
  if (entered.status === 'invalid') return { ok: false, result: refused([problem('secret_invalid', `${entered.problem}; nothing was changed`)]) };
  return {
    ok: false,
    result: refused([
      problem(
        'secure_input_unavailable',
        'LOOM cannot ask for the credential securely here (no terminal and no dialog). Ask the user to run the same loom connections add command in their own terminal; a credential is never accepted through the chat, an argument, an environment variable or a file',
      ),
    ]),
  };
}

/**
 * What a check that did not verify the credential found (add and import): a stable `reason` (the
 * outcome, with the provider's code for unavailable), add's refusal `rule`, and Core text `what`
 * that the caller ends with what it did not change.
 */
export function verifyFailure(c: AppliedConnection, outcome: Exclude<VerifyOutcome, { status: 'verified' }>): { reason: string; rule: string; what: string } {
  const provider = providerName(c.provider);
  switch (outcome.status) {
    case 'rejected':
      return { reason: 'rejected', rule: 'credential_rejected', what: `${provider} did not accept the credential (it may be mistyped, expired, revoked, or not a credential of the kind this connection takes)` };
    case 'no_access':
      return { reason: 'no_access', rule: 'resource_not_accessible', what: `the credential works for account ${clip(plainLine(outcome.account), 64)}, but it showed none of the capabilities ${c.id} declares for its resource (${outcome.limitations.join(', ') || 'no access'})` };
    case 'rate_limited':
      return { reason: 'rate_limited', rule: 'rate_limited', what: `${provider} is limiting requests right now; try again ${outcome.retry_at !== null ? `after ${outcome.retry_at}` : 'later'}` };
    case 'unavailable':
      return { reason: `unavailable:${outcome.reason}`, rule: 'provider_unavailable', what: `${provider} could not be reached or answered unexpectedly (${outcome.reason})` };
    case 'resource_unsupported':
      return { reason: 'resource_unsupported', rule: 'resource_unsupported', what: `${c.id}: LOOM cannot check this resource; ask your administrator to fix the pack` };
  }
}

/** A check that did not verify the credential: a refusal (nothing changes). */
function notVerified(c: AppliedConnection, outcome: Exclude<VerifyOutcome, { status: 'verified' }>, verifier: ProviderVerifier): AddResult {
  const f = verifyFailure(c, outcome);
  if (outcome.status === 'rejected') return refused([problem(f.rule, `${f.what}; nothing was changed${verifier.rejectedHint !== undefined ? `. ${verifier.rejectedHint}` : ''}`)]);
  if (outcome.status === 'resource_unsupported') return refused([problem(f.rule, f.what, 'resource')]);
  return refused([problem(f.rule, `${f.what}; nothing was changed`)], outcome.status === 'rate_limited' ? { retry_at: outcome.retry_at } : {});
}

/**
 * The account a verified credential is recorded with (add and import), or why it cannot be: an
 * account the index cannot hold (`unrecordable`), or for a verifier that needs an identity one
 * other than the one given (`account_mismatch`; verify sends the recorded account back as the
 * identity, so it must be that one). Core text `what` ends with what the caller did not change.
 */
export function verifiedAccount(c: AppliedConnection, verifier: ProviderVerifier, account: string, identity: string | undefined): { ok: true; account: string } | { ok: false; reason: 'unrecordable' | 'account_mismatch'; what: string } {
  const provider = providerName(c.provider);
  if (textProblem(account, 'the account', MAX_INDEX_TEXT) !== undefined) return { ok: false, reason: 'unrecordable', what: `${provider} answered with an account name LOOM cannot record` };
  if (!verifier.needsIdentity) return { ok: true, account };
  if (identity === undefined || asciiFold(account) !== asciiFold(identity)) {
    return { ok: false, reason: 'account_mismatch', what: `${provider} reports that the credential belongs to ${clip(plainLine(account), 64)}, not to the account given with --account (${clip(identity ?? '', 64)})` };
  }
  return { ok: true, account: identity };
}

/**
 * Puts back what the store held before a failed or interrupted attempt. It reads first: when the
 * previous secret (or, without one, nothing) is still there, nothing is written; otherwise the
 * previous secret is set again, or the new one deleted when there was none. It is never skipped for
 * lack of time (WRITE_BUDGET_MS leaves room for it): a failed set may have left a partial value.
 * After a failed read nothing is changed (what is there is unknown) and a warning says what to do.
 */
async function restore(store: SecretStore, scheme: SecureScheme, ref: SecretRef, previous: string | null): Promise<string[]> {
  const id = ref.connection_id;
  const where = STORE_NAMES[scheme];
  const check = `run loom connections verify ${id}`;
  const current = await store.get(ref);
  if (current.status === 'unavailable' || current.status === 'failed') return [`${where} could not be read after the failed attempt, so LOOM left it as it is; ${check}`];
  if (previous !== null ? current.status === 'ok' && current.secret === previous : current.status === 'not_found') return [];
  const r = previous !== null ? await store.set(ref, previous) : await store.delete(ref);
  if (r.status === 'ok' || r.status === 'not_found') return [];
  return [
    previous !== null
      ? `the previous credential of ${id} could not be put back into ${where}; ${check}`
      : `a credential of ${id} that was never recorded stays in ${where}; remove it with loom connections forget ${id} --confirm or ${manualRemoval(scheme, accountOf(ref))}`,
  ];
}

/** Obtains, verifies, stores and records a local credential for one connection (see the file comment for the order). */
export async function addCredential(dataDir: string, request: AddRequest, deps: CredentialDeps, options: WriteOptions = {}): Promise<AddResult> {
  const first = planAdd(await load(dataDir), request, deps);
  if (!first.ok) return first.result;
  const { org, c, mode, verifier } = first.plan;
  // null: the GitHub CLI login is borrowed and nothing is stored.
  let scheme: SecureScheme | null = null;
  if (!request.use_gh_cli) {
    const s = deps.store.scheme;
    if (s === 'unsupported' || !(await deps.store.available())) {
      return refused([problem('secure_store_unavailable', `LOOM keeps a credential only in the OS secure store, and ${STORE_GUIDANCE[s]}; nothing was asked for and nothing was changed`)]);
    }
    scheme = s;
    if (first.plan.existing === undefined && !request.replace) {
      const held = await probeSlot(deps.store, scheme, refOf(org, c.id));
      if (held.kind !== 'none') return refused([held.problem]);
    }
  }
  const obtained = await obtain(first.plan, request, deps);
  if (!obtained.ok) return obtained.result;
  const secret = obtained.secret;
  const target: VerifyTarget = { resource: c.resource, capabilities: c.capabilities, ...(request.identity !== undefined ? { identity: request.identity } : {}) };
  const outcome = await verifier.verify(secret, target);
  if (outcome.status !== 'verified') return notVerified(c, outcome, verifier);
  const checked = verifiedAccount(c, verifier, outcome.account, request.identity);
  if (!checked.ok) {
    if (checked.reason === 'unrecordable') return refused([problem('provider_unavailable', `${checked.what}; nothing was changed`)]);
    return refused([problem('account_mismatch', `${checked.what}; nothing was changed. Run the command again with the account the credential belongs to`, 'account')]);
  }
  const account = checked.account;

  const written = await writeVerified(
    dataDir,
    { org, c, mode, scheme, secret, outcome, account, replace: request.replace, ...(outcome.expires_at !== undefined ? { expires_at: outcome.expires_at } : {}) },
    (loaded) => planAdd(loaded, request, deps),
    deps,
    options,
  );
  if (written.kind === 'replanned') return written.result;
  if (written.kind === 'refused') return refused(written.errors, { warnings: written.warnings });
  return addResult('added', [], { connection: written.view, notes: written.notes, warnings: written.warnings });
}

/** A credential that was verified outside the lock, and what its index entry records (writeVerified). */
export interface VerifiedCredential {
  org: string;
  /** The connection as it was checked. */
  c: AppliedConnection;
  mode: AuthMode;
  /** null: the GitHub CLI login is borrowed and nothing is stored. */
  scheme: SecureScheme | null;
  secret: string;
  outcome: Extract<VerifyOutcome, { status: 'verified' }>;
  account: string;
  /** What is recorded or stored for the connection may be replaced (add --replace, credential-pack import --replace). */
  replace: boolean;
  /** Set for a credential from a Credential Pack: the entry records where it came from. */
  origin?: { credential_ref: string; pack_id: string; pack_issued_at: string };
  expires_at?: string;
}

/** The files as they are under the lock, after the caller's own checks of step 1 passed again. */
export interface WritePlan {
  org: string;
  applied: AppliedConnection[];
  c: AppliedConnection;
  mode: AuthMode;
  list: IndexEntry[];
  /** The existing entry of this connection, if any. */
  existing: IndexEntry | undefined;
}

export type Written<R> =
  | { kind: 'written'; entry: IndexEntry; view: ConnectionView; notes: string[]; warnings: string[] }
  /** Nothing is recorded; `warnings` say what putting the store back could not do. */
  | { kind: 'refused'; errors: Problem[]; warnings: string[] }
  /** The caller's checks refused under the lock (its own result). */
  | { kind: 'replanned'; result: R };

/**
 * Step 4 of add, shared with credential-pack import: under the index lock `replan` repeats the
 * caller's checks against the files then, the previous secret is read into memory, then the new
 * one is stored and only then the index entry written; from the store write on, anything but a
 * written index puts the store back as it was (restore). Bounded as the file comment says.
 */
export async function writeVerified<R>(dataDir: string, v: VerifiedCredential, replan: (loaded: Loaded) => { ok: true; plan: WritePlan } | { ok: false; result: R }, deps: CredentialDeps, options: WriteOptions = {}): Promise<Written<R>> {
  const refusedWith = (errors: Problem[], warnings: string[] = []): Written<R> => ({ kind: 'refused', errors, warnings });
  const { org, c, mode, scheme, outcome } = v;
  return underIndexLock(dataDir, options, (busy) => refusedWith([busy]), async () => {
    const started = deps.now().getTime();
    const elapsed = (): number => deps.now().getTime() - started;
    const again = replan(await load(dataDir));
    if (!again.ok) return { kind: 'replanned', result: again.result };
    const p = again.plan;
    const granted = grantedOf({ provider: p.c.provider, capabilities: modeCapabilities(p.mode, p.c.capabilities) }, outcome.granted);
    if (p.org !== org || p.c.provider !== c.provider || p.c.resource !== c.resource || p.mode !== mode || granted.length === 0) {
      return refusedWith([problem('pack_changed', `the active pack changed ${c.id} while its credential was being checked; nothing was changed, run the command again`)]);
    }
    const ref = refOf(p.org, p.c.id);
    let previous: string | null = null;
    if (scheme !== null) {
      const prev = await deps.store.get(ref);
      if (prev.status === 'ok') previous = prev.secret;
      else if (prev.status !== 'not_found') {
        return refusedWith([problem('secret_not_stored', `${STORE_NAMES[scheme]} could not be read (${prev.status === 'failed' ? prev.reason : 'not available'}), so a credential kept there could not be preserved; nothing was changed`)]);
      }
      if (previous !== null && p.existing === undefined && !v.replace) return refusedWith([storedWithoutRecord(scheme, ref)]);
      // Past this point the index write always follows the store write; before it, nothing has changed.
      if (elapsed() > WRITE_BUDGET_MS) return refusedWith([problem('store_too_slow', `${STORE_NAMES[scheme]} answered too slowly to finish while LOOM holds the credential index; nothing was changed, try again`)]);
    }
    const now = deps.now();
    const store_ref = scheme === null ? GH_CLI_REF : formatStoreRef(scheme, ref);
    const entry: IndexEntry = {
      organization_id: p.org,
      connection_id: p.c.id,
      provider: p.c.provider as Provider,
      resource: p.c.resource,
      auth_mode: p.mode,
      channel: channelOf(p.mode),
      store_ref,
      ...(v.origin !== undefined ? { credential_ref: v.origin.credential_ref, pack_id: v.origin.pack_id, pack_issued_at: v.origin.pack_issued_at } : {}),
      result: 'verified',
      granted_capabilities: granted,
      limitations: [...new Set(outcome.limitations)],
      account: v.account,
      ...(v.expires_at !== undefined ? { expires_at: v.expires_at } : {}),
      verified_at: now.toISOString(),
      verified_by: 'core',
    };
    const connections = p.existing !== undefined ? p.list.map((e) => (e === p.existing ? entry : e)) : [...p.list, entry];
    let setTried = false;
    let written: WriteOutcome | undefined;
    let failure: Problem | undefined;
    const undo = async (): Promise<string[]> => (scheme !== null && setTried ? restore(deps.store, scheme, ref, previous) : []);
    try {
      if (scheme !== null) {
        setTried = true;
        const set = await deps.store.set(ref, v.secret);
        if (set.status !== 'ok') failure = problem('secret_not_stored', `the credential could not be stored in ${STORE_NAMES[scheme]} (${set.status === 'failed' ? set.reason : 'not available'}); nothing was recorded`);
      }
      if (failure === undefined) {
        try {
          written = await writeCredentialIndex(dataDir, { format: '1', connections }, options.syncDir);
        } catch (err) {
          failure = writeFailed(err);
        }
      }
    } catch (err) {
      // A store that throws: put the store back all the same, then let the error surface.
      await undo().catch(() => []);
      throw err;
    }
    if (written === undefined) return refusedWith(failure !== undefined ? [failure] : [], await undo());

    const warnings = [...written.warnings];
    const notes: string[] = [];
    if (p.existing !== undefined) notes.push(`the earlier record of ${p.c.id} was replaced only after the new credential was verified`);
    // The replaced entry's own secret, once nothing refers to it any more (optional: skipped when out of time).
    const old = p.existing !== undefined && p.existing.store_ref !== store_ref ? ownSecret(p.existing) : undefined;
    if (old !== undefined) {
      const removal = `remove it with ${manualRemoval(old.scheme, accountOf(old.ref))}`;
      if (elapsed() > LOCKED_BUDGET_MS) warnings.push(`the replaced credential of ${p.c.id} was left in ${STORE_NAMES[old.scheme]}: LOOM ran out of time to remove it; ${removal}`);
      else {
        const r = await removeSecret(deps.store, old);
        if (typeof r === 'object') warnings.push(`the replaced credential of ${p.c.id} stays in ${STORE_NAMES[old.scheme]}: ${r.message}; ${removal}`);
        else if (r === 'other_platform') warnings.push(`the replaced credential of ${p.c.id} stays in ${STORE_NAMES[old.scheme]}, which this computer does not use; ${removal} on that computer`);
      }
    }
    notes.push(
      scheme === null
        ? 'LOOM uses your GitHub CLI login (gh auth token) whenever it needs GitHub; nothing was copied into a secure store'
        : `the credential is kept in ${STORE_NAMES[scheme]} (service ${SECRET_SERVICE}, account ${accountOf(ref)}); LOOM never writes it to a file`,
    );
    const view = views(p.applied, p.org, { kind: 'ok', value: { format: '1', connections } }, now).views.find((x) => x.id === p.c.id) as ConnectionView;
    return { kind: 'written', entry, view, notes, warnings };
  });
}

// ---------------------------------------------------------------------------------------------
// verify

/** What a check found that is recorded (outcome updated) or could not be (outcome not_recorded). */
export interface VerifyFinding {
  result: VerificationResult;
  state: ConnectionStateName;
  /** A stable code; null for a plain refresh. */
  reason: string | null;
  account: string | null;
  granted_capabilities: string[];
  limitations: string[];
}

export interface VerifyItem {
  connection_id: string;
  /**
   * updated: the entry now records `finding`; not_recorded: the check found `finding` but it could
   * not be recorded (`reason` says why: busy, write_failed, changed_meanwhile, pack_changed,
   * index_invalid); unchanged: checked, nothing to record (a runtime state); skipped: not checked.
   */
  outcome: 'updated' | 'not_recorded' | 'unchanged' | 'skipped';
  reason: string | null;
  /** The entry as it is recorded after this run (result, account, grants), and its effective state. */
  result: VerificationResult | null;
  /** RATE_LIMITED and UNAVAILABLE (outcome unchanged) are what LOOM saw now; they are never recorded. */
  state: ConnectionStateName | null;
  retry_at: string | null;
  account: string | null;
  granted_capabilities: string[];
  limitations: string[];
  finding: VerifyFinding | null;
}

export interface VerifyReport {
  status: 'checked' | 'refused' | 'no_pack' | 'pack_invalid';
  results: VerifyItem[];
  errors: Array<PackError | Problem>;
  notes: string[];
  warnings: string[];
}

type UpdateCheck = { kind: 'update'; e: IndexEntry; c: AppliedConnection; after: IndexEntry; reason: string | null };
type Check =
  | { kind: 'skip'; e: IndexEntry; c: AppliedConnection | undefined; reason: string }
  | { kind: 'observed'; e: IndexEntry; c: AppliedConnection; state: 'RATE_LIMITED' | 'UNAVAILABLE'; reason: string; retry_at: string | null }
  | UpdateCheck;

/** How the item shows a recorded entry (undefined: nothing recorded). */
function recorded(e: IndexEntry | undefined, c: AppliedConnection | undefined, now: Date): Pick<VerifyItem, 'result' | 'state' | 'account' | 'granted_capabilities' | 'limitations'> {
  return { result: e?.result ?? null, state: c !== undefined ? connectionState(c, e, now).state : null, account: e?.account ?? null, granted_capabilities: e?.granted_capabilities ?? [], limitations: e?.limitations ?? [] };
}

/** Why an update was not recorded, and what is recorded instead. */
interface NotRecorded {
  why: string;
  current: IndexEntry | undefined;
  c: AppliedConnection | undefined;
}

function itemOf(check: Check, now: Date, notRecorded: ReadonlyMap<UpdateCheck, NotRecorded>): VerifyItem {
  const base = { connection_id: check.e.connection_id, retry_at: null, finding: null };
  if (check.kind === 'skip') return { ...base, outcome: 'skipped', reason: check.reason, ...recorded(check.e, check.c, now) };
  if (check.kind === 'observed') return { ...base, outcome: 'unchanged', reason: check.reason, ...recorded(check.e, check.c, now), state: check.state, retry_at: check.retry_at };
  const after = recorded(check.after, check.c, now);
  const finding: VerifyFinding = { ...after, result: check.after.result, state: after.state as ConnectionStateName, reason: check.reason };
  const not = notRecorded.get(check);
  if (not === undefined) return { ...base, outcome: 'updated', reason: check.reason, ...after, finding };
  return { ...base, outcome: 'not_recorded', reason: not.why, ...recorded(not.current, not.c ?? check.c, now), finding };
}

/** `now` still declares the connection as `c` did when it was checked, with `mode` usable. */
function sameDeclaration(c: AppliedConnection, now: AppliedConnection | undefined, mode: AuthMode, policy: Policy): boolean {
  return (
    now !== undefined &&
    now.unresolved === undefined &&
    now.provider === c.provider &&
    now.resource === c.resource &&
    JSON.stringify(now.capabilities) === JSON.stringify(c.capabilities) &&
    now.auth_modes.includes(mode) &&
    classifyMode(now.provider, mode, policy).classification === 'usable'
  );
}

/**
 * One entry: every decision that needs no request first, then the secret, then the provider. A
 * provider that answered rate_limited earlier in this run is not asked again (`limited`).
 */
async function checkEntry(e: IndexEntry, applied: readonly AppliedConnection[], deps: CredentialDeps, now: Date, limited: Map<string, string | null>): Promise<Check> {
  const c = applied.find((x) => x.id === e.connection_id);
  const skip = (reason: string): Check => ({ kind: 'skip', e, c, reason });
  if (e.channel === 'host') return skip('host_observation');
  if (c === undefined) return skip('connection_not_declared');
  if (c.unresolved !== undefined) return skip(c.unresolved.reason);
  // A Credential Pack credential belongs to the credential_ref it was issued for (CPS/03, /07).
  if (isPackOrigin(e) && e.credential_ref !== c.credential_ref) return skip('credential_ref_changed');
  if (!c.auth_modes.includes(e.auth_mode) || classifyMode(c.provider, e.auth_mode, deps.policy ?? DEFAULT_POLICY).classification !== 'usable') return skip('auth_mode_not_usable');
  if (e.provider !== c.provider || e.resource !== c.resource) return skip('resource_changed');
  const verifier = deps.verifiers[c.provider as Provider];
  if (verifier === undefined || !verifier.modes.includes(e.auth_mode)) return skip('provider_not_supported');
  if (verifier.resourceProblem(c.resource) !== undefined) return skip('resource_unsupported');
  if (verifier.needsIdentity && e.account === undefined) return skip('identity_missing');
  const observed = (state: 'RATE_LIMITED' | 'UNAVAILABLE', reason: string, retry_at: string | null = null): Check => ({ kind: 'observed', e, c, state, reason, retry_at });
  if (limited.has(c.provider)) return observed('RATE_LIMITED', 'rate_limited', limited.get(c.provider) ?? null);

  const base = { ...e, verified_at: now.toISOString(), verified_by: 'core' as const };
  const record = (after: IndexEntry, reason: string | null): Check => ({ kind: 'update', e, c, after, reason });

  const ref = e.store_ref === null ? undefined : parseStoreRef(e.store_ref);
  let secret: string;
  if (ref?.kind === 'gh-cli') {
    // gh exits 1 for any error, so no gh answer proves the login is gone: never recorded.
    const t = await deps.gh.token('github.com');
    if (t.status !== 'ok') return observed('UNAVAILABLE', `gh_${t.status}`);
    secret = t.token;
  } else if (ref?.kind === 'secure') {
    if (ref.scheme !== deps.store.scheme) return skip('store_other_platform');
    const got = await deps.store.get(ref.ref);
    if (got.status === 'ok') secret = got.secret;
    else if (got.status === 'not_found') return record({ ...base, result: 'invalid', granted_capabilities: [], limitations: [] }, 'secret_missing');
    else return observed('UNAVAILABLE', got.status === 'unavailable' ? 'secure_store_unavailable' : 'secure_store_failed');
  } else return skip('store_ref_invalid');

  const outcome = await verifier.verify(secret, { resource: c.resource, capabilities: modeCapabilities(e.auth_mode, c.capabilities), ...(verifier.needsIdentity && e.account !== undefined ? { identity: e.account } : {}) });
  switch (outcome.status) {
    case 'verified':
    case 'no_access': {
      if (textProblem(outcome.account, 'the account', MAX_INDEX_TEXT) !== undefined) return observed('UNAVAILABLE', 'provider_unavailable:unexpected_response');
      if (e.account !== undefined && asciiFold(outcome.account) !== asciiFold(e.account)) {
        // Another account than the one the user connected: it must confirm it (add --replace).
        return record({ ...base, result: 'needs_consent', granted_capabilities: [], limitations: [] }, 'account_changed');
      }
      if (outcome.status === 'no_access') return record({ ...base, result: 'verified', granted_capabilities: [], limitations: [...new Set(outcome.limitations)], account: outcome.account }, 'resource_not_accessible');
      const { expires_at: _old, ...rest } = base;
      // A Credential Pack credential keeps the administrator's expiry too (the earlier one counts).
      const expires = isPackOrigin(e) ? earlierOf(e.expires_at, outcome.expires_at) : outcome.expires_at;
      return record({ ...rest, result: 'verified', granted_capabilities: grantedOf({ provider: c.provider, capabilities: modeCapabilities(e.auth_mode, c.capabilities) }, outcome.granted), limitations: [...new Set(outcome.limitations)], account: outcome.account, ...(expires !== undefined ? { expires_at: expires } : {}) }, null);
    }
    case 'rejected': {
      // The secret is kept: the user decides whether to replace or forget it.
      const expired = e.expires_at !== undefined && Date.parse(e.expires_at) <= now.getTime();
      return record({ ...base, result: expired ? 'expired' : 'revoked', granted_capabilities: [], limitations: [] }, 'credential_rejected');
    }
    case 'rate_limited':
      // Architecture 24: no repeated calls; the provider's other entries are not asked in this run.
      limited.set(c.provider, outcome.retry_at);
      return observed('RATE_LIMITED', 'rate_limited', outcome.retry_at);
    case 'unavailable':
      return observed('UNAVAILABLE', `provider_unavailable:${outcome.reason}`);
    case 'resource_unsupported':
      return skip('resource_unsupported');
  }
}

/**
 * Re-checks the credentials Core keeps for the active organization (channels local and
 * credential_pack; one connection, or all of them); a managed read token only for github.read.
 * Store reads and provider requests run outside the lock; one read-modify-write under it at
 * the end applies each update only if the pack still declares the connection as it was checked and
 * the entry is still exactly what was read. An update that cannot be recorded is reported as
 * not_recorded with the entry as it still is and the check's finding next to it.
 */
export async function verifyCredentials(dataDir: string, connectionId: string | undefined, deps: CredentialDeps, options: WriteOptions = {}): Promise<VerifyReport> {
  const report = (status: VerifyReport['status'], errors: Array<PackError | Problem>, more: Partial<VerifyReport> = {}): VerifyReport => ({ status, results: [], errors, notes: [], warnings: [], ...more });
  const { active, index, profile } = await load(dataDir);
  if (active.status === 'none') return report('no_pack', [NO_PACK]);
  if (active.status === 'invalid') return report('pack_invalid', active.errors);
  if (index.kind === 'invalid') return report('refused', [problem('index_invalid', index.problem.message)]);
  const org = active.catalog.pack.organization_id;
  const applied = appliedFor(active, profile).connections;
  const own = (index.kind === 'ok' ? index.value.connections : []).filter((e) => e.organization_id === org);
  let targets = own;
  if (connectionId !== undefined) {
    targets = own.filter((e) => e.connection_id === connectionId);
    if (targets.length === 0) {
      const declared = applied.some((c) => c.id === connectionId);
      return report('refused', [
        declared
          ? problem('nothing_recorded', `nothing is recorded for ${connectionId}; connect it first (loom connections add, or a Host connection)`)
          : problem('connection_unknown', `"${clip(connectionId, 128)}" is not a connection of the active Process Pack and nothing is recorded for it (see loom connections status)`),
      ]);
    }
  }
  const now = deps.now();
  const limited = new Map<string, string | null>();
  const checks: Check[] = [];
  // One connection at a time: never a burst of requests to a provider.
  for (const e of targets) checks.push(await checkEntry(e, applied, deps, now, limited));
  const notes = checks.some((x) => x.kind === 'observed') ? ['RATE_LIMITED and UNAVAILABLE are what LOOM saw now; they are never recorded, and the earlier record stays'] : [];
  const updates = checks.filter((x): x is UpdateCheck => x.kind === 'update');
  const results = (notRecorded: ReadonlyMap<UpdateCheck, NotRecorded> = new Map()): VerifyItem[] => checks.map((x) => itemOf(x, now, notRecorded));
  /** Every update not recorded, for `why`, showing the entries as they were read. */
  const noneRecorded = (why: string): Map<UpdateCheck, NotRecorded> => new Map(updates.map((u) => [u, { why, current: u.e, c: u.c }]));
  if (updates.length === 0) return report('checked', [], { results: results(), notes });

  return underIndexLock(
    dataDir,
    options,
    (busy) => report('refused', [busy], { results: results(noneRecorded(busy.rule)), notes }),
    async () => {
      const latest = await load(dataDir);
      if (latest.active.status !== 'active' || latest.active.catalog.pack.organization_id !== org) {
        return report('refused', [problem('pack_changed', 'the active pack changed while the credentials were being checked; nothing was recorded, run loom connections verify again')], { results: results(noneRecorded('pack_changed')), notes });
      }
      if (latest.index.kind === 'invalid') return report('refused', [problem('index_invalid', latest.index.problem.message)], { results: results(noneRecorded('index_invalid')), notes });
      const appliedNow = appliedFor(latest.active, latest.profile).connections;
      const list = latest.index.kind === 'ok' ? [...latest.index.value.connections] : [];
      const notRecorded = new Map<UpdateCheck, NotRecorded>();
      const warnings: string[] = [];
      const applying: UpdateCheck[] = [];
      for (const u of updates) {
        const at = list.findIndex((e) => e.organization_id === org && e.connection_id === u.e.connection_id);
        const current = at >= 0 ? list[at] : undefined;
        const cNow = appliedNow.find((x) => x.id === u.c.id);
        if (!sameDeclaration(u.c, cNow, u.e.auth_mode, deps.policy ?? DEFAULT_POLICY)) {
          notRecorded.set(u, { why: 'pack_changed', current, c: cNow });
          warnings.push(`the active pack changed ${u.e.connection_id} while it was being checked; this check was not recorded, run loom connections verify again`);
        } else if (current === undefined || JSON.stringify(current) !== JSON.stringify(u.e)) {
          notRecorded.set(u, { why: 'changed_meanwhile', current, c: cNow });
          warnings.push(`${u.e.connection_id} changed while it was being checked; this check was not recorded, run loom connections verify again`);
        } else {
          list[at] = u.after;
          applying.push(u);
        }
      }
      if (applying.length === 0) return report('checked', [], { results: results(notRecorded), notes, warnings });
      try {
        const written = await writeCredentialIndex(dataDir, { format: '1', connections: list }, options.syncDir);
        warnings.push(...written.warnings);
      } catch (err) {
        for (const u of applying) notRecorded.set(u, { why: 'write_failed', current: u.e, c: u.c });
        return report('refused', [writeFailed(err)], { results: results(notRecorded), notes, warnings });
      }
      return report('checked', [], { results: results(notRecorded), notes, warnings });
    },
  );
}
