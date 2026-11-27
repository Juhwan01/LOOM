// loom connections status|record|forget|reset and capability show (add and verify: credential.ts).
// Only `record`, `forget` and `reset` write here, and only credential-index.json (and, for forget
// and reset, the secure-store secrets the index references), each as one read-modify-write under
// the index's data lock (withDataLock; read-only commands take none). `record` stores what a Skill
// observed through a Host connection (user_oauth); it never holds or checks a credential itself.
// Every call re-reads the verified active pack, the profile and the index; nothing from an earlier
// call is trusted. Connections are always read as they apply to the user's work (applied.ts), never
// as the root module alone.
import { workScope, type Work, type WorkScope } from '../context/scope.ts';
import type { PackError, PackModule } from '../pack/types.ts';
import { loadActivePack, type ActivePack, type Catalog, type ConnectionOption, type PackInfo } from '../profile/catalog.ts';
import { completionState, currentConnections, type CompletionState, type ConnectionStatus } from '../profile/completion.ts';
import { DataLockError, PROFILE_FILE, readDataFile, removeDataFile, withDataLock, type DataFile, type LockOptions, type Problem, type WriteOutcome } from '../profile/files.ts';
import { idProblem, parseProfile, textProblem, validateProfile, type Profile } from '../profile/profile.ts';
import { accountOf, formatStoreRef, parseStoreRef, SECRET_SERVICE, secretRefProblem, STORE_NAMES, type SecretRef, type SecretStore, type SecureScheme, type StoreScheme } from '../secret/store.ts';
import { asciiFold, clip } from '../text.ts';
import { appliedConnections, appliedProcess, scopesFor, unresolvedProblems, type AppliedConnection, type Scopes } from './applied.ts';
import { capabilityStatus, processReadiness, type CapabilityStatus, type ProcessReadiness } from './capability.ts';
import {
  CREDENTIAL_INDEX_FILE,
  entriesFor,
  LIMITATION_PATTERN,
  MAX_INDEX_ENTRIES,
  MAX_INDEX_LIST,
  MAX_INDEX_TEXT,
  readCredentialIndex,
  writeCredentialIndex,
  type CredentialIndex,
  type IndexEntry,
  type Seat,
  type Verifier,
} from './index.ts';
import { CAPABILITIES, capabilityProvider, classifyMode, classifyModes, type Capability, type ModeClassification, type Provider } from './policy.ts';
import type { ConnectionStateName, NextAction, Verification } from './state.ts';

export interface ConnectionView {
  id: string;
  provider: string;
  required: boolean;
  allow_deferred: boolean;
  reuse_existing: boolean;
  resource: string;
  credential_ref: string | null;
  capabilities: string[];
  auth_modes: ModeClassification[];
  state: ConnectionStateName;
  stale: boolean;
  /** How the setup completion counts it: verified, unverified or missing. */
  verification: Verification;
  granted_capabilities: string[];
  limitations: string[];
  reasons: string[];
  next_action: NextAction;
  verified_at: string | null;
  verified_by: Verifier | null;
  account: string | null;
  seat: Seat | null;
  /** When the recorded credential expires (the earlier of its provider's and, from a Credential Pack, the pack's), if known. */
  expires_at: string | null;
}

export interface IndexSummary {
  file: 'missing' | 'ok' | 'invalid';
  /** Entries of the active organization. */
  entries: number;
  /** Entries of other organizations: kept, never used for this pack. */
  other_organizations: number;
}

export interface Loaded {
  active: ActivePack;
  index: DataFile<CredentialIndex>;
  profile: DataFile<Profile>;
}

/** Test seams of the writing commands. */
export interface WriteOptions {
  lock?: LockOptions;
  /** Replaces the data-directory fsync after the rename (a test injects a failure there). */
  syncDir?: (path: string) => Promise<void>;
}

export const problem = (rule: string, message: string, field?: string): Problem => ({ rule, message, ...(field !== undefined ? { field } : {}) });
export const NO_PACK = problem('no_active_pack', 'no Process Pack is active; install the approved pack first (/loom:pack-import)');

export async function load(dataDir: string): Promise<Loaded> {
  const [active, index, profile] = await Promise.all([loadActivePack(dataDir), readCredentialIndex(dataDir), readDataFile(dataDir, PROFILE_FILE, parseProfile)]);
  return { active, index, profile };
}

/** Why there is no profile to resolve the work scope with (the completion needs one, CPS/06). */
export type ProfileUnavailable = 'no_profile' | 'profile_unreadable' | 'profile_other_organization' | 'profile_needs_reselection';

export function profileInEffect(profile: DataFile<Profile>, catalog: Catalog): { profile: Profile | null; unavailable: ProfileUnavailable | null } {
  if (profile.kind === 'missing') return { profile: null, unavailable: 'no_profile' };
  if (profile.kind === 'invalid') return { profile: null, unavailable: 'profile_unreadable' };
  const check = validateProfile(profile.value, catalog);
  if (check.organization_changed) return { profile: null, unavailable: 'profile_other_organization' };
  return check.valid ? { profile: profile.value, unavailable: null } : { profile: null, unavailable: 'profile_needs_reselection' };
}

/** The active pack's connections as they apply to the work of this data dir's profile (every override without a usable one). */
export function appliedFor(active: { modules: ReadonlyMap<string, PackModule>; catalog: Catalog }, profile: DataFile<Profile>): { connections: AppliedConnection[]; profile: Profile | null; unavailable: ProfileUnavailable | null } {
  const inEffect = profileInEffect(profile, active.catalog);
  return { connections: appliedConnections(active.modules, active.catalog, scopesFor(inEffect.profile, active.catalog)), ...inEffect };
}

/** Why the index cannot hold an entry for `c` (record and add apply the same limits). */
export function storableProblems(c: { id: string; resource: string }): Problem[] {
  const out: Problem[] = [];
  if (idProblem(c.id, 'connection id') !== undefined) {
    out.push(problem('connection_id_unsupported', `the connection id is longer than the credential index accepts (an id of at most 128 characters); ${clip(c.id, 128)} cannot be recorded, ask your administrator`));
  }
  const stored = textProblem(c.resource, 'the resource the pack declares', MAX_INDEX_TEXT);
  if (stored !== undefined) out.push(problem('resource_unusable', `${stored}; this connection cannot be recorded`, 'resource'));
  return out;
}

/**
 * Upper bound for the work done while holding the index lock (withDataLock treats a lock older than
 * 30 s as stale, and a lock taken over mid-write loses updates). Store commands time out after 5 s
 * each, so a set with its read-back started just before this bound still ends well before 30 s.
 * Here it bounds the removals of reset and add's optional cleanup; add's own store write must start
 * within the tighter WRITE_BUDGET_MS (credential.ts), since the restore after it is never skipped.
 */
export const LOCKED_BUDGET_MS = 12_000;

export function views(connections: readonly AppliedConnection[], organizationId: string, index: DataFile<CredentialIndex>, now: Date): { statuses: ConnectionStatus[]; views: ConnectionView[] } {
  const entries = entriesFor(index, organizationId);
  const statuses = currentConnections(connections, index, organizationId, now);
  return {
    statuses,
    views: statuses.map((s) => {
      const e = entries.get(s.id);
      return {
        id: s.id,
        provider: s.provider,
        required: s.required,
        allow_deferred: s.allow_deferred,
        reuse_existing: s.reuse_existing,
        resource: s.resource,
        credential_ref: s.credential_ref ?? null,
        capabilities: s.capabilities,
        auth_modes: classifyModes(s),
        state: s.connection_state,
        stale: s.stale,
        verification: s.state,
        granted_capabilities: s.granted_capabilities,
        limitations: s.limitations,
        reasons: s.reasons,
        next_action: s.next_action,
        verified_at: e?.verified_at ?? null,
        verified_by: e?.verified_by ?? null,
        account: e?.account ?? null,
        seat: e?.seat ?? null,
        expires_at: e?.expires_at ?? null,
      };
    }),
  };
}

function indexSummary(index: DataFile<CredentialIndex>, organizationId: string): IndexSummary {
  if (index.kind !== 'ok') return { file: index.kind, entries: 0, other_organizations: 0 };
  const own = index.value.connections.filter((e) => e.organization_id === organizationId).length;
  return { file: 'ok', entries: own, other_organizations: index.value.connections.length - own };
}

/** A read-modify-write of the index under its lock; a lock that cannot be taken is a refusal (`busy` or `lock_unusable`). */
export async function underIndexLock<T>(dataDir: string, options: WriteOptions, busy: (p: Problem) => T, fn: () => Promise<T>): Promise<T> {
  try {
    return await withDataLock(dataDir, CREDENTIAL_INDEX_FILE, fn, options.lock);
  } catch (err) {
    if (err instanceof DataLockError) return busy({ ...problem(err.rule, err.message), path: err.path });
    throw err;
  }
}

export type ReadStatus = 'ok' | 'no_pack' | 'pack_invalid' | 'index_invalid';

export interface StatusReport {
  status: ReadStatus;
  pack: PackInfo | null;
  connections: ConnectionView[];
  /** null unless a valid profile exists: READY needs the profile (CPS/06). */
  completion: { state: CompletionState; reasons: string[]; limitations: string[] } | null;
  /** Why `completion` is null (null when it is computed). */
  completion_unavailable: 'no_pack' | 'pack_invalid' | ProfileUnavailable | null;
  index: IndexSummary | null;
  errors: Array<PackError | Problem>;
}

/** Read-only: every connection of the active pack with its effective state, as it applies to the profile's work. */
export async function connectionsStatus(dataDir: string, now = new Date()): Promise<StatusReport> {
  const { active, index, profile } = await load(dataDir);
  const none = { pack: null, connections: [], completion: null, index: null };
  if (active.status === 'none') return { status: 'no_pack', ...none, completion_unavailable: 'no_pack', errors: [NO_PACK] };
  if (active.status === 'invalid') return { status: 'pack_invalid', ...none, completion_unavailable: 'pack_invalid', errors: active.errors };
  const catalog = active.catalog;
  const inEffect = appliedFor(active, profile);
  const applied = inEffect.connections;
  const v = views(applied, catalog.pack.organization_id, index, now);
  const c = inEffect.profile !== null ? completionState(v.statuses) : null;
  return {
    status: index.kind === 'invalid' ? 'index_invalid' : 'ok',
    pack: catalog.pack,
    connections: v.views,
    completion: c !== null ? { state: c.state, reasons: c.reasons, limitations: c.limitations } : null,
    completion_unavailable: inEffect.unavailable,
    index: indexSummary(index, catalog.pack.organization_id),
    errors: [...(index.kind === 'invalid' ? [index.problem] : []), ...unresolvedProblems(applied)],
  };
}

export const RECORDABLE_RESULTS = ['verified', 'needs_consent', 'pending_issuance'] as const;
export type RecordableResult = (typeof RECORDABLE_RESULTS)[number];
/** Seats that may grant only figma.read add this limitation (architecture 21.1: a few calls per month). */
export const LOW_QUOTA_LIMITATION = 'figma_low_call_quota';

export interface Observation {
  connection_id: string;
  result: RecordableResult;
  observed_resource?: string;
  capabilities: string[];
  limitations: string[];
  account?: string;
  seat?: Seat;
}

export interface RecordResult {
  status: 'recorded' | 'refused' | 'no_pack' | 'pack_invalid';
  connection: ConnectionView | null;
  errors: Array<PackError | Problem>;
  notes: string[];
  /** Recorded, but a step after saving failed (e.g. the directory fsync). */
  warnings: string[];
}

function duplicates(values: readonly string[], field: string): Problem[] {
  return new Set(values).size === values.length ? [] : [problem('duplicate_value', `--${field} lists a value more than once`, field)];
}

/** Every reason the observation cannot be recorded for connection `c` (as it applies; an empty list: it can). */
function observationProblems(o: Observation, c: AppliedConnection, existing: IndexEntry | undefined, entryCount: number): Problem[] {
  const out: Problem[] = storableProblems(c);
  const verified = o.result === 'verified';
  if (o.observed_resource === undefined) {
    if (verified) out.push(problem('observed_resource_required', 'a verified result needs --observed-resource: the workspace, site or organization the Host connection showed', 'observed_resource'));
  } else {
    const p = textProblem(o.observed_resource, 'the observed resource', MAX_INDEX_TEXT);
    if (p !== undefined) out.push(problem('text_invalid', p, 'observed_resource'));
    else if (asciiFold(o.observed_resource) !== asciiFold(c.resource)) {
      out.push(problem('resource_mismatch', `the observed resource is not the resource the pack declares for ${c.id}; the Host connection may belong to another workspace or account`, 'observed_resource'));
    }
  }
  if (o.account !== undefined) {
    const p = textProblem(o.account, 'the account', MAX_INDEX_TEXT);
    if (p !== undefined) out.push(problem('text_invalid', p, 'account'));
  }
  if (!verified && (o.capabilities.length > 0 || o.limitations.length > 0 || o.seat !== undefined)) {
    out.push(problem('observation_not_verified', `--capability, --limitation and --seat describe a verified connection; result ${o.result} grants nothing`));
  }
  if (verified && o.capabilities.length === 0) {
    out.push(problem('capability_required', 'a verified result needs at least one --capability: the capabilities the Host connection showed; a connection that grants nothing is not verified', 'capability'));
  }
  out.push(...duplicates(o.capabilities, 'capability'), ...duplicates(o.limitations, 'limitation'));
  for (const cap of new Set(o.capabilities)) {
    if (!(CAPABILITIES as readonly string[]).includes(cap)) out.push(problem('capability_unknown', `"${clip(cap, 64)}" is not a capability id (${CAPABILITIES.join(', ')})`, 'capability'));
    else if (!c.capabilities.includes(cap)) out.push(problem('capability_not_declared', `${cap} is not a capability the pack declares for ${c.id} in your work scope`, 'capability'));
    else if (capabilityProvider(cap) !== c.provider) out.push(problem('capability_other_provider', `${cap} is a capability of another provider; a ${c.provider} connection cannot grant it`, 'capability'));
  }
  for (const l of new Set(o.limitations)) {
    if (!LIMITATION_PATTERN.test(l)) out.push(problem('limitation_invalid', `"${clip(l, 64)}" is not a limitation code (a lowercase letter, then up to 63 of a-z, 0-9 and _)`, 'limitation'));
  }
  const lowQuota = o.seat === 'view' || o.seat === 'collab';
  const limitationCount = new Set([...o.limitations, ...(lowQuota ? [LOW_QUOTA_LIMITATION] : [])]).size;
  if (limitationCount > MAX_INDEX_LIST) out.push(problem('too_many_values', `at most ${MAX_INDEX_LIST} limitations can be recorded`, 'limitation'));
  if (o.seat !== undefined && c.provider !== 'figma') out.push(problem('seat_not_applicable', `--seat is only for a figma connection; ${c.id} is ${c.provider}`, 'seat'));
  if (c.provider === 'figma' && verified && o.seat === undefined) out.push(problem('seat_required', 'a verified figma connection needs --seat: the seat the Figma account showed (view, collab, dev or full)', 'seat'));
  if (c.provider === 'figma' && o.seat !== undefined && o.seat !== 'full') {
    const beyond = o.capabilities.filter((cap) => cap !== 'figma.read');
    if (beyond.length > 0) out.push(problem('seat_insufficient', `a ${o.seat} seat grants at most figma.read; only a full seat may grant ${beyond.join(', ')}`, 'capability'));
  }
  if (existing !== undefined && existing.channel !== 'host') {
    out.push(problem('existing_core_credential', `${c.id} already has a credential LOOM verified itself (${existing.channel}); an observation never replaces it. Run \`loom connections forget ${c.id} --confirm\` first if the user wants to switch`));
  }
  if (existing === undefined && entryCount >= MAX_INDEX_ENTRIES) out.push(problem('index_full', `the credential index already holds ${MAX_INDEX_ENTRIES} entries`));
  return out;
}

export const writeFailed = (err: unknown): Problem => problem('write_failed', `${CREDENTIAL_INDEX_FILE} could not be written: ${(err as Error).message}; nothing was changed`);

/** Records a Host observation for one connection of the active pack, as it applies to the profile's work (nothing is written when refused). */
export async function recordObservation(dataDir: string, o: Observation, now = new Date(), options: WriteOptions = {}): Promise<RecordResult> {
  const result = (status: RecordResult['status'], errors: Array<PackError | Problem>): RecordResult => ({ status, connection: null, errors, notes: [], warnings: [] });
  const refused = (errors: Array<PackError | Problem>): RecordResult => result('refused', errors);
  return underIndexLock(dataDir, options, (busy) => refused([busy]), async () => {
    const { active, index, profile } = await load(dataDir);
    if (active.status === 'none') return result('no_pack', [NO_PACK]);
    if (active.status === 'invalid') return result('pack_invalid', active.errors);
    const catalog = active.catalog;
    const applied = appliedFor(active, profile).connections;
    const c = applied.find((x) => x.id === o.connection_id);
    if (c === undefined) return refused([problem('connection_unknown', `"${clip(o.connection_id, 128)}" is not a connection of the active Process Pack (see loom connections status)`)]);
    if (index.kind === 'invalid') return refused([problem('index_invalid', index.problem.message)]);
    if (c.unresolved !== undefined) return refused([c.unresolved.problem]);
    if (!c.auth_modes.includes('user_oauth') || classifyMode(c.provider, 'user_oauth').classification !== 'usable') {
      return refused([problem('auth_mode_not_allowed', `the pack does not allow a Host connection (user_oauth) for ${c.id} in your work scope; its modes: ${c.auth_modes.join(', ') || 'none'}`)]);
    }
    const org = catalog.pack.organization_id;
    const list = index.kind === 'ok' ? index.value.connections : [];
    const at = list.findIndex((e) => e.organization_id === org && e.connection_id === c.id);
    const existing = at >= 0 ? list[at] : undefined;
    const problems = observationProblems(o, c, existing, list.length);
    if (problems.length > 0) return refused(problems);

    const lowQuota = o.seat === 'view' || o.seat === 'collab';
    const entry: IndexEntry = {
      organization_id: org,
      connection_id: c.id,
      provider: c.provider as Provider,
      resource: c.resource,
      auth_mode: 'user_oauth',
      channel: 'host',
      store_ref: null,
      result: o.result,
      granted_capabilities: c.capabilities.filter((cap) => o.capabilities.includes(cap)) as Capability[],
      limitations: [...new Set([...o.limitations, ...(lowQuota ? [LOW_QUOTA_LIMITATION] : [])])],
      ...(o.account !== undefined ? { account: o.account } : {}),
      ...(o.seat !== undefined ? { seat: o.seat } : {}),
      verified_at: now.toISOString(),
      verified_by: 'host',
    };
    const connections = at >= 0 ? list.map((e, i) => (i === at ? entry : e)) : [...list, entry];
    const next: CredentialIndex = { format: '1', connections };
    let written: WriteOutcome;
    try {
      written = await writeCredentialIndex(dataDir, next, options.syncDir);
    } catch (err) {
      return refused([writeFailed(err)]);
    }
    const view = views(applied, org, { kind: 'ok', value: next }, now).views.find((x) => x.id === c.id) as ConnectionView;
    return { status: 'recorded', connection: view, errors: [], notes: ['recorded what the Host connection showed; LOOM holds no credential for it'], warnings: written.warnings };
  });
}

export const LOCAL_ONLY = "this changed LOOM's local record only; it does not log out of or revoke anything at the provider";
export const RECIPIENT_KEY_UNTOUCHED = 'the Credential Pack recipient key was not touched (loom credential-pack recipient remove --confirm removes it)';
export const GH_CLI_UNTOUCHED = 'your GitHub CLI login (gh) was not touched: LOOM only borrowed it; `gh auth logout` signs it out';

/** The secret an entry references, only when the reference names the entry itself (any other is never touched). */
export function ownSecret(entry: IndexEntry): { scheme: SecureScheme; ref: SecretRef } | undefined {
  const parsed = entry.store_ref === null ? undefined : parseStoreRef(entry.store_ref);
  if (parsed?.kind !== 'secure' || parsed.ref.organization_id !== entry.organization_id || parsed.ref.connection_id !== entry.connection_id) return undefined;
  return { scheme: parsed.scheme, ref: parsed.ref };
}

const usesGhCli = (entry: IndexEntry): boolean => entry.store_ref !== null && parseStoreRef(entry.store_ref)?.kind === 'gh-cli';

/** How the user removes a LOOM secret themselves (`account` defaults to a placeholder). */
export function manualRemoval(scheme: StoreScheme, account = '<organization_id>/<connection_id>'): string {
  if (scheme === 'keychain') return `\`security delete-generic-password -s ${SECRET_SERVICE} -a ${account}\` (or Keychain Access, searching for ${SECRET_SERVICE})`;
  if (scheme === 'secret-service') return `\`secret-tool clear service ${SECRET_SERVICE} account ${account}\``;
  return 'nothing on this platform (LOOM keeps no credential where no secure store is supported)';
}

/**
 * Deletes one referenced secret: `removed`, `not_found`, `other_platform` (it is kept in the other
 * platform's store, which this computer cannot reach: nothing to do here), or the problem that kept it.
 */
export async function removeSecret(store: SecretStore, secret: { scheme: SecureScheme; ref: SecretRef }): Promise<'removed' | 'not_found' | 'other_platform' | Problem> {
  if (secret.scheme !== store.scheme) return 'other_platform';
  const r = await store.delete(secret.ref);
  if (r.status === 'ok') return 'removed';
  if (r.status === 'not_found') return 'not_found';
  const why = r.status === 'unavailable' ? 'it is not available' : `it failed (${r.reason})`;
  return problem('secret_not_removed', `the credential of ${secret.ref.connection_id} could not be removed from ${STORE_NAMES[secret.scheme]} (${why}); nothing was changed, so the record still points at it. Try again`);
}

export const otherPlatformNote = (secret: { scheme: SecureScheme; ref: SecretRef }): string =>
  `the credential of ${secret.ref.connection_id} is kept in ${STORE_NAMES[secret.scheme]}, which this computer does not use, so it could not be removed from here; remove it on that computer with ${manualRemoval(secret.scheme, accountOf(secret.ref))}`;

/**
 * The secure-store entries LOOM would keep for the active pack's connections that can take a
 * credential Core holds: a local one, or one from a Credential Pack (also a mode the policy denies
 * now; root declarations: overrides only narrow). A crash between storing a secret and writing its
 * index entry leaves such an entry with no record; forget and reset remove these too.
 */
export function packSecretRefs(catalog: Catalog): SecretRef[] {
  const kept = (c: ConnectionOption): boolean =>
    c.auth_modes.some((m) => {
      const mode = classifyMode(c.provider, m);
      return (mode.classification === 'usable' && mode.channel === 'local') || (mode.classification !== 'unsupported' && mode.channel === 'credential_pack');
    });
  return catalog.connections.filter(kept).map((c) => ({ organization_id: catalog.pack.organization_id, connection_id: c.id })).filter((ref) => secretRefProblem(ref) === undefined);
}

/**
 * Removes the connection's own secure-store item (packSecretRefs) that no record references:
 * `removed`, `none` (no such item, no local mode, or no usable store here), or the problem that kept it.
 */
async function removeUnrecorded(catalog: Catalog, connectionId: string, store: SecretStore): Promise<'removed' | 'none' | Problem> {
  const ref = packSecretRefs(catalog).find((r) => r.connection_id === connectionId);
  if (ref === undefined || store.scheme === 'unsupported' || !(await store.available())) return 'none';
  const r = await store.delete(ref);
  if (r.status === 'ok') return 'removed';
  if (r.status === 'not_found') return 'none';
  return problem('secret_not_removed', `a credential LOOM left for ${connectionId} in ${STORE_NAMES[store.scheme]} could not be removed (${r.status === 'failed' ? r.reason : 'not available'}); try again, or remove it with ${manualRemoval(store.scheme, accountOf(ref))}`);
}

export interface ForgetResult {
  status: 'forgotten' | 'unchanged' | 'refused' | 'no_pack' | 'pack_invalid';
  connection_id: string;
  errors: Array<PackError | Problem>;
  notes: string[];
  /** Forgotten, but a step failed (a leftover item that could not be removed, the directory fsync). */
  warnings: string[];
}

/**
 * Removes the active organization's entry for one connection (also one the pack no longer
 * declares). A secret the entry keeps in the secure store goes first; if it cannot be removed the
 * entry stays, so the reference to it is not lost (a secret in the other platform's store cannot be
 * reached from here: a note says so and the entry goes). A GitHub CLI login is never touched. With
 * no entry, or an entry that references no item of its own (gh-cli, Host), the connection's own
 * secure-store entry is removed if one was left behind (an interrupted add, or another LOOM data
 * directory of this OS user, which then loses it). If that fails: with no entry nothing is changed;
 * with such an entry the entry still goes and a warning says how to remove the item by hand.
 */
export async function forgetConnection(dataDir: string, connectionId: string, deps: { store: SecretStore }, options: WriteOptions = {}): Promise<ForgetResult> {
  const result = (status: ForgetResult['status'], errors: Array<PackError | Problem> = [], notes: string[] = [], warnings: string[] = []): ForgetResult => ({ status, connection_id: connectionId, errors, notes, warnings });
  return underIndexLock(dataDir, options, (busy) => result('refused', [busy]), async () => {
    const { active, index } = await load(dataDir);
    if (active.status === 'none') return result('no_pack', [NO_PACK]);
    if (active.status === 'invalid') return result('pack_invalid', active.errors);
    if (index.kind === 'invalid') return result('refused', [problem('index_invalid', index.problem.message)]);
    const org = active.catalog.pack.organization_id;
    const list = index.kind === 'ok' ? index.value.connections : [];
    const entry = list.find((e) => e.organization_id === org && e.connection_id === connectionId);
    if (entry === undefined) {
      const left = await removeUnrecorded(active.catalog, connectionId, deps.store);
      if (typeof left === 'object') return result('refused', [left]);
      if (left === 'removed') return result('forgotten', [], [`nothing was recorded for this connection, but ${STORE_NAMES[deps.store.scheme]} held a credential LOOM had left for it (an interrupted earlier run or another LOOM data directory); it was removed`, LOCAL_ONLY]);
      return result('unchanged', [], ['nothing is recorded for this connection']);
    }
    const notes = [LOCAL_ONLY];
    const secret = ownSecret(entry);
    let removedSecret = false;
    const leftWarnings: string[] = [];
    if (secret !== undefined) {
      const removed = await removeSecret(deps.store, secret);
      if (typeof removed === 'object') return result('refused', [removed]);
      removedSecret = removed === 'removed';
      if (removed === 'other_platform') notes.push(otherPlatformNote(secret));
      else notes.push(removedSecret ? `the credential was removed from ${STORE_NAMES[secret.scheme]}` : `no credential was left in ${STORE_NAMES[secret.scheme]} for it`);
    } else {
      // A gh-cli or Host entry references no item of its own, but an interrupted typed add --replace
      // over it can have left one: it goes too, so one forget leaves nothing behind. If the store
      // cannot remove it (a locked keychain timing out), that is a warning, as in reset: the entry
      // references nothing there, so removing it loses no reference.
      const left = await removeUnrecorded(active.catalog, connectionId, deps.store);
      if (typeof left === 'object') leftWarnings.push(left.message);
      if (left === 'removed') notes.push(`${STORE_NAMES[deps.store.scheme]} also held a credential LOOM had left for this connection (an interrupted earlier run or another LOOM data directory); it was removed`);
      if (usesGhCli(entry)) notes.push(GH_CLI_UNTOUCHED);
    }
    let written: WriteOutcome;
    try {
      written = await writeCredentialIndex(dataDir, { format: '1', connections: list.filter((e) => e !== entry) }, options.syncDir);
    } catch (err) {
      const warnings = removedSecret ? [`the credential of ${connectionId} was already removed from the secure store; its record stays until the index can be written`] : [];
      return result('refused', [writeFailed(err)], [], warnings);
    }
    return result('forgotten', [], notes, [...leftWarnings, ...written.warnings]);
  });
}

export interface ResetResult {
  status: 'reset' | 'rejected';
  removed: string[];
  errors: Problem[];
  notes: string[];
  /** Done, but a credential LOOM may have left behind without a record could not be removed. */
  warnings: string[];
}

/**
 * Removes every secret any entry of the index references (all organizations: the whole index goes,
 * and no credential may be left behind unreferenced) and the own secure-store entries of the active
 * pack's local connections (a crash between storing and recording leaves those without a record),
 * then credential-index.json itself (also an invalid one); never the pack, the profile, the trust
 * store or a Credential Pack recipient key (its slot is never a connection's: packSecretRefs and
 * parseStoreRef cannot name it). The OS store is shared by every LOOM data directory of this OS user: entries another data
 * directory relies on for the same organization and connection go too.
 *
 * Secrets are removed under the index lock, so no add can store one meanwhile and lose it; the work
 * per lock hold is bounded by LOCKED_BUDGET_MS. When the budget runs out the index is kept (nothing
 * referenced is lost) and running reset again continues (a removed secret is simply not found).
 * If a referenced secret cannot be removed the index is kept too. A secret in the other platform's
 * store cannot be reached from here: a note says so and the reset goes on.
 */
export async function resetIndex(dataDir: string, deps: { store: SecretStore; now?: () => Date }, options: WriteOptions = {}): Promise<ResetResult> {
  const rejected = (errors: Problem[], notes: string[] = []): ResetResult => ({ status: 'rejected', removed: [], errors, notes, warnings: [] });
  const clock = deps.now ?? (() => new Date());
  return underIndexLock(dataDir, options, (busy) => rejected([busy]), async () => {
    const started = clock().getTime();
    const late = (): boolean => clock().getTime() - started > LOCKED_BUDGET_MS;
    const [index, active] = await Promise.all([readCredentialIndex(dataDir), loadActivePack(dataDir)]);
    const notes: string[] = [];
    const warnings: string[] = [];
    const done = new Set<string>();
    const failures: Problem[] = [];
    let removed = 0;
    const outOfTime = (): ResetResult =>
      rejected(
        [problem('reset_incomplete', `the secure store answered too slowly to finish while LOOM holds the credential index; ${CREDENTIAL_INDEX_FILE} was kept. Run loom connections reset --confirm again (removed credentials stay removed)`)],
        removed > 0 ? [`${removed} credential(s) were already removed`] : [],
      );
    if (index.kind === 'ok') {
      for (const entry of index.value.connections) {
        const secret = ownSecret(entry);
        if (secret === undefined || done.has(formatStoreRef(secret.scheme, secret.ref))) continue;
        if (late()) return outOfTime();
        done.add(formatStoreRef(secret.scheme, secret.ref));
        const r = await removeSecret(deps.store, secret);
        if (typeof r === 'object') failures.push(r);
        else if (r === 'removed') removed += 1;
        else if (r === 'other_platform') notes.push(otherPlatformNote(secret));
      }
      if (failures.length > 0) {
        return rejected(failures, [`${CREDENTIAL_INDEX_FILE} was kept so no reference to a remaining credential is lost${removed > 0 ? `; ${removed} other credential(s) were already removed` : ''}`]);
      }
      if (index.value.connections.some(usesGhCli)) notes.push(GH_CLI_UNTOUCHED);
    } else if (index.kind === 'invalid') {
      notes.push(`${CREDENTIAL_INDEX_FILE} could not be read, so LOOM cannot tell which credentials it kept for other organizations; any left under service ${SECRET_SERVICE} can be removed with ${manualRemoval(deps.store.scheme)}`);
    }
    const scheme = deps.store.scheme;
    if (active.status === 'active' && scheme !== 'unsupported') {
      const unreferenced = packSecretRefs(active.catalog).filter((ref) => !done.has(formatStoreRef(scheme, ref)));
      if (unreferenced.length > 0 && (await deps.store.available())) {
        for (const ref of unreferenced) {
          if (late()) return outOfTime();
          const r = await deps.store.delete(ref);
          if (r.status === 'ok') removed += 1;
          else if (r.status !== 'not_found') warnings.push(`a credential LOOM may have left for ${ref.connection_id} could not be checked or removed (${r.status === 'failed' ? r.reason : 'not available'}); remove it with ${manualRemoval(scheme, accountOf(ref))}`);
        }
      }
    }
    if (removed > 0) notes.push(`removed ${removed} credential(s) from ${STORE_NAMES[scheme]}`);
    const r = await removeDataFile(dataDir, CREDENTIAL_INDEX_FILE);
    if (typeof r === 'object') return { ...rejected([r], notes), warnings };
    return { status: 'reset', removed: r === 'removed' ? [CREDENTIAL_INDEX_FILE] : [], errors: [], notes: r === 'removed' ? [LOCAL_ONLY, ...notes, RECIPIENT_KEY_UNTOUCHED] : notes, warnings };
  });
}

/** What the connections and the process were resolved for: one work scope, the valid profile's whole work, or (no usable profile) every override. */
export type ScopeBasis = 'work' | 'profile' | 'all_overrides';

export interface CapabilityReport {
  status: ReadStatus | 'rejected';
  pack: PackInfo | null;
  basis: ScopeBasis | null;
  /** The work scope of --team/--project (as loom context show reports it); null without them. */
  scope: WorkScope | null;
  capabilities: CapabilityStatus[];
  process: (ProcessReadiness & { id: string }) | null;
  index: IndexSummary | null;
  errors: Array<PackError | Problem>;
}

/**
 * Read-only: every fixed capability, and with `processId` the readiness of that root process module.
 * With `work.team` or `work.project`, connections and the process are resolved for exactly that work
 * scope (workScope); without, strictly across the profile's whole work (or every override).
 */
export async function capabilityReport(dataDir: string, processId: string | undefined, now = new Date(), work: Work = {}): Promise<CapabilityReport> {
  const { active, index, profile } = await load(dataDir);
  const empty = { pack: null, basis: null, scope: null, capabilities: [], process: null, index: null };
  if (active.status === 'none') return { status: 'no_pack', ...empty, errors: [NO_PACK] };
  if (active.status === 'invalid') return { status: 'pack_invalid', ...empty, errors: active.errors };
  const catalog = active.catalog;
  const base = { pack: catalog.pack, index: indexSummary(index, catalog.pack.organization_id) };
  const indexErrors = index.kind === 'invalid' ? [index.problem] : [];
  const status: ReadStatus = index.kind === 'invalid' ? 'index_invalid' : 'ok';

  let basis: ScopeBasis;
  let scope: WorkScope | null = null;
  let scopes: Scopes;
  if (work.team !== undefined || work.project !== undefined) {
    basis = 'work';
    const usable = profile.kind === 'ok' && !validateProfile(profile.value, catalog).organization_changed ? profile.value : null;
    if (usable === null) {
      const p = problem('scope_needs_profile', '--team and --project resolve the work scope of your profile; finish /loom:setup first, or leave them out for the strictest view across every override');
      return { status: 'rejected', ...base, basis, scope, capabilities: [], process: null, errors: [...indexErrors, p] };
    }
    scope = workScope(usable, work, catalog);
    if (scope.status !== 'resolved') return { status: scope.status === 'rejected' ? 'rejected' : status, ...base, basis, scope, capabilities: [], process: null, errors: [...indexErrors, ...(scope.status === 'rejected' ? scope.errors : [])] };
    scopes = { kind: 'contexts', contexts: [scope.context] };
  } else {
    const inEffect = profileInEffect(profile, catalog).profile;
    basis = inEffect !== null ? 'profile' : 'all_overrides';
    scopes = scopesFor(inEffect, catalog);
  }

  const applied = appliedConnections(active.modules, catalog, scopes);
  const v = views(applied, catalog.pack.organization_id, index, now);
  const capabilities = capabilityStatus(
    v.statuses.map((s) => ({
      id: s.id,
      provider: s.provider,
      capabilities: s.capabilities,
      state: { state: s.connection_state, stale: s.stale, granted_capabilities: s.granted_capabilities, limitations: s.limitations, reasons: s.reasons, next_action: s.next_action },
    })),
  );
  const errors = [...indexErrors, ...unresolvedProblems(applied)];
  const shown = { ...base, basis, scope, capabilities };
  if (processId === undefined) return { status, ...shown, process: null, errors };
  const p = appliedProcess(active.modules, processId, scopes);
  if (p.status === 'rejected') return { status: 'rejected', ...shown, process: null, errors: [...errors, ...p.problems] };
  return { status, ...shown, process: { id: p.id, ...processReadiness(p.process, capabilities) }, errors };
}
