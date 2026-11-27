// Connection state core: auth-mode policy, the strict credential index, the effective state rules,
// completion, capability status and process readiness, `connections record` refusals, the CLI
// contract and an end-to-end run with a signed test pack. No test contacts the network.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmod, lstat, mkdir, readdir, readFile, rm, stat, symlink, unlink, utimes, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { test, type TestContext } from 'node:test';
import { capabilityStatus, processReadiness, type ConnectionWithState } from '../src/connection/capability.ts';
import { CREDENTIAL_INDEX_FILE, entriesFor, MAX_INDEX_ENTRIES, parseCredentialIndex, readCredentialIndex, type CredentialIndex, type IndexEntry } from '../src/connection/index.ts';
import { capabilityReport, connectionsStatus, forgetConnection, recordObservation, resetIndex, type Observation } from '../src/connection/manage.ts';
import { capabilityProvider, classifyMode, MANAGED_GITHUB_READ_ENABLED, PROVIDERS, AUTH_MODES } from '../src/connection/policy.ts';
import { connectionState, verificationOf, type EffectiveState, type PackConnection } from '../src/connection/state.ts';
import type { ConnectionOption } from '../src/profile/catalog.ts';
import { completionState, currentConnections } from '../src/profile/completion.ts';
import { answerStep, finishSetup, readInputs, setupView, type StepAnswer } from '../src/profile/setup.ts';
import { DataLockError, inspectLock, MAX_DATA_FILE_BYTES, PROFILE_FILE, removeStaleLock, withDataLock, writeDataFile, type LockSeen } from '../src/profile/files.ts';
import type { PackModule } from '../src/pack/types.ts';
import { FakeStore, fakeDeps, runLoomInProcess, untouchedStore } from './fakes.ts';
import { activatablePack, activatableVariant, CLI_SOURCE, installPack, mkfifo, mutateModule, newSigner, readModule, runLoom, tempDir, trustedDataDir, writeModule, type LoomRun } from './helpers.ts';

const signer = newSigner('connections-key');
const ORG = 'example-company';
const NOW = new Date('2026-11-27T12:00:00.000Z');
const DAY = 24 * 60 * 60 * 1000;
const at = (offsetMs: number): string => new Date(NOW.getTime() + offsetMs).toISOString();

const conn = (over: Partial<PackConnection> = {}): PackConnection => ({
  provider: 'jira',
  resource: 'EXAMPLE_JIRA_RESOURCE',
  auth_modes: ['user_oauth'],
  capabilities: ['jira.read', 'jira.write'],
  ...over,
});

const entry = (over: Partial<IndexEntry> = {}): IndexEntry => ({
  organization_id: ORG,
  connection_id: 'connection.jira',
  provider: 'jira',
  resource: 'EXAMPLE_JIRA_RESOURCE',
  auth_mode: 'user_oauth',
  channel: 'host',
  store_ref: null,
  result: 'verified',
  granted_capabilities: ['jira.read', 'jira.write'],
  limitations: [],
  verified_at: NOW.toISOString(),
  verified_by: 'host',
  ...over,
});

/** A Core-verified local entry; its store_ref names its own keychain secret unless `over` sets one. */
const coreEntry = (over: Partial<IndexEntry> = {}): IndexEntry => {
  const e = entry({ provider: 'github', connection_id: 'connection.github', resource: 'EXAMPLE_GITHUB_RESOURCE', auth_mode: 'personal_auth', channel: 'local', verified_by: 'core', granted_capabilities: ['github.read'], ...over });
  return over.store_ref !== undefined ? e : { ...e, store_ref: `keychain:${e.organization_id}/${e.connection_id}` };
};
/** forget and reset on paths that hold no secret: any use of the store fails the test. */
const noStore = { store: untouchedStore() };

// ---------------------------------------------------------------------------------------------
// Policy

test('policy: one table of provider and auth mode; the managed GitHub read token is off', () => {
  assert.equal(MANAGED_GITHUB_READ_ENABLED, false);
  const table: Record<string, Record<string, string>> = {};
  for (const p of PROVIDERS) for (const m of AUTH_MODES) {
    const c = classifyMode(p, m);
    (table[p] ??= {})[m] = `${c.classification}/${c.channel}`;
  }
  assert.deepEqual(table, {
    jira: { user_oauth: 'usable/host', personal_auth: 'unsupported/null', api_key: 'usable/local', managed_read_token: 'unsupported/null' },
    slack: { user_oauth: 'usable/host', personal_auth: 'unsupported/null', api_key: 'usable/local', managed_read_token: 'unsupported/null' },
    github: { user_oauth: 'usable/host', personal_auth: 'usable/local', api_key: 'unsupported/null', managed_read_token: 'policy_denied/credential_pack' },
    figma: { user_oauth: 'usable/host', personal_auth: 'unsupported/null', api_key: 'unsupported/null', managed_read_token: 'unsupported/null' },
    docs: { user_oauth: 'usable/host', personal_auth: 'unsupported/null', api_key: 'usable/local', managed_read_token: 'unsupported/null' },
  });
  assert.equal(classifyMode('github', 'managed_read_token', { managedGithubRead: true }).classification, 'usable');
  assert.equal(classifyMode('jira', 'bogus').classification, 'unsupported');
});

// ---------------------------------------------------------------------------------------------
// Effective state rules (pure)

test('state rules 1-7, both sides of every boundary', () => {
  const enabled = { managedGithubRead: true };
  const github = (modes: string[]) => conn({ provider: 'github', resource: 'EXAMPLE_GITHUB_RESOURCE', auth_modes: modes, capabilities: ['github.read', 'github.write'] });
  const managed = (over: Partial<IndexEntry> = {}) => coreEntry({ auth_mode: 'managed_read_token', channel: 'credential_pack', ...over });
  type Case = [string, PackConnection, IndexEntry | undefined, Partial<EffectiveState>, { managedGithubRead: boolean }?];
  const cases: Case[] = [
    // 1. no usable mode
    ['1 only managed_read_token (disabled)', github(['managed_read_token']), undefined, { state: 'POLICY_DENIED', reasons: ['auth_mode_policy_denied:managed_read_token'], next_action: 'ask_administrator' }],
    ['1 disabled mode wins over a recorded entry', github(['managed_read_token']), managed(), { state: 'POLICY_DENIED', reasons: ['auth_mode_policy_denied:managed_read_token'] }],
    ['1 unsupported pair', conn({ provider: 'figma', auth_modes: ['api_key'], capabilities: ['figma.read'] }), undefined, { state: 'POLICY_DENIED', reasons: ['auth_mode_unsupported:api_key'] }],
    ['1 no auth mode at all', conn({ auth_modes: [] }), undefined, { state: 'POLICY_DENIED', reasons: ['no_auth_mode'] }],
    // 2. no entry
    ['2 host mode', conn(), undefined, { state: 'UNCONFIGURED', reasons: ['not_connected'], next_action: 'connect_in_host' }],
    ['2 local mode only', github(['personal_auth']), undefined, { state: 'UNCONFIGURED', next_action: 'enter_credential' }],
    ['2 local + disabled managed token', github(['personal_auth', 'managed_read_token']), undefined, { state: 'UNCONFIGURED', next_action: 'enter_credential' }],
    ['2 host preferred over local whatever the pack order', conn({ auth_modes: ['api_key', 'user_oauth'] }), undefined, { next_action: 'connect_in_host' }],
    ['2 only a Credential Pack mode (enabled)', github(['managed_read_token']), undefined, { state: 'PENDING_ISSUANCE', reasons: ['not_issued'], next_action: 'import_credential_pack' }, enabled],
    // 3. recorded mode no longer usable
    ['3 mode removed from the pack', conn({ auth_modes: ['api_key'] }), entry(), { state: 'POLICY_DENIED', reasons: ['recorded_auth_mode_not_usable:user_oauth'], next_action: 'enter_credential' }],
    ['3 recorded mode now policy_denied', github(['personal_auth', 'managed_read_token']), managed(), { state: 'POLICY_DENIED', reasons: ['recorded_auth_mode_not_usable:managed_read_token'] }],
    ['3 the same entry once the policy allows it', github(['personal_auth', 'managed_read_token']), managed(), { state: 'LIMITED', reasons: ['capability_not_granted:github.write'] }, enabled],
    // 4. pack changed
    ['4 resource changed', conn({ resource: 'OTHER_SITE' }), entry(), { state: 'UNCONFIGURED', reasons: ['resource_changed'], next_action: 'connect_in_host' }],
    ['4 resource case changed', conn({ resource: 'example_jira_resource' }), entry(), { state: 'UNCONFIGURED', reasons: ['resource_changed'] }],
    ['4 provider changed', conn({ provider: 'docs', capabilities: ['jira.read', 'jira.write'] }), entry(), { state: 'UNCONFIGURED', reasons: ['resource_changed'] }],
    // 5. expiry and recorded results
    ['5 expires_at = now', conn(), entry({ expires_at: at(0) }), { state: 'EXPIRED', reasons: ['expired'], next_action: 'reauthenticate' }],
    ['5 expires_at 1 ms after now', conn(), entry({ expires_at: at(1) }), { state: 'CONNECTED' }],
    ['5 expired credential pack entry', github(['managed_read_token']), managed({ expires_at: at(-1) }), { state: 'EXPIRED', next_action: 'ask_administrator' }, enabled],
    ['5 result expired', conn(), entry({ result: 'expired', granted_capabilities: [] }), { state: 'EXPIRED', reasons: ['result_expired'] }],
    ['5 result revoked', conn(), entry({ result: 'revoked', granted_capabilities: [] }), { state: 'REVOKED', reasons: ['result_revoked'], next_action: 'reauthenticate' }],
    ['5 result invalid', conn(), entry({ result: 'invalid', granted_capabilities: [] }), { state: 'INVALID', reasons: ['result_invalid'] }],
    ['5 result needs_consent (host)', conn(), entry({ result: 'needs_consent', granted_capabilities: [] }), { state: 'NEEDS_CONSENT', next_action: 'connect_in_host' }],
    ['5 result needs_consent (local)', github(['personal_auth']), coreEntry({ result: 'needs_consent', granted_capabilities: [] }), { state: 'NEEDS_CONSENT', next_action: 'enter_credential' }],
    ['5 result pending_issuance', conn(), entry({ result: 'pending_issuance', granted_capabilities: [] }), { state: 'PENDING_ISSUANCE', next_action: 'await_issuance' }],
    ['5 an old non-verified result is not stale', conn(), entry({ result: 'needs_consent', granted_capabilities: [], verified_at: at(-30 * DAY) }), { state: 'NEEDS_CONSENT', stale: false }],
    // 6. verified
    ['6 everything granted', conn(), entry(), { state: 'CONNECTED', stale: false, granted_capabilities: ['jira.read', 'jira.write'], reasons: [], next_action: 'none' }],
    ['6 partial grant', conn(), entry({ granted_capabilities: ['jira.read'] }), { state: 'LIMITED', granted_capabilities: ['jira.read'], reasons: ['capability_not_granted:jira.write'], next_action: 'none' }],
    ['6 all granted with a limitation', conn(), entry({ limitations: ['read_only_project'] }), { state: 'LIMITED', limitations: ['read_only_project'], reasons: [] }],
    ['6 nothing declared was granted', conn(), entry({ granted_capabilities: [] }), { state: 'INVALID', reasons: ['no_capability_granted'], next_action: 'ask_administrator' }],
    ['6 grants the pack no longer declares are ignored', conn({ capabilities: ['jira.read'] }), entry(), { state: 'CONNECTED', granted_capabilities: ['jira.read'] }],
    ['6 only undeclared grants', conn({ capabilities: ['jira.read'] }), entry({ granted_capabilities: ['jira.write'] }), { state: 'INVALID' }],
    // 7. stale
    ['7 exactly the TTL old', conn(), entry({ verified_at: at(-7 * DAY) }), { state: 'CONNECTED', stale: false, next_action: 'none' }],
    ['7 1 ms past the TTL', conn(), entry({ verified_at: at(-7 * DAY - 1) }), { state: 'CONNECTED', stale: true, reasons: ['verification_stale'], next_action: 'reverify' }],
    ['7 stale and limited', conn(), entry({ granted_capabilities: ['jira.read'], verified_at: at(-8 * DAY) }), { state: 'LIMITED', stale: true, reasons: ['capability_not_granted:jira.write', 'verification_stale'], next_action: 'reverify' }],
    ['7 5 minutes in the future (clock skew)', conn(), entry({ verified_at: at(5 * 60_000) }), { stale: false }],
    ['7 beyond the clock skew', conn(), entry({ verified_at: at(5 * 60_000 + 1) }), { state: 'CONNECTED', stale: true, reasons: ['verified_at_in_future'] }],
  ];
  for (const [name, c, e, expected, policy] of cases) {
    const s = connectionState(c, e, NOW, policy);
    const picked = Object.fromEntries(Object.keys(expected).map((k) => [k, s[k as keyof EffectiveState]]));
    assert.deepEqual(picked, expected, name);
    if (s.state !== 'CONNECTED' && s.state !== 'LIMITED' && s.state !== 'INVALID') assert.deepEqual([s.granted_capabilities, s.stale], [[], false], `${name}: nothing granted outside rule 6`);
  }
});

test('verification buckets: CONNECTED/LIMITED fresh -> verified; stale, RATE_LIMITED, UNAVAILABLE -> unverified; the rest -> missing', () => {
  const cases: Array<[EffectiveState['state'], boolean, string]> = [
    ['CONNECTED', false, 'verified'],
    ['LIMITED', false, 'verified'],
    ['CONNECTED', true, 'unverified'],
    ['LIMITED', true, 'unverified'],
    ['RATE_LIMITED', false, 'unverified'],
    ['UNAVAILABLE', false, 'unverified'],
    ['UNCONFIGURED', false, 'missing'],
    ['PENDING_ISSUANCE', false, 'missing'],
    ['NEEDS_CONSENT', false, 'missing'],
    ['EXPIRED', false, 'missing'],
    ['REVOKED', false, 'missing'],
    ['INVALID', true, 'missing'],
    ['POLICY_DENIED', false, 'missing'],
  ];
  for (const [state, stale, expected] of cases) assert.equal(verificationOf({ state, stale }), expected, `${state} stale=${stale}`);
});

// ---------------------------------------------------------------------------------------------
// Completion from the index (pure)

const option = (id: string, over: Partial<ConnectionOption> = {}): ConnectionOption => ({
  id,
  provider: id.split('.')[1] as string,
  required: true,
  allow_deferred: false,
  reuse_existing: true,
  resource: `R_${id}`,
  auth_modes: ['user_oauth'],
  capabilities: [`${id.split('.')[1]}.read`],
  ...over,
});
const indexOf = (entries: IndexEntry[]) => ({ kind: 'ok' as const, value: { format: '1' as const, connections: entries } });
const verifiedFor = (o: ConnectionOption, over: Partial<IndexEntry> = {}): IndexEntry =>
  entry({ connection_id: o.id, provider: o.provider as IndexEntry['provider'], resource: o.resource, granted_capabilities: o.capabilities as IndexEntry['granted_capabilities'], ...over });

test('completion: required+not deferrable missing, required+deferrable missing, LIMITED, stale, all verified, no connections', () => {
  const jira = option('connection.jira');
  const slack = option('connection.slack');
  const figma = option('connection.figma', { required: false, allow_deferred: true, capabilities: ['figma.read', 'figma.write'] });
  const run = (options: ConnectionOption[], entries: IndexEntry[]) => completionState(currentConnections(options, indexOf(entries), ORG, NOW));

  const blocked = run([jira, slack], [verifiedFor(slack)]);
  assert.equal(blocked.state, 'NEEDS_REQUIRED_CONNECTION');
  assert.deepEqual(blocked.reasons, ['required connection connection.jira (jira) is not connected']);

  const deferrable = run([{ ...jira, allow_deferred: true }, slack], [verifiedFor(slack)]);
  assert.deepEqual([deferrable.state, deferrable.reasons, deferrable.limitations], ['PARTIAL', ['required connection connection.jira (jira) is not connected'], []]);

  // Rule 3: an optional connection that works with limits does not lower READY; it is stated.
  const limited = run([jira, figma], [verifiedFor(jira), verifiedFor(figma, { granted_capabilities: ['figma.read'], seat: 'view', limitations: ['figma_low_call_quota'] })]);
  assert.equal(limited.state, 'READY');
  assert.deepEqual(limited.reasons, []);
  assert.deepEqual(limited.limitations, ['optional connection connection.figma (figma) works with limits: figma.write not granted, figma_low_call_quota']);
  // Rule 2: a LIMITED required connection is PARTIAL (LIMITED counts as verified for rule 1), listed in reasons.
  const limitedRequired = run([{ ...figma, required: true, allow_deferred: false }], [verifiedFor(figma, { granted_capabilities: ['figma.read'], seat: 'dev' })]);
  assert.deepEqual([limitedRequired.state, limitedRequired.reasons, limitedRequired.limitations], ['PARTIAL', ['required connection connection.figma (figma) works with limits: figma.write not granted'], []]);
  // Rule 3: optional connections that are not connected at all leave READY too.
  const optionalMissing = run([jira, figma], [verifiedFor(jira)]);
  assert.deepEqual([optionalMissing.state, optionalMissing.reasons, optionalMissing.limitations], ['READY', [], ['optional connection connection.figma (figma) is not connected']]);

  const stale = run([jira], [verifiedFor(jira, { verified_at: at(-8 * DAY) })]);
  assert.equal(stale.state, 'PARTIAL', 'a stale required connection is unverified, not missing');
  assert.match(stale.reasons[0] as string, /^required connection connection\.jira \(jira\) was last checked more than 7 days ago/);

  const ready = run([jira, slack, figma], [verifiedFor(jira), verifiedFor(slack), verifiedFor(figma, { seat: 'full' })]);
  assert.deepEqual([ready.state, ready.reasons, ready.limitations], ['READY', [], []]);
  assert.deepEqual([run([], []).state, run([], [verifiedFor(jira)]).state], ['READY', 'READY']);

  // Entries of another organization never count for the active one (CPS/07).
  assert.equal(run([jira], [verifiedFor(jira, { organization_id: 'other-company' })]).state, 'NEEDS_REQUIRED_CONNECTION');
  // An invalid index counts as no entries.
  const broken = completionState(currentConnections([jira], { kind: 'invalid', problem: { rule: 'data_file_invalid', message: 'x' } }, ORG, NOW));
  assert.equal(broken.state, 'NEEDS_REQUIRED_CONNECTION');
});

// ---------------------------------------------------------------------------------------------
// Capability status and process readiness (pure)

const withState = (id: string, capabilities: string[], s: Partial<EffectiveState>, provider = capabilityProvider(capabilities[0] as string)): ConnectionWithState => ({
  id,
  provider,
  capabilities,
  state: { state: 'UNCONFIGURED', stale: false, granted_capabilities: [], limitations: [], reasons: [], next_action: 'connect_in_host', ...s },
});

test('capability status: available, unverified, unavailable with the best next action, undeclared', () => {
  const statuses = capabilityStatus([
    withState('connection.jira', ['jira.read', 'jira.write'], { state: 'LIMITED', granted_capabilities: ['jira.read'], next_action: 'none' }),
    withState('connection.slack', ['slack.read', 'slack.notify'], { state: 'CONNECTED', stale: true, granted_capabilities: ['slack.read', 'slack.notify'], next_action: 'reverify' }),
    withState('connection.github', ['github.read', 'github.write'], { state: 'RATE_LIMITED', next_action: 'none' }),
    withState('connection.figma', ['figma.read', 'figma.write'], { state: 'UNCONFIGURED', next_action: 'connect_in_host' }),
    withState('connection.docs', ['docs.read'], { state: 'POLICY_DENIED', next_action: 'ask_administrator' }),
    withState('connection.docs2', ['docs.read'], { state: 'EXPIRED', next_action: 'reauthenticate' }),
  ]);
  const by = Object.fromEntries(statuses.map((s) => [s.capability, [s.status, s.next_action, s.granted_by.join(',')]]));
  assert.deepEqual(by, {
    'jira.read': ['available', 'none', 'connection.jira'],
    'jira.write': ['unavailable', 'ask_administrator', ''],
    'slack.read': ['unverified', 'reverify', ''],
    'slack.notify': ['unverified', 'reverify', ''],
    'github.read': ['unverified', 'none', ''],
    'github.write': ['unverified', 'none', ''],
    'figma.read': ['unavailable', 'connect_in_host', ''],
    'figma.write': ['unavailable', 'connect_in_host', ''],
    'docs.read': ['unavailable', 'reauthenticate', ''],
    'docs.write': ['undeclared', null, ''],
  });
  assert.deepEqual(statuses.find((s) => s.capability === 'docs.read')?.declared_by, ['connection.docs', 'connection.docs2']);
  // One fresh grant is enough even when another declaring connection is stale.
  const either = capabilityStatus([
    withState('a', ['jira.read'], { state: 'CONNECTED', stale: true, granted_capabilities: ['jira.read'] }),
    withState('b', ['jira.read'], { state: 'CONNECTED', granted_capabilities: ['jira.read'] }),
  ]);
  assert.deepEqual(either.find((s) => s.capability === 'jira.read')?.granted_by, ['b']);
});

test('process readiness: fallback present or absent, block, optional skipped, unverified is not available', () => {
  const statuses = capabilityStatus([
    withState('connection.jira', ['jira.read'], { state: 'CONNECTED', granted_capabilities: ['jira.read'], next_action: 'none' }),
    withState('connection.slack', ['slack.notify'], { state: 'CONNECTED', stale: true, granted_capabilities: ['slack.notify'], next_action: 'reverify' }),
  ]);
  const ready = processReadiness({ required_capabilities: ['jira.read'], optional_capabilities: ['figma.read'], fallback: { 'figma.read': 'approved_documents' } }, statuses);
  assert.equal(ready.readiness, 'ready');
  assert.deepEqual(ready.skipped, ['figma.read']);
  assert.deepEqual(ready.capabilities.map((c) => [c.capability, c.status, c.outcome, c.fallback]), [
    ['jira.read', 'available', 'available', null],
    ['figma.read', 'undeclared', 'skipped', 'approved_documents'],
  ]);
  const degraded = processReadiness({ required_capabilities: ['jira.read', 'slack.notify'], optional_capabilities: [], fallback: { 'slack.notify': 'draft' } }, statuses);
  assert.equal(degraded.readiness, 'degraded');
  assert.deepEqual(degraded.capabilities[1], { capability: 'slack.notify', required: true, status: 'unverified', outcome: 'fallback', fallback: 'draft', next_action: 'reverify' });
  const explicitBlock = processReadiness({ required_capabilities: ['slack.notify'], optional_capabilities: [], fallback: { 'slack.notify': 'block' } }, statuses);
  assert.deepEqual([explicitBlock.readiness, explicitBlock.capabilities[0]?.outcome], ['blocked', 'blocked']);
  const noEntry = processReadiness({ required_capabilities: ['github.read'], optional_capabilities: [], fallback: {} }, statuses);
  assert.deepEqual([noEntry.readiness, noEntry.capabilities[0]?.fallback, noEntry.capabilities[0]?.status], ['blocked', 'block', 'undeclared'], 'a required capability without a fallback entry blocks');
  const mixed = processReadiness({ required_capabilities: ['slack.notify', 'github.read'], optional_capabilities: [], fallback: { 'slack.notify': 'ask_owner' } }, statuses);
  assert.equal(mixed.readiness, 'blocked', 'block wins over degraded');
});

// ---------------------------------------------------------------------------------------------
// Index strictness

test('index parser: strict fields, types, consistency, duplicates and limits', () => {
  const ok = (connections: unknown[]): unknown => ({ format: '1', connections });
  assert.ok(parseCredentialIndex(ok([entry(), entry({ organization_id: 'other-company' }), coreEntry()])).ok);
  assert.ok(parseCredentialIndex(ok([entry({ provider: 'figma', connection_id: 'connection.figma', granted_capabilities: ['figma.read', 'figma.write'], seat: 'full', account: 'a@example.com' })])).ok);
  for (const store_ref of ['keychain:example-company/connection.github', 'secret-service:example-company/connection.github', 'gh-cli:github.com']) {
    assert.ok(parseCredentialIndex(ok([coreEntry({ store_ref })])).ok, store_ref);
  }
  const jiraLocal = (store_ref: string | null) => coreEntry({ connection_id: 'connection.jira', provider: 'jira', resource: 'EXAMPLE_JIRA_RESOURCE', auth_mode: 'api_key', granted_capabilities: ['jira.read'], store_ref });
  const bad: Array<[string, unknown, RegExp]> = [
    ['not an object', [], /must be a JSON object/],
    ['unknown top-level field', { format: '1', connections: [], extra: 1 }, /unknown keys "extra"/],
    ['wrong format', { format: '2', connections: [] }, /format must be "1"/],
    ['unknown entry field', ok([{ ...entry(), token: 'x' }]), /unknown keys "token"/],
    ['missing entry field', ok([{ ...entry(), verified_by: undefined }].map((e) => JSON.parse(JSON.stringify(e)))), /is missing verified_by/],
    ['wrong type', ok([{ ...entry(), granted_capabilities: 'jira.read' }]), /granted_capabilities must be a list/],
    ['bad id', ok([entry({ connection_id: 'Connection Jira' })]), /connection_id must be an id/],
    ['unknown provider', ok([{ ...entry(), provider: 'gitlab' }]), /provider must be one of/],
    ['unknown capability', ok([{ ...entry(), granted_capabilities: ['jira.admin'] }]), /capability ids/],
    ['duplicate capability', ok([entry({ granted_capabilities: ['jira.read', 'jira.read'] })]), /more than once/],
    ['bad limitation', ok([entry({ limitations: ['Read Only'] })]), /short codes/],
    ['too many limitations', ok([entry({ limitations: Array.from({ length: 17 }, (_, i) => `l${i}`) })]), /more than 16/],
    ['multi-line resource', ok([entry({ resource: 'a\nb' })]), /line breaks/],
    ['invisible resource', ok([entry({ resource: 'a\u200bb' })]), /invisible/],
    ['over-long account', ok([entry({ account: 'x'.repeat(201) })]), /longer than 200/],
    ['impossible date', ok([entry({ verified_at: '2026-02-30T00:00:00Z' })]), /not a real date/],
    ['local time', ok([entry({ verified_at: '2026-11-27T12:00:00+09:00' })]), /RFC 3339 UTC/],
    ['bad expires_at', ok([entry({ expires_at: 'tomorrow' })]), /expires_at must be/],
    ['channel does not follow the mode', ok([entry({ channel: 'local' })]), /channel must be host for auth_mode user_oauth/],
    ['host verified by core', ok([entry({ verified_by: 'core' })]), /verified_by must be host/],
    ['core channel verified by host', ok([coreEntry({ verified_by: 'host' })]), /verified_by must be core/],
    ['host holds a store ref', ok([entry({ store_ref: 'keychain/x' })]), /store_ref must be null/],
    ['local without a store ref', ok([coreEntry({ store_ref: null })]), /store_ref must be keychain:<organization_id>\/<connection_id>, secret-service:.* or gh-cli:github\.com for channel local/],
    ['local with an unknown ref format', ok([coreEntry({ store_ref: 'loom/example-company/github' })]), /store_ref must be keychain:/],
    ['local ref naming another connection', ok([coreEntry({ store_ref: 'keychain:example-company/connection.other' })]), /must name the entry's own organization_id and connection_id/],
    ['local ref naming another organization', ok([coreEntry({ store_ref: 'keychain:other-company/connection.github' })]), /must name the entry's own/],
    ['local ref with an invalid id', ok([coreEntry({ store_ref: 'keychain:Example/connection.github' })]), /store_ref must be keychain:/],
    ['gh-cli on a jira api_key entry', ok([jiraLocal('gh-cli:github.com')]), /gh-cli:github\.com is only valid for a github personal_auth entry/],
    ['over-long store ref', ok([coreEntry({ store_ref: `keychain:${'a'.repeat(300)}` })]), /longer than 300/],
    ['grants without verification', ok([entry({ result: 'needs_consent' })]), /must be empty unless result is verified/],
    ['seat on a non-figma entry', ok([entry({ seat: 'full' })]), /only valid for provider figma/],
    ['figma.write without a full seat', ok([entry({ provider: 'figma', granted_capabilities: ['figma.write'], seat: 'dev' })]), /figma.write only with seat full/],
    ['duplicate entry', ok([entry(), entry({ result: 'needs_consent', granted_capabilities: [] })]), /repeats an organization_id and connection_id/],
    ['too many entries', ok(Array.from({ length: MAX_INDEX_ENTRIES + 1 }, (_, i) => entry({ connection_id: `connection.c${i}` }))), /more than 256 entries/],
  ];
  for (const [name, json, message] of bad) {
    const r = parseCredentialIndex(json);
    assert.equal(r.ok, false, name);
    assert.match((r as { message: string }).message, message, name);
  }
  assert.ok(parseCredentialIndex(ok(Array.from({ length: MAX_INDEX_ENTRIES }, (_, i) => entry({ connection_id: `connection.c${i}` })))).ok, 'exactly 256 entries');
});

test('index file: symlink, FIFO, invalid UTF-8, oversize and malformed JSON are invalid, never repaired', async (t) => {
  const dir = await tempDir(t, 'index');
  const path = join(dir, CREDENTIAL_INDEX_FILE);
  assert.equal((await readCredentialIndex(dir)).kind, 'missing');
  const target = join(dir, 'real.json');
  await writeFile(target, JSON.stringify({ format: '1', connections: [] }));
  await symlink(target, path);
  const linked = await readCredentialIndex(dir);
  assert.equal(linked.kind, 'invalid');
  assert.match((linked as { problem: { message: string } }).problem.message, /symbolic link.*loom connections reset --confirm removes it/);
  await unlink(path);
  mkfifo(path);
  assert.equal((await readCredentialIndex(dir)).kind, 'invalid', 'a FIFO is not read (no hang)');
  await unlink(path);
  for (const bytes of [Buffer.from([0x7b, 0xff, 0x7d]), Buffer.from('{"format":"1",'), Buffer.alloc(1024 * 1024 + 1, 0x20)]) {
    await writeFile(path, bytes);
    assert.equal((await readCredentialIndex(dir)).kind, 'invalid');
    assert.ok((await readFile(path)).equals(bytes), 'left as it was');
  }
});

// ---------------------------------------------------------------------------------------------
// record / forget / reset against an installed signed pack

async function installed(t: TestContext, pack?: string): Promise<string> {
  const dataDir = await trustedDataDir(t, [signer]);
  await installPack(pack ?? (await activatablePack(t, signer, 1)), dataDir);
  return dataDir;
}

const obs = (connection_id: string, over: Partial<Observation> = {}): Observation => ({ connection_id, result: 'verified', capabilities: [], limitations: [], ...over });
const jiraVerified = (over: Partial<Observation> = {}): Observation => obs('connection.jira', { observed_resource: 'EXAMPLE_JIRA_RESOURCE', capabilities: ['jira.read', 'jira.write'], ...over });
const figmaVerified = (over: Partial<Observation> = {}): Observation => obs('connection.figma', { observed_resource: 'EXAMPLE_FIGMA_RESOURCE', seat: 'full', capabilities: ['figma.read', 'figma.write'], ...over });

/** A finished profile (team product, role role.qa, optionally more) for the installed example pack. */
async function finishProfile(dataDir: string, over: { collaborating_teams?: string[]; secondary_roles?: string[]; assigned_projects?: string[] } = {}): Promise<void> {
  for (const answer of [
    { step: 'team', primary_team: 'product', collaborating_teams: over.collaborating_teams ?? [] },
    { step: 'role', primary_role: 'role.qa', secondary_roles: over.secondary_roles ?? [] },
    ...(over.assigned_projects !== undefined ? [{ step: 'projects', skip: false, assigned_projects: over.assigned_projects, responsibilities: [] }] : []),
  ] as StepAnswer[]) {
    const r = await answerStep(dataDir, answer);
    assert.equal(r.status, 'saved', JSON.stringify(r.errors));
  }
  assert.equal((await finishSetup(dataDir)).status, 'finished');
}

async function indexBytes(dataDir: string): Promise<Buffer | null> {
  return readFile(join(dataDir, CREDENTIAL_INDEX_FILE)).catch(() => null);
}

test('record writes a Host observation: fixed fields, 0600, resource compared trimmed and case-insensitively', async (t) => {
  const dataDir = await installed(t);
  const r = await recordObservation(dataDir, jiraVerified({ observed_resource: 'example_jira_resource', account: 'dev@example.com' }), NOW);
  assert.equal(r.status, 'recorded', JSON.stringify(r.errors));
  assert.equal(r.connection?.state, 'CONNECTED');
  assert.equal(r.connection?.verification, 'verified');
  const file = join(dataDir, CREDENTIAL_INDEX_FILE);
  assert.equal((await stat(file)).mode & 0o777, 0o600);
  const index = JSON.parse(await readFile(file, 'utf8')) as CredentialIndex;
  assert.deepEqual(index, {
    format: '1',
    connections: [
      {
        organization_id: ORG,
        connection_id: 'connection.jira',
        provider: 'jira',
        resource: 'EXAMPLE_JIRA_RESOURCE',
        auth_mode: 'user_oauth',
        channel: 'host',
        store_ref: null,
        result: 'verified',
        granted_capabilities: ['jira.read', 'jira.write'],
        limitations: [],
        account: 'dev@example.com',
        verified_at: NOW.toISOString(),
        verified_by: 'host',
      },
    ],
  });
  // A later observation replaces the earlier one (one entry per connection).
  const later = await recordObservation(dataDir, obs('connection.jira', { result: 'needs_consent' }), new Date(NOW.getTime() + 1000));
  assert.equal(later.connection?.state, 'NEEDS_CONSENT');
  const after = JSON.parse(await readFile(file, 'utf8')) as CredentialIndex;
  assert.equal(after.connections.length, 1);
  assert.deepEqual([after.connections[0]?.result, after.connections[0]?.granted_capabilities], ['needs_consent', []]);
});

test('figma seat rule: full may grant write; dev, collab and view at most read; view and collab add the low-quota limitation', async (t) => {
  const dataDir = await installed(t);
  const full = await recordObservation(dataDir, figmaVerified(), NOW);
  assert.deepEqual([full.status, full.connection?.state, full.connection?.seat, full.connection?.limitations], ['recorded', 'CONNECTED', 'full', []]);
  const dev = await recordObservation(dataDir, figmaVerified({ seat: 'dev', capabilities: ['figma.read'] }), NOW);
  assert.deepEqual([dev.connection?.state, dev.connection?.limitations, dev.connection?.reasons], ['LIMITED', [], ['capability_not_granted:figma.write']]);
  for (const seat of ['view', 'collab'] as const) {
    const r = await recordObservation(dataDir, figmaVerified({ seat, capabilities: ['figma.read'] }), NOW);
    assert.deepEqual([r.connection?.state, r.connection?.limitations], ['LIMITED', ['figma_low_call_quota']], seat);
    const given = await recordObservation(dataDir, figmaVerified({ seat, capabilities: ['figma.read'], limitations: ['figma_low_call_quota'] }), NOW);
    assert.deepEqual(given.connection?.limitations, ['figma_low_call_quota'], 'not added twice');
  }
  for (const seat of ['dev', 'collab', 'view'] as const) {
    const before = await indexBytes(dataDir);
    const r = await recordObservation(dataDir, figmaVerified({ seat }), NOW);
    assert.deepEqual([r.status, r.errors.map((e) => e.rule)], ['refused', ['seat_insufficient']], seat);
    assert.deepEqual(await indexBytes(dataDir), before);
  }
});

test('record refuses, and writes nothing, for every listed reason', async (t) => {
  const dataDir = await installed(t);
  const cases: Array<[string, Observation, string[]]> = [
    ['unknown connection', jiraVerified({ connection_id: 'connection.gitlab' }), ['connection_unknown']],
    ['user_oauth not allowed (github: personal_auth, managed_read_token)', obs('connection.github', { observed_resource: 'EXAMPLE_GITHUB_RESOURCE' }), ['auth_mode_not_allowed']],
    ['verified without observed resource', jiraVerified({ observed_resource: undefined as unknown as string }), ['observed_resource_required']],
    ['observed resource differs', jiraVerified({ observed_resource: 'OTHER_SITE' }), ['resource_mismatch']],
    ['unknown capability', jiraVerified({ capabilities: ['jira.admin'] }), ['capability_unknown']],
    ['capability not declared by this connection', jiraVerified({ capabilities: ['slack.read'] }), ['capability_not_declared']],
    ['duplicate capability', jiraVerified({ capabilities: ['jira.read', 'jira.read'] }), ['duplicate_value']],
    ['seat on a non-figma connection', jiraVerified({ seat: 'full' }), ['seat_not_applicable']],
    ['figma verified without a seat', figmaVerified({ seat: undefined as unknown as 'full', capabilities: ['figma.read'] }), ['seat_required']],
    ['figma.write with a dev seat', figmaVerified({ seat: 'dev' }), ['seat_insufficient']],
    ['unsafe account', jiraVerified({ account: 'a\u202eb' }), ['text_invalid']],
    ['multi-line account', jiraVerified({ account: 'a\nb' }), ['text_invalid']],
    ['over-long observed resource', jiraVerified({ observed_resource: 'x'.repeat(201) }), ['text_invalid']],
    ['bad limitation code', jiraVerified({ limitations: ['Has Spaces'] }), ['limitation_invalid']],
    ['too many limitations', jiraVerified({ limitations: Array.from({ length: 17 }, (_, i) => `l${i}`) }), ['too_many_values']],
    ['grants on a non-verified result', obs('connection.jira', { result: 'needs_consent', capabilities: ['jira.read'] }), ['observation_not_verified']],
    ['verified without any capability (it would grant nothing)', obs('connection.jira', { observed_resource: 'EXAMPLE_JIRA_RESOURCE' }), ['capability_required']],
  ];
  for (const [name, o, expected] of cases) {
    const clean = Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as unknown as Observation;
    const r = await recordObservation(dataDir, clean, NOW);
    assert.equal(r.status, 'refused', name);
    assert.deepEqual(r.errors.map((e) => e.rule), expected, name);
    assert.equal(await indexBytes(dataDir), null, `${name}: nothing written`);
  }

  // A Core-verified credential is never replaced by an observation (CPS/05).
  const local = { format: '1', connections: [coreEntry({ connection_id: 'connection.jira', provider: 'jira', resource: 'EXAMPLE_JIRA_RESOURCE', auth_mode: 'api_key', granted_capabilities: ['jira.read'] })] };
  await writeFile(join(dataDir, CREDENTIAL_INDEX_FILE), JSON.stringify(local));
  let before = await indexBytes(dataDir);
  const core = await recordObservation(dataDir, jiraVerified(), NOW);
  assert.deepEqual(core.errors.map((e) => e.rule), ['existing_core_credential']);
  assert.deepEqual(await indexBytes(dataDir), before);

  // An invalid index is never overwritten.
  await writeFile(join(dataDir, CREDENTIAL_INDEX_FILE), '{"format":"1","connections":[],"x":1}');
  before = await indexBytes(dataDir);
  const invalid = await recordObservation(dataDir, jiraVerified(), NOW);
  assert.deepEqual(invalid.errors.map((e) => e.rule), ['index_invalid']);
  assert.deepEqual(await indexBytes(dataDir), before);
  assert.equal((await forgetConnection(dataDir, 'connection.jira', noStore)).status, 'refused');
  assert.deepEqual(await indexBytes(dataDir), before);

  // A full index takes no new entry (another organization's 256 entries fill it).
  const full = { format: '1', connections: Array.from({ length: MAX_INDEX_ENTRIES }, (_, i) => entry({ organization_id: 'other-company', connection_id: `connection.c${i}` })) };
  await writeFile(join(dataDir, CREDENTIAL_INDEX_FILE), JSON.stringify(full));
  before = await indexBytes(dataDir);
  assert.deepEqual((await recordObservation(dataDir, jiraVerified(), NOW)).errors.map((e) => e.rule), ['index_full']);
  assert.deepEqual(await indexBytes(dataDir), before);
});

test('a pack resource that cannot be stored is refused; a mode the pack removed or a changed resource no longer counts', async (t) => {
  const hostile = await activatableVariant(t, signer, 1, (dir) => mutateModule(dir, 'connection.docs', (m) => void ((m.data as { resource: string }).resource = 'DOCS\u202eEVIL')));
  const dataDir = await installed(t, hostile);
  const r = await recordObservation(dataDir, obs('connection.docs', { observed_resource: 'DOCS\u202eEVIL', capabilities: ['docs.read'] }), NOW);
  assert.deepEqual(r.errors.map((e) => e.rule).sort(), ['resource_unusable', 'text_invalid']);
  assert.equal(await indexBytes(dataDir), null);

  // Record against release 1, then the pack changes the resource (release 2) and the mode (release 3).
  const data = await installed(t);
  assert.equal((await recordObservation(data, jiraVerified(), NOW)).status, 'recorded');
  await installPack(await activatableVariant(t, signer, 2, (dir) => mutateModule(dir, 'connection.jira', (m) => void ((m.data as { resource: string }).resource = 'NEW_JIRA_SITE'))), data);
  let jira = (await connectionsStatus(data, NOW)).connections.find((c) => c.id === 'connection.jira');
  assert.deepEqual([jira?.state, jira?.reasons], ['UNCONFIGURED', ['resource_changed']]);
  await installPack(await activatableVariant(t, signer, 3, (dir) => mutateModule(dir, 'connection.jira', (m) => void ((m.data as { auth_modes: string[] }).auth_modes = ['api_key']))), data);
  jira = (await connectionsStatus(data, NOW)).connections.find((c) => c.id === 'connection.jira');
  assert.deepEqual([jira?.state, jira?.reasons, jira?.next_action], ['POLICY_DENIED', ['recorded_auth_mode_not_usable:user_oauth'], 'enter_credential']);
});

test('other organizations: entries kept unchanged across record and forget, never used for the active pack', async (t) => {
  const dataDir = await installed(t);
  const foreign = [entry({ organization_id: 'other-company' }), coreEntry({ organization_id: 'other-company' })];
  await writeFile(join(dataDir, CREDENTIAL_INDEX_FILE), JSON.stringify({ format: '1', connections: foreign }));
  const status = await connectionsStatus(dataDir, NOW);
  assert.equal(status.connections.find((c) => c.id === 'connection.jira')?.state, 'UNCONFIGURED');
  assert.deepEqual(status.index, { file: 'ok', entries: 0, other_organizations: 2 });
  assert.equal((await recordObservation(dataDir, jiraVerified(), NOW)).status, 'recorded');
  const read = async () => (JSON.parse(await readFile(join(dataDir, CREDENTIAL_INDEX_FILE), 'utf8')) as CredentialIndex).connections;
  assert.deepEqual((await read()).filter((e) => e.organization_id === 'other-company'), foreign);
  const forgot = await forgetConnection(dataDir, 'connection.jira', noStore);
  assert.equal(forgot.status, 'forgotten');
  assert.match(forgot.notes[0] as string, /does not log out of or revoke anything at the provider/);
  assert.deepEqual(await read(), foreign);
  assert.equal((await forgetConnection(dataDir, 'connection.jira', noStore)).status, 'unchanged');
  // reset removes the whole index, so also the other organization's secret it references (and
  // looks for one LOOM may have left for the active pack's github connection).
  const store = new FakeStore();
  store.secrets.set('other-company/connection.github', 'FAKE-SECRET-other');
  const reset = await resetIndex(dataDir, { store });
  assert.deepEqual([reset.status, reset.removed, store.ops()], ['reset', [CREDENTIAL_INDEX_FILE], ['delete other-company/connection.github', 'available', 'delete example-company/connection.github']]);
  assert.equal(store.secrets.size, 0);
  assert.equal(await indexBytes(dataDir), null);
  assert.deepEqual((await resetIndex(dataDir, { store: new FakeStore() })).removed, []);
  await mkdir(join(dataDir, CREDENTIAL_INDEX_FILE));
  assert.equal((await resetIndex(dataDir, { store: new FakeStore() })).status, 'rejected', 'a directory in its place is not removed');
});

test('stale verification through setup: a required connection checked 8 days ago is unverified (PARTIAL)', async (t) => {
  const dataDir = await installed(t);
  await finishProfile(dataDir);
  const old = new Date(NOW.getTime() - 8 * DAY);
  assert.equal((await recordObservation(dataDir, jiraVerified(), old)).status, 'recorded');
  assert.equal((await recordObservation(dataDir, obs('connection.slack', { observed_resource: 'EXAMPLE_SLACK_RESOURCE', capabilities: ['slack.read', 'slack.notify'] }), old)).status, 'recorded');
  const fresh = setupView(await readInputs(dataDir, old)).steps.find((s) => s.id === 'connections');
  assert.deepEqual(fresh?.connections?.filter((c) => c.required).map((c) => c.state), ['verified', 'verified']);
  const later = setupView(await readInputs(dataDir, NOW)).steps.find((s) => s.id === 'connections');
  assert.deepEqual(later?.connections?.filter((c) => c.required).map((c) => [c.state, c.connection_state, c.stale, c.next_action]), [
    ['unverified', 'CONNECTED', true, 'reverify'],
    ['unverified', 'CONNECTED', true, 'reverify'],
  ]);
  const completion = (await connectionsStatus(dataDir, NOW)).completion;
  assert.equal(completion?.state, 'PARTIAL', 'unverified required connections do not block, but are stated');
  assert.equal(completion?.reasons.length, 2);
  const capabilities = await capabilityReport(dataDir, 'process.handoff', NOW);
  assert.equal(capabilities.capabilities.find((c) => c.capability === 'jira.read')?.status, 'unverified');
  assert.equal(capabilities.process?.readiness, 'blocked', 'jira.read is required with fallback block; unverified is not available');
});

// ---------------------------------------------------------------------------------------------
// CLI

const cli = (dataDir: string, ...args: string[]): Promise<LoomRun> => runLoom(CLI_SOURCE, [...args, '--data-dir', dataDir, '--json']);

test('CLI contract: JSON on every path, exit codes, usage errors and unknown flags', async (t) => {
  const empty = await tempDir(t, 'data');
  for (const args of [['connections', 'status'], ['capability', 'show'], ['connections', 'record', 'connection.jira', '--result', 'needs_consent'], ['connections', 'forget', 'connection.jira', '--confirm']]) {
    const r = await cli(empty, ...args);
    assert.deepEqual([r.code, r.json?.status], [1, 'no_pack'], args.join(' '));
  }
  assert.equal((await cli(empty, 'connections', 'reset', '--confirm')).json.status, 'reset', 'reset needs no pack');

  const dataDir = await installed(t);
  for (const args of [
    ['connections'],
    ['connections', 'frobnicate'],
    ['connections', 'status', 'extra'],
    ['connections', 'status', '--confirm'],
    ['connections', 'record'],
    ['connections', 'record', 'connection.jira'],
    ['connections', 'record', 'connection.jira', '--result', 'expired'],
    ['connections', 'record', 'connection.jira', '--result', 'verified', '--seat', 'owner'],
    ['connections', 'record', 'connection.jira', '--result', 'verified', '--style', 'summary'],
    ['connections', 'record', 'connection.jira', 'extra', '--result', 'verified'],
    ['connections', 'forget', 'connection.jira'],
    ['connections', 'forget', '--confirm'],
    ['connections', 'reset'],
    ['connections', 'reset', '--confirm', '--process', 'x'],
    ['capability'],
    ['capability', 'list'],
    ['capability', 'show', 'extra'],
    ['capability', 'show', '--process', ''],
    ['capability', 'show', '--capability', 'jira.read'],
    ['connections', 'status', '--bogus'],
  ]) {
    const r = await cli(dataDir, ...args);
    assert.equal(r.code, 2, `${args.join(' ')}: ${r.stdout}`);
    assert.equal(r.json?.status, 'error', args.join(' '));
    assert.equal(r.json.error.kind, 'usage', args.join(' '));
  }

  const status = await cli(dataDir, 'connections', 'status');
  assert.equal(status.code, 0);
  assert.equal(status.json.status, 'ok');
  assert.deepEqual(Object.keys(status.json).sort(), ['completion', 'completion_unavailable', 'connections', 'errors', 'index', 'pack', 'status']);
  assert.deepEqual(Object.keys(status.json.connections[0]).sort(), [
    'account', 'allow_deferred', 'auth_modes', 'capabilities', 'credential_ref', 'expires_at', 'granted_capabilities', 'id', 'limitations', 'next_action', 'provider',
    'reasons', 'required', 'resource', 'reuse_existing', 'seat', 'stale', 'state', 'verification', 'verified_at', 'verified_by',
  ]);
  const github = status.json.connections.find((c: { id: string }) => c.id === 'connection.github');
  assert.deepEqual(github.auth_modes, [
    { mode: 'personal_auth', classification: 'usable', channel: 'local' },
    { mode: 'managed_read_token', classification: 'policy_denied', channel: 'credential_pack' },
  ]);
  assert.deepEqual([github.state, github.next_action, github.credential_ref], ['UNCONFIGURED', 'enter_credential', 'github-company-read']);
  assert.deepEqual([status.json.completion, status.json.completion_unavailable], [null, 'no_profile'], 'READY needs the profile (CPS/06)');

  const refused = await cli(dataDir, 'connections', 'record', 'connection.jira', '--result', 'verified', '--observed-resource', 'OTHER');
  assert.deepEqual([refused.code, refused.json.status, refused.json.errors[0].rule], [1, 'refused', 'resource_mismatch']);
  const recorded = await cli(dataDir, 'connections', 'record', 'connection.jira', '--result', 'verified', '--observed-resource', '  EXAMPLE_JIRA_RESOURCE ', '--capability', 'jira.read', '--account', ' dev@example.com ');
  assert.deepEqual([recorded.code, recorded.json.status, recorded.json.connection.state, recorded.json.connection.account], [0, 'recorded', 'LIMITED', 'dev@example.com']);
  const human = await runLoom(CLI_SOURCE, ['connections', 'status', '--data-dir', dataDir]);
  assert.equal(human.code, 0);
  assert.match(human.stdout, /connection\.jira \(jira, required\): LIMITED; next: none/);
  assert.match(human.stdout, /Completion: not computed \(no_profile\)/);

  const shown = await cli(dataDir, 'capability', 'show', '--process', 'process.handoff');
  assert.equal(shown.code, 0);
  assert.equal(shown.json.capabilities.length, 10);
  assert.deepEqual([shown.json.process.id, shown.json.process.readiness, shown.json.process.skipped], ['process.handoff', 'degraded', ['figma.read']]);
  for (const [id, rule] of [['process.nope', 'process_unknown'], ['connection.jira', 'not_a_process']]) {
    const r = await cli(dataDir, 'capability', 'show', '--process', id as string);
    assert.deepEqual([r.code, r.json.status, r.json.errors[0].rule], [1, 'rejected', rule]);
  }

  const forgot = await cli(dataDir, 'connections', 'forget', 'connection.jira', '--confirm');
  assert.deepEqual([forgot.code, forgot.json.status], [0, 'forgotten']);
  await writeFile(join(dataDir, CREDENTIAL_INDEX_FILE), 'not json');
  const broken = await cli(dataDir, 'connections', 'status');
  assert.deepEqual([broken.code, broken.json.status, broken.json.errors[0].rule], [1, 'index_invalid', 'data_file_invalid']);
  assert.equal(broken.json.connections.length, 5, 'connections are still listed, as unrecorded');
  assert.match(broken.json.errors[0].message, /loom connections reset --confirm removes it/);
  const setup = await cli(dataDir, 'setup', 'status');
  assert.equal(setup.code, 0, 'the setup files are fine');
  assert.ok(setup.json.errors.some((e: { message: string }) => e.message.includes(CREDENTIAL_INDEX_FILE)));
  assert.equal((await cli(dataDir, 'capability', 'show')).json.status, 'index_invalid');
  // reset of an installed pack also clears what LOOM may have left in the secure store for github:
  // in-process with a fake store (a subprocess would reach the real one).
  const reset = await runLoomInProcess(['connections', 'reset', '--confirm', '--data-dir', dataDir, '--json'], fakeDeps().deps);
  assert.deepEqual([reset.code, reset.json.status, reset.json.removed], [0, 'reset', [CREDENTIAL_INDEX_FILE]]);
  assert.equal((await cli(dataDir, 'connections', 'status')).json.status, 'ok');
});

test('CLI output escapes hostile text from the pack and from arguments', async (t) => {
  const hidden = '\u202e\u200b\u2028\u0007';
  const pack = await activatableVariant(t, signer, 1, (dir) => mutateModule(dir, 'connection.docs', (m) => void ((m.data as { resource: string }).resource = `DOCS${hidden}`)));
  const dataDir = await installed(t, pack);
  const raw = /[\u202e\u200b\u2028\u0007]/u;
  const runs = [
    await cli(dataDir, 'connections', 'status'),
    await runLoom(CLI_SOURCE, ['connections', 'status', '--data-dir', dataDir]),
    await cli(dataDir, 'connections', 'record', `connection.x${hidden}`, '--result', 'needs_consent'),
    await runLoom(CLI_SOURCE, ['connections', 'record', `connection.x${hidden}`, '--result', 'needs_consent', '--data-dir', dataDir]),
    await cli(dataDir, 'connections', 'record', 'connection.jira', '--result', 'verified', '--observed-resource', 'EXAMPLE_JIRA_RESOURCE', '--capability', `jira.read${hidden}`),
    await cli(dataDir, 'capability', 'show', '--process', `p${hidden}`),
  ];
  for (const r of runs) assert.ok(!raw.test(r.stdout), r.stdout.slice(0, 300));
  const docs = runs[0]?.json.connections.find((c: { id: string }) => c.id === 'connection.docs');
  assert.equal(docs.resource, `DOCS${hidden}`, 'JSON keeps the exact value');
  assert.match(runs[1]?.stdout ?? '', /DOCS\\u202e\\u200b\\u2028\\u0007/);
  assert.equal(runs[2]?.json.errors[0].rule, 'connection_unknown');
  assert.equal(runs[4]?.json.errors[0].rule, 'capability_unknown');
});

test('end to end with a signed pack: setup status and finish follow recorded connections to READY', async (t) => {
  // GitHub also allows a Host connection here, so every connection can be recorded.
  const pack = await activatableVariant(t, signer, 1, (dir) => mutateModule(dir, 'connection.github', (m) => void ((m.data as { auth_modes: string[] }).auth_modes = ['user_oauth', 'personal_auth'])));
  const dataDir = await trustedDataDir(t, [signer]);
  assert.equal((await cli(dataDir, 'pack', 'import', pack)).json.status, 'activated');
  for (const args of [
    ['setup', 'answer', 'team', '--primary-team', 'product'],
    ['setup', 'answer', 'role', '--primary-role', 'role.qa'],
  ]) assert.equal((await cli(dataDir, ...args)).json.status, 'saved');
  const record = async (id: string, resource: string, ...extra: string[]) => {
    const r = await cli(dataDir, 'connections', 'record', id, '--result', 'verified', '--observed-resource', resource, ...extra);
    assert.equal(r.json.status, 'recorded', r.stdout);
    return r;
  };
  const completion = async () => (await cli(dataDir, 'setup', 'status')).json;

  const finished = await cli(dataDir, 'setup', 'finish');
  assert.equal(finished.json.completion.state, 'NEEDS_REQUIRED_CONNECTION');
  await record('connection.jira', 'EXAMPLE_JIRA_RESOURCE', '--capability', 'jira.read', '--capability', 'jira.write');
  assert.equal((await completion()).completion.state, 'NEEDS_REQUIRED_CONNECTION', 'slack is still missing');
  await record('connection.slack', 'EXAMPLE_SLACK_RESOURCE', '--capability', 'slack.read', '--capability', 'slack.notify');
  let s = await completion();
  assert.equal(s.completion.state, 'READY', 'CPS/06: optional services may stay unconnected');
  assert.deepEqual(s.completion.reasons, []);
  assert.equal(s.completion.limitations.length, 3, 'github, figma and docs are optional and not connected: stated as limitations');
  assert.equal(s.steps.find((x: { id: string }) => x.id === 'connections').state, 'done', 'no required connection is outstanding');

  await record('connection.github', 'EXAMPLE_GITHUB_RESOURCE', '--capability', 'github.read', '--capability', 'github.write');
  await record('connection.docs', 'EXAMPLE_DOCS_RESOURCE', '--capability', 'docs.read', '--capability', 'docs.write');
  await record('connection.figma', 'EXAMPLE_FIGMA_RESOURCE', '--seat', 'full', '--capability', 'figma.read', '--capability', 'figma.write', '--account', 'designer@example.com');
  s = await completion();
  assert.deepEqual([s.completion.state, s.completion.reasons, s.completion.limitations], ['READY', [], []]);
  assert.equal(s.steps.find((x: { id: string }) => x.id === 'connections').state, 'done');
  assert.equal((await cli(dataDir, 'guide', 'show')).json.completion.state, 'READY');
  const human = await runLoom(CLI_SOURCE, ['setup', 'status', '--data-dir', dataDir]);
  assert.match(human.stdout, /Completion: READY/);
  assert.match(human.stdout, /connection\.figma \(figma, optional\): CONNECTED; next: none/);
  assert.equal((await cli(dataDir, 'capability', 'show', '--process', 'process.handoff')).json.process.readiness, 'ready');

  // A view seat limits the optional Figma connection: still READY, with the limitation stated.
  await record('connection.figma', 'EXAMPLE_FIGMA_RESOURCE', '--seat', 'view', '--capability', 'figma.read');
  s = await completion();
  assert.equal(s.completion.state, 'READY');
  assert.deepEqual(s.completion.limitations, ['optional connection connection.figma (figma) works with limits: figma.write not granted, figma_low_call_quota']);
  const again = await cli(dataDir, 'setup', 'finish');
  assert.deepEqual([again.json.status, again.json.completion.state], ['unchanged', 'READY']);

  // Forgetting a required connection brings it back to NEEDS_REQUIRED_CONNECTION; the profile is untouched.
  const profile = await readFile(join(dataDir, 'profile.json'), 'utf8');
  assert.equal((await cli(dataDir, 'connections', 'forget', 'connection.slack', '--confirm')).json.status, 'forgotten');
  assert.equal((await completion()).completion.state, 'NEEDS_REQUIRED_CONNECTION');
  assert.equal(await readFile(join(dataDir, 'profile.json'), 'utf8'), profile);
  const index = await readFile(join(dataDir, CREDENTIAL_INDEX_FILE), 'utf8');
  assert.ok(!/token|secret|password/i.test(index), 'the index holds no secret-like field');
});

// ---------------------------------------------------------------------------------------------
// Overrides: connections and processes as they apply to the user's work

/** Adds `<id>.<suffix>`, an override of root `id` (whose `fields` become overridable) setting `data`. */
async function addOverride(dir: string, id: string, fields: string[], data: Record<string, unknown>, scope: PackModule['scope'] = { type: 'team', ref: 'product' }, suffix = 'product'): Promise<void> {
  await mutateModule(dir, id, (m) => void (m.overridable_fields = [...new Set([...(m.overridable_fields ?? []), ...fields])]));
  const { overridable_fields: _fields, ...root } = await readModule(dir, id);
  await writeModule(dir, { ...root, id: `${id}.${suffix}`, scope, required: [...root.required, id], override_of: id, data: { ...root.data, ...data } });
}

/**
 * Team product narrows connection.jira (no jira.write), connection.docs (no Host mode) and
 * connection.figma (required, not deferrable), and makes figma.read a required capability of
 * process.handoff (its fallback entry removed: block). GitHub also allows a Host connection.
 */
function overridePack(t: TestContext, extra?: (dir: string) => Promise<void>): Promise<string> {
  return activatableVariant(t, signer, 1, async (dir) => {
    await mutateModule(dir, 'connection.github', (m) => void ((m.data as { auth_modes: string[] }).auth_modes = ['user_oauth', 'personal_auth']));
    await mutateModule(dir, 'connection.docs', (m) => void ((m.data as { auth_modes: string[] }).auth_modes = ['user_oauth', 'api_key']));
    await addOverride(dir, 'connection.jira', ['/data/capabilities'], { capabilities: ['jira.read'] });
    await addOverride(dir, 'connection.docs', ['/data/auth_modes'], { auth_modes: ['api_key'] });
    await addOverride(dir, 'connection.figma', ['/data/required', '/data/allow_deferred'], { required: true, allow_deferred: false });
    await addOverride(dir, 'process.handoff', ['/data/required_capabilities', '/data/optional_capabilities', '/data/fallback'], {
      required_capabilities: ['jira.read', 'slack.notify', 'figma.read'],
      optional_capabilities: [],
      fallback: { 'slack.notify': 'draft', 'jira.read': 'block' },
    });
    await extra?.(dir);
  });
}

const hostEntry = (id: string, provider: IndexEntry['provider'], granted: IndexEntry['granted_capabilities']): IndexEntry =>
  entry({ connection_id: id, provider, resource: `EXAMPLE_${provider.toUpperCase()}_RESOURCE`, granted_capabilities: granted });
const writeIndex = (dataDir: string, entries: IndexEntry[]): Promise<void> => writeFile(join(dataDir, CREDENTIAL_INDEX_FILE), JSON.stringify({ format: '1', connections: entries }));
const slackVerified = obs('connection.slack', { observed_resource: 'EXAMPLE_SLACK_RESOURCE', capabilities: ['slack.read', 'slack.notify'] });
const capability = (r: { capabilities: Array<{ capability: string; status: string; declared_by: string[] }> }, id: string) => r.capabilities.find((c) => c.capability === id);

test('a team override narrows connections for the user in that team: record, status, setup and capability show all use it', async (t) => {
  const dataDir = await installed(t, await overridePack(t));
  await finishProfile(dataDir);
  const rules = (r: { errors: Array<{ rule: string }> }): string[] => r.errors.map((e) => e.rule);

  // Host observations the team's connection does not allow are refused.
  const docs = await recordObservation(dataDir, obs('connection.docs', { observed_resource: 'EXAMPLE_DOCS_RESOURCE', capabilities: ['docs.read'] }), NOW);
  assert.deepEqual(rules(docs), ['auth_mode_not_allowed']);
  assert.deepEqual(rules(await recordObservation(dataDir, jiraVerified(), NOW)), ['capability_not_declared'], 'jira.write is not declared for team product');
  const jira = await recordObservation(dataDir, jiraVerified({ capabilities: ['jira.read'] }), NOW);
  assert.deepEqual([jira.status, jira.connection?.state, jira.connection?.capabilities], ['recorded', 'CONNECTED', ['jira.read']]);
  assert.equal((await recordObservation(dataDir, slackVerified, NOW)).status, 'recorded');

  // figma is required and not deferrable for team product: NEEDS_REQUIRED_CONNECTION, not READY.
  let setup = setupView(await readInputs(dataDir, NOW));
  assert.equal(setup.completion?.state, 'NEEDS_REQUIRED_CONNECTION');
  assert.deepEqual(setup.completion?.reasons, ['required connection connection.figma (figma) is not connected']);
  assert.equal(setup.steps.find((s) => s.id === 'connections')?.state, 'pending');
  const status = await connectionsStatus(dataDir, NOW);
  assert.equal(status.completion?.state, 'NEEDS_REQUIRED_CONNECTION');
  const by = (id: string) => status.connections.find((c) => c.id === id);
  assert.deepEqual([by('connection.figma')?.required, by('connection.figma')?.allow_deferred], [true, false]);
  assert.deepEqual(by('connection.docs')?.auth_modes, [{ mode: 'api_key', classification: 'usable', channel: 'local' }]);
  assert.equal(capability(await capabilityReport(dataDir, undefined, NOW), 'jira.write')?.status, 'undeclared', 'the team removed jira.write');

  // Entries recorded earlier are judged against the applied connection (state rules 3 and 6).
  await writeIndex(dataDir, [hostEntry('connection.jira', 'jira', ['jira.read', 'jira.write']), hostEntry('connection.slack', 'slack', ['slack.read', 'slack.notify']), hostEntry('connection.docs', 'docs', ['docs.read'])]);
  const judged = await connectionsStatus(dataDir, NOW);
  const of = (id: string) => judged.connections.find((c) => c.id === id);
  assert.deepEqual([of('connection.jira')?.state, of('connection.jira')?.granted_capabilities], ['CONNECTED', ['jira.read']]);
  assert.deepEqual([of('connection.docs')?.state, of('connection.docs')?.reasons], ['POLICY_DENIED', ['recorded_auth_mode_not_usable:user_oauth']]);
  const shown = await capabilityReport(dataDir, undefined, NOW);
  assert.deepEqual([shown.basis, capability(shown, 'jira.write')?.status, capability(shown, 'docs.read')?.status], ['profile', 'undeclared', 'unavailable']);

  assert.equal((await recordObservation(dataDir, figmaVerified(), NOW)).status, 'recorded');
  setup = setupView(await readInputs(dataDir, NOW));
  assert.deepEqual([setup.completion?.state, setup.completion?.reasons], ['READY', []]);
  assert.equal(setup.steps.find((s) => s.id === 'connections')?.state, 'done');
});

test('a process override adds a required capability for the team; an override id is refused as --process', async (t) => {
  const dataDir = await installed(t, await overridePack(t));
  await finishProfile(dataDir);
  await writeIndex(dataDir, [hostEntry('connection.jira', 'jira', ['jira.read']), hostEntry('connection.slack', 'slack', ['slack.read', 'slack.notify'])]);
  const r = await capabilityReport(dataDir, 'process.handoff', NOW);
  assert.equal(r.process?.readiness, 'blocked', 'figma.read is required with fallback block for team product');
  assert.deepEqual(r.process?.capabilities.find((c) => c.capability === 'figma.read'), { capability: 'figma.read', required: true, status: 'unavailable', outcome: 'blocked', fallback: 'block', next_action: 'connect_in_host' });
  const engineering = await capabilityReport(dataDir, 'process.handoff', NOW, { team: 'engineering' });
  assert.deepEqual([engineering.status, engineering.process?.readiness, engineering.process?.skipped], ['ok', 'ready', ['figma.read']], 'the root applies to team engineering');

  const shown = await cli(dataDir, 'capability', 'show', '--process', 'process.handoff.product');
  assert.deepEqual([shown.code, shown.json.status, shown.json.process, shown.json.errors.map((e: { rule: string }) => e.rule)], [1, 'rejected', null, ['process_is_override']]);
});

test('without a usable profile, every override counts: the strictest merge', async (t) => {
  const dataDir = await installed(t, await overridePack(t));
  const status = await connectionsStatus(dataDir, NOW);
  assert.deepEqual([status.completion, status.completion_unavailable], [null, 'no_profile']);
  const by = (id: string) => status.connections.find((c) => c.id === id);
  assert.deepEqual(by('connection.jira')?.capabilities, ['jira.read']);
  assert.deepEqual(by('connection.docs')?.auth_modes.map((m) => m.mode), ['api_key']);
  assert.deepEqual([by('connection.figma')?.required, by('connection.figma')?.allow_deferred], [true, false]);
  assert.deepEqual((await recordObservation(dataDir, obs('connection.docs', { observed_resource: 'EXAMPLE_DOCS_RESOURCE', capabilities: ['docs.read'] }), NOW)).errors.map((e) => e.rule), ['auth_mode_not_allowed']);
  const r = await capabilityReport(dataDir, 'process.handoff', NOW);
  assert.deepEqual([r.basis, r.process?.readiness, r.process?.capabilities.find((c) => c.capability === 'figma.read')?.required], ['all_overrides', 'blocked', true]);
  // setup without a profile: steps follow the strict view, and no completion is given.
  const setup = setupView(await readInputs(dataDir, NOW));
  assert.equal(setup.completion, undefined);
  assert.equal(setup.steps.find((s) => s.id === 'connections')?.connections?.find((c) => c.id === 'connection.figma')?.required, true);
  assert.deepEqual((await cli(dataDir, 'capability', 'show', '--team', 'engineering')).json.errors.map((e: { rule: string }) => e.rule), ['scope_needs_profile']);
});

test('capability show --team/--project resolve exactly that work scope; across the profile it is the strictest of them', async (t) => {
  const dataDir = await installed(t, await overridePack(t));
  await finishProfile(dataDir);
  // The profile works in team product only; --team engineering asks about other work explicitly.
  // The CLI judges at the real time, so these entries are fresh now.
  const fresh = { verified_at: new Date().toISOString() };
  await writeIndex(dataDir, [{ ...hostEntry('connection.jira', 'jira', ['jira.read', 'jira.write']), ...fresh }, { ...hostEntry('connection.slack', 'slack', ['slack.read', 'slack.notify']), ...fresh }]);
  const show = (...args: string[]) => cli(dataDir, 'capability', 'show', ...args);
  const profileWide = await show();
  assert.deepEqual([profileWide.json.basis, capability(profileWide.json, 'jira.write')?.status], ['profile', 'undeclared']);
  const engineering = await show('--team', 'engineering', '--process', 'process.handoff');
  assert.equal(engineering.code, 0, engineering.stdout);
  assert.deepEqual([engineering.json.basis, engineering.json.scope.team, capability(engineering.json, 'jira.write')?.status, engineering.json.process.readiness], ['work', 'engineering', 'available', 'ready']);
  const project = await show('--project', 'project.example', '--process', 'process.handoff');
  assert.deepEqual([project.json.scope.team, project.json.scope.project, capability(project.json, 'jira.write')?.status, project.json.process.readiness], ['product', 'project.example', 'undeclared', 'blocked']);
  const human = await runLoom(CLI_SOURCE, ['capability', 'show', '--team', 'engineering', '--data-dir', dataDir]);
  assert.match(human.stdout, /Resolved for: team engineering; roles role\.qa/);
  for (const [args, rule] of [[['--team', 'nope'], 'scope_team_unknown'], [['--project', 'project.example', '--team', 'engineering'], 'scope_team_mismatch'], [['--project', 'nope'], 'scope_project_unknown']] as const) {
    const r = await show(...args);
    assert.deepEqual([r.code, r.json.status, r.json.errors.map((e: { rule: string }) => e.rule)], [1, 'rejected', [rule]], args.join(' '));
  }
  assert.equal((await show('--project', 'a', '--project', 'b')).code, 2);

  // A collaborating team is part of the profile's work: its narrowing applies profile-wide.
  const other = await installed(t, await overridePack(t));
  for (const answer of [
    { step: 'team', primary_team: 'engineering', collaborating_teams: ['product'] },
    { step: 'role', primary_role: 'role.qa', secondary_roles: [] },
  ] as StepAnswer[]) await answerStep(other, answer);
  await finishSetup(other);
  await writeIndex(other, [hostEntry('connection.jira', 'jira', ['jira.read', 'jira.write'])]);
  const strict = await capabilityReport(other, undefined, NOW);
  assert.deepEqual([strict.basis, capability(strict, 'jira.write')?.status], ['profile', 'undeclared']);
  assert.equal(capability(await capabilityReport(other, undefined, NOW, { team: 'engineering' }), 'jira.write')?.status, 'available');
});

test('a rejected resolution is a problem and the connection is not verified; nothing falls back to the root', async (t) => {
  // A role override that sets the capabilities the team override also sets, to another value.
  const pack = await overridePack(t, (dir) => addOverride(dir, 'connection.jira', [], { capabilities: ['jira.write'] }, { type: 'role', ref: 'role.qa' }, 'qa'));
  const dataDir = await installed(t, pack);
  await finishProfile(dataDir);
  await writeIndex(dataDir, [hostEntry('connection.jira', 'jira', ['jira.read', 'jira.write'])]);
  const status = await connectionsStatus(dataDir, NOW);
  const jira = status.connections.find((c) => c.id === 'connection.jira');
  assert.deepEqual([jira?.state, jira?.verification, jira?.reasons, jira?.next_action], ['INVALID', 'missing', ['resolution_rejected'], 'ask_administrator']);
  assert.deepEqual(status.errors.map((e) => e.rule), ['connection_resolution_rejected']);
  assert.match(status.errors[0]?.message ?? '', /connection\.jira cannot be resolved for your work scope \(.*role override.*\)/);
  assert.equal(status.completion?.state, 'NEEDS_REQUIRED_CONNECTION');
  assert.equal(status.completion?.reasons[0], 'required connection connection.jira (jira) cannot be resolved for your work scope; ask your administrator');
  assert.deepEqual((await recordObservation(dataDir, jiraVerified({ capabilities: ['jira.read'] }), NOW)).errors.map((e) => e.rule), ['connection_resolution_rejected']);
  const setup = setupView(await readInputs(dataDir, NOW));
  assert.ok(setup.errors.some((e) => e.rule === 'connection_resolution_rejected'));
  assert.equal(capability(await capabilityReport(dataDir, undefined, NOW), 'jira.read')?.status, 'undeclared', 'the strictest declaration, never the root');
});

test('a capability counts only on a connection of its own provider (state, record, index, capability show)', async (t) => {
  // connection.slack declares capabilities of other providers too.
  const pack = await activatableVariant(t, signer, 1, (dir) => mutateModule(dir, 'connection.slack', (m) => void ((m.data as { capabilities: string[] }).capabilities = ['slack.read', 'slack.notify', 'github.write', 'figma.write'])));
  const dataDir = await installed(t, pack);
  const foreign = await recordObservation(dataDir, obs('connection.slack', { observed_resource: 'EXAMPLE_SLACK_RESOURCE', capabilities: ['slack.read', 'github.write', 'figma.write'] }), NOW);
  assert.deepEqual(foreign.errors.map((e) => e.rule), ['capability_other_provider', 'capability_other_provider']);
  assert.equal(await indexBytes(dataDir), null);
  const own = await recordObservation(dataDir, slackVerified, NOW);
  assert.deepEqual([own.connection?.state, own.connection?.granted_capabilities, own.connection?.reasons], ['CONNECTED', ['slack.read', 'slack.notify'], []]);
  // slack's declaration is ignored: only the connection of the right provider declares each one.
  const shown = await capabilityReport(dataDir, undefined, NOW);
  assert.deepEqual(capability(shown, 'github.write')?.declared_by, ['connection.github']);
  assert.deepEqual(capability(shown, 'figma.write')?.declared_by, ['connection.figma']);
  const statuses = capabilityStatus([withState('connection.slack', ['slack.read', 'figma.write'], { state: 'CONNECTED', granted_capabilities: ['slack.read', 'figma.write'] }, 'slack')]);
  assert.deepEqual(statuses.find((s) => s.capability === 'figma.write'), { capability: 'figma.write', status: 'undeclared', declared_by: [], granted_by: [], next_action: null });

  // Pure: a foreign declared capability is neither granted nor missing; the index rejects a foreign grant.
  const s = connectionState(conn({ capabilities: ['jira.read', 'figma.write'] }), entry({ granted_capabilities: ['jira.read'] }), NOW);
  assert.deepEqual([s.state, s.granted_capabilities, s.reasons], ['CONNECTED', ['jira.read'], []]);
  const parsed = parseCredentialIndex({ format: '1', connections: [entry({ granted_capabilities: ['jira.read', 'slack.read'] })] });
  assert.equal(parsed.ok, false);
  assert.match((parsed as { message: string }).message, /lists slack\.read, a capability of another provider than jira/);
});

test('record compares the resource folding ASCII letters only', async (t) => {
  const dataDir = await installed(t);
  const kelvin = await recordObservation(dataDir, obs('connection.slack', { observed_resource: 'example_slacK_resource', capabilities: ['slack.read'] }), NOW);
  assert.deepEqual(kelvin.errors.map((e) => e.rule), ['resource_mismatch'], 'U+212A KELVIN SIGN is not k');
  assert.equal((await recordObservation(dataDir, obs('connection.slack', { observed_resource: 'example_SLACK_resource', capabilities: ['slack.read'] }), NOW)).status, 'recorded');
});

test('connections status gives a completion only for a valid profile and says why otherwise', async (t) => {
  const dataDir = await installed(t);
  const why = async () => {
    const s = await connectionsStatus(dataDir, NOW);
    return [s.completion?.state ?? null, s.completion_unavailable];
  };
  assert.deepEqual(await why(), [null, 'no_profile']);
  await finishProfile(dataDir);
  assert.deepEqual(await why(), ['NEEDS_REQUIRED_CONNECTION', null]);
  const profile = JSON.parse(await readFile(join(dataDir, PROFILE_FILE), 'utf8')) as Record<string, unknown>;
  await writeFile(join(dataDir, PROFILE_FILE), JSON.stringify({ ...profile, primary_team: 'team.gone' }));
  assert.deepEqual(await why(), [null, 'profile_needs_reselection']);
  await writeFile(join(dataDir, PROFILE_FILE), JSON.stringify({ ...profile, organization_id: 'other-company' }));
  assert.deepEqual(await why(), [null, 'profile_other_organization']);
  await writeFile(join(dataDir, PROFILE_FILE), 'not json');
  assert.deepEqual(await why(), [null, 'profile_unreadable']);
});

test('a failure after the rename is a warning: the change is committed and reported as done', async (t) => {
  const dataDir = await installed(t);
  const syncDir = async (): Promise<void> => {
    throw new Error('injected fsync failure');
  };
  const recorded = await recordObservation(dataDir, jiraVerified(), NOW, { syncDir });
  assert.deepEqual([recorded.status, recorded.errors, recorded.connection?.state], ['recorded', [], 'CONNECTED']);
  assert.equal(recorded.warnings.length, 1);
  assert.match(recorded.warnings[0] as string, /^credential-index\.json was saved, but syncing the data directory failed afterwards: injected fsync failure$/);
  assert.equal(entriesFor(await readCredentialIndex(dataDir), ORG).get('connection.jira')?.result, 'verified');
  const forgot = await forgetConnection(dataDir, 'connection.jira', noStore, { syncDir });
  assert.deepEqual([forgot.status, forgot.errors, forgot.warnings.length], ['forgotten', [], 1]);
  assert.equal(entriesFor(await readCredentialIndex(dataDir), ORG).size, 0);
  // writeDataFile itself: throws only before the rename (nothing changed), returns warnings after it.
  assert.deepEqual((await writeDataFile(dataDir, 'x.json', { a: 1 }, undefined, syncDir)).warnings.length, 1);
  assert.deepEqual(JSON.parse(await readFile(join(dataDir, 'x.json'), 'utf8')), { a: 1 });
  assert.deepEqual(await writeDataFile(dataDir, 'x.json', { a: 2 }), { warnings: [] });
  await assert.rejects(writeDataFile(dataDir, 'x.json', { pad: 'x'.repeat(MAX_DATA_FILE_BYTES) }), /limit/);
  assert.deepEqual(JSON.parse(await readFile(join(dataDir, 'x.json'), 'utf8')), { a: 2 });
});

test('record refuses a connection id longer than the index accepts with its own rule', async (t) => {
  const id = `connection.${'x'.repeat(130)}`;
  const pack = await activatableVariant(t, signer, 1, (dir) =>
    writeModule(dir, {
      id,
      kind: 'connection',
      scope: { type: 'company' },
      owner: 'example-process-owner',
      required: [],
      optional: [],
      data: { provider: 'docs', resource: 'EXAMPLE_LONG_RESOURCE', auth_modes: ['user_oauth'], required: false, reuse_existing: true, allow_deferred: true, capabilities: ['docs.read'] },
    }),
  );
  const dataDir = await installed(t, pack);
  const r = await recordObservation(dataDir, obs(id, { observed_resource: 'EXAMPLE_LONG_RESOURCE', capabilities: ['docs.read'] }), NOW);
  assert.deepEqual([r.status, r.errors.map((e) => e.rule)], ['refused', ['connection_id_unsupported']]);
  assert.equal(await indexBytes(dataDir), null);
});

test('record, forget and reset run under the index lock: concurrent writers lose nothing, a stale lock is recovered, a held one is busy', async (t) => {
  const pack = await activatableVariant(t, signer, 1, (dir) => mutateModule(dir, 'connection.github', (m) => void ((m.data as { auth_modes: string[] }).auth_modes = ['user_oauth', 'personal_auth'])));
  const dataDir = await installed(t, pack);
  const ids = async (): Promise<string[]> => [...entriesFor(await readCredentialIndex(dataDir), ORG).keys()].sort();
  const lock = join(dataDir, `.${CREDENTIAL_INDEX_FILE}.lock`);

  // Five CLI processes record five different connections at once: every entry is there afterwards.
  const records = [
    ['connection.jira', 'EXAMPLE_JIRA_RESOURCE', 'jira.read'],
    ['connection.slack', 'EXAMPLE_SLACK_RESOURCE', 'slack.read'],
    ['connection.github', 'EXAMPLE_GITHUB_RESOURCE', 'github.read'],
    ['connection.docs', 'EXAMPLE_DOCS_RESOURCE', 'docs.read'],
    ['connection.figma', 'EXAMPLE_FIGMA_RESOURCE', 'figma.read', '--seat', 'view'],
  ];
  const runs = await Promise.all(records.map(([id, resource, cap, ...extra]) => cli(dataDir, 'connections', 'record', id as string, '--result', 'verified', '--observed-resource', resource as string, '--capability', cap as string, ...extra)));
  assert.deepEqual(runs.map((r) => r.json.status), ['recorded', 'recorded', 'recorded', 'recorded', 'recorded'], runs.map((r) => r.stdout).join('\n'));
  assert.deepEqual(await ids(), ['connection.docs', 'connection.figma', 'connection.github', 'connection.jira', 'connection.slack']);
  assert.ok(!(await readdir(dataDir)).some((f) => f.endsWith('.lock')), 'no lock is left behind');

  // forget vs record: the final state is a serial outcome, and both reported results hold for it.
  for (let i = 0; i < 10; i += 1) {
    await resetIndex(dataDir, { store: new FakeStore() });
    await recordObservation(dataDir, jiraVerified(), NOW);
    const [f, r] = await Promise.all([forgetConnection(dataDir, 'connection.jira', noStore), recordObservation(dataDir, slackVerified, NOW)]);
    assert.deepEqual([f.status, r.status], ['forgotten', 'recorded']);
    assert.deepEqual(await ids(), ['connection.slack'], 'a forgotten entry is never resurrected, a recorded one never lost');
  }
  await resetIndex(dataDir, { store: new FakeStore() });
  await recordObservation(dataDir, jiraVerified(), NOW);
  const [f, r] = await Promise.all([
    cli(dataDir, 'connections', 'forget', 'connection.jira', '--confirm'),
    cli(dataDir, 'connections', 'record', 'connection.slack', '--result', 'verified', '--observed-resource', 'EXAMPLE_SLACK_RESOURCE', '--capability', 'slack.read'),
  ]);
  assert.deepEqual([f.json.status, r.json.status, await ids()], ['forgotten', 'recorded', ['connection.slack']]);

  // A lock older than 30 s is a crash leftover: removed, and the command goes on.
  await writeFile(lock, '99999 2026-01-01T00:00:00.000Z\n');
  const old = new Date(Date.now() - 60_000);
  await utimes(lock, old, old);
  assert.equal((await recordObservation(dataDir, jiraVerified(), NOW)).status, 'recorded');
  await assert.rejects(stat(lock), { code: 'ENOENT' });

  // A lock another command holds: busy after the (shortened) wait, nothing written, the lock left alone.
  await writeFile(lock, `${process.pid} ${new Date().toISOString()}\n`);
  const before = await indexBytes(dataDir);
  const lockOptions = { lock: { timeoutMs: 100 } };
  for (const busy of [await recordObservation(dataDir, slackVerified, NOW, lockOptions), await forgetConnection(dataDir, 'connection.jira', noStore, lockOptions), await resetIndex(dataDir, noStore, lockOptions)]) {
    assert.deepEqual(busy.errors.map((e) => e.rule), ['busy']);
    assert.equal(busy.errors[0]?.message, `another LOOM command is updating ${CREDENTIAL_INDEX_FILE}; try again. If no LOOM command is running, its lock ${lock} is a leftover and can be removed`);
  }
  assert.deepEqual(await indexBytes(dataDir), before);
  assert.equal((await stat(lock)).isFile(), true);
  assert.equal((await connectionsStatus(dataDir, NOW)).status, 'ok', 'read-only commands take no lock');
  await unlink(lock);

  // withDataLock in a data dir that does not exist yet leaves no directory behind when nothing was written.
  const fresh = join(await tempDir(t, 'lock'), 'a', 'b');
  assert.equal(await withDataLock(fresh, 'x.json', async () => 'done'), 'done');
  await assert.rejects(stat(join(fresh, '..')), { code: 'ENOENT' });
  await assert.rejects(withDataLock(dataDir, 'x.json', () => withDataLock(dataDir, 'x.json', async () => 0, { timeoutMs: 50 })), (err: unknown) => err instanceof DataLockError && err.rule === 'busy');
});

test('the data lock: one holder when many contenders see the same stale lock; ownership, future dates, garbage, unusable entries', async (t) => {
  const dir = await tempDir(t, 'lock');
  const lock = join(dir, '.x.json.lock');
  const old = new Date(Date.now() - 120_000);
  const staleLock = async (content: string | Buffer = 'stale'): Promise<void> => {
    await writeFile(lock, content);
    await utimes(lock, old, old);
  };
  const isLockError = (rule: string) => (err: unknown): boolean => err instanceof DataLockError && err.rule === rule && err.path === lock && err.message.includes(lock);

  // The interleaving behind two holders, made deterministic: a contender judged the lock stale, and
  // before it removes it another contender has already replaced it (new file, or same file rewritten).
  await staleLock();
  let seen = (await inspectLock(lock, 'x.json')) as LockSeen;
  await unlink(lock);
  await writeFile(lock, 'fresh lock of another contender');
  assert.equal(await removeStaleLock(lock, 'x.json', seen), 'not_removed');
  assert.equal(await readFile(lock, 'utf8'), 'fresh lock of another contender');
  await staleLock();
  seen = (await inspectLock(lock, 'x.json')) as LockSeen;
  await writeFile(lock, 'rewritten in place');
  assert.equal(await removeStaleLock(lock, 'x.json', seen), 'not_removed');
  assert.equal(await readFile(lock, 'utf8'), 'rewritten in place');
  // Only one contender may remove a stale lock: the one that creates the takeover file.
  await staleLock();
  seen = (await inspectLock(lock, 'x.json')) as LockSeen;
  await writeFile(`${lock}.takeover`, '');
  assert.equal(await removeStaleLock(lock, 'x.json', seen), 'not_removed', 'another contender holds the takeover');
  assert.equal(await readFile(lock, 'utf8'), 'stale');
  await utimes(`${lock}.takeover`, old, old);
  assert.equal(await removeStaleLock(lock, 'x.json', seen), 'not_removed', 'a crashed takeover is cleared first');
  await assert.rejects(stat(`${lock}.takeover`), { code: 'ENOENT' });
  const both = await Promise.all([removeStaleLock(lock, 'x.json', seen), removeStaleLock(lock, 'x.json', seen)]);
  assert.deepEqual(both.sort(), ['not_removed', 'removed']);
  assert.deepEqual(await readdir(dir), []);

  // In-process contenders that all see one stale lock: never two inside at once.
  for (let trial = 0; trial < 15; trial += 1) {
    await staleLock();
    let inside = 0;
    let most = 0;
    const body = async (): Promise<void> => {
      inside += 1;
      most = Math.max(most, inside);
      await sleep(2);
      inside -= 1;
    };
    await Promise.all(Array.from({ length: 5 }, () => withDataLock(dir, 'x.json', body, { timeoutMs: 3000 })));
    assert.equal(most, 1, `trial ${trial}: two holders at once`);
  }
  assert.deepEqual(await readdir(dir), [], 'neither a lock nor a takeover file is left');

  // The same with real processes (the reviewer's scenario): six workers start together on a stale lock.
  const worker = join(dir, 'worker.mjs');
  await writeFile(
    worker,
    [
      "import { readdir, unlink, writeFile } from 'node:fs/promises';",
      "import { join } from 'node:path';",
      'const [, , moduleUrl, lockDir] = process.argv;',
      'const { withDataLock } = await import(moduleUrl);',
      "let result = 'alone';",
      "await withDataLock(lockDir, 'x.json', async () => {",
      '  const me = join(lockDir, `inside-${process.pid}`);',
      "  await writeFile(me, '');",
      '  await new Promise((r) => setTimeout(r, 40));',
      "  if ((await readdir(lockDir)).filter((n) => n.startsWith('inside-')).length > 1) result = 'OVERLAP';",
      '  await unlink(me);',
      '}, { timeoutMs: 8000 });',
      'process.stdout.write(result);',
    ].join('\n'),
  );
  const moduleUrl = new URL('../src/profile/files.ts', import.meta.url).href;
  const runWorker = (lockDir: string): Promise<string> =>
    new Promise((resolve) => {
      let out = '';
      const child = spawn(process.execPath, [worker, moduleUrl, lockDir]);
      child.stdout.on('data', (chunk: Buffer) => (out += chunk.toString()));
      child.stderr.on('data', (chunk: Buffer) => (out += chunk.toString()));
      child.on('close', () => resolve(out.trim()));
    });
  for (let trial = 0; trial < 2; trial += 1) {
    const lockDir = await tempDir(t, 'lockrace');
    await writeFile(join(lockDir, '.x.json.lock'), 'stale');
    await utimes(join(lockDir, '.x.json.lock'), old, old);
    const outs = await Promise.all(Array.from({ length: 6 }, () => runWorker(lockDir)));
    assert.deepEqual(outs, Array(6).fill('alone'), `trial ${trial}`);
    assert.deepEqual(await readdir(lockDir), []);
  }

  // Release removes only this call's own lock: one another command took over stays.
  await withDataLock(dir, 'x.json', async () => writeFile(lock, 'another command took over'));
  assert.equal(await readFile(lock, 'utf8'), 'another command took over');
  await unlink(lock);

  // Staleness is the lock file's own mtime: far in the future, garbage or unreadable content all age out.
  await writeFile(lock, 'x');
  const future = new Date(Date.now() + 3_600_000);
  await utimes(lock, future, future);
  assert.equal(await withDataLock(dir, 'x.json', async () => 'future taken over', { timeoutMs: 200 }), 'future taken over');
  await staleLock(Buffer.from([0xff, 0x00, 0xfe, 0x0a]));
  assert.equal(await withDataLock(dir, 'x.json', async () => 'garbage taken over', { timeoutMs: 200 }), 'garbage taken over');
  await staleLock('unreadable');
  await chmod(lock, 0o000);
  assert.equal(await withDataLock(dir, 'x.json', async () => 'unreadable taken over', { timeoutMs: 200 }), 'unreadable taken over');
  // A fresh lock with garbage content is just busy (no crash), and the message names the lock.
  await writeFile(lock, Buffer.alloc(10_000, 0xff));
  await assert.rejects(withDataLock(dir, 'x.json', async () => 0, { timeoutMs: 100 }), isLockError('busy'));
  const soon = new Date(Date.now() + 2000);
  await utimes(lock, soon, soon);
  await assert.rejects(withDataLock(dir, 'x.json', async () => 0, { timeoutMs: 100 }), isLockError('busy'), 'within the clock skew it is not stale');
  await unlink(lock);

  // A directory, symlink or FIFO at the lock path: lock_unusable at once (no wait), never followed or removed.
  const target = join(dir, 'target');
  for (const [what, make, check] of [
    ['directory', () => mkdir(lock), (s: Awaited<ReturnType<typeof lstat>>) => s.isDirectory()],
    ['symlink', () => symlink(target, lock), (s: Awaited<ReturnType<typeof lstat>>) => s.isSymbolicLink()],
    ['FIFO', async () => mkfifo(lock), (s: Awaited<ReturnType<typeof lstat>>) => s.isFIFO()],
  ] as const) {
    await make();
    if (what !== 'symlink') await utimes(lock, old, old);
    const started = Date.now();
    await assert.rejects(withDataLock(dir, 'x.json', async () => 'ran'), isLockError('lock_unusable'), what);
    assert.ok(Date.now() - started < 1000, `${what}: refused without waiting`);
    assert.ok(check(await lstat(lock)), `${what}: left as it was`);
    await rm(lock, { recursive: true, force: true });
  }
  await assert.rejects(stat(target), { code: 'ENOENT' }, 'the symlink was not followed');
});

test('connections record, forget and reset surface an unusable lock path promptly', async (t) => {
  const dataDir = await installed(t);
  const lock = join(dataDir, `.${CREDENTIAL_INDEX_FILE}.lock`);
  await mkdir(lock);
  for (const r of [await recordObservation(dataDir, jiraVerified(), NOW), await forgetConnection(dataDir, 'connection.jira', noStore), await resetIndex(dataDir, noStore)]) {
    assert.deepEqual(r.errors.map((e) => e.rule), ['lock_unusable']);
    assert.match(r.errors[0]?.message ?? '', /is a directory, not a lock file LOOM made.*remove it yourself/);
  }
  const started = Date.now();
  const reset = await cli(dataDir, 'connections', 'reset', '--confirm');
  assert.deepEqual([reset.code, reset.json.status, reset.json.errors.map((e: { rule: string }) => e.rule)], [1, 'rejected', ['lock_unusable']]);
  assert.ok(Date.now() - started < 4000, 'the escape hatch is refused at once, not after the lock wait');
  assert.ok((await stat(lock)).isDirectory());
  // A data dir path that is a regular file is a reported refusal, not an internal error.
  const notADir = join(dataDir, 'not-a-dir');
  await writeFile(notADir, '');
  const r = await cli(notADir, 'connections', 'reset', '--confirm');
  assert.deepEqual([r.code, r.json.status, r.json.errors.map((e: { rule: string }) => e.rule)], [1, 'rejected', ['remove_failed']]);
});
