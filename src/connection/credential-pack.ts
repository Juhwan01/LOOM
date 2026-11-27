// loom credential-pack recipient init|show|remove, inspect and import (CPS/01-/08): the optional,
// separately protected delivery of per-user credentials an administrator issued in advance. A
// Credential Pack is a directory of exactly manifest.json (signed metadata, no secret), manifest.sig
// and payload.age (the secrets, age-encrypted to this organization's recipient key, recipient.ts).
//
// import, in the order of CPS/05; the secure store and the index are untouched until a step says so:
//   1. isolation: <dir> is a real directory holding exactly those three files as regular files (no
//      symlink, each within its implementation limit); never an archive. Finder's metadata files
//      (IGNORED_ENTRIES, at most those five names) are ignored, never opened or followed, and named in
//      a note; any other entry refuses the pack
//   2. origin and recipient; any failure refuses the whole pack before anything is decrypted:
//      manifest.json is strict JSON valid against credential-manifest.schema.json (timestamps strict
//      RFC 3339 UTC, as the index has them) with at least one entry and unique credential_refs;
//      manifest.sig is over its exact bytes by issuer_key_id, a key of the local trust store BOUND to
//      the manifest's organization (an unbound key, which a Process Pack may use, never issues one:
//      issuer_key_unbound; trust.ts verifies, the verifier Process Packs use, never a key the pack
//      brings); that organization is the active Process Pack's; issued_at is not in the future
//      (CLOCK_SKEW_MS) and expires_at is; payload.age has the declared SHA-256;
//      recipient_key_fingerprint is this organization's recipient key's (the store's first use: a
//      read of that key)
//   3. payload.age is decrypted in memory with that key and must match the signed manifest exactly
//      (ids and the set of credential_refs: a duplicate, extra or missing entry refuses the whole
//      pack, before anything is stored). Then per entry, before its secret is used (decide): the one
//      applied connection (appliedFor) declaring its credential_ref, provider and resource, auth_type
//      -> auth mode, the pack's auth_modes, the policy (a managed read token also only with read
//      permissions: CPS/08), a verifier, the entry's expiry, the secret's form, the account the
//      verifier needs
//   4. an existing credential is never replaced without --replace <connection_id> (CPS/01, /05, /07):
//      any index entry of the connection, or a secret the store holds for it without a record, is
//      kept_existing (a working one says so; one that does not work names --replace), so a repeat
//      import changes nothing and records no duplicate. A pack older than the one the connection's
//      credential came from (same credential_ref, earlier issued_at) never replaces it: older_pack
//   5. per entry, independently of the others: verified in memory with the provider (a managed read
//      token only for github.read: a read-only path, plan D1; after a rate_limited answer the
//      provider's later entries are not requested), and only then stored and recorded by
//      writeVerified (credential.ts: add's lock, write budget, store-then-index order, restore) in the
//      connection's own slot, so a verified replacement overwrites the previous secret (CPS/07). The
//      entry keeps credential_ref, pack_id and pack_issued_at (pack origin) and the earlier of the
//      pack's and the provider's expiry
//   6. a result per entry with its state, next_action and expiry, the pack's metadata (pack text
//      clipped to one plain line), and fixed notes (PACK_NOTES: the delivered files CPS/04, revocation
//      CPS/07, what recipient_id means)
// The overall status: an entry is settled when it is connected, limited, policy_denied because the
// policy disables its mode (inactive, with the allowed alternative as next_action; not for
// permission_not_allowed, which needs a reissued pack) or kept_existing with a working credential
// (a stale one included: next_action reverify);
// imported = every entry settled and at least one stored now, unchanged = every entry settled and
// none stored (a repeat import), partial = something stored and something not settled,
// nothing_imported = nothing stored and something not settled. Only imported and unchanged succeed.
// inspect runs steps 1 and 2 and the decisions of step 3 that need no secret: it decrypts nothing
// (it reads the recipient key only for its fingerprint) and changes nothing.
// recipient_id is the issuer's label for the recipient: it is only compared between the manifest
// and the payload. The recipient key fingerprint is the only thing that binds a pack to this user.
// Open company decision: whether Process Pack signing keys and Credential Pack issuer keys must be
// separate keys (a usage field in the trust store); today any key bound to the organization may issue.
// `loom trust add` binds every key it registers to the pack's organization, so every Process Pack
// signing key a user registered can issue Credential Packs for that organization today.
// The newest-pack record (pack_id, pack_issued_at) lives only in the index entry: after connections
// forget, reset or add --replace (explicit user actions) an older pack that has not expired can be
// imported again.
// No secret (a payload entry, the recipient identity, the decrypted payload) appears in a result, a
// message, an error, the index, a file or an argument. Nothing here throws to the CLI on bad input.
// Only the CLI bundle imports this module.
import ajvModule from 'ajv/dist/2020.js';
import type { ValidateFunction } from 'ajv/dist/2020.js';
import { readdir } from 'node:fs/promises';
import { join } from 'node:path';
import manifestSchema from '../../spec/schemas/credential-manifest.schema.json' with { type: 'json' };
import payloadSchema from '../../spec/schemas/credential-payload.schema.json' with { type: 'json' };
import { decodeJson, errnoCode, MANIFEST_FILE, readRegularFile, safeLstat, sha256Hex, SIGNATURE_FILE } from '../pack/load.ts';
import { toPackErrors } from '../pack/schema.ts';
import { parseSignature, readTrustStore, verifyManifestSignature } from '../pack/trust.ts';
import type { PackError } from '../pack/types.ts';
import { loadActivePack } from '../profile/catalog.ts';
import type { Problem } from '../profile/files.ts';
import { idProblem, textProblem } from '../profile/profile.ts';
import { decryptPayload, newRecipientKey, readRecipientKey, recipientKeyRef, type RecipientKey } from '../secret/recipient.ts';
import { secretProblem, secretRefProblem, STORE_NAMES, type SecretStore, type SecureScheme } from '../secret/store.ts';
import { clip, plainLine } from '../text.ts';
import type { AppliedConnection } from './applied.ts';
import { earlierOf, probeSlot, providerName, STORE_GUIDANCE, storedWithoutRecord, verifiedAccount, verifyFailure, writeVerified, type CredentialDeps } from './credential.ts';
import { entriesFor, isPackOrigin, MAX_INDEX_ENTRIES, MAX_INDEX_TEXT, timestampProblem, type IndexEntry } from './index.ts';
import { appliedFor, load, NO_PACK, problem, storableProblems, underIndexLock, type WriteOptions } from './manage.ts';
import { classifyMode, DEFAULT_POLICY, modeCapabilities, type AuthMode, type Policy, type Provider } from './policy.ts';
import { CLOCK_SKEW_MS, connectionState, type ConnectionStateName, type NextAction } from './state.ts';
import type { ProviderVerifier } from './verifier.ts';

/** Next to manifest.json and manifest.sig (the names Process Packs use, load.ts). */
export const PAYLOAD_FILE = 'payload.age';
// Implementation limits (not from the design documents): real packs are a few KiB.
export const MAX_CREDENTIAL_MANIFEST_BYTES = 256 * 1024;
export const MAX_CREDENTIAL_SIGNATURE_BYTES = 4 * 1024;
export const MAX_CREDENTIAL_PAYLOAD_BYTES = 1024 * 1024;
/** Entries of one pack: each one may cost a provider check, one after the other. */
export const MAX_PACK_ENTRIES = 32;
/** Pack text (ids, the recipient id, resources) is shown as one plain line of at most this many characters. */
const MAX_SHOWN = 128;
/** Unexpected directory entries and permissions named one by one before a count. */
const MAX_LISTED = 10;
/**
 * Metadata macOS Finder writes next to files it copied or showed: ignored (never opened, stat-ed or
 * followed) when they sit in a pack directory. Exactly these names; anything else refuses the pack.
 */
export const IGNORED_ENTRIES: readonly string[] = ['.DS_Store', '._.DS_Store', '._manifest.json', '._manifest.sig', '._payload.age'];
/** CPS/08: a managed read token is imported only when every declared permission is a read one. */
const READ_PERMISSION = /^[a-z][a-z_]*:read$/;

const PACK_FILES = [
  { name: MANIFEST_FILE, max: MAX_CREDENTIAL_MANIFEST_BYTES },
  { name: SIGNATURE_FILE, max: MAX_CREDENTIAL_SIGNATURE_BYTES },
  { name: PAYLOAD_FILE, max: MAX_CREDENTIAL_PAYLOAD_BYTES },
] as const;
const PACK_FILE_NAMES: readonly string[] = PACK_FILES.map((f) => f.name);
const LAYOUT = `${MANIFEST_FILE}, ${SIGNATURE_FILE} and ${PAYLOAD_FILE}`;

/** recipient_id is a label; the fingerprint binds (CPS/02, /03). */
export const RECIPIENT_ID_NOTE = 'recipient_id is the issuer\'s label for the recipient: LOOM only checks that manifest.json and the payload name the same one; the recipient key fingerprint is the only thing that binds a Credential Pack to you';
/** Fixed notes of every import (CPS/04, /07, and recipient_id). */
export const PACK_NOTES: readonly string[] = [
  "LOOM neither deletes nor keeps the delivered Credential Pack files for you: whether to delete them after the import follows your administrator's policy (CPS/04)",
  'removing a credential in LOOM (connections forget or reset, credential-pack recipient remove) never revokes it at the provider; only the issuer can (CPS/07)',
  RECIPIENT_ID_NOTE,
];

const shown = (text: string): string => clip(plainLine(text), MAX_SHOWN);
const ignoredNote = (names: readonly string[]): string[] => (names.length > 0 ? [`ignored ${names.join(', ')} in the Credential Pack directory (Finder metadata; LOOM never opens it)`] : []);

// ---------------------------------------------------------------------------------------------
// the two documents

export interface CredentialEntry {
  credential_ref: string;
  provider: 'github' | 'jira' | 'slack' | 'docs';
  auth_type: 'fine_grained_pat' | 'api_key';
  resource: string;
  permissions: string[];
  expires_at: string;
}

export interface CredentialManifest {
  format: '1';
  pack_id: string;
  organization_id: string;
  recipient_id: string;
  recipient_key_fingerprint: string;
  issuer_key_id: string;
  issued_at: string;
  expires_at: string;
  payload_sha256: string;
  entries: CredentialEntry[];
  replace_existing: false;
}

interface CredentialPayload {
  pack_id: string;
  organization_id: string;
  recipient_id: string;
  entries: Array<{ credential_ref: string; secret: string }>;
}

const Ajv2020 = ajvModule.default;
let validators: { manifest: ValidateFunction; payload: ValidateFunction } | undefined;

function getValidators(): { manifest: ValidateFunction; payload: ValidateFunction } {
  if (validators === undefined) {
    // schema.ts's strict options, first error only. The schemas' one format, date-time, is the
    // strict RFC 3339 UTC form of the credential index (CPS/03: UTC timestamps).
    const ajv = new Ajv2020({
      strictSchema: true,
      strictNumbers: true,
      strictTuples: true,
      strictTypes: false,
      strictRequired: false,
      validateFormats: true,
      allErrors: false,
      formats: { 'date-time': (value: string) => timestampProblem(value, 'a timestamp') === undefined },
    });
    validators = { manifest: ajv.compile(manifestSchema), payload: ajv.compile(payloadSchema) };
  }
  return validators;
}

export interface CredentialPackInfo {
  pack_id: string;
  organization_id: string;
  recipient_id: string;
  issuer_key_id: string;
  issued_at: string;
  expires_at: string;
}

const packInfo = (m: CredentialManifest): CredentialPackInfo => ({
  pack_id: shown(m.pack_id),
  organization_id: shown(m.organization_id),
  recipient_id: shown(m.recipient_id),
  issuer_key_id: shown(m.issuer_key_id),
  issued_at: m.issued_at,
  expires_at: m.expires_at,
});

// ---------------------------------------------------------------------------------------------
// step 1: isolation

interface PackFiles {
  manifest: Uint8Array;
  signature: Uint8Array;
  payload: Uint8Array;
}

async function readPackDir(dir: string): Promise<{ ok: true; files: PackFiles; ignored: string[] } | { ok: false; errors: Problem[] }> {
  const where = clip(plainLine(dir), 200);
  const fail = (rule: string, message: string): { ok: false; errors: Problem[] } => ({ ok: false, errors: [problem(rule, message)] });
  const root = await safeLstat(dir, where);
  if (!root.ok) return fail(root.error.rule, root.error.message);
  if (root.stat === undefined) return fail('credential_pack_not_found', `Credential Pack directory not found: ${where}`);
  if (root.stat.isSymbolicLink()) return fail('symlink', `${where} is a symbolic link; a Credential Pack is a real directory`);
  if (!root.stat.isDirectory()) return fail('not_a_directory', `${where} is not a directory: a Credential Pack is a directory holding exactly ${LAYOUT} (archives are not supported)`);
  let names: string[];
  try {
    names = (await readdir(dir)).sort();
  } catch (err) {
    return fail('file_unreadable', `${where} cannot be read: ${errnoCode(err) ?? 'unknown error'}`);
  }
  const errors: Problem[] = [];
  const ignored = names.filter((n) => IGNORED_ENTRIES.includes(n));
  const unexpected = names.filter((n) => !PACK_FILE_NAMES.includes(n) && !IGNORED_ENTRIES.includes(n));
  const remedy = `it must hold exactly ${LAYOUT}: copy those three files into a new, empty folder and import that one`;
  for (const n of unexpected.slice(0, MAX_LISTED)) errors.push(problem('unexpected_entry', `unexpected entry "${clip(plainLine(n), 80)}" in the Credential Pack directory; ${remedy}`));
  if (unexpected.length > MAX_LISTED) errors.push(problem('unexpected_entry', `${unexpected.length - MAX_LISTED} more unexpected entries in the Credential Pack directory`));
  for (const f of PACK_FILES) if (!names.includes(f.name)) errors.push({ ...problem('file_missing', `${f.name} is missing from the Credential Pack`), path: f.name });
  if (errors.length > 0) return { ok: false, errors };
  const bytes: Uint8Array[] = [];
  for (const f of PACK_FILES) {
    // Not a symlink, FIFO or directory, within its limit (lstat, O_NOFOLLOW, fstat: load.ts).
    const read = await readRegularFile(join(dir, f.name), f.name, f.max);
    if (read.ok) bytes.push(read.bytes);
    else errors.push({ rule: read.error.rule, message: read.error.message, path: f.name });
  }
  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, files: { manifest: bytes[0] as Uint8Array, signature: bytes[1] as Uint8Array, payload: bytes[2] as Uint8Array }, ignored };
}

// ---------------------------------------------------------------------------------------------
// step 2: origin and recipient

type Refusal = { ok: false; errors: Array<PackError | Problem>; pack: CredentialPackInfo | null };

const storeUnavailable = (store: SecretStore): Problem =>
  problem('secure_store_unavailable', `LOOM keeps the Credential Pack recipient key and every credential only in the OS secure store, and ${STORE_GUIDANCE[store.scheme]}; nothing was changed`);

/** A secure store that can be used here, or the problem that stops a command needing one. */
async function usableStore(store: SecretStore): Promise<{ ok: true; scheme: SecureScheme } | { ok: false; problem: Problem }> {
  const scheme = store.scheme;
  if (scheme === 'unsupported' || !(await store.available())) return { ok: false, problem: storeUnavailable(store) };
  return { ok: true, scheme };
}

const unreadable = (store: SecretStore, reason: string): Problem => problem('recipient_key_unreadable', `${STORE_NAMES[store.scheme]} could not be read (${reason}); nothing was changed, try again`);

/** This organization's recipient key, or the problem that stops a command needing it. */
async function usableRecipientKey(store: SecretStore, org: string): Promise<{ ok: true; key: RecipientKey; scheme: SecureScheme } | { ok: false; problem: Problem }> {
  const usable = await usableStore(store);
  if (!usable.ok) return usable;
  const r = await readRecipientKey(store, org);
  if (r.status === 'ok') return { ok: true, key: r.key, scheme: usable.scheme };
  if (r.status === 'missing') {
    return {
      ok: false,
      problem: problem(
        'recipient_key_missing',
        `this computer has no Credential Pack recipient key for organization ${org}; run loom credential-pack recipient init and send its public key (and fingerprint) to your administrator through the approved company channel, who then issues a pack for it; nothing was changed`,
      ),
    };
  }
  if (r.status === 'unusable') return { ok: false, problem: problem('recipient_key_unusable', `${STORE_NAMES[store.scheme]} holds something other than an age X25519 key in the recipient key slot of ${org}; remove it with loom credential-pack recipient remove --confirm, then run recipient init; nothing was changed`) };
  return { ok: false, problem: unreadable(store, r.status === 'failed' ? r.reason : 'not available') };
}

interface Origin {
  ok: true;
  manifest: CredentialManifest;
  pack: CredentialPackInfo;
  key: RecipientKey;
  /** The secure store the credentials go to (checked usable with the recipient key). */
  scheme: SecureScheme;
}

async function checkOrigin(dataDir: string, files: PackFiles, org: string, store: SecretStore, now: Date): Promise<Origin | Refusal> {
  const stop = (errors: Array<PackError | Problem>, pack: CredentialPackInfo | null = null): Refusal => ({ ok: false, errors, pack });
  const decoded = decodeJson(files.manifest, MANIFEST_FILE);
  if (!decoded.ok) return stop([decoded.error]);
  const validate = getValidators().manifest;
  if (!validate(decoded.json)) return stop(toPackErrors(validate.errors, (p) => `${MANIFEST_FILE}#${p}`, undefined).slice(0, 1));
  const manifest = decoded.json as CredentialManifest;
  const pack = packInfo(manifest);
  const refuse = (rule: string, message: string): Refusal => stop([problem(rule, message)], pack);
  if (manifest.entries.length === 0) return refuse('no_entries', `${MANIFEST_FILE} lists no credential; there is nothing to import`);
  if (manifest.entries.length > MAX_PACK_ENTRIES) return refuse('too_many_entries', `${MANIFEST_FILE} lists ${manifest.entries.length} entries; this LOOM version imports at most ${MAX_PACK_ENTRIES} from one pack`);
  const refs = manifest.entries.map((e) => e.credential_ref);
  if (new Set(refs).size !== refs.length) return refuse('duplicate_credential_ref', `${MANIFEST_FILE} lists a credential_ref more than once (CPS/03: they are unique)`);
  // The index records pack_id and credential_ref with each imported credential.
  if (idProblem(manifest.pack_id, 'pack_id') !== undefined || refs.some((r) => idProblem(r, 'credential_ref') !== undefined)) {
    return refuse('id_unsupported', `${MANIFEST_FILE} has a pack_id or credential_ref longer than LOOM records (an id of at most 128 characters); ask your administrator`);
  }

  const sig = parseSignature(files.signature);
  if (!sig.ok) return stop([sig.error], pack);
  if (sig.signature.key_id !== manifest.issuer_key_id) return refuse('issuer_key_mismatch', `${SIGNATURE_FILE} names key "${shown(sig.signature.key_id)}", not the issuer_key_id of ${MANIFEST_FILE} ("${pack.issuer_key_id}")`);
  const trust = await readTrustStore(dataDir);
  if (!trust.ok) return stop([trust.error], pack);
  const trusted = trust.store.get(sig.signature.key_id);
  if (trusted !== undefined && trusted.organizationId === undefined) {
    return refuse(
      'issuer_key_unbound',
      `the issuer key "${pack.issuer_key_id}" is in the local trust store without an organization; LOOM accepts a Credential Pack only from a key bound to its organization (ask your administrator to provision the key bound to ${pack.organization_id}); nothing was decrypted`,
    );
  }
  const untrusted = verifyManifestSignature(files.manifest, sig.signature, trust.store, manifest.organization_id);
  // Its message quotes the pack's key id (one line already: the id pattern), so only its length is bounded here.
  if (untrusted !== undefined) return stop([{ ...untrusted, message: clip(untrusted.message, 4 * MAX_SHOWN) }], pack);
  if (manifest.organization_id !== org) {
    return refuse('organization_mismatch', `this Credential Pack is for organization ${pack.organization_id}, not ${org} of the active Process Pack; a credential never crosses an organization boundary (CPS/07)`);
  }
  const t = now.getTime();
  if (Date.parse(manifest.issued_at) - t > CLOCK_SKEW_MS) return refuse('issued_in_future', `this Credential Pack is dated ${manifest.issued_at}, in the future; check this computer's clock, or ask your administrator`);
  if (Date.parse(manifest.expires_at) <= t) return refuse('pack_expired', `this Credential Pack could be imported until ${manifest.expires_at}; ask your administrator for a new one`);
  if (Date.parse(manifest.expires_at) <= Date.parse(manifest.issued_at)) return refuse('validity_invalid', `this Credential Pack expires (${manifest.expires_at}) no later than it was issued (${manifest.issued_at}); ask your administrator`);
  if (sha256Hex(files.payload) !== manifest.payload_sha256) {
    return refuse('payload_hash_mismatch', `${PAYLOAD_FILE} does not have the SHA-256 the signed ${MANIFEST_FILE} declares (payload_sha256): it was changed or damaged after signing`);
  }
  const key = await usableRecipientKey(store, org);
  if (!key.ok) return stop([key.problem], pack);
  if (key.key.fingerprint !== manifest.recipient_key_fingerprint) {
    return refuse('recipient_mismatch', `this Credential Pack was encrypted for another recipient key than the one of ${org} on this computer (fingerprint ${key.key.fingerprint}); ask your administrator for a pack for this key`);
  }
  return { ok: true, manifest, pack, key: key.key, scheme: key.scheme };
}

// ---------------------------------------------------------------------------------------------
// step 3: the payload, then each entry

/** The secrets by credential_ref, once the decrypted payload matches the signed manifest exactly. */
async function openPayload(files: PackFiles, manifest: CredentialManifest, key: RecipientKey): Promise<{ ok: true; secrets: Map<string, string> } | { ok: false; problem: Problem }> {
  const fail = (rule: string, message: string): { ok: false; problem: Problem } => ({ ok: false, problem: problem(rule, `${message}; nothing was stored`) });
  const plain = await decryptPayload(key.identity, files.payload);
  if (plain === undefined) return fail('payload_undecryptable', `${PAYLOAD_FILE} could not be decrypted with the recipient key of ${manifest.organization_id} on this computer (it is encrypted for another key, or damaged)`);
  let decoded: ReturnType<typeof decodeJson>;
  try {
    decoded = decodeJson(plain, PAYLOAD_FILE);
  } finally {
    // Best effort: the bytes go; the strings JSON.parse made cannot be wiped.
    plain.fill(0);
  }
  // Fixed texts only: a parser or schema message could quote the decrypted text.
  if (!decoded.ok) return fail('payload_invalid', 'the decrypted payload is not strict UTF-8 JSON');
  const validate = getValidators().payload;
  if (!validate(decoded.json)) return fail('payload_invalid', `the decrypted payload does not match credential-payload.schema.json (${validate.errors?.[0]?.keyword ?? 'invalid'})`);
  const payload = decoded.json as CredentialPayload;
  if (payload.pack_id !== manifest.pack_id || payload.organization_id !== manifest.organization_id || payload.recipient_id !== manifest.recipient_id) {
    return fail('payload_mismatch', `the decrypted payload names another pack_id, organization_id or recipient_id than the signed ${MANIFEST_FILE}`);
  }
  const listed = new Set(manifest.entries.map((e) => e.credential_ref));
  const seen = new Set<string>();
  let duplicate = 0;
  let extra = 0;
  for (const e of payload.entries) {
    if (seen.has(e.credential_ref)) duplicate += 1;
    seen.add(e.credential_ref);
    if (!listed.has(e.credential_ref)) extra += 1;
  }
  if (duplicate > 0) return fail('payload_entry_duplicate', `the decrypted payload repeats a credential_ref ${duplicate} time(s)`);
  if (extra > 0) return fail('payload_entry_extra', `the decrypted payload holds ${extra} entr${extra === 1 ? 'y' : 'ies'} the signed ${MANIFEST_FILE} does not list`);
  const missing = [...listed].filter((r) => !seen.has(r));
  if (missing.length > 0) return fail('payload_entry_missing', `the decrypted payload has no secret for ${missing.map(shown).join(', ')}, listed in the signed ${MANIFEST_FILE}`);
  return { ok: true, secrets: new Map(payload.entries.map((e) => [e.credential_ref, e.secret])) };
}

export const IMPORT_OUTCOMES = [
  'connected',
  'limited',
  'kept_existing',
  'older_pack',
  'policy_denied',
  'no_matching_connection',
  'entry_mismatch',
  'auth_mode_not_allowed',
  'unsupported_provider',
  'entry_expired',
  'secret_invalid',
  'identity_required',
  'verification_failed',
  'store_failed',
] as const;
export type ImportOutcome = (typeof IMPORT_OUTCOMES)[number];
type NotImported = Exclude<ImportOutcome, 'connected' | 'limited'>;

/** How each auth_type of CPS/03 maps to a Process Pack auth mode, for which providers. */
const AUTH_TYPE_MODES: Record<CredentialEntry['auth_type'], { mode: AuthMode; providers: readonly Provider[] }> = {
  fine_grained_pat: { mode: 'managed_read_token', providers: ['github'] },
  api_key: { mode: 'api_key', providers: ['jira', 'slack', 'docs'] },
};

/** "state": the next action of the connection's effective state. */
type Next = NextAction | 'state';

type Decision =
  | { kind: 'go'; c: AppliedConnection; mode: AuthMode; verifier: ProviderVerifier; identity: string | undefined }
  | { kind: 'stop'; c: AppliedConnection | undefined; outcome: NotImported; reason: string | null; message: string; next: Next };

interface DecideContext {
  org: string;
  applied: readonly AppliedConnection[];
  policy: Policy;
  verifiers: CredentialDeps['verifiers'];
  now: Date;
  /** --account by connection id. */
  accounts: ReadonlyMap<string, string>;
  /** The entry's secret; undefined for inspect (nothing is decrypted). */
  secret: string | undefined;
}

/** Every per-entry decision of step 3, in order, before the entry's secret is used. */
function decide(entry: CredentialEntry, x: DecideContext): Decision {
  const ref = shown(entry.credential_ref);
  const stop = (outcome: NotImported, message: string, more: { c?: AppliedConnection; reason?: string; next?: Next } = {}): Decision => ({
    kind: 'stop',
    c: more.c,
    outcome,
    reason: more.reason ?? null,
    message,
    next: more.next ?? 'ask_administrator',
  });
  const matches = x.applied.filter((c) => c.credential_ref === entry.credential_ref);
  if (matches.length === 0) return stop('no_matching_connection', `no connection of the active Process Pack in your work scope declares credential_ref ${ref}; nothing was stored for it. Ask your administrator whether the Process Pack or this Credential Pack is out of date`);
  if (matches.length > 1) {
    return stop('entry_mismatch', `several connections of the active Process Pack declare credential_ref ${ref} (${matches.map((c) => c.id).join(', ')}); one credential is never copied into several connections, so nothing was stored for it. Ask your administrator`, { reason: 'ambiguous_connection' });
  }
  const c = matches[0] as AppliedConnection;
  if (c.unresolved !== undefined) return stop('entry_mismatch', `${c.unresolved.problem.message}; nothing was stored for it`, { c, reason: c.unresolved.reason });
  if (entry.provider !== c.provider || entry.resource !== c.resource) {
    return stop('entry_mismatch', `${c.id} is a ${c.provider} connection for ${shown(c.resource)}, but this entry is a ${entry.provider} credential for ${shown(entry.resource)}; nothing was stored for it. Ask your administrator`, {
      c,
      reason: entry.provider !== c.provider ? 'provider_mismatch' : 'resource_mismatch',
    });
  }
  const row = AUTH_TYPE_MODES[entry.auth_type];
  if (!row.providers.includes(c.provider as Provider)) return stop('entry_mismatch', `a ${entry.auth_type} entry cannot be a ${providerName(c.provider)} credential; nothing was stored for it. Ask your administrator`, { c, reason: 'auth_type_mismatch' });
  const mode = row.mode;
  if (!c.auth_modes.includes(mode)) return stop('auth_mode_not_allowed', `the Process Pack does not allow ${mode} for ${c.id} in your work scope (its modes: ${c.auth_modes.join(', ') || 'none'}); nothing was stored for it`, { c });
  if (classifyMode(c.provider, mode, x.policy).classification !== 'usable') {
    return stop(
      'policy_denied',
      `company-issued GitHub read tokens (${mode}) stay disabled in this LOOM version until the provider, the contract and company policy explicitly allow them (CPS/01); this entry was neither checked nor stored. Connect ${c.id} with your own authentication if the Process Pack allows it`,
      { c, next: 'state' },
    );
  }
  if (mode === 'managed_read_token' && (entry.permissions.length === 0 || entry.permissions.some((p) => !READ_PERMISSION.test(p)))) {
    const declared = entry.permissions.length === 0 ? 'none' : entry.permissions.slice(0, MAX_LISTED).map((p) => clip(plainLine(p), 64)).join(', ');
    return stop(
      'policy_denied',
      `a managed read token is imported only when each permission it declares is a read one ("<name>:read"), and this entry declares ${declared} (CPS/08: unclear or broader permissions are not imported); it was neither checked nor stored. Ask your administrator for a pack that declares read-only permissions`,
      { c, reason: 'permission_not_allowed', next: 'ask_administrator' },
    );
  }
  const verifier = x.verifiers[c.provider as Provider];
  if (verifier === undefined || !verifier.modes.includes(mode)) {
    return stop('unsupported_provider', `this LOOM version cannot verify a ${providerName(c.provider)} credential itself yet, and it never activates a credential it has not verified; nothing was stored for it`, { c });
  }
  const resource = verifier.resourceProblem(c.resource);
  if (resource !== undefined) return stop('unsupported_provider', `${c.id}: ${resource}; nothing was stored for it`, { c, reason: 'resource_unsupported' });
  if (modeCapabilities(mode, c.capabilities).length === 0) {
    return stop('auth_mode_not_allowed', `a ${mode} credential is read-only and grants only github.read, which ${c.id} does not declare in your work scope; nothing was stored for it`, { c, reason: 'read_capability_not_declared' });
  }
  const storable = storableProblems(c);
  if (storable.length === 0 && secretRefProblem({ organization_id: x.org, connection_id: c.id }) !== undefined) {
    storable.push(problem('organization_id_unsupported', 'the organization id of the active pack cannot name a secure store entry (an id of at most 128 characters); ask your administrator'));
  }
  if (storable.length > 0) return stop('store_failed', `${(storable[0] as Problem).message}; nothing was stored for it`, { c, reason: (storable[0] as Problem).rule });
  if (Date.parse(entry.expires_at) <= x.now.getTime()) return stop('entry_expired', `this Credential Pack says the credential for ${c.id} expired at ${entry.expires_at}; nothing was stored for it. Ask your administrator for a new one`, { c });
  if (x.secret !== undefined) {
    const p = secretProblem(x.secret);
    if (p !== undefined) return stop('secret_invalid', `the credential this pack holds for ${c.id} is not one LOOM accepts (${p}); nothing was stored for it. Ask your administrator`, { c });
  }
  const identity = x.accounts.get(c.id);
  if (verifier.needsIdentity && identity === undefined) {
    return stop('identity_required', `a ${providerName(c.provider)} credential is checked together with the account it belongs to; run the import again with --account ${c.id}=<the account's email>`, { c, next: 'import_credential_pack' });
  }
  return { kind: 'go', c, mode, verifier, identity };
}

// ---------------------------------------------------------------------------------------------
// results

export interface ImportItem {
  credential_ref: string;
  provider: string;
  /** The connection the entry is for; null when no single one declares its credential_ref. */
  connection_id: string | null;
  outcome: ImportOutcome;
  /**
   * A stable code with more detail, or null: recorded / replace_required / stored_without_record
   * (kept_existing), permission_not_allowed (policy_denied), the verifier's for verification_failed
   * (rejected, no_access, rate_limited, unavailable:<code>, account_mismatch), ...
   */
  reason: string | null;
  /** The connection's effective state after this run (null without a connection). */
  state: ConnectionStateName | null;
  next_action: NextAction;
  /**
   * When the credential this item is about expires: the recorded one for connected, limited,
   * kept_existing and older_pack (null when none is recorded), the pack's declared one otherwise.
   */
  expires_at: string | null;
  /** Fixed Core text (pack text clipped): what happened and what to do. */
  message: string;
}

export interface ImportResult {
  /** See the file comment: only imported and unchanged succeed. */
  status: 'imported' | 'unchanged' | 'partial' | 'nothing_imported' | 'refused' | 'no_pack' | 'pack_invalid';
  pack: CredentialPackInfo | null;
  entries: ImportItem[];
  errors: Array<PackError | Problem>;
  notes: string[];
  warnings: string[];
}

/** An import whose every entry is settled (the CLI's exit status 0). */
export const importSucceeded = (status: ImportResult['status']): boolean => status === 'imported' || status === 'unchanged';
const stored = (e: ImportItem): boolean => e.outcome === 'connected' || e.outcome === 'limited';
/** Settled: stored now, inactive because the policy disables the mode, or a working credential kept; permission_not_allowed needs a reissued pack. */
const settled = (e: ImportItem): boolean => stored(e) || (e.outcome === 'policy_denied' && e.reason !== 'permission_not_allowed') || (e.outcome === 'kept_existing' && e.reason === 'recorded');

interface Effective {
  state: ConnectionStateName | null;
  next_action: NextAction;
}

function effective(c: AppliedConnection | undefined, entry: IndexEntry | undefined, now: Date, policy: Policy): Effective {
  if (c === undefined) return { state: null, next_action: 'ask_administrator' };
  const s = connectionState(c, entry, now, policy);
  return { state: s.state, next_action: s.next_action };
}

interface ItemFields {
  c: AppliedConnection | undefined;
  outcome: ImportOutcome;
  reason: string | null;
  message: string;
  state: Effective;
  next: Next;
  /** undefined: the pack's declared expiry. */
  expires_at?: string | null;
}

function item(entry: CredentialEntry, f: ItemFields): ImportItem {
  return {
    credential_ref: shown(entry.credential_ref),
    provider: entry.provider,
    connection_id: f.c?.id ?? null,
    outcome: f.outcome,
    reason: f.reason,
    state: f.state.state,
    next_action: f.next === 'state' ? f.state.next_action : f.next,
    expires_at: f.expires_at === undefined ? entry.expires_at : f.expires_at,
    message: f.message,
  };
}

/**
 * The connection already has `existing`: it is kept. A working one (CONNECTED or LIMITED; a stale
 * one too, with next_action reverify) is settled; any other (expired, revoked, invalid,
 * needs_consent, credential_ref or resource changed, ...) needs the user's consent to be replaced
 * (--replace), so the item says so.
 */
function keptItem(entry: CredentialEntry, c: AppliedConnection, existing: IndexEntry, now: Date, policy: Policy): ImportItem {
  const s = connectionState(c, existing, now, policy);
  const state = { state: s.state, next_action: s.next_action };
  const what = `${existing.channel}${isPackOrigin(existing) ? ', from a Credential Pack' : ''}, ${existing.result}${existing.account !== undefined ? `, account ${clip(existing.account, 64)}` : ''}`;
  const expires_at = existing.expires_at ?? null;
  if (s.state === 'CONNECTED' || s.state === 'LIMITED') {
    // A stale check still counts as working (architecture 24.1): kept as recorded, re-checked by verify.
    const recheck = s.stale ? `; its last check is old, so run loom connections verify ${c.id}` : '';
    const message = `${c.id} already has a working credential (${what})${recheck}; an existing authentication is never replaced automatically (CPS/01). To use the one in this pack instead, run the import again with --replace ${c.id}: the current one stays until the new one is verified`;
    return item(entry, { c, outcome: 'kept_existing', reason: 'recorded', message, state, next: s.stale ? 'reverify' : 'none', expires_at });
  }
  const message = `${c.id} already has a credential that does not work now (${what}; state ${s.state}${s.stale ? ', stale' : ''}); it is never replaced automatically. Run the import again with --replace ${c.id} to replace it with the one in this pack (the current one stays until the new one is verified)`;
  return item(entry, { c, outcome: 'kept_existing', reason: 'replace_required', message, state, next: 'import_credential_pack', expires_at });
}

/** The connection's credential came from a newer pack for the same credential_ref: an older pack never replaces it (replay). */
function olderItem(entry: CredentialEntry, manifest: CredentialManifest, c: AppliedConnection, existing: IndexEntry | undefined, now: Date, policy: Policy): ImportItem | undefined {
  if (existing?.pack_issued_at === undefined || existing.credential_ref !== entry.credential_ref || Date.parse(manifest.issued_at) >= Date.parse(existing.pack_issued_at)) return undefined;
  const message = `${c.id} has a credential from a newer Credential Pack (${shown(existing.pack_id ?? '')}, issued ${existing.pack_issued_at}) than this one (issued ${manifest.issued_at}); an older pack never replaces it, with or without --replace`;
  return item(entry, { c, outcome: 'older_pack', reason: null, message, state: effective(c, existing, now, policy), next: 'state', expires_at: existing.expires_at ?? null });
}

// ---------------------------------------------------------------------------------------------
// import

export interface ImportRequest {
  packDir: string;
  /** --replace: connections whose existing credential this pack's verified one may replace. */
  replace: readonly string[];
  /** --account <connection_id>=<identity>: the non-secret account a credential belongs to, for a verifier that needs one. */
  accounts: ReadonlyArray<{ connection_id: string; identity: string }>;
}

/** Problems of the request itself (nothing is read from the pack directory while there are any). */
function requestProblems(request: ImportRequest, applied: readonly AppliedConnection[], verifiers: CredentialDeps['verifiers']): Problem[] {
  const out: Problem[] = [];
  const unknown = (id: string, field: string): Problem => problem('connection_unknown', `"${clip(id, 128)}" is not a connection of the active Process Pack (see loom connections status)`, field);
  if (new Set(request.replace).size !== request.replace.length) out.push(problem('duplicate_value', '--replace names a connection more than once', 'replace'));
  for (const id of new Set(request.replace)) if (!applied.some((c) => c.id === id)) out.push(unknown(id, 'replace'));
  const ids = request.accounts.map((a) => a.connection_id);
  if (new Set(ids).size !== ids.length) out.push(problem('duplicate_value', '--account names a connection more than once', 'account'));
  for (const a of request.accounts) {
    const c = applied.find((x) => x.id === a.connection_id);
    if (c === undefined) {
      out.push(unknown(a.connection_id, 'account'));
      continue;
    }
    const verifier = verifiers[c.provider as Provider];
    const text = textProblem(a.identity, 'the account', MAX_INDEX_TEXT);
    if (verifier === undefined || !verifier.needsIdentity) out.push(problem('identity_not_applicable', `--account is not used for ${c.id}: LOOM reads the account of a ${providerName(c.provider)} credential from ${providerName(c.provider)} itself`, 'account'));
    else if (text !== undefined) out.push(problem('text_invalid', text, 'account'));
    else {
      const p = verifier.identityProblem(a.identity);
      if (p !== undefined) out.push(problem('identity_invalid', p, 'account'));
    }
  }
  return out;
}

/**
 * Imports a Credential Pack directory into the active organization's connections (see the file
 * comment for the order and the status). Each entry is decided, verified and stored on its own; the
 * pack itself is accepted or refused as a whole.
 */
export async function importCredentialPack(dataDir: string, request: ImportRequest, deps: CredentialDeps, options: WriteOptions = {}): Promise<ImportResult> {
  const result = (status: ImportResult['status'], errors: Array<PackError | Problem>, more: Partial<ImportResult> = {}): ImportResult => ({ status, pack: null, entries: [], errors, notes: [], warnings: [], ...more });
  const policy = deps.policy ?? DEFAULT_POLICY;
  const { active, index, profile } = await load(dataDir);
  if (active.status === 'none') return result('no_pack', [NO_PACK]);
  if (active.status === 'invalid') return result('pack_invalid', active.errors);
  const refused = (errors: Array<PackError | Problem>, pack: CredentialPackInfo | null = null, more: string[] = []): ImportResult => result('refused', errors, { pack, notes: [...more, ...PACK_NOTES] });
  if (index.kind === 'invalid') return refused([problem('index_invalid', index.problem.message)]);
  const org = active.catalog.pack.organization_id;
  const applied = appliedFor(active, profile).connections;
  const asked = requestProblems(request, applied, deps.verifiers);
  if (asked.length > 0) return refused(asked);

  const read = await readPackDir(request.packDir);
  if (!read.ok) return refused(read.errors);
  const ignored = ignoredNote(read.ignored);
  const origin = await checkOrigin(dataDir, read.files, org, deps.store, deps.now());
  if (!origin.ok) return refused(origin.errors, origin.pack, ignored);
  const { manifest, pack, key, scheme } = origin;
  const opened = await openPayload(read.files, manifest, key);
  if (!opened.ok) return refused([opened.problem], pack, ignored);
  const secrets = opened.secrets;

  const now = deps.now();
  const accounts = new Map(request.accounts.map((a) => [a.connection_id, a.identity]));
  const replace = new Set(request.replace);
  const own = entriesFor(index, org);
  /** Providers that answered rate_limited in this run (and when to try again): not asked again. */
  const limited = new Map<string, string | null>();
  const entries: ImportItem[] = [];
  const notes: string[] = [];
  const warnings: string[] = [];
  try {
    for (const entry of manifest.entries) {
      const secret = secrets.get(entry.credential_ref) as string;
      const d = decide(entry, { org, applied, policy, verifiers: deps.verifiers, now, accounts, secret });
      if (d.kind === 'stop') {
        entries.push(item(entry, { c: d.c, outcome: d.outcome, reason: d.reason, message: d.message, state: effective(d.c, d.c !== undefined ? own.get(d.c.id) : undefined, now, policy), next: d.next }));
        continue;
      }
      const { c, mode, verifier, identity } = d;
      const existing = own.get(c.id);
      const current = effective(c, existing, now, policy);
      const fail = (outcome: NotImported, reason: string | null, message: string, next: Next): void => void entries.push(item(entry, { c, outcome, reason, message, state: current, next }));
      // Step 4: an older pack never replaces; an existing credential stays unless --replace names the connection.
      const older = olderItem(entry, manifest, c, existing, now, policy);
      if (older !== undefined) {
        entries.push(older);
        continue;
      }
      const slot = { organization_id: org, connection_id: c.id };
      const replaceFlag = `--replace ${c.id}`;
      if (!replace.has(c.id)) {
        if (existing !== undefined) {
          entries.push(keptItem(entry, c, existing, now, policy));
          continue;
        }
        const held = await probeSlot(deps.store, scheme, slot, replaceFlag);
        if (held.kind === 'held') {
          entries.push(item(entry, { c, outcome: 'kept_existing', reason: 'stored_without_record', message: held.problem.message, state: current, next: 'import_credential_pack', expires_at: null }));
          continue;
        }
        if (held.kind === 'unreadable') {
          fail('store_failed', 'secure_store_unreadable', held.problem.message, 'import_credential_pack');
          continue;
        }
      }
      // Step 5: the provider's check, in memory; only a verified credential is stored.
      if (limited.has(c.provider)) {
        const retry = limited.get(c.provider) ?? null;
        fail('verification_failed', 'rate_limited', `${providerName(c.provider)} answered rate_limited earlier in this import, so ${c.id} was not checked (no request was sent); nothing was stored. Run the import again ${retry !== null ? `after ${retry}` : 'later'}`, 'import_credential_pack');
        continue;
      }
      const outcome = await verifier.verify(secret, { resource: c.resource, capabilities: modeCapabilities(mode, c.capabilities), ...(identity !== undefined ? { identity } : {}) });
      if (outcome.status !== 'verified') {
        if (outcome.status === 'rate_limited') limited.set(c.provider, outcome.retry_at);
        const f = verifyFailure(c, outcome);
        const again = outcome.status === 'rate_limited' || outcome.status === 'unavailable';
        fail('verification_failed', f.reason, `${f.what}; nothing was stored for ${c.id}${again ? '. Run the import again' : outcome.status === 'resource_unsupported' ? '' : '. Ask your administrator'}`, again ? 'import_credential_pack' : 'ask_administrator');
        continue;
      }
      const account = verifiedAccount(c, verifier, outcome.account, identity);
      if (!account.ok) {
        const mismatch = account.reason === 'account_mismatch';
        fail('verification_failed', mismatch ? 'account_mismatch' : 'unavailable:unexpected_response', `${account.what}; nothing was stored${mismatch ? '. Run the import again with the account it belongs to' : ''}`, 'import_credential_pack');
        continue;
      }
      const expires = earlierOf(entry.expires_at, outcome.expires_at);
      const written = await writeVerified(
        dataDir,
        {
          org,
          c,
          mode,
          scheme,
          secret,
          outcome,
          account: account.account,
          replace: replace.has(c.id),
          origin: { credential_ref: entry.credential_ref, pack_id: manifest.pack_id, pack_issued_at: manifest.issued_at },
          ...(expires !== undefined ? { expires_at: expires } : {}),
        },
        (loaded) => {
          // The pack's declaration and the index as they are now (step 1 of add, for this entry).
          const changed = (why: string): { ok: false; result: ImportItem } => ({
            ok: false,
            result: item(entry, { c, outcome: 'store_failed', reason: why, message: `the active pack or LOOM's records changed while ${c.id} was being checked (${why}); nothing was stored, run the import again`, state: current, next: 'import_credential_pack' }),
          });
          if (loaded.active.status !== 'active' || loaded.active.catalog.pack.organization_id !== org) return changed('pack_changed');
          if (loaded.index.kind === 'invalid') return changed('index_invalid');
          const appliedNow = appliedFor(loaded.active, loaded.profile).connections;
          const same = appliedNow.filter((x) => x.credential_ref === entry.credential_ref);
          const cNow = same.length === 1 ? same[0] : undefined;
          if (cNow === undefined || cNow.id !== c.id || cNow.unresolved !== undefined || !cNow.auth_modes.includes(mode) || classifyMode(cNow.provider, mode, policy).classification !== 'usable') return changed('pack_changed');
          const list = loaded.index.kind === 'ok' ? loaded.index.value.connections : [];
          const existingNow = list.find((e) => e.organization_id === org && e.connection_id === c.id);
          const olderNow = olderItem(entry, manifest, c, existingNow, now, policy);
          if (olderNow !== undefined) return { ok: false, result: olderNow };
          if (existingNow !== undefined && !replace.has(c.id)) return { ok: false, result: keptItem(entry, c, existingNow, now, policy) };
          if (existingNow === undefined && list.length >= MAX_INDEX_ENTRIES) return changed('index_full');
          return { ok: true, plan: { org, applied: appliedNow, c: cNow, mode, list, existing: existingNow } };
        },
        deps,
        options,
      );
      if (written.kind === 'replanned') {
        entries.push(written.result);
        continue;
      }
      if (written.kind === 'refused') {
        warnings.push(...written.warnings);
        const first = written.errors[0];
        if (first?.rule === 'stored_credential_without_record') {
          entries.push(item(entry, { c, outcome: 'kept_existing', reason: 'stored_without_record', message: storedWithoutRecord(scheme, slot, replaceFlag).message, state: current, next: 'import_credential_pack', expires_at: null }));
        } else fail('store_failed', first?.rule ?? null, first?.message ?? `nothing was stored for ${c.id}`, 'import_credential_pack');
        continue;
      }
      notes.push(...written.notes);
      warnings.push(...written.warnings);
      const after = effective(c, written.entry, deps.now(), policy);
      const connected = after.state === 'CONNECTED';
      const message = `${c.id} was verified with ${providerName(c.provider)} (read-only) and is ${connected ? 'connected' : 'connected with limitations'}${mode === 'managed_read_token' ? '; a managed read token grants github.read only' : ''}`;
      entries.push(item(entry, { c, outcome: connected ? 'connected' : 'limited', reason: null, message, state: after, next: 'state', expires_at: written.entry.expires_at ?? null }));
    }
  } finally {
    secrets.clear();
  }
  const anyStored = entries.some(stored);
  const allSettled = entries.every(settled);
  const status: ImportResult['status'] = anyStored ? (allSettled ? 'imported' : 'partial') : allSettled ? 'unchanged' : 'nothing_imported';
  return result(status, [], { pack, entries, notes: [...notes, ...ignored, ...PACK_NOTES], warnings });
}

// ---------------------------------------------------------------------------------------------
// inspect

export interface InspectItem {
  credential_ref: string;
  provider: string;
  auth_type: string;
  resource: string;
  permissions: string[];
  expires_at: string;
  connection_id: string | null;
  /** What import would do before checking for an existing credential (but after the older-pack check): importable, or the outcome that stops it. */
  outcome: 'importable' | NotImported;
  reason: string | null;
  /** The connection's effective state now. */
  state: ConnectionStateName | null;
  next_action: NextAction;
  message: string;
}

export interface InspectResult {
  status: 'verified' | 'refused' | 'no_pack' | 'pack_invalid';
  pack: CredentialPackInfo | null;
  /** The recipient key the pack is encrypted for (it is this organization's on this computer). */
  recipient: { organization_id: string; fingerprint: string } | null;
  entries: InspectItem[];
  errors: Array<PackError | Problem>;
  notes: string[];
}

/** Steps 1 and 2 and the secret-free decisions of step 3: nothing is decrypted, nothing is changed. */
export async function inspectCredentialPack(dataDir: string, packDir: string, deps: Pick<CredentialDeps, 'store' | 'verifiers' | 'now' | 'policy'>): Promise<InspectResult> {
  const result = (status: InspectResult['status'], errors: Array<PackError | Problem>, more: Partial<InspectResult> = {}): InspectResult => ({ status, pack: null, recipient: null, entries: [], errors, notes: [], ...more });
  const policy = deps.policy ?? DEFAULT_POLICY;
  const { active, index, profile } = await load(dataDir);
  if (active.status === 'none') return result('no_pack', [NO_PACK]);
  if (active.status === 'invalid') return result('pack_invalid', active.errors);
  const notes = ['inspect decrypted nothing and changed nothing', RECIPIENT_ID_NOTE];
  if (index.kind === 'invalid') return result('refused', [problem('index_invalid', index.problem.message)], { notes });
  const org = active.catalog.pack.organization_id;
  const read = await readPackDir(packDir);
  if (!read.ok) return result('refused', read.errors, { notes });
  const more = [...ignoredNote(read.ignored), ...notes];
  const now = deps.now();
  const origin = await checkOrigin(dataDir, read.files, org, deps.store, now);
  if (!origin.ok) return result('refused', origin.errors, { pack: origin.pack, notes: more });
  const applied = appliedFor(active, profile).connections;
  const own = entriesFor(index, org);
  const entries = origin.manifest.entries.map((entry): InspectItem => {
    const d = decide(entry, { org, applied, policy, verifiers: deps.verifiers, now, accounts: new Map(), secret: undefined });
    const c = d.c;
    const state = effective(c, c !== undefined ? own.get(c.id) : undefined, now, policy);
    const base = { credential_ref: shown(entry.credential_ref), provider: entry.provider, auth_type: entry.auth_type, resource: shown(entry.resource), permissions: entry.permissions.slice(0, MAX_LISTED).map((p) => clip(plainLine(p), 64)), expires_at: entry.expires_at, connection_id: c?.id ?? null, state: state.state };
    if (d.kind === 'stop') return { ...base, outcome: d.outcome, reason: d.reason, next_action: d.next === 'state' ? state.next_action : d.next, message: d.message };
    const older = olderItem(entry, origin.manifest, d.c, own.get(d.c.id), now, policy);
    if (older !== undefined) return { ...base, outcome: 'older_pack', reason: older.reason, next_action: older.next_action, message: older.message };
    return { ...base, outcome: 'importable', reason: null, next_action: 'import_credential_pack', message: `import verifies it with ${providerName(d.c.provider)} (read-only) before keeping it${own.has(d.c.id) ? `; ${d.c.id} already has a credential, which stays unless --replace ${d.c.id} is given` : ''}` };
  });
  return result('verified', [], { pack: origin.pack, recipient: { organization_id: org, fingerprint: origin.key.fingerprint }, entries, notes: more });
}

// ---------------------------------------------------------------------------------------------
// recipient init | show | remove

export interface RecipientReport {
  status: 'created' | 'shown' | 'removed' | 'unchanged' | 'refused' | 'no_pack' | 'pack_invalid';
  organization_id: string | null;
  /** The public key ("age1..."): what the administrator encrypts to. Never the private identity. */
  recipient: string | null;
  fingerprint: string | null;
  errors: Array<PackError | Problem>;
  notes: string[];
}

const report = (status: RecipientReport['status'], organization_id: string | null, errors: Array<PackError | Problem>, more: Partial<RecipientReport> = {}): RecipientReport => ({ status, organization_id, recipient: null, fingerprint: null, errors, notes: [], ...more });
const publicHalf = (key: RecipientKey): Pick<RecipientReport, 'recipient' | 'fingerprint'> => ({ recipient: key.recipient, fingerprint: key.fingerprint });

/** The active organization and a usable secure store, or the report that stops a recipient command. */
async function recipientContext(dataDir: string, store: SecretStore): Promise<{ ok: true; org: string } | { ok: false; report: RecipientReport }> {
  const active = await loadActivePack(dataDir);
  if (active.status === 'none') return { ok: false, report: report('no_pack', null, [NO_PACK]) };
  if (active.status === 'invalid') return { ok: false, report: report('pack_invalid', null, active.errors) };
  const org = active.catalog.pack.organization_id;
  if (secretRefProblem(recipientKeyRef(org)) !== undefined) return { ok: false, report: report('refused', org, [problem('organization_id_unsupported', 'the organization id of the active pack cannot name a secure store entry (an id of at most 128 characters); ask your administrator')]) };
  const usable = await usableStore(store);
  if (!usable.ok) return { ok: false, report: report('refused', org, [usable.problem]) };
  return { ok: true, org };
}

const existsProblem = (org: string): Problem =>
  problem(
    'recipient_key_exists',
    `organization ${org} already has a recipient key on this computer (shown here); it is never replaced, since a Credential Pack encrypted to it could no longer be imported. To rotate it, run loom credential-pack recipient remove --confirm, then recipient init, and send the new public key to your administrator`,
  );

/**
 * Generates the active organization's recipient key and keeps its identity in the secure store.
 * The slot is created, never updated (store.create): the secure store is shared by every LOOM data
 * directory of this OS user while the lock is per data directory, so another one may create it at
 * the same moment; its key is then kept and shown. An existing key is never overwritten (a pack
 * encrypted to it would become undecryptable): rotation is recipient remove --confirm, then init.
 * After a failed write only a value that is exactly the identity generated here is removed.
 */
export async function recipientInit(dataDir: string, deps: { store: SecretStore }, options: WriteOptions = {}): Promise<RecipientReport> {
  const context = await recipientContext(dataDir, deps.store);
  if (!context.ok) return context.report;
  const { org } = context;
  const store = deps.store;
  const where = STORE_NAMES[store.scheme];
  return underIndexLock(dataDir, options, (busy) => report('refused', org, [busy]), async () => {
    const existing = await readRecipientKey(store, org);
    if (existing.status === 'ok') return report('refused', org, [existsProblem(org)], publicHalf(existing.key));
    if (existing.status === 'unusable') return report('refused', org, [problem('recipient_key_exists', `${where} already holds something in the recipient key slot of ${org} that is not an age X25519 key; it was not replaced. Remove it with loom credential-pack recipient remove --confirm, then run recipient init`)]);
    if (existing.status !== 'missing') return report('refused', org, [unreadable(store, existing.status === 'failed' ? existing.reason : 'not available')]);
    const key = await newRecipientKey();
    if (key === undefined) return report('refused', org, [problem('recipient_key_not_created', 'the age library did not produce a usable X25519 key; nothing was stored')]);
    const ref = recipientKeyRef(org);
    const created = await store.create(ref, key.identity);
    if (created.status === 'exists') {
      // Another LOOM command of this OS user created it meanwhile: that key stays and is the one shown.
      const theirs = await readRecipientKey(store, org);
      return report('refused', org, [existsProblem(org)], theirs.status === 'ok' ? publicHalf(theirs.key) : {});
    }
    if (created.status !== 'ok') {
      const left = await store.get(ref);
      if (left.status === 'ok' && left.secret === key.identity) await store.delete(ref);
      return report('refused', org, [problem('recipient_key_not_stored', `the recipient key could not be stored in ${where} (${created.status === 'failed' ? created.reason : 'not available'}); nothing of it was kept, try again`)]);
    }
    return report('created', org, [], {
      ...publicHalf(key),
      notes: [
        `send the recipient (public key) and its fingerprint to your administrator through the approved company channel (CPS/02); the private key stays in ${where} and is never shown or written to a file`,
        'a Credential Pack issued for it is imported with loom credential-pack import --pack <dir>',
      ],
    });
  });
}

/** The active organization's recipient key: its public key and fingerprint only. */
export async function recipientShow(dataDir: string, deps: { store: SecretStore }): Promise<RecipientReport> {
  const context = await recipientContext(dataDir, deps.store);
  if (!context.ok) return context.report;
  const key = await usableRecipientKey(deps.store, context.org);
  if (!key.ok) return report('refused', context.org, [key.problem]);
  return report('shown', context.org, [], publicHalf(key.key));
}

/**
 * Removes the recipient key of the active organization, or with `organization` of one that may no
 * longer be active (connections reset and forget never do). Without `organization` a missing key is
 * `unchanged`; with it, a missing key refuses (the id may be mistyped).
 */
export async function recipientRemove(dataDir: string, deps: { store: SecretStore }, options: WriteOptions = {}, organization?: string): Promise<RecipientReport> {
  let org: string;
  if (organization === undefined) {
    const context = await recipientContext(dataDir, deps.store);
    if (!context.ok) return context.report;
    org = context.org;
  } else {
    if (idProblem(organization, 'organization') !== undefined || secretRefProblem(recipientKeyRef(organization)) !== undefined) {
      return report('refused', null, [problem('organization_invalid', `--organization must be an organization id (lowercase, at most 128 characters)`, 'organization')]);
    }
    org = organization;
    const usable = await usableStore(deps.store);
    if (!usable.ok) return report('refused', org, [usable.problem]);
  }
  const store = deps.store;
  const where = STORE_NAMES[store.scheme];
  return underIndexLock(dataDir, options, (busy) => report('refused', org, [busy]), async () => {
    const before = await readRecipientKey(store, org);
    const shownKey = before.status === 'ok' ? publicHalf(before.key) : {};
    const r = await store.delete(recipientKeyRef(org));
    if (r.status === 'not_found') {
      if (organization !== undefined) return report('refused', org, [problem('recipient_key_missing', `no recipient key of organization ${org} is kept in ${where}; nothing was removed`)]);
      return report('unchanged', org, [], { notes: [`no recipient key of ${org} is kept in ${where}`] });
    }
    if (r.status !== 'ok') return report('refused', org, [problem('recipient_key_not_removed', `the recipient key could not be removed from ${where} (${r.status === 'failed' ? r.reason : 'not available'}); nothing was changed, try again`)], shownKey);
    return report('removed', org, [], {
      ...shownKey,
      notes: [
        `the recipient key of ${org} was removed from ${where}: a Credential Pack encrypted to it can no longer be imported. Run loom credential-pack recipient init and send the new public key to your administrator`,
        'credentials already imported stay as they are (loom connections forget removes one); nothing was revoked at the provider or with your administrator',
      ],
    });
  });
}
