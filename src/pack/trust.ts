// Ed25519 manifest signatures and the local trust store (<data-dir>/trusted-keys.json).
// Keys shipped inside a pack are never trusted. The store is either provisioned by a company
// deployment tool, or extended by `loom trust add` (src/pack/trust-manage.ts, the only writer) after
// the user confirmed the key's fingerprint; everything else only reads it.
import { createPublicKey, verify, type KeyObject } from 'node:crypto';
import { join } from 'node:path';
import { decodeJson, readRegularFile, safeLstat } from './load.ts';
import { isPlainObject, packError, type PackError } from './types.ts';

export const TRUST_STORE_FILE = 'trusted-keys.json';
/** Implementation limit (not from the protocol). */
export const MAX_TRUST_STORE_BYTES = 1024 * 1024;

const ID_PATTERN = /^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$/;

export interface TrustedKey {
  key: KeyObject;
  /** When set, the key only signs manifests of this organization (p.15 "조직 일치"). */
  organizationId?: string;
}

export type TrustStore = ReadonlyMap<string, TrustedKey>;

export interface ManifestSignature {
  key_id: string;
  signature: Uint8Array;
}

function decodeBase64Strict(text: string): Buffer | undefined {
  if (text.length === 0 || text.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) return undefined;
  const bytes = Buffer.from(text, 'base64');
  return bytes.toString('base64') === text ? bytes : undefined;
}

function hasKeys(value: Record<string, unknown>, required: string[], optional: string[] = []): boolean {
  const own = Object.keys(value);
  return required.every((k) => Object.hasOwn(value, k)) && own.every((k) => required.includes(k) || optional.includes(k));
}

const ED25519_PUBLIC_KEY_BYTES = 32;
const ED25519_SIGNATURE_BYTES = 64;

/** Raw 32-byte Ed25519 public key -> KeyObject (JWK import works on Node >= 20). */
export function ed25519PublicKey(raw: Uint8Array): KeyObject {
  return createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(raw).toString('base64url') }, format: 'jwk' });
}

/** One trust-store entry as stored; a signing-key file (loom trust) has the same shape. */
export interface TrustEntry {
  key_id: string;
  /** Canonical base64 of the raw 32-byte Ed25519 public key. */
  public_key: string;
  organization_id?: string;
}

export type TrustEntryResult =
  | { ok: true; entry: TrustEntry; raw: Buffer; key: KeyObject }
  | { ok: false; problem: 'shape' | 'public_key'; detail: string };

/**
 * The single definition of a valid entry (trust store entry or key file). On success `entry` is the
 * parsed object itself (exactly these keys, in their original order), so a writer preserves it.
 */
export function parseTrustEntry(value: unknown): TrustEntryResult {
  const shape = (detail: string): TrustEntryResult => ({ ok: false, problem: 'shape', detail });
  if (!isPlainObject(value) || !hasKeys(value, ['key_id', 'public_key'], ['organization_id'])) {
    return shape('must have key_id, public_key and optionally organization_id');
  }
  const keyId = value['key_id'];
  const publicKey = value['public_key'];
  const organizationId = value['organization_id'];
  if (typeof keyId !== 'string' || keyId.length === 0) return shape('has an empty or non-string key_id');
  if (organizationId !== undefined && (typeof organizationId !== 'string' || !ID_PATTERN.test(organizationId))) {
    return shape('organization_id must be an organization id');
  }
  const raw = typeof publicKey === 'string' ? decodeBase64Strict(publicKey) : undefined;
  if (raw === undefined || raw.length !== ED25519_PUBLIC_KEY_BYTES) {
    return { ok: false, problem: 'public_key', detail: `public_key must be canonical base64 of a raw ${ED25519_PUBLIC_KEY_BYTES}-byte Ed25519 key` };
  }
  try {
    return { ok: true, entry: value as unknown as TrustEntry, raw, key: ed25519PublicKey(raw) };
  } catch (err) {
    return { ok: false, problem: 'public_key', detail: `public_key is not a valid Ed25519 key: ${(err as Error).message}` };
  }
}

/** A valid trust store file: its entries in file order and the store built from them. */
export interface TrustStoreFile {
  /** False when the data dir or the file does not exist (no trusted keys). */
  exists: boolean;
  entries: TrustEntry[];
  store: TrustStore;
}

export type TrustStoreFileResult = { ok: true; file: TrustStoreFile } | { ok: false; error: PackError };

/**
 * Reads `<dataDir>/trusted-keys.json`:
 *   {"keys":[{"key_id":"...","public_key":"<base64 raw 32 bytes>","organization_id":"<optional>"}]}
 * A missing data dir or file means no trusted keys. Anything but a regular file is rejected. This
 * is the single definition of a valid trust store, for readers and for the writer.
 */
export async function readTrustStoreFile(dataDir: string): Promise<TrustStoreFileResult> {
  const path = join(dataDir, TRUST_STORE_FILE);
  const invalid = (detail: string): TrustStoreFileResult => ({
    ok: false,
    error: packError('PACK_TRUST', 'trust_store_invalid', `trust store ${path} ${detail}`, { path }),
  });
  const st = await safeLstat(path, path);
  if (!st.ok) return invalid(`cannot be used: ${st.error.message}`);
  if (st.stat === undefined) return { ok: true, file: { exists: false, entries: [], store: new Map() } };
  const read = await readRegularFile(path, path, MAX_TRUST_STORE_BYTES);
  if (!read.ok) return invalid(`cannot be used (${read.error.rule}): ${read.error.message}`);
  const decoded = decodeJson(read.bytes, path);
  if (!decoded.ok) return invalid(`cannot be parsed: ${decoded.error.message}`);
  const json = decoded.json;
  if (!isPlainObject(json) || !hasKeys(json, ['keys']) || !Array.isArray(json['keys'])) {
    return invalid('must be {"keys":[{"key_id":"...","public_key":"<base64>"}]}');
  }
  const entries: TrustEntry[] = [];
  const store = new Map<string, TrustedKey>();
  for (const [i, value] of (json['keys'] as unknown[]).entries()) {
    const parsed = parseTrustEntry(value);
    if (!parsed.ok) return invalid(`entry ${i} ${parsed.detail}`);
    const { entry, key } = parsed;
    if (store.has(entry.key_id)) return invalid(`lists key_id "${entry.key_id}" more than once`);
    entries.push(entry);
    store.set(entry.key_id, { key, ...(entry.organization_id !== undefined ? { organizationId: entry.organization_id } : {}) });
  }
  return { ok: true, file: { exists: true, entries, store } };
}

export type TrustStoreResult = { ok: true; store: TrustStore } | { ok: false; error: PackError };

export async function readTrustStore(dataDir: string): Promise<TrustStoreResult> {
  const result = await readTrustStoreFile(dataDir);
  return result.ok ? { ok: true, store: result.file.store } : result;
}

export type SignatureParseResult = { ok: true; signature: ManifestSignature } | { ok: false; error: PackError };

/** manifest.sig: UTF-8 JSON {"key_id":"...","signature":"<canonical base64 of 64 bytes>"}. */
export function parseSignature(bytes: Uint8Array): SignatureParseResult {
  const malformed = (detail: string): SignatureParseResult => ({
    ok: false,
    error: packError('PACK_TRUST', 'signature_malformed', `manifest.sig ${detail}`, { path: 'manifest.sig' }),
  });
  const decoded = decodeJson(bytes, 'manifest.sig');
  if (!decoded.ok) return malformed(`cannot be parsed: ${decoded.error.message}`);
  const json = decoded.json;
  if (!isPlainObject(json) || !hasKeys(json, ['key_id', 'signature'])) return malformed('must have exactly key_id and signature');
  const keyId = json['key_id'];
  if (typeof keyId !== 'string' || keyId.length === 0) return malformed('key_id must be a non-empty string');
  const signature = typeof json['signature'] === 'string' ? decodeBase64Strict(json['signature']) : undefined;
  if (signature === undefined || signature.length !== ED25519_SIGNATURE_BYTES) {
    return malformed(`signature must be canonical base64 of a ${ED25519_SIGNATURE_BYTES}-byte Ed25519 signature`);
  }
  return { ok: true, signature: { key_id: keyId, signature } };
}

/**
 * Verifies the signature over the exact manifest.json bytes, for the manifest's organization;
 * returns the reason it is not trusted.
 */
export function verifyManifestSignature(
  manifestBytes: Uint8Array,
  signature: ManifestSignature,
  store: TrustStore,
  organizationId: string,
): PackError | undefined {
  const trusted = store.get(signature.key_id);
  if (trusted === undefined) {
    return packError('PACK_TRUST', 'key_untrusted', `manifest.sig names key "${signature.key_id}", which is not in the local trust store`, {
      path: 'manifest.sig',
    });
  }
  if (trusted.organizationId !== undefined && trusted.organizationId !== organizationId) {
    return packError(
      'PACK_TRUST',
      'key_organization_mismatch',
      `key "${signature.key_id}" is trusted only for organization "${trusted.organizationId}", not "${organizationId}"`,
      { path: 'manifest.sig' },
    );
  }
  if (!verify(null, manifestBytes, trusted.key, signature.signature)) {
    return packError('PACK_TRUST', 'signature_invalid', `manifest.sig does not verify against manifest.json with key "${signature.key_id}"`, {
      path: 'manifest.sig',
    });
  }
  return undefined;
}
