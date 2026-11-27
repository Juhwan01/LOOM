// The Credential Pack recipient key (CPS/02): one age X25519 key per organization, generated here
// with the age library (age-encryption, never a hand-written cipher). Its private half, the
// identity "AGE-SECRET-KEY-1...", lives only in the OS secure store, in the organization's reserved
// recipient-key slot (store.ts RecipientKeyRef), which no connection and no index entry can name.
// There is no record file: the public recipient "age1..." and its fingerprint are derived from the
// stored identity whenever they are needed, and only those two ever leave this module in a result.
// The identity and a decrypted payload are never written to a file, an argument, a log or an error:
// every failure here is a fixed status. Only the CLI bundle imports this module (the MCP server has
// no use for the recipient key).
import { Decrypter, generateX25519Identity, identityToRecipient } from 'age-encryption';
import { sha256Hex } from '../pack/load.ts';
import type { RecipientKeyRef, SecretStore, StoreFailure } from './store.ts';

/** The canonical X25519 identity encoding: "AGE-SECRET-KEY-1" and 58 upper-case Bech32 characters. */
const IDENTITY = /^AGE-SECRET-KEY-1[0-9A-Z]{58}$/;
/** A native X25519 recipient: "age1" and 58 lower-case Bech32 characters. */
const RECIPIENT = /^age1[0-9a-z]{58}$/;

export const recipientKeyRef = (organization_id: string): RecipientKeyRef => ({ kind: 'recipient-key', organization_id });

/** CPS/02: lowercase hex SHA-256 of the canonical recipient string (ASCII, no whitespace or newline). */
export function recipientFingerprint(recipient: string): string {
  return sha256Hex(Buffer.from(recipient, 'ascii'));
}

export interface RecipientKey {
  /** The private identity: only for decryption in memory, never in a result. */
  identity: string;
  recipient: string;
  fingerprint: string;
}

/** The recipient of `identity`, or undefined when it is not a usable X25519 identity. */
async function keyOf(identity: string): Promise<RecipientKey | undefined> {
  if (!IDENTITY.test(identity)) return undefined;
  try {
    const recipient = await identityToRecipient(identity);
    return RECIPIENT.test(recipient) ? { identity, recipient, fingerprint: recipientFingerprint(recipient) } : undefined;
  } catch {
    return undefined;
  }
}

/** A new X25519 key, generated in memory (nothing is stored here). */
export async function newRecipientKey(): Promise<RecipientKey | undefined> {
  return keyOf(await generateX25519Identity());
}

export type RecipientRead =
  | { status: 'ok'; key: RecipientKey }
  | { status: 'missing' }
  | { status: 'unavailable' }
  | { status: 'failed'; reason: StoreFailure }
  /** Something is stored in the slot, but it is not an X25519 identity LOOM can use. */
  | { status: 'unusable' };

/** The organization's recipient key from the secure store. */
export async function readRecipientKey(store: SecretStore, organizationId: string): Promise<RecipientRead> {
  const got = await store.get(recipientKeyRef(organizationId));
  if (got.status === 'not_found') return { status: 'missing' };
  if (got.status !== 'ok') return got;
  const key = await keyOf(got.secret);
  return key !== undefined ? { status: 'ok', key } : { status: 'unusable' };
}

/**
 * Decrypts an age file with `identity`, in memory only; undefined for any failure (another
 * recipient, a tampered or truncated file, an armored or passphrase file). The caller wipes the
 * returned bytes once it has parsed them.
 */
export async function decryptPayload(identity: string, ciphertext: Uint8Array): Promise<Uint8Array | undefined> {
  try {
    const decrypter = new Decrypter();
    decrypter.addIdentity(identity);
    return await decrypter.decrypt(ciphertext, 'uint8array');
  } catch {
    return undefined;
  }
}
