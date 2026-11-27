// Validation pipeline: load -> protocol -> schema -> graph -> semantics -> activation gating.
import { ErrorList } from './errors.ts';
import { checkGraph } from './graph.ts';
import { loadPackDir, sha256Hex } from './load.ts';
import { validateModuleSchema } from './schema.ts';
import { checkSemantics } from './semantics.ts';
import { parseSignature, readTrustStore, verifyManifestSignature, type TrustStore } from './trust.ts';
import { packError, type LoadedPack, type ManifestEntry, type PackError, type PackModule, type UnresolvedItem } from './types.ts';

export interface ModulesValidation {
  errors: PackError[];
  byId: Map<string, PackModule>;
}

/**
 * Implementation limit (not from the protocol): failing modules whose schema errors are all
 * reported (up to MAX_LISTED_ERRORS each); every later failing module reports its first error only,
 * so ajv's per-error work stays bounded however many modules fail.
 */
export const MAX_FULL_SCHEMA_REPORTS = 5;

/**
 * Schema, graph and semantic validation of module documents. `entries` (same order) attribute
 * schema errors to manifest ids when the modules come from a pack directory. All stages report into
 * `errors` (one bounded list per evaluation, see ErrorList); its list is returned.
 */
export function validateModules(moduleJsons: unknown[], entries?: ManifestEntry[], errors = new ErrorList()): ModulesValidation {
  const before = errors.size;
  let failing = 0;
  moduleJsons.forEach((json, i) => {
    const ownId = typeof json === 'object' && json !== null ? (json as { id?: unknown }).id : undefined;
    const found = validateModuleSchema(json, entries?.[i]?.id ?? (typeof ownId === 'string' ? ownId : undefined), failing < MAX_FULL_SCHEMA_REPORTS);
    if (found.length > 0) failing += 1;
    errors.addAll(found);
  });
  if (errors.size > before) return { errors: errors.list(), byId: new Map() };
  const graph = checkGraph(moduleJsons as PackModule[], errors);
  checkSemantics(graph.byId, errors);
  return { errors: errors.list(), byId: graph.byId };
}

export type EvaluationStatus = 'rejected' | 'candidate' | 'activatable';

/**
 * absent: no manifest.sig; unverified: no usable trust store was consulted; verified: signed by
 * a trusted key valid for this organization; invalid: malformed, untrusted key or bad signature.
 */
export type SignatureState = 'absent' | 'unverified' | 'verified' | 'invalid';

export interface PackSummary {
  pack_id: string;
  organization_id: string;
  title: string;
  release_sequence: number;
  digest: string;
  signature: SignatureState;
  module_count: number;
  modules_by_kind: Record<string, number>;
  unresolved: UnresolvedItem[];
}

export interface Evaluation {
  status: EvaluationStatus;
  errors: PackError[];
  blocking: PackError[];
  pack?: PackSummary;
  /** Present when the pack loaded; holds the exact verified bytes for activation. */
  loaded?: LoadedPack;
}

/**
 * Where trust is evaluated: `unknown` when no data dir was given (validate preview), otherwise the
 * trust store read from the data dir (or the error reading it).
 */
export type TrustContext = { kind: 'unknown' } | { kind: 'store'; store: TrustStore } | { kind: 'invalid'; error: PackError };

export async function trustContextFor(dataDir: string | undefined): Promise<TrustContext> {
  if (dataDir === undefined) return { kind: 'unknown' };
  const result = await readTrustStore(dataDir);
  return result.ok ? { kind: 'store', store: result.store } : { kind: 'invalid', error: result.error };
}

function summarize(loaded: LoadedPack, signature: SignatureState): PackSummary {
  const byKind: Record<string, number> = {};
  for (const m of loaded.modules) {
    const kind = (m.json as { kind?: unknown }).kind;
    const key = typeof kind === 'string' ? kind : 'unknown';
    byKind[key] = (byKind[key] ?? 0) + 1;
  }
  const { manifest } = loaded;
  return {
    pack_id: manifest.pack_id,
    organization_id: manifest.organization_id,
    title: manifest.title,
    release_sequence: manifest.release_sequence,
    digest: sha256Hex(loaded.manifestBytes),
    signature,
    module_count: loaded.modules.length,
    modules_by_kind: Object.fromEntries(Object.entries(byKind).sort(([a], [b]) => a.localeCompare(b))),
    unresolved: manifest.unresolved,
  };
}

/**
 * Activation gate. Blocking reasons keep a structurally valid pack a preview-only candidate;
 * hard errors (bad/untrusted signature, unusable trust store) reject it.
 */
function gate(loaded: LoadedPack, trust: TrustContext): { hard: PackError[]; blocking: PackError[]; signature: SignatureState } {
  const hard: PackError[] = [];
  const blocking: PackError[] = [];
  loaded.manifest.unresolved.forEach((item, i) => {
    if (item.blocking) {
      blocking.push(
        packError('UNRESOLVED_BLOCKING', 'unresolved_blocking', `unresolved: ${item.subject} — ${item.reason}`, { path: `manifest.json#/unresolved/${i}` }),
      );
    }
  });
  if (loaded.signatureBytes === undefined) {
    blocking.push(packError('PACK_TRUST', 'unsigned', 'manifest.sig is missing; an unsigned pack is preview-only', { path: 'manifest.sig' }));
    return { hard, blocking, signature: 'absent' };
  }
  const parsed = parseSignature(loaded.signatureBytes);
  if (!parsed.ok) {
    hard.push(parsed.error);
    return { hard, blocking, signature: 'invalid' };
  }
  let signature: SignatureState = 'unverified';
  if (trust.kind === 'unknown') {
    blocking.push(
      packError('PACK_TRUST', 'signature_unverified', 'no data dir was given, so the signature was not checked against the trust store', {
        path: 'manifest.sig',
      }),
    );
  } else if (trust.kind === 'invalid') {
    hard.push(trust.error);
  } else {
    const failure = verifyManifestSignature(loaded.manifestBytes, parsed.signature, trust.store, loaded.manifest.organization_id);
    if (failure !== undefined) hard.push(failure);
    signature = failure === undefined ? 'verified' : 'invalid';
  }
  return { hard, blocking, signature };
}

export function evaluateLoaded(loaded: LoadedPack, trust: TrustContext): Evaluation {
  const errors = new ErrorList();
  validateModules(
    loaded.modules.map((m) => m.json),
    loaded.modules.map((m) => m.entry),
    errors,
  );
  // Blocking reasons are bounded by the manifest size (one per unresolved item); errors by ErrorList.
  const { hard, blocking, signature } = gate(loaded, trust);
  errors.addAll(hard);
  const all = errors.list();
  const status: EvaluationStatus = all.length > 0 ? 'rejected' : blocking.length > 0 ? 'candidate' : 'activatable';
  return { status, errors: all, blocking, pack: summarize(loaded, signature), loaded };
}

export async function evaluatePackDir(dir: string, trust: TrustContext): Promise<Evaluation> {
  const load = await loadPackDir(dir);
  if (!load.ok) return { status: 'rejected', errors: load.errors, blocking: [] };
  return evaluateLoaded(load.pack, trust);
}
