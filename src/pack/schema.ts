// JSON Schema (Draft 2020-12) validation. The schemas are imported from spec/ so that spec/
// stays the single source of truth; esbuild inlines them into the shipped bundle.
import ajvModule from 'ajv/dist/2020.js';
import type { ErrorObject, ValidateFunction } from 'ajv/dist/2020.js';
import manifestSchema from '../../spec/schemas/manifest.schema.json' with { type: 'json' };
import moduleSchema from '../../spec/schemas/module.schema.json' with { type: 'json' };
import { clip, MAX_LISTED_ERRORS } from './errors.ts';
import { isPlainObject, packError, type PackError } from './types.ts';

export const SUPPORTED_PROTOCOL = '3';

const Ajv2020 = ajvModule.default;

/**
 * `module` reports every error (allErrors), `moduleFirst` stops at the first one. A 1 MB module
 * can fail on ~10^5 items, and ajv builds an error object for each before any cap applies, so
 * callers use the full report only for a bounded number of modules (see validateModuleSchema).
 */
let validators: { manifest: ValidateFunction; module: ValidateFunction; moduleFirst: ValidateFunction } | undefined;

function getValidators(): { manifest: ValidateFunction; module: ValidateFunction; moduleFirst: ValidateFunction } {
  if (validators === undefined) {
    const options = {
      // strictSchema makes unknown keywords and unknown `format` values throw at compile time,
      // so a format can never be silently ignored. The shipped schemas use no `format` keyword.
      strictSchema: true,
      strictNumbers: true,
      strictTuples: true,
      // strictTypes/strictRequired are lint rules about schema style (e.g. `properties` inside
      // `if` without a sibling `type`); the normative schemas trip them without being wrong.
      strictTypes: false,
      strictRequired: false,
      validateFormats: true,
    };
    const ajv = new Ajv2020({ ...options, allErrors: true });
    const first = new Ajv2020({ ...options, allErrors: false });
    validators = { manifest: ajv.compile(manifestSchema), module: ajv.compile(moduleSchema), moduleFirst: first.compile(moduleSchema) };
  }
  return validators;
}

/** PROTOCOL_UNSUPPORTED is checked before schema validation so the code is specific. */
export function checkProtocol(manifestJson: unknown): PackError | undefined {
  if (!isPlainObject(manifestJson) || !Object.hasOwn(manifestJson, 'protocol')) return undefined;
  const protocol = manifestJson['protocol'];
  if (protocol === SUPPORTED_PROTOCOL) return undefined;
  return packError(
    'PROTOCOL_UNSUPPORTED',
    'protocol_unsupported',
    `manifest.protocol ${JSON.stringify(protocol)} is not supported; this Core supports "${SUPPORTED_PROTOCOL}" only`,
    { path: 'manifest.json#/protocol' },
  );
}

function describe(err: ErrorObject): string {
  // The instance path and an unknown key come from the document (pack data): both are clipped.
  const where = err.instancePath === '' ? '(root)' : clip(err.instancePath, 200);
  const params = err.params as Record<string, unknown>;
  if (err.keyword === 'additionalProperties') {
    return `${where} has unknown field "${clip(String(params['additionalProperty']))}"`;
  }
  if (err.keyword === 'enum') {
    return `${where} ${err.message ?? 'is invalid'}: ${JSON.stringify(params['allowedValues'])}`;
  }
  if (err.keyword === 'const') {
    return `${where} must be ${JSON.stringify(params['allowedValue'])}`;
  }
  return `${where} ${err.message ?? 'is invalid'}`;
}

/**
 * Distinct ajv errors of one document as PackErrors: the first MAX_LISTED_ERRORS, then one
 * schema_more_errors error counting the rest.
 */
export function toPackErrors(errors: ErrorObject[] | null | undefined, path: (pointer: string) => string | undefined, module: string | undefined): PackError[] {
  const out: PackError[] = [];
  const seen = new Set<string>();
  const attribution = (where: string | undefined) => ({ ...(module !== undefined ? { module } : {}), ...(where !== undefined ? { path: where } : {}) });
  let more = 0;
  for (const err of errors ?? []) {
    // `if` only reports that a `then`/`else` branch failed; the branch's own errors are reported too.
    if (err.keyword === 'if') continue;
    const message = describe(err);
    const key = `${err.instancePath}\u0000${err.keyword}\u0000${message}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (out.length >= MAX_LISTED_ERRORS) {
      more += 1;
      continue;
    }
    out.push(packError('SCHEMA_INVALID', `schema_${err.keyword}`, message, attribution(path(err.instancePath))));
  }
  if (more > 0) out.push(packError('SCHEMA_INVALID', 'schema_more_errors', `${more} more schema errors in this document are not listed`, attribution(undefined)));
  return out;
}

export function validateManifestSchema(manifestJson: unknown): PackError[] {
  const validate = getValidators().manifest;
  if (validate(manifestJson)) return [];
  return toPackErrors(validate.errors, (pointer) => `manifest.json#${pointer}`, undefined);
}

/**
 * Implementation limits (not from the protocol) for a full (allErrors) report. ajv's allErrors
 * pass is quadratic in the length of some invalid arrays: uniqueItems over `enum` items without a
 * `type` compares all pairs, and every item checked through the recursive condition `$ref` copies
 * the error list collected so far. So only a module of at most MAX_FULL_REPORT_CHARS characters of
 * compact JSON whose arrays have at most MAX_FULL_REPORT_ITEMS items gets one; any other failing
 * module reports its first error. The verdict always comes from the fail-fast pass, which has no
 * such cost. Measured worst case of one full report at these limits (nested condition arrays of
 * invalid items, ~100k ajv errors to convert): about 50 ms, so MAX_FULL_SCHEMA_REPORTS (5) full
 * reports stay well under 1 s. Valid conditions and capability lists stay far below both limits.
 */
const MAX_FULL_REPORT_CHARS = 32 * 1024;
const MAX_FULL_REPORT_ITEMS = 64;

function fullReportAffordable(json: unknown): boolean {
  if (JSON.stringify(json).length > MAX_FULL_REPORT_CHARS) return false;
  const stack: unknown[] = [json];
  while (stack.length > 0) {
    const value = stack.pop();
    if (typeof value !== 'object' || value === null) continue;
    const children = Array.isArray(value) ? value : Object.values(value);
    if (Array.isArray(value) && value.length > MAX_FULL_REPORT_ITEMS) return false;
    for (const child of children) stack.push(child);
  }
  return true;
}

/**
 * @param moduleId id used for error attribution (the manifest entry id when known).
 * @param full report every error (up to the listing cap) when the module is small enough for a
 *   full report; otherwise only the first one, marked so.
 */
export function validateModuleSchema(moduleJson: unknown, moduleId?: string, full = true): PackError[] {
  const { module: everyError, moduleFirst: firstError } = getValidators();
  if (firstError(moduleJson)) return [];
  const pointer = (p: string): string | undefined => (p === '' ? undefined : p);
  if (full && fullReportAffordable(moduleJson)) {
    everyError(moduleJson);
    return toPackErrors(everyError.errors, pointer, moduleId);
  }
  const first = toPackErrors(firstError.errors, pointer, moduleId).slice(0, 1);
  const only = first[0] ?? packError('SCHEMA_INVALID', 'schema_invalid', 'does not match the module schema', moduleId !== undefined ? { module: moduleId } : {});
  return [{ ...only, message: `${only.message} (only the first schema error of this module is reported)` }];
}
