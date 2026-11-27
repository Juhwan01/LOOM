// Shared types for the Process Pack validator/importer.
import type { Condition, ScopeFilter } from '../dsl/condition.ts';

/** Error codes from the Process Pack Protocol (p.16). */
export type ErrorCode =
  | 'PACK_FORMAT'
  | 'PACK_TRUST'
  | 'SCHEMA_INVALID'
  | 'PROTOCOL_UNSUPPORTED'
  | 'REF_MISSING'
  | 'DEP_CYCLE'
  | 'SCOPE_CONFLICT'
  | 'OVERRIDE_FORBIDDEN'
  | 'UNRESOLVED_BLOCKING'
  | 'RESPONSE_INVALID'
  | 'CAPABILITY_UNAVAILABLE'
  | 'RATE_LIMIT'
  | 'PARTIAL_FAILURE'
  | 'EXTERNAL_RULE_UNVERIFIED';

export interface PackError {
  code: ErrorCode;
  /** Fine-grained, stable rule identifier (snake_case). */
  rule: string;
  /** Module id the error belongs to, when it concerns one module. */
  module?: string;
  /**
   * For errors about module content: a JSON pointer inside that module ("/data/template_ref").
   * For file-level errors: a path relative to the pack root, optionally with a pointer
   * ("modules/role.qa.json", "manifest.json#/modules/3/path").
   */
  path?: string;
  message: string;
  /** For DEP_CYCLE: the cycle as a closed path, e.g. ["a", "b", "a"]. */
  cycle?: string[];
}

export function packError(
  code: ErrorCode,
  rule: string,
  message: string,
  extra: { module?: string; path?: string; cycle?: string[] } = {},
): PackError {
  return {
    code,
    rule,
    ...(extra.module !== undefined ? { module: extra.module } : {}),
    ...(extra.path !== undefined ? { path: extra.path } : {}),
    message,
    ...(extra.cycle !== undefined ? { cycle: extra.cycle } : {}),
  };
}

/** A JSON object (not an array, not null). */
export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export type ModuleKind =
  | 'organization'
  | 'role'
  | 'policy'
  | 'connection'
  | 'project'
  | 'mapping'
  | 'guide'
  | 'skill'
  | 'response'
  | 'template'
  | 'notification'
  | 'process'
  | 'specialist-agent';

export type ScopeType = 'company' | 'team' | 'project' | 'role';

export interface Scope {
  type: ScopeType;
  ref?: string;
}

/** A module after it passed module.schema.json. `data` is kind specific. */
export interface PackModule {
  id: string;
  kind: ModuleKind;
  scope: Scope;
  owner: string;
  required: string[];
  optional: string[];
  override_of?: string;
  overridable_fields?: string[];
  data: Record<string, unknown>;
}

// Kind-specific `data` shapes (subset of fields the Core reads; the schema is normative).
export interface OrganizationData {
  name: string;
  teams: Array<{ id: string; name: string; description: string }>;
  role_refs: string[];
}
export interface PolicyData {
  rules: string[];
  mandatory: boolean;
}
export interface ConnectionData {
  provider: string;
  resource: string;
  auth_modes: string[];
  required: boolean;
  reuse_existing: boolean;
  allow_deferred: boolean;
  credential_ref?: string;
  capabilities: string[];
}
export interface ProjectData {
  name: string;
  team_ref: string;
  owners: Array<{ role_ref: string; service_user_id: string }>;
}
export interface MappingData {
  provider: string;
  entries: Record<string, string>;
}
export interface ResponseData {
  fields: Array<{ name: string; type: string; required: boolean; description: string }>;
  template_ref: string;
}
export interface TemplateData {
  format: string;
  text: string;
}
export interface NotificationData {
  channel_ref: string;
  recipient_roles: string[];
  response_ref: string;
}
export interface FactBinding {
  source: 'jira_field';
  field_ref: string;
  value_type: 'string' | 'boolean' | 'number';
}
export interface ProcessData {
  mode: string;
  trigger: { type: string; status_ref?: string; field_ref?: string };
  skill_ref?: string;
  response_ref?: string;
  notification_ref?: string;
  mapping_ref?: string;
  specialist_ref?: string;
  required_capabilities: string[];
  optional_capabilities: string[];
  fallback: Record<string, string>;
  condition?: Condition;
  fact_bindings?: Record<string, FactBinding>;
  scope_filter?: ScopeFilter;
}
export interface SpecialistData {
  role_ref: string;
  skill_refs: string[];
  input_contract_ref: string;
  output_contract_ref: string;
  required_capabilities: string[];
  optional_capabilities: string[];
}

export interface ManifestEntry {
  id: string;
  path: string;
  sha256: string;
}

export interface UnresolvedItem {
  subject: string;
  reason: string;
  blocking: boolean;
}

/** A manifest after it passed manifest.schema.json. */
export interface Manifest {
  protocol: '3';
  pack_id: string;
  organization_id: string;
  title: string;
  modules: ManifestEntry[];
  unresolved: UnresolvedItem[];
  release_sequence: number;
}

/** One module file exactly as read and hash-verified by the loader. */
export interface LoadedModuleFile {
  entry: ManifestEntry;
  /** The verified raw bytes. Later stages write these, never re-read the source. */
  bytes: Uint8Array;
  json: unknown;
}

/**
 * A pack whose layout, encoding, manifest (protocol + schema) and module hashes were verified.
 * Module contents are not yet schema-checked.
 */
export interface LoadedPack {
  source: string;
  manifestBytes: Uint8Array;
  manifest: Manifest;
  /** Raw bytes of manifest.sig when present. */
  signatureBytes?: Uint8Array;
  modules: LoadedModuleFile[];
}
