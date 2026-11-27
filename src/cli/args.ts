// Command-line options shared by every loom command. One table is parsed strictly; each command
// then states which of the flags it accepts.

export class UsageError extends Error {}

export const OPTIONS = {
  json: { type: 'boolean', default: false },
  'data-dir': { type: 'string' },
  help: { type: 'boolean', short: 'h', default: false },
  'allow-organization-change': { type: 'boolean', default: false },
  'primary-team': { type: 'string' },
  'collaborating-team': { type: 'string', multiple: true },
  'primary-role': { type: 'string' },
  'secondary-role': { type: 'string', multiple: true },
  project: { type: 'string', multiple: true },
  responsibility: { type: 'string', multiple: true },
  style: { type: 'string' },
  language: { type: 'string' },
  'display-name': { type: 'string' },
  team: { type: 'string' },
  clear: { type: 'string', multiple: true },
  skip: { type: 'boolean', default: false },
  shown: { type: 'boolean', default: false },
  confirm: { type: 'boolean', default: false },
  pack: { type: 'string' },
  'key-file': { type: 'string' },
  fingerprint: { type: 'string' },
  result: { type: 'string' },
  'observed-resource': { type: 'string' },
  capability: { type: 'string', multiple: true },
  limitation: { type: 'string', multiple: true },
  account: { type: 'string' },
  seat: { type: 'string' },
  process: { type: 'string' },
  mode: { type: 'string' },
  'use-gh-cli': { type: 'boolean', default: false },
  replace: { type: 'boolean', default: false },
} as const;

/**
 * The table of `loom credential-pack`: there --replace and --account each take a connection id and
 * repeat (import --replace <connection-id>... --account <connection-id>=<text>...), and
 * --organization names an organization (recipient remove).
 */
export const CREDENTIAL_PACK_OPTIONS = {
  ...OPTIONS,
  replace: { type: 'string', multiple: true },
  account: { type: 'string', multiple: true },
  organization: { type: 'string' },
} as const;

export type Flag = keyof typeof OPTIONS;
/** Every flag of either table. */
type AnyFlag = keyof typeof CREDENTIAL_PACK_OPTIONS;

export interface Values {
  json: boolean;
  'data-dir'?: string;
  help: boolean;
  'allow-organization-change': boolean;
  'primary-team'?: string;
  'collaborating-team'?: string[];
  'primary-role'?: string;
  'secondary-role'?: string[];
  project?: string[];
  responsibility?: string[];
  style?: string;
  language?: string;
  'display-name'?: string;
  team?: string;
  clear?: string[];
  skip: boolean;
  shown: boolean;
  confirm: boolean;
  pack?: string;
  'key-file'?: string;
  fingerprint?: string;
  result?: string;
  'observed-resource'?: string;
  capability?: string[];
  limitation?: string[];
  account?: string;
  seat?: string;
  process?: string;
  mode?: string;
  'use-gh-cli': boolean;
  replace: boolean;
}

export type CredentialPackValues = Omit<Values, 'replace' | 'account'> & { replace?: string[]; account?: string[]; organization?: string };

const COMMON: readonly Flag[] = ['json', 'data-dir', 'help'];

/** Throws a usage error for any flag `command` does not accept (`values` of either table). */
export function allowOnly(values: Values | CredentialPackValues, allowed: readonly AnyFlag[], command: string): void {
  for (const [flag, value] of Object.entries(values)) {
    if (value === undefined || value === false || COMMON.includes(flag as Flag)) continue;
    if (!allowed.includes(flag as AnyFlag)) throw new UsageError(`--${flag} is not valid for ${command}`);
  }
}

/**
 * The data dir from --data-dir, else $CLAUDE_PLUGIN_DATA. A value with "${" is a placeholder Claude
 * Code did not substitute (the Skill text passes '${CLAUDE_PLUGIN_DATA}'): used as a path it would
 * name a folder in the current project, which a repository could pre-seed with a trust store. It is
 * a usage error, never a path and never a silent fallback (hook session-start handles it itself).
 */
export function resolveDataDir(value: string | undefined, required: boolean): string | undefined {
  const dir = value ?? process.env['CLAUDE_PLUGIN_DATA'];
  if (dir?.includes('${') === true) {
    throw new UsageError("the data directory placeholder was not substituted; run this from the LOOM plugin's skill or pass the real path");
  }
  if (dir !== undefined && dir.length > 0) return dir;
  if (required) throw new UsageError('--data-dir is required (or set CLAUDE_PLUGIN_DATA)');
  return undefined;
}
