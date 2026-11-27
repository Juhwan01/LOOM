// loom connections status|record|add|verify|forget|reset and loom capability show. JSON output
// carries everything a Skill needs; next_action codes are for the Skill to translate, not to show as
// is. realCredentialDeps is the only place the real secure store, secure prompt, GitHub CLI and
// provider APIs (GitHub, Jira, Slack) are wired in; in-process tests pass fakes to runConnections instead.
import { addCredential, verifyCredentials, type CredentialDeps, type VerifyItem } from '../connection/credential.ts';
import { createGhCli } from '../connection/gh.ts';
import { githubVerifier } from '../connection/github.ts';
import { jiraVerifier } from '../connection/jira.ts';
import { capabilityReport, connectionsStatus, forgetConnection, RECORDABLE_RESULTS, recordObservation, resetIndex, type CapabilityReport, type ConnectionView, type RecordableResult } from '../connection/manage.ts';
import { SEATS, type Seat } from '../connection/index.ts';
import { slackVerifier } from '../connection/slack.ts';
import type { PackInfo } from '../profile/catalog.ts';
import { createSecretPrompt } from '../secret/prompt.ts';
import { nodeRunner, storeFor } from '../secret/store.ts';
import { humanText, jsonText } from '../text.ts';
import { allowOnly, resolveDataDir, UsageError, type Values } from './args.ts';
import { formatList } from './pack.ts';

type Result = { text: string; code: number };

/** The real external effects: the OS secure store, the secure prompt (stdin is touched only when asking), gh, api.github.com, the pack's Jira site and slack.com. */
export function realCredentialDeps(): CredentialDeps {
  return {
    store: storeFor(process.platform, nodeRunner),
    prompt: (request) => createSecretPrompt({ platform: process.platform, input: process.stdin, output: process.stderr, runner: nodeRunner })(request),
    gh: createGhCli(nodeRunner),
    verifiers: { github: githubVerifier(), jira: jiraVerifier(), slack: slackVerifier() },
    now: () => new Date(),
  };
}

function verifyLine(r: VerifyItem): string {
  const details = [
    r.result !== null ? `recorded ${r.result}` : null,
    `state ${r.state ?? '-'}`,
    r.reason !== null ? `reason ${r.reason}` : null,
    r.retry_at !== null ? `retry after ${r.retry_at}` : null,
    r.granted_capabilities.length > 0 ? `granted ${r.granted_capabilities.join(', ')}` : null,
    r.limitations.length > 0 ? `limitations ${r.limitations.join(', ')}` : null,
    r.outcome === 'not_recorded' && r.finding !== null ? `found ${r.finding.result} (${r.finding.state}${r.finding.reason !== null ? `, ${r.finding.reason}` : ''}), not recorded` : null,
  ].filter((x) => x !== null);
  return `  - ${r.connection_id}: ${r.outcome}; ${details.join('; ')}`;
}

function out(json: boolean, value: unknown, lines: string[], ok: boolean): Result {
  return { text: json ? jsonText(value) : humanText(lines), code: ok ? 0 : 1 };
}

function packLine(status: string, pack: PackInfo | null): string {
  if (pack !== null) return `Pack: ${pack.pack_id} "${pack.title}" (organization ${pack.organization_id}, release ${pack.release_sequence})`;
  return status === 'pack_invalid' ? 'Pack: the active Process Pack failed verification' : 'Pack: none installed (use /loom:pack-import)';
}

function connectionLines(c: ConnectionView): string[] {
  const list = (items: string[]): string => (items.length > 0 ? items.join(', ') : '-');
  return [
    `  - ${c.id} (${c.provider}, ${c.required ? 'required' : 'optional'}${c.allow_deferred ? ', can be deferred' : ''}): ${c.state}${c.stale ? ' (stale)' : ''}; next: ${c.next_action}`,
    `    resource: ${c.resource}; modes: ${list(c.auth_modes.map((m) => `${m.mode} ${m.classification}${m.channel !== null ? ` (${m.channel})` : ''}`))}`,
    `    capabilities: ${list(c.capabilities)}; granted: ${list(c.granted_capabilities)}; limitations: ${list(c.limitations)}`,
    ...(c.verified_at !== null ? [`    recorded by ${c.verified_by} at ${c.verified_at}${c.account !== null ? `; account ${c.account}` : ''}${c.seat !== null ? `; seat ${c.seat}` : ''}${c.expires_at !== null ? `; expires ${c.expires_at}` : ''}`] : []),
    ...(c.reasons.length > 0 ? [`    reasons: ${c.reasons.join(', ')}`] : []),
  ];
}

function scopeText(r: CapabilityReport): string {
  if (r.basis === 'profile') return 'every team and project of your profile (strictest of them)';
  if (r.basis === 'all_overrides') return 'no finished profile: every override of the pack (strictest of them)';
  const s = r.scope;
  if (s?.status === 'resolved') return `team ${s.team}${s.project !== undefined ? ` (owner of project ${s.project})` : ''}; roles ${s.roles.join(', ') || '-'}`;
  return s?.status === 'needs_confirmation' ? `needs confirmation — candidates: ${s.candidates.join(', ') || '-'}` : 'work scope rejected';
}

function noArgs(args: string[]): void {
  if (args.length > 0) throw new UsageError(`unexpected argument "${args[0]}"`);
}

function oneId(args: string[], command: string): string {
  const id = args[0];
  if (id === undefined) throw new UsageError(`${command} needs a connection id (see loom connections status)`);
  noArgs(args.slice(1));
  return id;
}

/** `deps` replaces the real external effects (in-process tests). */
export async function runConnections(command: string | undefined, args: string[], v: Values, deps?: CredentialDeps): Promise<Result> {
  if (command === undefined) throw new UsageError('expected a "connections" command');
  const name = `connections ${command}`;
  const json = v.json;
  const effects = (): CredentialDeps => deps ?? realCredentialDeps();

  if (command === 'status') {
    noArgs(args);
    allowOnly(v, [], name);
    const r = await connectionsStatus(resolveDataDir(v['data-dir'], true) as string);
    const lines = [packLine(r.status, r.pack)];
    if (r.pack !== null) {
      lines.push(`Connections (${r.connections.length}):`, ...r.connections.flatMap(connectionLines));
      if (r.completion !== null) lines.push(`Completion: ${r.completion.state}`, ...r.completion.reasons.map((x) => `  - ${x}`), ...r.completion.limitations.map((x) => `  - limitation: ${x}`));
      else lines.push(`Completion: not computed (${r.completion_unavailable ?? 'unknown'}); it needs a finished profile for the active pack (/loom:setup). Without one, every override of the pack counts.`);
      if (r.index !== null) lines.push(`Index: ${r.index.file}; ${r.index.entries} entries for this organization, ${r.index.other_organizations} of other organizations (kept, not used)`);
    }
    lines.push(...formatList('Errors', r.errors));
    return out(json, r, lines, r.status === 'ok');
  }

  if (command === 'record') {
    const id = oneId(args, name);
    allowOnly(v, ['result', 'observed-resource', 'capability', 'limitation', 'account', 'seat'], name);
    const result = v.result;
    if (result === undefined || !(RECORDABLE_RESULTS as readonly string[]).includes(result)) throw new UsageError(`${name} needs --result ${RECORDABLE_RESULTS.join('|')}`);
    if (v.seat !== undefined && !(SEATS as readonly string[]).includes(v.seat)) throw new UsageError(`--seat accepts ${SEATS.join(', ')}`);
    const dataDir = resolveDataDir(v['data-dir'], true) as string;
    const r = await recordObservation(dataDir, {
      connection_id: id,
      result: result as RecordableResult,
      ...(v['observed-resource'] !== undefined ? { observed_resource: v['observed-resource'].trim() } : {}),
      capabilities: v.capability ?? [],
      limitations: v.limitation ?? [],
      ...(v.account !== undefined ? { account: v.account.trim() } : {}),
      ...(v.seat !== undefined ? { seat: v.seat as Seat } : {}),
    });
    const lines = [`${name}: ${r.status}`, ...(r.connection !== null ? connectionLines(r.connection) : []), ...r.notes.map((n) => `Note: ${n}`), ...r.warnings.map((w) => `Warning: ${w}`), ...formatList('Errors', r.errors)];
    return out(json, r, lines, r.status === 'recorded');
  }

  if (command === 'add') {
    const id = oneId(args, name);
    allowOnly(v, ['mode', 'account', 'use-gh-cli', 'replace'], name);
    if (v.mode === '') throw new UsageError('--mode needs an auth mode (see the connection in loom connections status)');
    const dataDir = resolveDataDir(v['data-dir'], true) as string;
    const request = { connection_id: id, ...(v.mode !== undefined ? { mode: v.mode } : {}), ...(v.account !== undefined ? { identity: v.account.trim() } : {}), use_gh_cli: v['use-gh-cli'], replace: v.replace };
    const r = await addCredential(dataDir, request, effects());
    const lines = [
      `${name}: ${r.status}`,
      ...(r.connection !== null ? connectionLines(r.connection) : []),
      ...(r.retry_at !== null ? [`Retry after: ${r.retry_at}`] : []),
      ...r.notes.map((n) => `Note: ${n}`),
      ...r.warnings.map((w) => `Warning: ${w}`),
      ...formatList('Errors', r.errors),
    ];
    return out(json, r, lines, r.status === 'added');
  }

  if (command === 'verify') {
    const id = args[0];
    noArgs(args.slice(1));
    allowOnly(v, [], name);
    const r = await verifyCredentials(resolveDataDir(v['data-dir'], true) as string, id, effects());
    const lines = [
      `${name}: ${r.status}`,
      ...(r.status === 'checked' ? [`Checked (${r.results.length}):`, ...r.results.map(verifyLine)] : r.results.map(verifyLine)),
      ...r.notes.map((n) => `Note: ${n}`),
      ...r.warnings.map((w) => `Warning: ${w}`),
      ...formatList('Errors', r.errors),
    ];
    return out(json, r, lines, r.status === 'checked');
  }

  if (command === 'forget') {
    const id = oneId(args, name);
    allowOnly(v, ['confirm'], name);
    if (!v.confirm) throw new UsageError('connections forget removes what LOOM recorded for this connection and the credential LOOM kept for it (nothing at the provider); pass --confirm to do it');
    const r = await forgetConnection(resolveDataDir(v['data-dir'], true) as string, id, effects());
    const lines = [`${name}: ${r.status}`, ...r.notes.map((n) => `Note: ${n}`), ...r.warnings.map((w) => `Warning: ${w}`), ...formatList('Errors', r.errors)];
    return out(json, r, lines, r.status === 'forgotten' || r.status === 'unchanged');
  }

  if (command === 'reset') {
    noArgs(args);
    allowOnly(v, ['confirm'], name);
    if (!v.confirm) throw new UsageError('connections reset removes credential-index.json and every credential it references in the secure store (never the pack, the profile or the trust store); pass --confirm to do it');
    const r = await resetIndex(resolveDataDir(v['data-dir'], true) as string, effects());
    const lines = [`${name}: ${r.status === 'reset' ? 'reset' : 'not completed'}; removed ${r.removed.length > 0 ? r.removed.join(', ') : 'nothing'}`, ...r.notes.map((n) => `Note: ${n}`), ...r.warnings.map((w) => `Warning: ${w}`), ...formatList('Errors', r.errors)];
    return out(json, r, lines, r.status === 'reset');
  }

  throw new UsageError(`unknown command "${name}"`);
}

export async function runCapability(command: string | undefined, args: string[], v: Values): Promise<Result> {
  if (command !== 'show') throw new UsageError(command === undefined ? 'expected a "capability" command' : `unknown command "capability ${command}"`);
  noArgs(args);
  allowOnly(v, ['process', 'project', 'team'], 'capability show');
  if (v.process === '') throw new UsageError('--process needs a process module id');
  if (v.project !== undefined && v.project.length > 1) throw new UsageError('--project can be given only once here');
  const project = v.project?.[0];
  const work = { ...(project !== undefined ? { project } : {}), ...(v.team !== undefined ? { team: v.team } : {}) };
  const r = await capabilityReport(resolveDataDir(v['data-dir'], true) as string, v.process, new Date(), work);
  const lines = [packLine(r.status, r.pack)];
  if (r.basis !== null) lines.push(`Resolved for: ${scopeText(r)}`);
  if (r.pack !== null) {
    lines.push('Capabilities:', ...r.capabilities.map((c) => `  - ${c.capability}: ${c.status}${c.granted_by.length > 0 ? ` via ${c.granted_by.join(', ')}` : ''}${c.next_action !== null && c.next_action !== 'none' ? `; next: ${c.next_action}` : ''}`));
  }
  if (r.process !== null) {
    lines.push(`Process ${r.process.id}: ${r.process.readiness}`);
    lines.push(...r.process.capabilities.map((c) => `  - ${c.capability} (${c.required ? 'required' : 'optional'}): ${c.status}, ${c.outcome}${c.fallback !== null ? ` (fallback ${c.fallback})` : ''}`));
  }
  lines.push(...formatList('Errors', r.errors));
  return out(v.json, r, lines, r.status === 'ok');
}
