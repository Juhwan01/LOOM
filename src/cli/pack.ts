// loom pack validate|import|status
import { activate, activeStatus, type ActivePointer } from '../pack/activate.ts';
import type { LoadedPack, PackError, PackModule } from '../pack/types.ts';
import { rulesBudgetWarning } from '../context/base.ts';
import { evaluatePackDir, trustContextFor, type Evaluation, type PackSummary } from '../pack/validate.ts';
import { humanText, jsonText } from '../text.ts';
import { allowOnly, resolveDataDir, UsageError, type Values } from './args.ts';

type OutputStatus = 'rejected' | 'candidate' | 'activatable' | 'activated' | 'unchanged' | 'repaired' | 'none' | 'error';

export interface PackOutput {
  status: OutputStatus;
  errors: PackError[];
  blocking: PackError[];
  pack: PackSummary | null;
  warnings: string[];
  active?: ActivePointer | null;
  /** Only for status "error": a usage or internal error of the CLI itself. */
  error?: { kind: 'usage' | 'internal'; message: string };
}

const MAX_HUMAN_ITEMS = 20;

export function formatError(e: { code?: string; rule: string; module?: string; path?: string; field?: string; message: string }): string {
  const where = [e.module, e.path, e.field].filter((x) => x !== undefined).join(' ');
  return `  - ${e.code !== undefined ? `${e.code} ` : ''}${e.rule}${where ? ` [${where}]` : ''}: ${e.message}`;
}

export function formatList(title: string, items: Array<Parameters<typeof formatError>[0]>): string[] {
  if (items.length === 0) return [];
  const lines = [`${title} (${items.length}):`, ...items.slice(0, MAX_HUMAN_ITEMS).map(formatError)];
  if (items.length > MAX_HUMAN_ITEMS) lines.push(`  ... and ${items.length - MAX_HUMAN_ITEMS} more (use --json)`);
  return lines;
}

const STATUS_TEXT: Record<OutputStatus, string> = {
  rejected: 'rejected — the pack is invalid; nothing was changed',
  candidate: 'candidate — structurally valid, preview only; it cannot be activated',
  activatable: 'activatable — valid, signed by a trusted key and fully resolved',
  activated: 'activated',
  unchanged: 'unchanged — this exact release is already active',
  repaired: 'repaired — this release was already active; its damaged or missing snapshot or stored signature was restored',
  none: 'no active pack',
  error: 'error',
};

function render(output: PackOutput, json: boolean, note?: string): string {
  if (json) return jsonText(output);
  const lines: string[] = [];
  const p = output.pack;
  if (p !== null) {
    lines.push(`Pack ${p.pack_id} "${p.title}" (organization ${p.organization_id}, release ${p.release_sequence}, ${p.module_count} modules, signature ${p.signature})`);
  }
  lines.push(`Status: ${STATUS_TEXT[output.status]}`);
  if (note !== undefined) lines.push(note);
  if (output.active) lines.push(`Active: ${output.active.pack_id} release ${output.active.release_sequence} digest ${output.active.digest}`);
  lines.push(...output.warnings.map((w) => `Warning: ${w}`));
  lines.push(...formatList('Errors', output.errors), ...formatList('Blocking', output.blocking));
  return humanText(lines);
}

/** Warnings about a pack that passed validation (candidate or activatable): mandatory rules that do not fit the session-start context. */
function packWarnings(e: Evaluation): string[] {
  if (e.status === 'rejected' || e.loaded === undefined) return [];
  const loaded: LoadedPack = e.loaded;
  const warning = rulesBudgetWarning(new Map(loaded.modules.map((m) => [(m.json as PackModule).id, m.json as PackModule])));
  return warning !== undefined ? [warning] : [];
}

function evaluationOutput(e: Evaluation): PackOutput {
  return { status: e.status, errors: e.errors, blocking: e.blocking, pack: e.pack ?? null, warnings: packWarnings(e) };
}

export async function runPack(command: string | undefined, target: string | undefined, rest: string[], values: Values): Promise<{ text: string; code: number }> {
  if (command === undefined) throw new UsageError('expected a "pack" command');
  if (rest.length > 0) throw new UsageError(`unexpected argument "${rest[0]}"`);
  allowOnly(values, command === 'import' ? ['allow-organization-change'] : [], `pack ${command}`);
  const json = values.json;

  if (command === 'validate') {
    if (target === undefined) throw new UsageError('validate needs a pack directory');
    const dataDir = resolveDataDir(values['data-dir'], false);
    const evaluation = await evaluatePackDir(target, await trustContextFor(dataDir));
    const output = evaluationOutput(evaluation);
    return { text: render(output, json), code: output.status === 'rejected' ? 1 : 0 };
  }

  if (command === 'import') {
    if (target === undefined) throw new UsageError('import needs a pack directory');
    const dataDir = resolveDataDir(values['data-dir'], true) as string;
    const evaluation = await evaluatePackDir(target, await trustContextFor(dataDir));
    if (evaluation.status !== 'activatable' || evaluation.loaded === undefined) {
      const note = evaluation.status === 'candidate' ? 'Import refused: a candidate pack is preview-only. Nothing was changed.' : undefined;
      return { text: render(evaluationOutput(evaluation), json, note), code: 1 };
    }
    const result = await activate(evaluation.loaded, dataDir, { allowOrganizationChange: values['allow-organization-change'] });
    if (result.status === 'rejected') {
      return { text: render({ status: 'rejected', errors: result.errors, blocking: [], pack: evaluation.pack ?? null, warnings: [] }, json), code: 1 };
    }
    return {
      text: render({ status: result.status, errors: [], blocking: [], pack: evaluation.pack ?? null, warnings: [...result.warnings, ...packWarnings(evaluation)], active: result.pointer }, json),
      code: 0,
    };
  }

  if (command === 'status') {
    if (target !== undefined) throw new UsageError(`unexpected argument "${target}"`);
    const dataDir = resolveDataDir(values['data-dir'], true) as string;
    const status = await activeStatus(dataDir);
    const output: PackOutput = {
      status: status.status,
      errors: status.errors,
      blocking: [],
      pack: status.evaluation?.pack ?? null,
      warnings: [],
      active: status.pointer ?? null,
    };
    return { text: render(output, json), code: status.status === 'activated' ? 0 : 1 };
  }

  throw new UsageError(`unknown command "pack ${command}"`);
}
