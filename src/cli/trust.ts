// loom trust list|inspect|add|remove: the signing keys whose packs this user's LOOM activates.
// list and inspect never write; add (after the user confirmed the fingerprint) and remove are the
// only commands that change trusted-keys.json, and neither imports or removes a pack.
import { addTrustedKey, inspectTrust, listTrustedKeys, removeTrustedKey, type KeyView, type TrustReport } from '../pack/trust-manage.ts';
import { humanText, jsonText } from '../text.ts';
import { allowOnly, resolveDataDir, UsageError, type Values } from './args.ts';
import { formatList } from './pack.ts';

type Result = { text: string; code: number };

const STATUS_TEXT: Record<TrustReport['status'], string> = {
  already_trusted: 'already trusted — the pack signature verifies with the trust store; there is nothing to register',
  needs_confirmation: 'needs confirmation — the signing key is not trusted yet; compare its fingerprint with the one your administrator gave you',
  added: 'added — the signing key is now trusted for this organization (the pack was not imported)',
  unchanged: 'unchanged — the signing key was already trusted; nothing was written',
  refused: 'refused (see Problems)',
};

// Every line is labelled ("Key id:" vs "Fingerprint:"), so a key id cannot pass for the fingerprint line.
// Reports carry ids clipped, except trust list, which prints stored key ids exactly (for trust remove).
function keyLines(k: KeyView): string[] {
  return [
    `Key id: ${k.key_id} (${k.organization_id !== null ? `organization ${k.organization_id}` : 'any organization'})`,
    `Fingerprint: ${k.fingerprint}`,
    `Public key SHA-256: ${k.public_key_sha256}`,
  ];
}

function reportText(json: boolean, r: TrustReport): string {
  if (json) return jsonText(r);
  const lines = [`Status: ${STATUS_TEXT[r.status]}`];
  const p = r.pack;
  if (p !== null) lines.push(`Pack ${p.pack_id} "${p.title}" (organization ${p.organization_id}, release ${p.release_sequence})`);
  if (r.key !== null) lines.push(...keyLines(r.key));
  if (r.key_file !== null) lines.push(`Key file: ${r.key_file}`);
  if (r.pack_status_if_trusted !== null) lines.push(`Pack status with this key trusted: ${r.pack_status_if_trusted}`);
  if (r.pack !== null) {
    lines.push(`Active organization: ${r.active_organization_id ?? 'none'}${r.organization_change ? ' (this pack belongs to another organization)' : ''}`);
  }
  if (r.release_problem !== null) lines.push(`Pack import would refuse this pack (${r.release_problem.rule}): ${r.release_problem.message}`);
  lines.push(...r.warnings.map((w) => `Warning: ${w}`), ...formatList('Problems', r.problems));
  return humanText(lines);
}

function noArgs(args: string[]): void {
  if (args.length > 0) throw new UsageError(`unexpected argument "${args[0]}"`);
}

function path(value: string | undefined, flag: string, command: string): string | undefined {
  if (value === '') throw new UsageError(`${flag} needs a path for ${command}`);
  return value;
}

export async function runTrust(command: string | undefined, args: string[], v: Values): Promise<Result> {
  if (command === undefined) throw new UsageError('expected a "trust" command');
  const name = `trust ${command}`;
  const json = v.json;

  if (command === 'list') {
    noArgs(args);
    allowOnly(v, [], name);
    const r = await listTrustedKeys(resolveDataDir(v['data-dir'], true) as string);
    const lines =
      r.status === 'ok'
        ? [`Trusted signing keys: ${r.keys.length}`, ...r.keys.flatMap((k) => [...keyLines(k), ...(k.signs_active_pack ? ['  (signs the active pack)'] : [])])]
        : ['Trusted signing keys: the trust store is invalid; nothing was changed', ...formatList('Problems', r.problems)];
    return { text: json ? jsonText(r) : humanText(lines), code: r.status === 'ok' ? 0 : 1 };
  }

  if (command === 'inspect' || command === 'add') {
    noArgs(args);
    allowOnly(v, command === 'inspect' ? ['pack', 'key-file'] : ['pack', 'key-file', 'fingerprint', 'allow-organization-change'], name);
    const packDir = path(v.pack, '--pack', name);
    if (packDir === undefined) throw new UsageError(`${name} needs --pack <pack-dir>`);
    const keyFile = path(v['key-file'], '--key-file', name);
    if (command === 'add' && v.fingerprint === undefined) throw new UsageError('trust add needs --fingerprint with the fingerprint the user confirmed');
    const dataDir = resolveDataDir(v['data-dir'], true) as string;
    const r =
      command === 'inspect'
        ? await inspectTrust(packDir, keyFile, dataDir)
        : await addTrustedKey({
            packDir,
            ...(keyFile !== undefined ? { keyFile } : {}),
            dataDir,
            fingerprint: v.fingerprint as string,
            allowOrganizationChange: v['allow-organization-change'],
          });
    return { text: reportText(json, r), code: r.status === 'refused' ? 1 : 0 };
  }

  if (command === 'remove') {
    const keyId = args[0];
    if (keyId === undefined) throw new UsageError('trust remove needs a key id (see trust list)');
    noArgs(args.slice(1));
    allowOnly(v, ['confirm'], name);
    if (!v.confirm) throw new UsageError('trust remove deletes a trusted signing key (packs it signed no longer verify); pass --confirm to do it');
    const r = await removeTrustedKey(resolveDataDir(v['data-dir'], true) as string, keyId);
    const lines = [
      `Status: ${r.status === 'removed' ? 'removed — the key is no longer trusted' : 'refused (see Problems)'}`,
      ...(r.key !== null ? keyLines(r.key) : []),
      ...r.warnings.map((w) => `Warning: ${w}`),
      ...formatList('Problems', r.problems),
    ];
    return { text: json ? jsonText(r) : humanText(lines), code: r.status === 'removed' ? 0 : 1 };
  }

  throw new UsageError(`unknown command "${name}"`);
}
