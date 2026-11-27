// loom credential-pack recipient init|show|remove, inspect and import. JSON output carries
// everything a Skill needs (next_action codes are for the Skill to translate); the human form is one
// labelled line per fact. Neither ever carries a secret: the recipient key is shown as its public
// half and fingerprint only. In-process tests pass fakes as `deps`, as for runConnections.
import { importCredentialPack, importSucceeded, inspectCredentialPack, recipientInit, recipientRemove, recipientShow, type CredentialPackInfo, type ImportItem, type InspectItem, type RecipientReport } from '../connection/credential-pack.ts';
import type { CredentialDeps } from '../connection/credential.ts';
import { humanText, jsonText } from '../text.ts';
import { allowOnly, resolveDataDir, UsageError, type CredentialPackValues } from './args.ts';
import { realCredentialDeps } from './connections.ts';
import { formatList } from './pack.ts';

type Result = { text: string; code: number };

function out(json: boolean, value: unknown, lines: string[], ok: boolean): Result {
  return { text: json ? jsonText(value) : humanText(lines), code: ok ? 0 : 1 };
}

function noArgs(args: string[]): void {
  if (args.length > 0) throw new UsageError(`unexpected argument "${args[0]}"`);
}

function packLine(p: CredentialPackInfo | null): string[] {
  if (p === null) return [];
  return [`Credential Pack: ${p.pack_id} (organization ${p.organization_id}, recipient ${p.recipient_id}, issuer key ${p.issuer_key_id}, issued ${p.issued_at}, importable until ${p.expires_at})`];
}

function entryLines(e: ImportItem | InspectItem): string[] {
  const head = `  - ${e.credential_ref} (${e.provider}) -> ${e.connection_id ?? 'no connection'}: ${e.outcome}${e.reason !== null ? ` (${e.reason})` : ''}; state ${e.state ?? '-'}; next: ${e.next_action}`;
  const detail = 'auth_type' in e ? [`    ${e.auth_type} for ${e.resource}; permissions ${e.permissions.join(', ') || '-'}; expires ${e.expires_at}`] : [`    expires ${e.expires_at ?? '-'}`];
  return [head, ...detail, `    ${e.message}`];
}

function recipientLines(name: string, r: RecipientReport): string[] {
  return [
    `${name}: ${r.status}`,
    ...(r.organization_id !== null ? [`Organization: ${r.organization_id}`] : []),
    ...(r.recipient !== null ? [`Recipient (public key): ${r.recipient}`] : []),
    ...(r.fingerprint !== null ? [`Fingerprint (SHA-256): ${r.fingerprint}`] : []),
    ...r.notes.map((n) => `Note: ${n}`),
    ...formatList('Errors', r.errors),
  ];
}

function packDir(v: CredentialPackValues, name: string): string {
  if (v.pack === undefined || v.pack === '') throw new UsageError(`${name} needs --pack <credential-pack-dir>`);
  return v.pack;
}

/** --account <connection-id>=<text>, repeatable. */
function accountsOf(values: readonly string[]): Array<{ connection_id: string; identity: string }> {
  return values.map((value) => {
    const at = value.indexOf('=');
    const identity = at > 0 ? value.slice(at + 1).trim() : '';
    if (at <= 0 || identity === '') throw new UsageError('--account takes <connection-id>=<account>, e.g. --account connection.jira=dev@example.com');
    return { connection_id: value.slice(0, at), identity };
  });
}

/** `deps` replaces the real external effects (in-process tests). */
export async function runCredentialPack(command: string | undefined, args: string[], v: CredentialPackValues, deps?: CredentialDeps): Promise<Result> {
  if (command === undefined) throw new UsageError('expected a "credential-pack" command');
  const json = v.json;
  const effects = (): CredentialDeps => deps ?? realCredentialDeps();

  if (command === 'recipient') {
    const sub = args[0];
    noArgs(args.slice(1));
    const name = `credential-pack recipient ${sub ?? ''}`.trim();
    if (sub === 'init' || sub === 'show') {
      allowOnly(v, [], name);
      const dataDir = resolveDataDir(v['data-dir'], true) as string;
      const r = sub === 'init' ? await recipientInit(dataDir, effects()) : await recipientShow(dataDir, effects());
      return out(json, r, recipientLines(name, r), r.status === 'created' || r.status === 'shown');
    }
    if (sub === 'remove') {
      allowOnly(v, ['confirm', 'organization'], name);
      if (v.organization === '') throw new UsageError('--organization needs an organization id');
      if (!v.confirm) throw new UsageError('credential-pack recipient remove deletes this organization\'s recipient key: a Credential Pack encrypted to it can no longer be imported; pass --confirm to do it');
      const r = await recipientRemove(resolveDataDir(v['data-dir'], true) as string, effects(), {}, v.organization);
      return out(json, r, recipientLines(name, r), r.status === 'removed' || r.status === 'unchanged');
    }
    throw new UsageError(sub === undefined ? 'expected credential-pack recipient init|show|remove' : `unknown command "credential-pack recipient ${sub}"`);
  }

  const name = `credential-pack ${command}`;
  if (command === 'inspect') {
    noArgs(args);
    allowOnly(v, ['pack'], name);
    const dir = packDir(v, name);
    const r = await inspectCredentialPack(resolveDataDir(v['data-dir'], true) as string, dir, effects());
    const lines = [
      `${name}: ${r.status}`,
      ...packLine(r.pack),
      ...(r.recipient !== null ? [`Recipient key: ${r.recipient.fingerprint} (organization ${r.recipient.organization_id}, on this computer)`] : []),
      ...(r.entries.length > 0 ? [`Entries (${r.entries.length}):`, ...r.entries.flatMap(entryLines)] : []),
      ...r.notes.map((n) => `Note: ${n}`),
      ...formatList('Errors', r.errors),
    ];
    return out(json, r, lines, r.status === 'verified');
  }

  if (command === 'import') {
    noArgs(args);
    allowOnly(v, ['pack', 'replace', 'account'], name);
    const dir = packDir(v, name);
    if ((v.replace ?? []).some((id) => id === '')) throw new UsageError('--replace needs a connection id');
    const request = { packDir: dir, replace: v.replace ?? [], accounts: accountsOf(v.account ?? []) };
    const r = await importCredentialPack(resolveDataDir(v['data-dir'], true) as string, request, effects());
    const lines = [
      `${name}: ${r.status}`,
      ...packLine(r.pack),
      ...(r.entries.length > 0 ? [`Entries (${r.entries.length}):`, ...r.entries.flatMap(entryLines)] : []),
      ...r.notes.map((n) => `Note: ${n}`),
      ...r.warnings.map((w) => `Warning: ${w}`),
      ...formatList('Errors', r.errors),
    ];
    return out(json, r, lines, importSucceeded(r.status));
  }

  throw new UsageError(`unknown command "${name}"`);
}
