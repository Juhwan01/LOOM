// The loom CLI as a function of its arguments and output streams (src/cli.ts wires in the process),
// so tests can run every command, its error handling included, in-process with fake effects.
import { parseArgs } from 'node:util';
import type { CredentialDeps } from '../connection/credential.ts';
import { jsonText } from '../text.ts';
import { CREDENTIAL_PACK_OPTIONS, OPTIONS, UsageError, type CredentialPackValues, type Values } from './args.ts';
import { runCapability, runConnections } from './connections.ts';
import { runCredentialPack } from './credential-pack.ts';
import { ONBOARDING_GROUPS, runOnboarding } from './onboarding.ts';
import { runPack, type PackOutput } from './pack.ts';
import { runTrust } from './trust.ts';

export const USAGE = `usage:
  loom pack validate <dir> [--data-dir <dir>] [--json]
  loom pack import <dir> --data-dir <dir> [--json] [--allow-organization-change]
  loom pack status --data-dir <dir> [--json]

  loom trust list --data-dir <dir> [--json]
  loom trust inspect --pack <dir> [--key-file <file>] --data-dir <dir> [--json]
  loom trust add --pack <dir> --fingerprint <value> [--key-file <file>] [--allow-organization-change] --data-dir <dir> [--json]
  loom trust remove <key-id> --confirm --data-dir <dir> [--json]

  loom connections status --data-dir <dir> [--json]
  loom connections record <connection-id> --result verified|needs_consent|pending_issuance [--observed-resource <text>]
                          [--capability <id>]... [--limitation <code>]... [--account <text>] [--seat view|collab|dev|full]
  loom connections add <connection-id> [--mode personal_auth|api_key] [--account <text>] [--use-gh-cli] [--replace]
  loom connections verify [<connection-id>]
  loom connections forget <connection-id> --confirm
  loom connections reset --confirm
  loom capability show [--process <process-id>] [--project <project-id>] [--team <team-id>]

  loom credential-pack recipient init|show --data-dir <dir> [--json]
  loom credential-pack recipient remove [--organization <id>] --confirm
  loom credential-pack inspect --pack <dir>
  loom credential-pack import --pack <dir> [--replace <connection-id>]... [--account <connection-id>=<text>]...

  loom setup status|options|finish --data-dir <dir> [--json]
  loom setup answer team --primary-team <team-id> [--collaborating-team <team-id>]...
  loom setup answer role --primary-role <role-id> [--secondary-role <role-id>]...
  loom setup answer projects [--project <project-id>]... [--responsibility <project-id>=<text>]... | --skip
  loom setup answer preferences [--style summary|conceptual|technical|adaptive] [--language <tag>] [--display-name <text>] | --skip
  loom setup answer first_use --shown | --skip
  loom setup cancel
  loom setup reset --confirm
  loom profile show
  loom profile set [--primary-team <id>] [--collaborating-team <id>]... [--primary-role <id>] [--secondary-role <id>]...
                   [--project <id>]... [--responsibility <project-id>=<text>]... [--style <style>] [--language <tag>]
                   [--display-name <text>] [--clear collaborating_teams|secondary_roles|assigned_projects|responsibilities|language|display_name]...
  loom context show [--project <project-id>] [--team <team-id>]
  loom guide show
  loom role show <role-id>
  loom hook session-start [--data-dir <dir>]

--data-dir defaults to $CLAUDE_PLUGIN_DATA; every trust/setup/profile/context/guide command takes it and --json.
A data dir containing "\${" (an unsubstituted placeholder) is a usage error for every command but hook session-start.
pack validate only reads it (trust store) and never writes. Repeatable flags replace the whole list.
trust inspect and trust list never write. trust add is the only command that registers a signing key in
trusted-keys.json, bound to the pack's organization, after the user confirmed its fingerprint; it never imports
the pack. The key file defaults to loom-signing-key.json in the folder that contains the pack directory.
setup answer projects without --project saves "no assigned projects"; --skip keeps earlier selections.
setup answer preferences keeps values it does not mention (style defaults to adaptive); profile set --clear removes one.
setup cancel abandons a running setup (removes setup-state.json only; a saved profile stays in effect).
setup reset removes profile.json and setup-state.json only (never the pack or the trust store).
connections and capability commands take --data-dir and --json too; connections status and capability show never
write. connections record stores what a Host connection (user_oauth) showed for one connection of the active pack;
it never holds a credential. connections add takes a credential LOOM keeps itself (personal_auth, api_key): the user
types it into a hidden terminal prompt or a macOS dialog (never an argument, environment variable, file or the chat);
it is verified read-only with the provider and only then kept in the OS secure store and recorded. --use-gh-cli
borrows the GitHub CLI login instead (nothing is copied); --account names the account a credential belongs to, only
for a provider that checks the two together (not GitHub); --replace is needed when something is recorded already or
the secure store already holds a credential for it, and the old credential stays until the new one is verified.
connections verify re-checks the credentials LOOM keeps. connections forget removes one record and the credential
LOOM kept for it; connections reset removes credential-index.json, every credential it references and any LOOM left
for the active pack's connections; neither signs out of or revokes anything at the provider, and a GitHub CLI login
is never touched. Connections and processes are read
as they apply to your work (team, project and role overrides); capability show --project/--team resolves them for
exactly that work scope, as context show does.
credential-pack commands take --data-dir and --json too. recipient init creates the active organization's age
recipient key in the OS secure store and shows only its public key and fingerprint (send both to your administrator);
it never replaces one (recipient remove --confirm first; connections reset and forget never touch it); recipient
remove --organization <id> removes the key of an organization that is no longer active. inspect checks
a Credential Pack directory (manifest.json, manifest.sig, payload.age: signature, organization, recipient key,
dates, payload hash) and what each entry would do, without decrypting or changing anything. import decrypts it in
memory, verifies each credential read-only with its provider and only then keeps it in the OS secure store and
records it; an existing credential is kept unless --replace names its connection, and --account gives the account a
credential belongs to for a provider that checks the two together (Jira). Deleting the delivered files follows your
administrator's policy; nothing local revokes a credential at the provider.
role show prints the perspective of the profile's primary or a secondary role.
hook session-start prints the SessionStart hook JSON and always exits 0; an empty or unsubstituted --data-dir falls
back to $CLAUDE_PLUGIN_DATA.`;

async function run(argv: string[], deps: CredentialDeps | undefined): Promise<{ text: string; code: number }> {
  // credential-pack has its own table (--replace and --account repeat with a value); the group is
  // the first positional of a lenient pass over the shared table, then parsing is strict.
  const credentialPack = parseArgs({ args: argv, allowPositionals: true, strict: false, options: OPTIONS }).positionals[0] === 'credential-pack';
  const { values, positionals } = parseArgs({ args: argv, allowPositionals: true, strict: true, options: credentialPack ? CREDENTIAL_PACK_OPTIONS : OPTIONS });
  const v = values as unknown as Values;
  if (v.help) return { text: USAGE, code: 0 };
  const [group, command, ...rest] = positionals;
  if (credentialPack) return runCredentialPack(command, rest, values as unknown as CredentialPackValues, deps);
  if (group === 'pack') return runPack(command, rest[0], rest.slice(1), v);
  if (group === 'trust') return runTrust(command, rest, v);
  if (group === 'connections') return runConnections(command, rest, v, deps);
  if (group === 'capability') return runCapability(command, rest, v);
  if (group !== undefined && ONBOARDING_GROUPS.has(group)) return runOnboarding(group, command, rest, v);
  throw new UsageError(group === undefined ? 'expected a command' : `unknown command "${group}"`);
}

export interface CliOutput {
  stdout(text: string): void;
  stderr(text: string): void;
}

/** Runs one command (not hook session-start) and returns the exit code; `deps` replaces the real credential effects. */
export async function runCli(argv: string[], output: CliOutput, deps?: CredentialDeps): Promise<number> {
  // --json is honoured even when argument parsing itself fails.
  const wantsJson = argv.includes('--json');
  try {
    const { text, code } = await run(argv, deps);
    output.stdout(`${text}\n`);
    return code;
  } catch (err) {
    const usage = err instanceof UsageError || ((err as { code?: string }).code?.startsWith('ERR_PARSE_ARGS') ?? false);
    const message = usage ? (err as Error).message : `internal error: ${(err as Error).message}`;
    if (wantsJson) {
      const result: PackOutput = { status: 'error', errors: [], blocking: [], pack: null, warnings: [], error: { kind: usage ? 'usage' : 'internal', message } };
      output.stdout(`${jsonText(result)}\n`);
    } else if (usage) {
      output.stderr(`loom: ${message}\n${USAGE}\n`);
    } else {
      output.stderr(`loom: ${(err as Error).stack ?? String(err)}\n`);
    }
    return usage ? 2 : 3;
  }
}
