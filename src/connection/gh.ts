// Reuse of an existing GitHub CLI login (plan D1: with the user's consent, `--use-gh-cli`). The
// token `gh auth token` prints is used in memory for one check or call and is never copied into the
// secure store (the index records `gh-cli:github.com`). gh is looked up only at fixed absolute
// install paths, never through PATH: a repository or a shell profile could put another `gh` first.
// It runs without the environment variables that make `gh auth token` print something other than
// the stored login the user agreed to share (a token in GH_TOKEN/GITHUB_TOKEN wins over it, and
// GH_CONFIG_DIR/GH_HOST point it at another configuration). Nothing gh prints is copied into a result
// or a message.
import { isExecutable, secretProblem, type CommandRunner, type Executable } from '../secret/store.ts';

export const GH_PATHS: readonly string[] = ['/opt/homebrew/bin/gh', '/usr/local/bin/gh', '/usr/bin/gh', '/home/linuxbrew/.linuxbrew/bin/gh', '/snap/bin/gh'];
export const GH_TIMEOUT_MS = 10_000;
/** Never passed to gh (see the file comment). */
export const GH_ENV_REMOVED: readonly string[] = ['GH_TOKEN', 'GITHUB_TOKEN', 'GH_ENTERPRISE_TOKEN', 'GITHUB_ENTERPRISE_TOKEN', 'GH_CONFIG_DIR', 'GH_HOST'];

export type GhToken = { status: 'ok'; token: string } | { status: 'not_found' } | { status: 'not_authenticated' } | { status: 'failed' };

export interface GhCli {
  token(host: 'github.com'): Promise<GhToken>;
}

/** gh's environment is `env` (default: this process's, read at each call) without GH_ENV_REMOVED. */
export function createGhCli(runner: CommandRunner, executable: Executable = isExecutable, paths: readonly string[] = GH_PATHS, env?: Readonly<Record<string, string | undefined>>): GhCli {
  return {
    async token(host) {
      let gh: string | undefined;
      for (const path of paths) {
        if (await executable(path)) {
          gh = path;
          break;
        }
      }
      if (gh === undefined) return { status: 'not_found' };
      const childEnv: Record<string, string> = {};
      for (const [name, value] of Object.entries(env ?? process.env)) if (value !== undefined && !GH_ENV_REMOVED.includes(name)) childEnv[name] = value;
      const r = await runner(gh, ['auth', 'token', '--hostname', host], { timeoutMs: GH_TIMEOUT_MS, env: childEnv });
      if (r.failedToStart) return { status: 'not_found' };
      if (r.timedOut) return { status: 'failed' };
      // gh exits 1 ("no oauth token found", but also any other error) or 4 (authentication required).
      if (r.code === 1 || r.code === 4) return { status: 'not_authenticated' };
      if (r.code !== 0) return { status: 'failed' };
      const token = r.stdout.endsWith('\n') ? r.stdout.slice(0, -1) : r.stdout;
      return secretProblem(token) === undefined ? { status: 'ok', token } : { status: 'failed' };
    },
  };
}
