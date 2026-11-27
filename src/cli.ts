// loom CLI. Bundled into plugins/loom/scripts/loom.mjs. See USAGE (src/cli/main.ts) for the commands.
import { runSessionStartHook } from './cli/hook.ts';
import { runCli } from './cli/main.ts';

const argv = process.argv.slice(2);
if (argv[0] === 'hook' && argv[1] === 'session-start') {
  await runSessionStartHook(argv.slice(2));
} else {
  process.exitCode = await runCli(argv, { stdout: (text) => void process.stdout.write(text), stderr: (text) => void process.stderr.write(text) });
}
