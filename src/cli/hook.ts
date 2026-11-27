// loom hook session-start: prints {"hookSpecificOutput":{"hookEventName":"SessionStart",
// "additionalContext": ...}} and ALWAYS exits 0 without a stack trace: a broken LOOM must not
// break the user's session. The output is the same for every source (startup, resume, clear,
// compact, fork), so the core context is restored after compaction; the hook input on stdin is
// therefore drained (bounded in size and time) but not interpreted. Nothing is written.
import { parseArgs } from 'node:util';
import { FALLBACK_TEXT, loadBaseContext } from '../context/base.ts';
import { jsonText } from '../text.ts';

const MAX_STDIN_BYTES = 1024 * 1024;
const STDIN_TIMEOUT_MS = 2000;

function drainStdin(): Promise<void> {
  const stdin = process.stdin;
  if (stdin.isTTY) return Promise.resolve();
  return new Promise((resolve) => {
    let size = 0;
    let settled = false;
    const finish = (): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      stdin.removeAllListeners('data');
      stdin.destroy();
      resolve();
    };
    const timer = setTimeout(finish, STDIN_TIMEOUT_MS);
    stdin.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_STDIN_BYTES) finish();
    });
    stdin.on('end', finish);
    stdin.on('error', finish);
  });
}

let emitted = false;

/** Writes the hook output once and exits 0 after it is flushed (or failed to flush). */
function emit(context: string): void {
  if (emitted) return;
  emitted = true;
  const text = `${jsonText({ hookSpecificOutput: { hookEventName: 'SessionStart', additionalContext: context } }, false)}\n`;
  try {
    process.stdout.write(text, () => process.exit(0));
  } catch {
    process.exit(0);
  }
}

export async function runSessionStartHook(args: string[]): Promise<void> {
  const fail = (): void => emit(FALLBACK_TEXT);
  process.on('uncaughtException', fail);
  process.on('unhandledRejection', fail);
  process.stdout.on('error', () => process.exit(0));
  let context: string;
  try {
    const { values } = parseArgs({ args, strict: false, allowPositionals: true, options: { 'data-dir': { type: 'string' } } });
    // hooks.json passes --data-dir "${CLAUDE_PLUGIN_DATA}"; an empty or unsubstituted value falls back to the
    // environment variable, and without either there is no data dir (never an error).
    const usable = (value: unknown): string | undefined => (typeof value === 'string' && value.length > 0 && !value.includes('${') ? value : undefined);
    const dataDir = usable(values['data-dir']) ?? usable(process.env['CLAUDE_PLUGIN_DATA']);
    [context] = await Promise.all([loadBaseContext(dataDir), drainStdin()]);
  } catch {
    context = FALLBACK_TEXT;
  }
  emit(context);
}
