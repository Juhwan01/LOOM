// Secure input of a credential (CPS/02, plan D3): the user types it into a hidden prompt, never into
// the chat. In order: (1) stdin and stderr are a terminal -> a prompt on stderr read in raw mode
// without echo; (2) else on macOS -> a hidden-answer dialog (osascript); (3) else unavailable, and
// the caller tells the user to run the same command in their own terminal. There is deliberately no
// way to pass a secret by argument, environment variable, file or piped stdin (tests inject a fake
// SecretPrompt in-process instead).
import { plainLine } from '../text.ts';
import { MAX_SECRET_LENGTH, secretProblem, type CommandRunner } from './store.ts';

export type PromptResult = { status: 'entered'; secret: string } | { status: 'cancelled' } | { status: 'invalid'; problem: string } | { status: 'unavailable'; reason: string };
export type SecretPrompt = (request: { title: string; message: string }) => Promise<PromptResult>;

export const OSASCRIPT = '/usr/bin/osascript';
/** The dialog gives up after this many seconds (a cancel). */
export const DIALOG_GIVE_UP_S = 300;
/**
 * A fixed script: the message and the title arrive as `argv` items (separate process arguments after
 * the script), so no text, pack text least of all, is ever part of the AppleScript source.
 */
export const DIALOG_SCRIPT: readonly string[] = [
  'on run argv',
  `set reply to display dialog (item 1 of argv) with title (item 2 of argv) default answer "" with hidden answer buttons {"Cancel", "OK"} default button "OK" cancel button "Cancel" giving up after ${DIALOG_GIVE_UP_S}`,
  'if gave up of reply then error number -128',
  'return text returned of reply',
  'end run',
];
/** AppleScript's "user canceled" error, also raised above when the dialog gives up. */
const USER_CANCELED = /\(-128\)/;
const INPUT_LABEL = 'Credential (input hidden, Enter to finish, Ctrl-C to cancel): ';

/** The parts of a terminal input stream the hidden prompt uses (process.stdin, or a fake). */
export interface PromptInput {
  readonly isTTY?: boolean;
  readonly isRaw?: boolean;
  setRawMode?(mode: boolean): unknown;
  on(event: string, listener: (...args: any[]) => void): unknown;
  off(event: string, listener: (...args: any[]) => void): unknown;
  resume(): unknown;
  pause(): unknown;
}
export interface PromptOutput {
  readonly isTTY?: boolean;
  write(text: string): unknown;
}

export interface PromptEnvironment {
  platform: NodeJS.Platform;
  input: PromptInput;
  output: PromptOutput;
  runner: CommandRunner;
}

/** The entered text without surrounding whitespace, if it is a credential LOOM accepts. */
function entered(text: string): PromptResult {
  const secret = text.trim();
  const problem = secretProblem(secret);
  return problem === undefined ? { status: 'entered', secret } : { status: 'invalid', problem };
}

/**
 * One line read in raw mode: nothing is echoed; Enter ends (the rest of the chunk, e.g. the "\n" of
 * "\r\n", is dropped, and later chunks are no longer read), Ctrl-C or Ctrl-D cancels, backspace
 * erases. Input that ever went past the length limit is refused whatever is erased afterwards: a
 * paste cut to the limit would otherwise be accepted as a silently shortened credential.
 */
function readHidden(input: PromptInput, output: PromptOutput, message: string): Promise<PromptResult> {
  return new Promise((resolve) => {
    let text = '';
    let overflow = false;
    let done = false;
    const wasRaw = input.isRaw === true;
    const finish = (result: PromptResult): void => {
      if (done) return;
      done = true;
      input.off('data', onData);
      input.off('end', onEnd);
      input.off('error', onEnd);
      // Always restored, whatever ended the input: a terminal left in raw mode is unusable.
      try {
        input.setRawMode?.(wasRaw);
      } catch {
        // The terminal went away; nothing is left to restore.
      }
      input.pause();
      output.write('\n');
      resolve(result);
    };
    const onData = (chunk: Buffer | string): void => {
      for (const c of typeof chunk === 'string' ? chunk : chunk.toString('utf8')) {
        if (done) return;
        if (c === '\r' || c === '\n') finish(overflow ? { status: 'invalid', problem: `the credential is longer than ${MAX_SECRET_LENGTH} characters` } : entered(text));
        else if (c === '\u0003' || c === '\u0004') finish({ status: 'cancelled' });
        else if (c === '\u007f' || c === '\b') text = Array.from(text).slice(0, -1).join('');
        else if (text.length < MAX_SECRET_LENGTH) text += c;
        else overflow = true;
      }
    };
    const onEnd = (): void => finish({ status: 'cancelled' });
    output.write(`${plainLine(message)}\n${INPUT_LABEL}`);
    try {
      input.setRawMode?.(true);
    } catch {
      done = true;
      output.write('\n');
      resolve({ status: 'unavailable', reason: 'terminal_unusable' });
      return;
    }
    input.on('data', onData);
    input.on('end', onEnd);
    input.on('error', onEnd);
    input.resume();
  });
}

/** A process argument osascript cannot take for an option of its own. */
const argument = (text: string): string => {
  const line = plainLine(text);
  return line.startsWith('-') ? ` ${line}` : line;
};

async function dialog(runner: CommandRunner, request: { title: string; message: string }): Promise<PromptResult> {
  const args = [...DIALOG_SCRIPT.flatMap((line) => ['-e', line]), argument(request.message), argument(request.title)];
  const r = await runner(OSASCRIPT, args, { timeoutMs: (DIALOG_GIVE_UP_S + 30) * 1000 });
  if (r.failedToStart || r.timedOut) return { status: 'unavailable', reason: 'dialog_unavailable' };
  if (r.code === 0) return entered(r.stdout.endsWith('\n') ? r.stdout.slice(0, -1) : r.stdout);
  // Only the error number is looked at; the output itself is never copied anywhere.
  return USER_CANCELED.test(r.stderr) ? { status: 'cancelled' } : { status: 'unavailable', reason: 'dialog_unavailable' };
}

export function createSecretPrompt(env: PromptEnvironment): SecretPrompt {
  return async (request) => {
    if (env.input.isTTY === true && env.output.isTTY === true && typeof env.input.setRawMode === 'function') return readHidden(env.input, env.output, request.message);
    if (env.platform === 'darwin') return dialog(env.runner, request);
    return { status: 'unavailable', reason: 'no_secure_input' };
  };
}
