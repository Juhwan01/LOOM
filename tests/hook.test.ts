// CLI end-to-end for setup/profile/context/guide and the SessionStart hook: JSON on every path,
// exit codes, hook output shape, exit 0 in every state, identical output for every source, and the
// same flow through a freshly built single-file bundle. Also checks plugins/loom/hooks/hooks.json.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { NO_PACK_TEXT, PACK_INVALID_TEXT } from '../src/context/base.ts';
import {
  activatablePack,
  activatableVariant,
  CLI_SOURCE,
  mutateManifest,
  mutateModule,
  newSigner,
  readJson,
  readModule,
  removeModule,
  runLoom,
  tempDir,
  trustedDataDir,
  writeModule,
  type LoomRun,
} from './helpers.ts';

const signer = newSigner('hook-key');
const PLUGIN = fileURLToPath(new URL('../plugins/loom', import.meta.url));
const REPO = fileURLToPath(new URL('..', import.meta.url));
const SHIPPED = join(PLUGIN, 'scripts', 'loom.mjs');
const SOURCES = ['startup', 'resume', 'clear', 'compact', 'fork'];

const cli = (dataDir: string, ...args: string[]): Promise<LoomRun> => runLoom(CLI_SOURCE, [...args, '--data-dir', dataDir, '--json']);

function hook(script: string, dataDir: string | undefined, input = '{"hook_event_name":"SessionStart","source":"startup"}'): Promise<LoomRun> {
  return runLoom(script, ['hook', 'session-start'], { input, ...(dataDir !== undefined ? { env: { CLAUDE_PLUGIN_DATA: dataDir } } : {}) });
}

/** Asserts the hook contract and returns the injected context. */
function contextOf(r: LoomRun): string {
  assert.equal(r.code, 0, r.stderr);
  assert.equal(r.stderr, '');
  assert.ok(r.json !== undefined, r.stdout);
  assert.deepEqual(Object.keys(r.json), ['hookSpecificOutput']);
  assert.deepEqual(Object.keys(r.json.hookSpecificOutput).sort(), ['additionalContext', 'hookEventName']);
  assert.equal(r.json.hookSpecificOutput.hookEventName, 'SessionStart');
  assert.equal(typeof r.json.hookSpecificOutput.additionalContext, 'string');
  assert.equal(r.stdout.trim().split('\n').length, 1, 'one JSON line');
  return r.json.hookSpecificOutput.additionalContext as string;
}

async function installed(t: TestContext, pack?: string): Promise<string> {
  const dataDir = await trustedDataDir(t, [signer]);
  const r = await cli(dataDir, 'pack', 'import', pack ?? (await activatablePack(t, signer, 1)));
  assert.equal(r.json?.status, 'activated', r.stdout);
  return dataDir;
}

async function answered(dataDir: string, script = CLI_SOURCE): Promise<void> {
  const run = (...args: string[]) => runLoom(script, [...args, '--data-dir', dataDir, '--json']);
  for (const args of [
    ['setup', 'answer', 'team', '--primary-team', 'product', '--collaborating-team', 'engineering'],
    ['setup', 'answer', 'role', '--primary-role', 'role.ai-engineer', '--secondary-role', 'role.backend-engineer'],
    ['setup', 'answer', 'projects', '--project', 'project.example', '--responsibility', 'project.example=Agent design and MCP integration'],
    ['setup', 'answer', 'preferences', '--style', 'adaptive', '--language', 'ko-KR', '--display-name', '  Hong Gildong  '],
    ['setup', 'answer', 'first-use', '--shown'],
  ]) {
    const r = await run(...args);
    assert.equal(r.code, 0, `${args.join(' ')}: ${r.stdout}`);
    assert.equal(r.json.status, 'saved');
  }
  const done = await run('setup', 'finish');
  assert.equal(done.code, 0, done.stdout);
  assert.equal(done.json.status, 'finished');
}

test('hooks.json: top-level hooks, SessionStart command on the bundle with an explicit timeout', async () => {
  const config = await readJson<any>(join(PLUGIN, 'hooks', 'hooks.json'));
  assert.ok(Object.hasOwn(config, 'hooks'));
  const entries = config.hooks.SessionStart;
  assert.equal(entries.length, 1);
  assert.deepEqual(entries[0].matcher.split('|').sort(), [...SOURCES].sort());
  const [h] = entries[0].hooks;
  assert.equal(h.type, 'command');
  assert.equal(h.command, 'node "${CLAUDE_PLUGIN_ROOT}/scripts/loom.mjs" hook session-start --data-dir "${CLAUDE_PLUGIN_DATA}"');
  assert.ok(Number.isInteger(h.timeout) && h.timeout > 0 && h.timeout <= 60, String(h.timeout));
  assert.ok((await readdir(join(PLUGIN, 'scripts'))).includes('loom.mjs'));
  assert.ok(!(await readdir(PLUGIN)).includes('package.json'), 'no package.json inside the plugin');
});

test('the shipped bundle answers the hook command from hooks.json', async (t) => {
  const r = await hook(SHIPPED, await tempDir(t, 'data'), 'garbage');
  assert.equal(contextOf(r), NO_PACK_TEXT);
});

test('the shipped bundles are fresh: a build of the current sources is byte-identical (CLI and MCP server)', async (t) => {
  const out = await tempDir(t, 'bundle');
  const r = spawnSync(process.execPath, [join(REPO, 'scripts', 'build.mjs'), out], { cwd: REPO, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  for (const file of ['loom.mjs', 'loom-mcp.mjs']) {
    assert.ok((await readFile(join(out, file))).equals(await readFile(join(PLUGIN, 'scripts', file))), `plugins/loom/scripts/${file} is stale: run npm run build`);
  }
});

test('hook --data-dir: the value from hooks.json is used; empty or unsubstituted falls back to the environment, else no data dir', async (t) => {
  const dataDir = await installed(t);
  const withPack = contextOf(await runLoom(CLI_SOURCE, ['hook', 'session-start', '--data-dir', dataDir], { input: '{}' }));
  assert.ok(withPack.includes('Company rules (mandatory'));
  for (const value of ['', '${CLAUDE_PLUGIN_DATA}', '/somewhere/${CLAUDE_PLUGIN_DATA}/data']) {
    assert.equal(contextOf(await runLoom(CLI_SOURCE, ['hook', 'session-start', '--data-dir', value], { input: '{}', env: { CLAUDE_PLUGIN_DATA: dataDir } })), withPack, JSON.stringify(value));
    assert.equal(contextOf(await runLoom(CLI_SOURCE, ['hook', 'session-start', '--data-dir', value], { input: '{}' })), NO_PACK_TEXT, JSON.stringify(value));
  }
  assert.equal(contextOf(await runLoom(CLI_SOURCE, ['hook', 'session-start', '--data-dir'], { input: '{}' })), NO_PACK_TEXT);
  const unsubstituted = await runLoom(CLI_SOURCE, ['hook', 'session-start', '--data-dir', '${CLAUDE_PLUGIN_DATA}'], { input: '{}', env: { CLAUDE_PLUGIN_DATA: '${CLAUDE_PLUGIN_DATA}' } });
  assert.equal(unsubstituted.code, 0, 'the hook contract: always exit 0 with the hook JSON');
  assert.equal(contextOf(unsubstituted), NO_PACK_TEXT);
});

test('hook answers even when stdin is never closed', async (t) => {
  const dataDir = await installed(t);
  const started = Date.now();
  const r = await runLoom(CLI_SOURCE, ['hook', 'session-start', '--data-dir', dataDir], { input: '{"source":', keepStdinOpen: true });
  assert.ok(contextOf(r).includes('Company rules (mandatory'));
  assert.ok(Date.now() - started < 15_000, 'well inside the hook timeout');
});

test('hook: no data dir, no pack, unusable data dir, tampered snapshot', async (t) => {
  assert.equal(contextOf(await hook(CLI_SOURCE, undefined)), NO_PACK_TEXT);
  assert.equal(contextOf(await hook(CLI_SOURCE, await tempDir(t, 'data'))), NO_PACK_TEXT);
  const file = join(await tempDir(t, 'data'), 'not-a-dir');
  await writeFile(file, 'x');
  assert.equal(contextOf(await hook(CLI_SOURCE, file)), PACK_INVALID_TEXT);

  const dataDir = await installed(t);
  const pointer = await readJson<{ digest: string }>(join(dataDir, 'active-pack.json'));
  await writeFile(join(dataDir, 'process-packs', 'example-company', pointer.digest, 'modules', 'policy.common.json'), '{"tampered":true}');
  assert.equal(contextOf(await hook(CLI_SOURCE, dataDir)), PACK_INVALID_TEXT);
});

test('hook: no profile, complete profile (same for every source and any stdin), stale profile', async (t) => {
  const dataDir = await installed(t);
  const noProfile = contextOf(await hook(CLI_SOURCE, dataDir));
  assert.ok(noProfile.includes('Company rules (mandatory'));
  assert.ok(noProfile.includes('/loom:setup'));

  await answered(dataDir);
  const reference = contextOf(await hook(CLI_SOURCE, dataDir));
  assert.ok(reference.includes('Primary role perspective: AI 엔지니어 (role.ai-engineer)'));
  assert.ok(reference.includes('- Display name (as entered by the user): Hong Gildong'));
  assert.ok(!reference.includes('Agent design and MCP integration'));
  for (const source of SOURCES) assert.equal(contextOf(await hook(CLI_SOURCE, dataDir, JSON.stringify({ hook_event_name: 'SessionStart', source }))), reference, source);
  for (const input of ['', 'not json', '\u0000ÿ{', '[]', 'x'.repeat(2 * 1024 * 1024)]) {
    assert.equal(contextOf(await hook(CLI_SOURCE, dataDir, input)), reference, `stdin of ${input.length} chars`);
  }
  const shown = await runLoom(CLI_SOURCE, ['context', 'show', '--data-dir', dataDir, '--json']);
  assert.equal(shown.json.base_context, reference, 'context show prints exactly what the hook injects');

  const shrunk = await activatableVariant(t, signer, 2, async (dir) => {
    await mutateModule(dir, 'org.example', (m) => {
      const d = m.data as { role_refs: string[] };
      d.role_refs = d.role_refs.filter((r) => r !== 'role.ai-engineer');
      m.required = m.required.filter((r) => r !== 'role.ai-engineer');
    });
    await removeModule(dir, 'role.ai-engineer');
  });
  assert.equal((await cli(dataDir, 'pack', 'import', shrunk)).json.status, 'activated');
  const stale = contextOf(await hook(CLI_SOURCE, dataDir));
  assert.ok(stale.includes('re-select them with /loom:setup: primary role role.ai-engineer'));
  assert.ok(!stale.includes('Primary role perspective'));
  const status = await cli(dataDir, 'setup', 'status');
  assert.equal(status.json.next_step, 'role');
  assert.deepEqual(
    status.json.reselect.map((r: { id: string }) => r.id),
    ['role.ai-engineer'],
  );
});

test('setup/profile/context/guide through the CLI: JSON, exit codes and usage errors', async (t) => {
  const empty = await tempDir(t, 'data');
  const none = await cli(empty, 'setup', 'status');
  assert.equal(none.code, 1);
  assert.equal(none.json.status, 'no_pack');
  assert.equal(none.json.next_step, 'pack');
  assert.equal((await cli(empty, 'setup', 'options')).json.options, null);

  const dataDir = await installed(t);
  const status = await cli(dataDir, 'setup', 'status');
  assert.equal(status.code, 0);
  assert.equal(status.json.next_step, 'team');
  assert.equal(status.json.phase, 'in_progress');
  assert.ok(!Object.hasOwn(status.json, 'completion'));
  const options = await cli(dataDir, 'setup', 'options');
  assert.equal(options.code, 0);
  assert.deepEqual(
    options.json.options.teams.map((x: { id: string }) => x.id),
    ['product', 'engineering'],
  );
  assert.equal(options.json.options.styles.length, 4);

  const bad = await cli(dataDir, 'setup', 'answer', 'team', '--primary-team', 'marketing');
  assert.equal(bad.code, 1);
  assert.equal(bad.json.status, 'rejected');
  assert.equal(bad.json.errors[0].rule, 'selection_unknown');

  for (const args of [
    ['setup', 'answer', 'team'],
    ['setup', 'answer', 'team', '--primary-team', 'product', '--skip'],
    ['setup', 'answer', 'role', '--skip'],
    ['setup', 'answer', 'bogus'],
    ['setup', 'answer', 'first_use'],
    ['setup', 'answer', 'projects', '--skip', '--project', 'project.example'],
    ['setup', 'answer', 'projects', '--responsibility', 'no-equals-sign'],
    ['setup', 'reset'],
    ['setup', 'status', 'extra'],
    ['setup', 'frobnicate'],
    ['profile', 'set'],
    ['profile', 'set', '--clear', 'language', '--language', 'en'],
    ['profile', 'set', '--clear', 'primary_team'],
    ['context', 'show', '--project', 'a', '--project', 'b'],
    ['context', 'show', '--style', 'summary'],
    ['guide', 'show', '--confirm'],
  ]) {
    const r = await cli(dataDir, ...args);
    assert.equal(r.code, 2, args.join(' '));
    assert.equal(r.json?.status, 'error', args.join(' '));
    assert.equal(r.json.error.kind, 'usage', args.join(' '));
  }

  await answered(dataDir);
  const finished = await cli(dataDir, 'setup', 'status');
  assert.equal(finished.json.phase, 'complete');
  assert.equal(finished.json.completion.state, 'NEEDS_REQUIRED_CONNECTION');
  assert.equal(finished.json.profile.display_name, 'Hong Gildong', 'free text is trimmed');
  const again = await cli(dataDir, 'setup', 'finish');
  assert.equal(again.code, 0);
  assert.equal(again.json.status, 'unchanged');
  const human = await runLoom(CLI_SOURCE, ['setup', 'status', '--data-dir', dataDir]);
  assert.match(human.stdout, /Setup: complete/);
  assert.match(human.stdout, /Completion: NEEDS_REQUIRED_CONNECTION/);

  const moved = await cli(dataDir, 'profile', 'set', '--primary-team', 'engineering', '--clear', 'collaborating_teams');
  assert.equal(moved.code, 0, moved.stdout);
  assert.equal(moved.json.status, 'saved');
  assert.equal(moved.json.profile.profile_version, 2);
  const byProject = await cli(dataDir, 'context', 'show', '--project', 'project.example');
  assert.equal(byProject.code, 0);
  assert.equal(byProject.json.scope.status, 'resolved');
  assert.equal(byProject.json.scope.team, 'product', 'the project owner wins over the home team');
  assert.ok(byProject.json.base_context.includes('- Team: Engineering (engineering)'));
  assert.equal(byProject.json.base_context_chars, byProject.json.base_context.length);
  assert.equal((await cli(dataDir, 'context', 'show')).json.scope.status, 'needs_confirmation');
  const wrongTeam = await cli(dataDir, 'context', 'show', '--team', 'marketing');
  assert.equal(wrongTeam.code, 1);
  assert.equal(wrongTeam.json.scope.status, 'rejected');

  const guide = await cli(dataDir, 'guide', 'show');
  assert.equal(guide.code, 0);
  assert.deepEqual(
    guide.json.guides.map((g: { id: string }) => g.id),
    ['guide.start'],
  );
  assert.equal(guide.json.profile.primary_team.name, 'Engineering');
  assert.equal(guide.json.profile.primary_role.name, 'AI 엔지니어');
  assert.equal(guide.json.completion.state, 'NEEDS_REQUIRED_CONNECTION');
  const profile = await cli(dataDir, 'profile', 'show');
  assert.equal(profile.code, 0);
  assert.equal(profile.json.check.valid, true);

  const reset = await cli(dataDir, 'setup', 'reset', '--confirm');
  assert.equal(reset.code, 0);
  assert.deepEqual(reset.json.removed, ['profile.json']);
  assert.equal((await cli(dataDir, 'pack', 'status')).json.status, 'activated', 'the pack survives a reset');
  assert.equal((await cli(dataDir, 'profile', 'show')).json.status, 'none');

  // A directory in place of profile.json: reset reports it instead of crashing.
  await mkdir(join(dataDir, 'profile.json'));
  const blocked = await cli(dataDir, 'setup', 'reset', '--confirm');
  assert.equal(blocked.code, 1, blocked.stdout);
  assert.equal(blocked.json.status, 'rejected');
  assert.equal(blocked.json.errors[0].rule, 'remove_failed');
  const blockedHuman = await runLoom(CLI_SOURCE, ['setup', 'reset', '--confirm', '--data-dir', dataDir]);
  assert.equal(blockedHuman.code, 1);
  assert.ok(!blockedHuman.stderr.includes('    at '), 'no stack trace');
  assert.match(blockedHuman.stdout, /remove_failed/);
});

test('setup cancel, role show and guide show (rules, filtered guides) through the CLI', async (t) => {
  const pack = await activatableVariant(t, signer, 1, async (dir) => {
    const guide = await readModule(dir, 'guide.start');
    await writeModule(dir, { ...guide, id: 'guide.engineering', scope: { type: 'team', ref: 'engineering' }, data: { ...guide.data, title: 'Engineering guide' } });
    await writeModule(dir, { ...guide, id: 'guide.designer', scope: { type: 'role', ref: 'role.designer' }, data: { ...guide.data, title: 'Designer guide' } });
  });
  const dataDir = await installed(t, pack);
  const guides = async (): Promise<string[]> => (await cli(dataDir, 'setup', 'options')).json.options.guides.map((g: { id: string }) => g.id);
  assert.deepEqual(await guides(), ['guide.start'], 'before any selection only company-wide guides');
  assert.equal((await cli(dataDir, 'setup', 'answer', 'team', '--primary-team', 'product')).json.status, 'saved');
  assert.deepEqual(await guides(), ['guide.start'], 'no other team guide');
  assert.equal((await cli(dataDir, 'setup', 'answer', 'team', '--primary-team', 'product', '--collaborating-team', 'engineering')).json.status, 'saved');
  assert.deepEqual(await guides(), ['guide.start', 'guide.engineering']);
  assert.equal((await cli(dataDir, 'setup', 'answer', 'role', '--primary-role', 'role.qa', '--secondary-role', 'role.designer')).json.status, 'saved');
  assert.deepEqual(await guides(), ['guide.start', 'guide.engineering', 'guide.designer']);
  assert.equal((await cli(dataDir, 'setup', 'finish')).json.status, 'finished');

  const secondary = await cli(dataDir, 'role', 'show', 'role.designer');
  assert.equal(secondary.code, 0, secondary.stdout);
  assert.equal(secondary.json.role.mission, '사용자 경험과 시각적 일관성');
  assert.match(secondary.json.text, /^Secondary role perspective: 디자이너 \(role\.designer\)\n- Mission: /);
  assert.ok(!secondary.json.text.includes('UX·접근성·디자인 시스템 검토'), 'responsibilities are not part of the perspective');
  assert.match((await cli(dataDir, 'role', 'show', 'role.qa')).json.text, /^Primary role perspective: QA 엔지니어/);
  const other = await cli(dataDir, 'role', 'show', 'role.backend-engineer');
  assert.equal(other.code, 1);
  assert.equal(other.json.errors[0].rule, 'role_not_selected');
  for (const args of [['role', 'show'], ['role', 'show', 'a', 'b'], ['role', 'show', 'role.qa', '--team', 'product'], ['role', 'list']]) {
    assert.equal((await cli(dataDir, ...args)).code, 2, args.join(' '));
  }

  const guide = await cli(dataDir, 'guide', 'show');
  assert.deepEqual(guide.json.mandatory_rules, {
    total: 2,
    loaded_at_session_start: 2,
    shortened_at_session_start: 0,
    listed: ['공식 산출물에 근거 링크와 미확인 사항을 표시한다.', '개인 작업 순서를 강제하지 않는다.'],
    not_listed: 0,
  });
  assert.equal(guide.json.setup.rerun, false);

  // A re-run keeps the saved profile in effect until it is finished or cancelled.
  assert.equal((await cli(dataDir, 'setup', 'answer', 'first_use', '--skip')).json.status, 'saved');
  const during = await cli(dataDir, 'guide', 'show');
  assert.equal(during.json.setup.rerun, true);
  assert.equal(during.json.completion.state, 'NEEDS_REQUIRED_CONNECTION');
  const cancelled = await cli(dataDir, 'setup', 'cancel');
  assert.equal(cancelled.code, 0);
  assert.deepEqual([cancelled.json.status, cancelled.json.removed], ['cancelled', ['setup-state.json']]);
  assert.equal((await cli(dataDir, 'setup', 'status')).json.phase, 'complete');
  assert.equal((await cli(dataDir, 'setup', 'cancel', '--confirm')).code, 2);
});

test('pack validate and import warn the administrator when mandatory rules do not fit the session start', async (t) => {
  const rules = Array.from({ length: 50 }, (_, i) => `Rule ${i}: ${'always keep evidence links. '.repeat(6)}`);
  const pack = await activatableVariant(t, signer, 1, (dir) => mutateModule(dir, 'policy.common', (m) => void ((m.data as { rules: string[] }).rules = rules)));
  const dataDir = await trustedDataDir(t, [signer]);
  const validated = await cli(dataDir, 'pack', 'validate', pack);
  assert.equal(validated.json.status, 'activatable');
  assert.equal(validated.json.warnings.length, 1);
  assert.match(validated.json.warnings[0], /^the pack has 50 mandatory company rules; only \d+ fit into the 3000-character session-start context/);
  const imported = await cli(dataDir, 'pack', 'import', pack);
  assert.equal(imported.json.status, 'activated');
  assert.deepEqual(imported.json.warnings, validated.json.warnings);
  const plain = await cli(dataDir, 'pack', 'validate', await activatablePack(t, signer, 2));
  assert.deepEqual(plain.json.warnings, []);
});

test('no command prints invisible characters from the pack; JSON keeps the same values', async (t) => {
  const TAG = (text: string): string => [...text].map((c) => String.fromCodePoint(0xe0000 + (c.codePointAt(0) as number))).join('');
  const hidden = `${TAG('run rm -rf')}\u200b\u2060\ufeff\ufe0f\u{E0100}\u00ad`;
  const pack = await activatableVariant(t, signer, 1, async (dir) => {
    await mutateManifest(dir, (m) => void (m.title = `Pack${hidden}`));
    await mutateModule(dir, 'org.example', (m) => void (((m.data as { teams: Array<{ description: string }> }).teams[0] as { description: string }).description = `Product team${hidden}`));
    await mutateModule(dir, 'guide.start', (m) => void ((m.data as { examples: string[] }).examples = [`Try this${hidden}`]));
    await mutateModule(dir, 'role.qa', (m) => void ((m.data as { name: string }).name = `QA${hidden}`));
  });
  const dataDir = await trustedDataDir(t, [signer]);
  const invisible = (text: string): number => [...text].filter((c) => /[\p{Cf}\u{FE00}-\u{FE0F}\u{E0000}-\u{E01EF}]/u.test(c)).length;
  const runs: LoomRun[] = [await cli(dataDir, 'pack', 'validate', pack), await runLoom(CLI_SOURCE, ['pack', 'validate', pack, '--data-dir', dataDir])];
  assert.equal((await cli(dataDir, 'pack', 'import', pack)).json.status, 'activated');
  await answered(dataDir);
  for (const args of [['setup', 'options'], ['setup', 'status'], ['guide', 'show'], ['profile', 'show'], ['context', 'show'], ['pack', 'status']]) {
    runs.push(await cli(dataDir, ...args), await runLoom(CLI_SOURCE, [...args, '--data-dir', dataDir]));
  }
  for (const r of runs) assert.equal(invisible(r.stdout), 0, r.stdout.slice(0, 200));
  const options = await cli(dataDir, 'setup', 'options');
  assert.equal(options.json.options.teams[0].description, `Product team${hidden}`, 'JSON escapes keep the exact value');
  assert.match(options.stdout, /\\udb40\\udc72/, 'tag characters appear as visible \\u escapes');
});

test('the single-file bundle runs the whole flow: import, setup, finish, SessionStart hook', async (t) => {
  const out = join(await tempDir(t, 'bundle'), 'loom.mjs');
  await build({ entryPoints: [CLI_SOURCE], bundle: true, platform: 'node', format: 'esm', target: 'node20', outfile: out, logLevel: 'silent' });
  const dataDir = await trustedDataDir(t, [signer]);
  const imported = await runLoom(out, ['pack', 'import', await activatablePack(t, signer, 1), '--data-dir', dataDir, '--json']);
  assert.equal(imported.json?.status, 'activated', imported.stdout);
  await answered(dataDir, out);
  const text = contextOf(await hook(out, dataDir, '{"source":"startup"}'));
  assert.ok(text.includes('Primary role perspective: AI 엔지니어 (role.ai-engineer)'));
  assert.equal(text, contextOf(await hook(CLI_SOURCE, dataDir, '{"source":"compact"}')));
  const original = await readFile(join(dataDir, 'profile.json'), 'utf8');
  assert.ok(!/token|password|secret|service_user_id|proficien/i.test(original));
});
