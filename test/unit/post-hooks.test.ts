import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { promises as fsp } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import type { PostHookConfig, PullRequestInfo, RepoRule } from '../../src/types.ts';
import {
  applyConfigPatch,
  createDefaultConfig,
  redactConfig,
  validateRepoRule,
} from '../../src/config/schema.ts';
import { PostHookRunner } from '../../src/engine/post-hook-runner.ts';
import { StateStore } from '../../src/state/store.ts';
import { SecretRegistry } from '../../src/security/redact.ts';

const fixturePath = resolve(import.meta.dirname, '..', 'fixtures', 'post-hook-child.mjs');

function validHook(overrides: Partial<PostHookConfig> = {}): PostHookConfig {
  return {
    events: ['group_created'],
    command: process.execPath,
    ...overrides,
  };
}

function makeRule(postHooks: PostHookConfig[] = [], overrides: Partial<RepoRule> = {}): RepoRule {
  return validateRepoRule(
    {
      repo: 'acme/hooks',
      enabled: true,
      creatorBotAppId: 'cli_creator',
      setTopNotice: false,
      postShareLinkToPr: false,
      postHooks,
      ...overrides,
    },
    0,
  );
}

function makePr(overrides: Partial<PullRequestInfo> = {}): PullRequestInfo {
  return {
    repo: 'acme/hooks',
    number: 42,
    title: 'Lifecycle hook',
    body: 'Body',
    state: 'open',
    draft: false,
    merged: false,
    htmlUrl: 'https://github.com/acme/hooks/pull/42',
    author: 'octocat',
    baseBranch: 'main',
    headBranch: 'feat/hooks',
    headSha: 'a'.repeat(40),
    headRepoFullName: 'acme/hooks',
    labels: [],
    isFork: false,
    maintainerCanModify: true,
    createdAt: '2026-12-01T00:00:00Z',
    updatedAt: '2026-12-01T00:00:00Z',
    ...overrides,
  };
}

async function waitFor(
  predicate: () => Promise<boolean> | boolean,
  timeoutMs = 5_000,
): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await predicate()) return;
    await new Promise(resolvePromise => setTimeout(resolvePromise, 15));
  }
  throw new Error(`Timed out after ${timeoutMs}ms`);
}

async function drainWithTimeout(runner: PostHookRunner, timeoutMs = 4_000): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      runner.drain(),
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error('PostHookRunner drain did not converge')), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function readCapture(path: string): Promise<Array<Record<string, unknown>>> {
  try {
    const text = await fsp.readFile(path, 'utf8');
    return text
      .trim()
      .split('\n')
      .filter(Boolean)
      .map(line => JSON.parse(line) as Record<string, unknown>);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw err;
  }
}

function processExists(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function withRunner(
  opts: { maxConcurrency?: number; maxGlobalPending?: number },
  fn: (context: {
    tmp: string;
    registry: SecretRegistry;
    store: StateStore;
    runner: PostHookRunner;
  }) => Promise<void>,
): Promise<void> {
  const tmp = await fsp.mkdtemp(join(tmpdir(), 'botmux-post-hooks-'));
  const registry = new SecretRegistry();
  const store = new StateStore(tmp, registry);
  const runner = new PostHookRunner({
    stateStore: store,
    registry,
    ...opts,
  });
  try {
    await fn({ tmp, registry, store, runner });
  } finally {
    await runner.shutdown(1_000);
    await fsp.rm(tmp, { recursive: true, force: true });
  }
}

describe('postHooks strict schema and v0.1.6 compatibility', () => {
  it('defaults legacy rules to [] and preserves validated hooks through unrelated patches and redaction', () => {
    const legacy = applyConfigPatch(createDefaultConfig(), {
      repos: [makeRule()],
    });
    assert.deepEqual(legacy.repos[0]?.postHooks, []);

    const cfg = applyConfigPatch(createDefaultConfig(), {
      repos: [
        makeRule([
          validHook({
            id: ' ledger-sync ',
            events: ['pr_updated', 'group_created', 'pr_updated'],
            args: ['--format', 'json', '$(not-a-shell)'],
            timeoutMs: 1_500,
            cwd: '/var/lib/pr-hooks',
          }),
        ]),
      ],
    });
    const hook = cfg.repos[0]?.postHooks?.[0];
    assert.equal(hook?.id, 'ledger-sync');
    assert.equal(hook?.enabled, true);
    assert.deepEqual(hook?.events, ['pr_updated', 'group_created']);
    assert.deepEqual(hook?.args, ['--format', 'json', '$(not-a-shell)']);
    assert.equal(hook?.timeoutMs, 1_500);

    const patched = applyConfigPatch(cfg, { service: { pollIntervalSec: 45 } });
    assert.deepEqual(patched.repos[0]?.postHooks, cfg.repos[0]?.postHooks);
    const redacted = redactConfig(patched);
    assert.deepEqual(redacted.repos[0]?.postHooks, cfg.repos[0]?.postHooks);
    redacted.repos[0]?.postHooks?.[0]?.events.push('pr_closed');
    redacted.repos[0]?.postHooks?.[0]?.args?.push('mutated');
    assert.deepEqual(patched.repos[0]?.postHooks?.[0]?.events, ['pr_updated', 'group_created']);
    assert.deepEqual(patched.repos[0]?.postHooks?.[0]?.args, [
      '--format',
      'json',
      '$(not-a-shell)',
    ]);
  });

  it('fails closed on invalid events, executable refs, args, timeouts, cwd, unknown keys, and >16 hooks', () => {
    const invalid: unknown[] = [
      null,
      {},
      [validHook({ events: [] })],
      [validHook({ events: ['unknown'] as never })],
      [validHook({ command: 'node -e whoami' })],
      [validHook({ command: './relative-script' })],
      [validHook({ args: new Array(33).fill('x') })],
      [validHook({ args: ['bad\0arg'] })],
      [validHook({ timeoutMs: 999 })],
      [validHook({ timeoutMs: 60_001 })],
      [validHook({ timeoutMs: 1.5 })],
      [validHook({ cwd: 'relative/path' })],
      [validHook({ cwd: '/tmp/../escape' })],
      [validHook({ cwd: '/tmp/bad\0path' })],
      [{ ...validHook(), unexpected: true }],
      new Array(17).fill(null).map(() => validHook()),
    ];
    for (const postHooks of invalid) {
      assert.throws(
        () =>
          validateRepoRule(
            {
              repo: 'acme/hooks',
              creatorBotAppId: 'cli_creator',
              postHooks: postHooks as never,
            },
            0,
          ),
        /postHooks|Repo "acme\/hooks"/,
        `Expected invalid postHooks to be rejected: ${JSON.stringify(postHooks)}`,
      );
    }
  });
});

describe('PostHookRunner process isolation and stdin contract', () => {
  it('passes hostile PR text only through stdin JSON, strips host tokens and BUN_BE_BUN, and never invokes a shell', async () => {
    await withRunner({}, async ({ tmp, store, runner }) => {
      const capture = join(tmp, 'capture.jsonl');
      const markerTitle = join(tmp, 'title-injection-executed');
      const markerBranch = join(tmp, 'branch-injection-executed');
      const pr = makePr({
        title: `$(touch ${markerTitle}); echo pwned`,
        headBranch: `feat; touch ${markerBranch}`,
      });
      const rule = makeRule([
        validHook({
          id: 'stdin-contract',
          events: ['group_created', 'pr_updated', 'pr_closed'],
          args: [fixturePath, '--capture-file', capture],
        }),
      ]);
      const sensitiveEnv: Record<string, string> = {
        BUN_BE_BUN: '1',
        BOTMUX_PLUGIN_SERVICE_TOKEN: 'service-token-test-only',
        BOTMUX_SERVICE_AUTH: 'service-auth-test-only',
        BOTMUX_PLUGIN_WEBHOOK_TOKEN: 'webhook-token-test-only',
        BOTMUX_PLUGIN_CARD_ACTION_TOKEN: 'card-action-token-test-only',
      };
      const previousEnv = new Map<string, string | undefined>();
      for (const [key, value] of Object.entries(sensitiveEnv)) {
        previousEnv.set(key, process.env[key]);
        process.env[key] = value;
      }
      try {
        runner.schedule({
          rule,
          event: 'pr_updated',
          pr,
          chatId: 'oc_hooks_42',
          previousHeadSha: 'b'.repeat(40),
        });
        await runner.drain();
      } finally {
        for (const [key] of Object.entries(sensitiveEnv)) {
          const previous = previousEnv.get(key);
          if (previous === undefined) delete process.env[key];
          else process.env[key] = previous;
        }
      }

      const records = await readCapture(capture);
      assert.equal(records.length, 2);
      const start = records[0]!;
      assert.equal(start.type, 'start');
      assert.equal(start.bunBeBun, null);
      assert.equal(start.serviceToken, null);
      assert.equal(start.serviceAuth, null);
      assert.equal(start.webhookToken, null);
      assert.equal(start.cardActionToken, null);
      const payload = start.payload as Record<string, unknown>;
      assert.equal(payload.schemaVersion, 1);
      assert.equal(payload.provider, 'github');
      assert.equal(payload.event, 'pr_updated');
      assert.equal(payload.repo, 'acme/hooks');
      assert.equal(payload.prNumber, 42);
      assert.equal(payload.prKey, 'acme/hooks#42');
      assert.equal(payload.chatId, 'oc_hooks_42');
      assert.equal(payload.url, pr.htmlUrl);
      assert.equal(payload.title, pr.title);
      assert.equal(payload.headBranch, pr.headBranch);
      assert.equal(payload.previousHeadSha, 'b'.repeat(40));
      assert.equal(payload.state, 'open');
      assert.equal(payload.merged, false);
      assert.equal(payload.draft, false);
      assert.deepEqual(payload.author, { login: 'octocat' });
      assert.match(String(payload.triggeredAt), /^\d{4}-\d{2}-\d{2}T.*Z$/);
      assert.equal(String(start.rawStdin).includes(pr.title), true);
      await assert.rejects(fsp.stat(markerTitle), { code: 'ENOENT' });
      await assert.rejects(fsp.stat(markerBranch), { code: 'ENOENT' });
      const events = await store.readRecentEvents(10);
      assert.ok(events.some(event => event.kind === 'post_hook_succeeded'));
    });
  });

  it('isolates non-zero exits, ENOENT, and large output while fully redacting and bounding logged diagnostics', async () => {
    await withRunner({}, async ({ tmp, registry, store, runner }) => {
      const secret = 'postHookTestCredential123456';
      registry.register(secret);
      await store.update(state => {
        state.repos['acme/hooks'] = {
          etag: '"unchanged"',
          knownPrs: {},
        };
        state.prGroups['acme/hooks#42'] = {
          status: 'active',
          repo: 'acme/hooks',
          prNumber: 42,
          chatId: 'oc_hooks_42',
          groupName: 'PR #42',
          creatorLarkAppId: 'cli_creator',
          topNoticeSet: true,
          lastHeadSha: 'a'.repeat(40),
          createdAt: '2026-12-01T00:00:00Z',
          updatedAt: '2026-12-01T00:00:00Z',
        };
      });
      const before = await store.load();
      const capture = join(tmp, 'large-output.jsonl');
      const rule = makeRule([
        validHook({
          id: 'failure',
          args: [fixturePath, '--capture-file', capture, '--fail-with-secret', '--fail'],
        }),
        validHook({
          id: 'missing',
          command: '/definitely/missing/post-hook-executable',
        }),
        validHook({
          id: 'large-output',
          args: [fixturePath, '--capture-file', capture, '--large-output'],
        }),
      ]);
      runner.schedule({ rule, event: 'group_created', pr: makePr(), chatId: 'oc_hooks_42' });
      await runner.drain();
      assert.deepEqual(await store.load(), before, 'Post hooks must not mutate PR state or ETags');

      const events = await store.readRecentEvents(20);
      const failed = events.find(
        event => event.kind === 'post_hook_failed' && event.details?.hookId === 'failure',
      );
      assert.equal(failed?.level, 'warn');
      assert.equal(failed?.details?.exitCode, 7);
      assert.match(String(failed?.details?.stderr), /\[REDACTED\]/);
      assert.ok(Buffer.byteLength(String(failed?.details?.stderr), 'utf8') <= 512);
      const missing = events.find(
        event => event.kind === 'post_hook_failed' && event.details?.hookId === 'missing',
      );
      assert.equal(missing?.details?.errorCode, 'ENOENT');
      assert.ok(
        events.some(
          event =>
            event.kind === 'post_hook_succeeded' && event.details?.hookId === 'large-output',
        ),
      );
      const rawEvents = await fsp.readFile(store.eventLogPath, 'utf8');
      assert.equal(rawEvents.includes(secret), false);
    });
  });

  it('enforces timeout with SIGTERM then SIGKILL and records post_hook_timed_out without process leaks', async () => {
    await withRunner({}, async ({ tmp, store, runner }) => {
      const capture = join(tmp, 'timeout.jsonl');
      const pidFile = join(tmp, 'timeout.pid');
      const rule = makeRule([
        validHook({
          id: 'timeout',
          events: ['pr_updated'],
          timeoutMs: 1_000,
          args: [
            fixturePath,
            '--capture-file',
            capture,
            '--pid-file',
            pidFile,
            '--delay-ms',
            '10000',
            '--ignore-sigterm',
          ],
        }),
      ]);
      runner.schedule({ rule, event: 'pr_updated', pr: makePr(), chatId: 'oc_hooks_42' });
      await runner.drain();
      const timedOut = (await store.readRecentEvents(10)).find(
        event => event.kind === 'post_hook_timed_out',
      );
      assert.equal(timedOut?.level, 'warn');
      assert.equal(timedOut?.details?.hookId, 'timeout');
      assert.equal(timedOut?.details?.signal, 'SIGKILL');
      assert.ok(Number(timedOut?.details?.durationMs) >= 1_000);
      assert.ok(Buffer.byteLength(String(timedOut?.details?.stderr ?? ''), 'utf8') <= 512);
      const pid = Number((await fsp.readFile(pidFile, 'utf8')).trim());
      assert.equal(processExists(pid), false);
      assert.equal(runner.stats().childProcesses, 0);
    });
  });

  it('kills a pipe-inheriting grandchild on timeout and converges exit, close, audit, and drain', async () => {
    await withRunner({}, async ({ tmp, store, runner }) => {
      const capture = join(tmp, 'tree-timeout.jsonl');
      const pidFile = join(tmp, 'tree-parent.pid');
      const grandchildPidFile = join(tmp, 'tree-grandchild.pid');
      const rule = makeRule([
        validHook({
          id: 'tree-timeout',
          events: ['pr_updated'],
          timeoutMs: 1_000,
          args: [
            fixturePath,
            '--capture-file',
            capture,
            '--pid-file',
            pidFile,
            '--spawn-grandchild',
            '--grandchild-pid-file',
            grandchildPidFile,
            '--delay-ms',
            '10000',
          ],
        }),
      ]);
      runner.schedule({ rule, event: 'pr_updated', pr: makePr(), chatId: 'oc_hooks_tree' });
      await waitFor(async () => {
        try {
          await fsp.access(pidFile);
          await fsp.access(grandchildPidFile);
          return true;
        } catch {
          return false;
        }
      });
      await drainWithTimeout(runner);

      const parentPid = Number((await fsp.readFile(pidFile, 'utf8')).trim());
      const grandchildPid = Number((await fsp.readFile(grandchildPidFile, 'utf8')).trim());
      await waitFor(() => !processExists(parentPid) && !processExists(grandchildPid));
      assert.equal(runner.stats().active, 0);
      assert.equal(runner.stats().childProcesses, 0);
      const timedOut = (await store.readRecentEvents(10)).find(
        event =>
          event.kind === 'post_hook_timed_out' && event.details?.hookId === 'tree-timeout',
      );
      assert.equal(timedOut?.level, 'warn');
      assert.ok(Number(timedOut?.details?.durationMs) >= 1_000);
      assert.equal((await readCapture(capture)).filter(record => record.type === 'end').length, 0);
    });
  });

  it('caps global concurrency, coalesces pending work per PR/hook, and keeps same-key executions serial', async () => {
    await withRunner(
      { maxConcurrency: 2, maxGlobalPending: 8 },
      async ({ tmp, store, runner }) => {
        const capture = join(tmp, 'concurrency.jsonl');
        const rule = makeRule([
          validHook({
            id: 'bounded',
            events: ['pr_updated'],
            args: [fixturePath, '--capture-file', capture, '--delay-ms', '200'],
          }),
        ]);
        for (let number = 1; number <= 6; number++) {
          runner.schedule({
            rule,
            event: 'pr_updated',
            pr: makePr({ number, headSha: `${number}`.repeat(40) }),
            chatId: `oc_hooks_${number}`,
          });
        }
        let maxActive = 0;
        await waitFor(async () => {
          maxActive = Math.max(maxActive, runner.stats().active);
          const records = await readCapture(capture);
          return records.filter(record => record.type === 'end').length === 6;
        });
        await runner.drain();
        assert.equal(maxActive, 2);
        assert.equal(runner.stats().active, 0);

        const beforeCoalescing = await readCapture(capture);
        runner.schedule({
          rule,
          event: 'pr_updated',
          pr: makePr({ number: 99, headSha: 'a'.repeat(40) }),
          chatId: 'oc_hooks_99',
        });
        await waitFor(async () => (await readCapture(capture)).length > beforeCoalescing.length);
        for (const head of ['b', 'c']) {
          runner.schedule({
            rule,
            event: 'pr_updated',
            pr: makePr({ number: 99, headSha: head.repeat(40) }),
            chatId: 'oc_hooks_99',
          });
        }
        await runner.drain();
        const after = await readCapture(capture);
        const appended = after.slice(beforeCoalescing.length);
        assert.equal(appended.filter(record => record.type === 'start').length, 2);
        assert.deepEqual(
          appended.map(record => record.type),
          ['start', 'end', 'start', 'end'],
          'Same PR/hook must never overlap',
        );
        const executedHeads = appended
          .filter(record => record.type === 'start')
          .map(record => (record.payload as { headSha: string }).headSha);
        assert.deepEqual(executedHeads, ['a'.repeat(40), 'c'.repeat(40)]);
        const events = await store.readRecentEvents(30);
        assert.ok(
          events.some(
            event =>
              event.kind === 'post_hook_dropped' && event.details?.reason === 'superseded',
          ),
        );
      },
    );
  });

  it('drops and audits the newest task when the bounded global pending queue is full', async () => {
    await withRunner({ maxGlobalPending: 1 }, async ({ tmp, store, runner }) => {
      const capture = join(tmp, 'global-full.jsonl');
      const rule = makeRule([
        validHook({
          id: 'global-full',
          events: ['pr_updated'],
          args: [fixturePath, '--capture-file', capture],
        }),
      ]);
      for (const number of [1, 2]) {
        runner.schedule({
          rule,
          event: 'pr_updated',
          pr: makePr({ number }),
          chatId: `oc_full_${number}`,
        });
      }
      await runner.drain();
      assert.equal((await readCapture(capture)).filter(record => record.type === 'start').length, 1);
      const dropped = (await store.readRecentEvents(10)).find(
        event =>
          event.kind === 'post_hook_dropped' && event.details?.reason === 'global_queue_full',
      );
      assert.equal(dropped?.level, 'warn');
      assert.equal(dropped?.details?.hookId, 'global-full');
    });
  });

  it('shutdown cancels pending tasks and terminates active children without orphans', async () => {
    await withRunner(
      { maxConcurrency: 1, maxGlobalPending: 4 },
      async ({ tmp, store, runner }) => {
        const capture = join(tmp, 'shutdown.jsonl');
        const pidFile = join(tmp, 'shutdown.pid');
        const rule = makeRule([
          validHook({
            id: 'shutdown',
            events: ['pr_updated'],
            timeoutMs: 60_000,
            args: [
              fixturePath,
              '--capture-file',
              capture,
              '--pid-file',
              pidFile,
              '--delay-ms',
              '10000',
            ],
          }),
        ]);
        runner.schedule({
          rule,
          event: 'pr_updated',
          pr: makePr({ number: 1 }),
          chatId: 'oc_hooks_1',
        });
        runner.schedule({
          rule,
          event: 'pr_updated',
          pr: makePr({ number: 2 }),
          chatId: 'oc_hooks_2',
        });
        await waitFor(async () => {
          try {
            return (await fsp.readFile(pidFile, 'utf8')).trim().length > 0;
          } catch {
            return false;
          }
        });
        const pid = Number((await fsp.readFile(pidFile, 'utf8')).trim());
        await runner.shutdown(1_000);
        await waitFor(() => !processExists(pid));
        assert.equal(runner.stats().childProcesses, 0);
        const records = await readCapture(capture);
        assert.equal(records.filter(record => record.type === 'start').length, 1);
        const events = await store.readRecentEvents(20);
        assert.ok(
          events.some(
            event => event.kind === 'post_hook_dropped' && event.details?.reason === 'shutdown',
          ),
        );
        runner.schedule({
          rule,
          event: 'pr_updated',
          pr: makePr({ number: 3 }),
          chatId: 'oc_hooks_3',
        });
        await runner.drain();
        assert.equal((await readCapture(capture)).filter(record => record.type === 'start').length, 1);
      },
    );
  });
});
