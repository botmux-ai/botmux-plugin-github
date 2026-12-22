import { describe, it, expect } from 'bun:test';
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
    expect(legacy.repos[0]?.postHooks).toEqual([]);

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
    expect(hook?.id).toBe('ledger-sync');
    expect(hook?.enabled).toBe(true);
    expect(hook?.events).toEqual(['pr_updated', 'group_created']);
    expect(hook?.args).toEqual(['--format', 'json', '$(not-a-shell)']);
    expect(hook?.timeoutMs).toBe(1_500);

    const patched = applyConfigPatch(cfg, { service: { pollIntervalSec: 45 } });
    expect(patched.repos[0]?.postHooks).toEqual(cfg.repos[0]?.postHooks);
    const redacted = redactConfig(patched);
    expect(redacted.repos[0]?.postHooks).toEqual(cfg.repos[0]?.postHooks);
    redacted.repos[0]?.postHooks?.[0]?.events.push('pr_closed');
    redacted.repos[0]?.postHooks?.[0]?.args?.push('mutated');
    expect(patched.repos[0]?.postHooks?.[0]?.events).toEqual(['pr_updated', 'group_created']);
    expect(patched.repos[0]?.postHooks?.[0]?.args).toEqual([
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
      expect(() =>
          validateRepoRule(
            {
              repo: 'acme/hooks',
              creatorBotAppId: 'cli_creator',
              postHooks: postHooks as never,
            },
            0,
          ), `Expected invalid postHooks to be rejected: ${JSON.stringify(postHooks)}`).toThrow(/postHooks|Repo "acme\/hooks"/);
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
      expect(records.length).toBe(2);
      const start = records[0]!;
      expect(start.type).toBe('start');
      expect(start.bunBeBun).toBe(null);
      expect(start.serviceToken).toBe(null);
      expect(start.serviceAuth).toBe(null);
      expect(start.webhookToken).toBe(null);
      expect(start.cardActionToken).toBe(null);
      const payload = start.payload as Record<string, unknown>;
      expect(payload.schemaVersion).toBe(1);
      expect(payload.provider).toBe('github');
      expect(payload.event).toBe('pr_updated');
      expect(payload.repo).toBe('acme/hooks');
      expect(payload.prNumber).toBe(42);
      expect(payload.prKey).toBe('acme/hooks#42');
      expect(payload.chatId).toBe('oc_hooks_42');
      expect(payload.url).toBe(pr.htmlUrl);
      expect(payload.title).toBe(pr.title);
      expect(payload.headBranch).toBe(pr.headBranch);
      expect(payload.previousHeadSha).toBe('b'.repeat(40));
      expect(payload.state).toBe('open');
      expect(payload.merged).toBe(false);
      expect(payload.draft).toBe(false);
      expect(payload.author).toEqual({ login: 'octocat' });
      expect(String(payload.triggeredAt)).toMatch(/^\d{4}-\d{2}-\d{2}T.*Z$/);
      expect(String(start.rawStdin).includes(pr.title)).toBe(true);
      await expect(fsp.stat(markerTitle)).rejects.toMatchObject({ code: 'ENOENT' });
      await expect(fsp.stat(markerBranch)).rejects.toMatchObject({ code: 'ENOENT' });
      const events = await store.readRecentEvents(10);
      expect(events.some(event => event.kind === 'post_hook_succeeded')).toBeTruthy();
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
      expect(await store.load(), 'Post hooks must not mutate PR state or ETags').toEqual(before);

      const events = await store.readRecentEvents(20);
      const failed = events.find(
        event => event.kind === 'post_hook_failed' && event.details?.hookId === 'failure',
      );
      expect(failed?.level).toBe('warn');
      expect(failed?.details?.exitCode).toBe(7);
      expect(String(failed?.details?.stderr)).toMatch(/\[REDACTED\]/);
      expect(Buffer.byteLength(String(failed?.details?.stderr), 'utf8') <= 512).toBeTruthy();
      const missing = events.find(
        event => event.kind === 'post_hook_failed' && event.details?.hookId === 'missing',
      );
      expect(missing?.details?.errorCode).toBe('ENOENT');
      expect(events.some(
          event =>
            event.kind === 'post_hook_succeeded' && event.details?.hookId === 'large-output',
        )).toBeTruthy();
      const rawEvents = await fsp.readFile(store.eventLogPath, 'utf8');
      expect(rawEvents.includes(secret)).toBe(false);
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
      expect(timedOut?.level).toBe('warn');
      expect(timedOut?.details?.hookId).toBe('timeout');
      expect(timedOut?.details?.signal).toBe('SIGKILL');
      expect(Number(timedOut?.details?.durationMs) >= 1_000).toBeTruthy();
      expect(Buffer.byteLength(String(timedOut?.details?.stderr ?? ''), 'utf8') <= 512).toBeTruthy();
      const pid = Number((await fsp.readFile(pidFile, 'utf8')).trim());
      expect(processExists(pid)).toBe(false);
      expect(runner.stats().childProcesses).toBe(0);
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
      expect(runner.stats().active).toBe(0);
      expect(runner.stats().childProcesses).toBe(0);
      const timedOut = (await store.readRecentEvents(10)).find(
        event =>
          event.kind === 'post_hook_timed_out' && event.details?.hookId === 'tree-timeout',
      );
      expect(timedOut?.level).toBe('warn');
      expect(Number(timedOut?.details?.durationMs) >= 1_000).toBeTruthy();
      expect((await readCapture(capture)).filter(record => record.type === 'end').length).toBe(0);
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
        expect(maxActive).toBe(2);
        expect(runner.stats().active).toBe(0);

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
        expect(appended.filter(record => record.type === 'start').length).toBe(2);
        expect(appended.map(record => record.type), 'Same PR/hook must never overlap').toEqual(['start', 'end', 'start', 'end']);
        const executedHeads = appended
          .filter(record => record.type === 'start')
          .map(record => (record.payload as { headSha: string }).headSha);
        expect(executedHeads).toEqual(['a'.repeat(40), 'c'.repeat(40)]);
        const events = await store.readRecentEvents(30);
        expect(events.some(
            event =>
              event.kind === 'post_hook_dropped' && event.details?.reason === 'superseded',
          )).toBeTruthy();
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
      expect((await readCapture(capture)).filter(record => record.type === 'start').length).toBe(1);
      const dropped = (await store.readRecentEvents(10)).find(
        event =>
          event.kind === 'post_hook_dropped' && event.details?.reason === 'global_queue_full',
      );
      expect(dropped?.level).toBe('warn');
      expect(dropped?.details?.hookId).toBe('global-full');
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
        expect(runner.stats().childProcesses).toBe(0);
        const records = await readCapture(capture);
        expect(records.filter(record => record.type === 'start').length).toBe(1);
        const events = await store.readRecentEvents(20);
        expect(events.some(
            event => event.kind === 'post_hook_dropped' && event.details?.reason === 'shutdown',
          )).toBeTruthy();
        runner.schedule({
          rule,
          event: 'pr_updated',
          pr: makePr({ number: 3 }),
          chatId: 'oc_hooks_3',
        });
        await runner.drain();
        expect((await readCapture(capture)).filter(record => record.type === 'start').length).toBe(1);
      },
    );
  });
});
