import { describe, it, expect } from 'bun:test';
import http from 'node:http';
import { promises as fsp } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import type { PluginConfig, PostHookConfig, PullRequestInfo, RepoRule } from '../../src/types.ts';
import {
  applyConfigPatch,
  computeRuleFilterHash,
  createDefaultConfig,
} from '../../src/config/schema.ts';
import { savePluginConfig } from '../../src/config/store.ts';
import { GitHubWatcher } from '../../src/engine/watcher.ts';
import { PostHookRunner } from '../../src/engine/post-hook-runner.ts';
import { StateStore, makePrKey } from '../../src/state/store.ts';
import { SecretRegistry } from '../../src/security/redact.ts';
import { verifyDaemonIpcHeaders } from '../../src/host/discovery.ts';

const REPO = 'acme/lifecycle-hooks';
const PR_NUMBER = 42;
const PR_KEY = makePrKey(REPO, PR_NUMBER);
const CHAT_ID = 'oc_lifecycle_42';
const OLD_HEAD = 'a'.repeat(40);
const NEW_HEAD = 'b'.repeat(40);
const fixturePath = resolve(import.meta.dirname, '..', 'fixtures', 'post-hook-child.mjs');

function makeRawPr(headSha = NEW_HEAD, state: 'open' | 'closed' = 'open', merged = false) {
  return {
    number: PR_NUMBER,
    title: 'Lifecycle integration',
    body: 'Body',
    state,
    draft: false,
    merged,
    html_url: `https://github.com/${REPO}/pull/${PR_NUMBER}`,
    user: { login: 'octocat' },
    base: { ref: 'main', repo: { full_name: REPO } },
    head: {
      ref: 'feat/lifecycle',
      sha: headSha,
      repo: { full_name: REPO, fork: false },
    },
    labels: [],
    maintainer_can_modify: true,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T01:00:00Z',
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

async function expectMainPathNotBlocked<T>(operation: Promise<T>, gateFile: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error('Main PR path waited for a gated postHook')), 2_000);
  });
  try {
    return await Promise.race([operation, timeout]);
  } catch (err) {
    // Release the child so a failed implementation can settle instead of leaking work.
    await fsp.writeFile(gateFile, 'released\n', { mode: 0o600 }).catch(() => {});
    await operation.catch(() => {});
    throw err;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

interface Harness {
  tmp: string;
  pluginHome: string;
  config: PluginConfig;
  watcher: GitHubWatcher;
  stateStore: StateStore;
  registry: SecretRegistry;
  postedMessages: Array<{ at: number; content: string }>;
  makeConfig(ruleOverrides?: Partial<RepoRule>): PluginConfig;
  setCurrentPr(raw: ReturnType<typeof makeRawPr>): void;
  close(): Promise<void>;
}

async function createHarness(opts: {
  postHooks: PostHookConfig[];
  onNewCommit: boolean;
  onPrClosed?: boolean;
  seedActiveGroup: boolean;
  ignoreCommitAuthors?: string[];
}): Promise<Harness> {
  const tmp = await fsp.mkdtemp(join(tmpdir(), 'botmux-post-hooks-watcher-'));
  const pluginHome = join(tmp, 'plugin-home');
  const botmuxHome = join(tmp, 'botmux-home');
  const dataDir = join(tmp, 'data');
  const daemonsDir = join(dataDir, 'dashboard-daemons');
  await fsp.mkdir(pluginHome, { recursive: true, mode: 0o700 });
  await fsp.mkdir(botmuxHome, { recursive: true, mode: 0o700 });
  await fsp.mkdir(daemonsDir, { recursive: true, mode: 0o700 });
  const dashSecret = 'd'.repeat(43);
  await fsp.writeFile(join(botmuxHome, '.dashboard-secret'), `${dashSecret}\n`, { mode: 0o600 });
  await fsp.writeFile(
    join(botmuxHome, 'bots.json'),
    JSON.stringify([
      { larkAppId: 'cli_creator', larkAppSecret: 'creator_test_secret', brand: 'feishu' },
      { larkAppId: 'cli_reviewer', larkAppSecret: 'reviewer_test_secret', brand: 'feishu' },
    ]),
    { mode: 0o600 },
  );

  let currentPr = makeRawPr();
  const createdGroups: Array<{ chatId: string; name: string; kickoffPrompt: string }> = [];
  const postedMessages: Array<{ at: number; content: string }> = [];
  let etagCounter = 0;
  const githubServer = http.createServer((req, res) => {
    if (req.url?.startsWith(`/repos/${REPO}/pulls?`)) {
      etagCounter++;
      res.writeHead(200, {
        'Content-Type': 'application/json',
        ETag: `"post-hooks-${etagCounter}"`,
        'X-RateLimit-Resource': 'core',
        'X-RateLimit-Limit': '5000',
        'X-RateLimit-Remaining': '4990',
        'X-RateLimit-Reset': String(Math.floor(Date.now() / 1000) + 3600),
      });
      res.end(JSON.stringify(currentPr.state === 'open' ? [currentPr] : []));
      return;
    }
    if (req.url === `/repos/${REPO}/pulls/${PR_NUMBER}`) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(currentPr));
      return;
    }
    if (req.url?.startsWith(`/repos/${REPO}/commits/`)) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          author: { login: 'review-bot' },
          committer: { login: 'review-bot' },
          commit: {
            author: { name: 'Review Bot', email: 'review@example.invalid' },
            committer: { name: 'Review Bot', email: 'review@example.invalid' },
          },
        }),
      );
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end('{}');
  });

  const seenNonces = new Map<string, number>();
  let daemonPort = 0;
  const daemonServer = http.createServer((req, res) => {
    if (
      !verifyDaemonIpcHeaders(
        req.headers,
        dashSecret,
        req.method ?? 'GET',
        req.url ?? '/',
        daemonPort,
        seenNonces,
      )
    ) {
      res.writeHead(401);
      res.end('{}');
      return;
    }
    const chunks: Buffer[] = [];
    req.on('data', chunk => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<string, string>;
      if (req.method === 'GET' && (req.url === '/api/groups' || req.url?.startsWith('/api/groups?'))) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            chats: createdGroups.map(group => ({
              chatId: group.chatId,
              name: group.name,
              chatStatus: 'normal',
            })),
          }),
        );
        return;
      }
      if (req.method === 'POST' && req.url === '/api/groups/create') {
        createdGroups.push({
          chatId: CHAT_ID,
          name: String(body.name),
          kickoffPrompt: String(body.kickoffPrompt),
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            chatId: CHAT_ID,
            kickoffMessageId: 'om_lifecycle_42',
            kickoffError: null,
          }),
        );
        return;
      }
      if (req.method === 'GET' && req.url === `/api/groups/${CHAT_ID}/messages/om_lifecycle_42`) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            messageId: 'om_lifecycle_42',
            chatId: CHAT_ID,
            deleted: false,
            text: createdGroups[0]?.kickoffPrompt ?? `PR: ${REPO}#${PR_NUMBER}`,
          }),
        );
        return;
      }
      if (req.method === 'GET' && req.url === `/api/groups/${CHAT_ID}/messages`) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ messages: [] }));
        return;
      }
      if (req.method === 'POST' && req.url === `/api/groups/${CHAT_ID}/messages`) {
        postedMessages.push({ at: Date.now(), content: String(body.content) });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            chatId: CHAT_ID,
            messageId: `om_followup_${postedMessages.length}`,
            requestId: body.requestId,
            replayed: false,
          }),
        );
        return;
      }
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end('{}');
    });
  });

  await Promise.all([
    new Promise<void>(resolvePromise => githubServer.listen(0, '127.0.0.1', () => resolvePromise())),
    new Promise<void>(resolvePromise => daemonServer.listen(0, '127.0.0.1', () => resolvePromise())),
  ]);
  const ghPort = (githubServer.address() as { port: number }).port;
  daemonPort = (daemonServer.address() as { port: number }).port;
  await fsp.writeFile(
    join(daemonsDir, 'cli_creator.json'),
    JSON.stringify({
      larkAppId: 'cli_creator',
      ipcPort: daemonPort,
      lastHeartbeat: Date.now(),
      resolvedAllowedUsers: [],
    }),
    { mode: 0o600 },
  );

  const makeConfig = (ruleOverrides: Partial<RepoRule> = {}): PluginConfig =>
    applyConfigPatch(
      createDefaultConfig(),
      {
        github: {
          mode: 'pat',
          apiBaseUrl: `http://127.0.0.1:${ghPort}`,
          pat: 'github_pat_postHooksIntegrationToken1234567890',
        },
        service: { pollIntervalSec: 60 },
        repos: [
          {
            repo: REPO,
            enabled: true,
            creatorBotAppId: 'cli_creator',
            kickoffBotAppId: 'cli_reviewer',
            setTopNotice: false,
            postShareLinkToPr: false,
            onNewCommit: opts.onNewCommit,
            onPrClosed: opts.onPrClosed === true,
            ignoreCommitAuthors: opts.ignoreCommitAuthors ?? [],
            postHooks: opts.postHooks,
            ...ruleOverrides,
          },
        ],
      },
      { allowInsecureLocalApiForTests: true },
    );

  const config = makeConfig();
  const registry = new SecretRegistry();
  const stateStore = new StateStore(pluginHome, registry);
  await stateStore.update(state => {
    state.repos[REPO] = {
      baselineCapturedAt: '2026-12-01T00:00:00Z',
      filterHash: computeRuleFilterHash(config.repos[0]!),
      knownPrs: {
        [String(PR_NUMBER)]: {
          headSha: opts.seedActiveGroup ? OLD_HEAD : NEW_HEAD,
          draft: false,
          state: 'open',
          updatedAt: '2026-12-01T00:00:00Z',
        },
      },
    };
    if (opts.seedActiveGroup) {
      state.prGroups[PR_KEY] = {
        status: 'active',
        repo: REPO,
        prNumber: PR_NUMBER,
        chatId: CHAT_ID,
        groupName: `PR #${PR_NUMBER}`,
        creatorLarkAppId: 'cli_creator',
        kickoffBotAppId: 'cli_reviewer',
        kickoffMessageId: 'om_lifecycle_42',
        kickoffVerified: true,
        topNoticeSet: true,
        lifecycleGeneration: 1,
        lastHeadSha: OLD_HEAD,
        createdAt: '2026-12-01T00:00:00Z',
        updatedAt: '2026-12-01T00:00:00Z',
      };
    }
  });
  const postHookRunner = new PostHookRunner({ stateStore, registry });
  const watcher = new GitHubWatcher({
    config,
    stateStore,
    registry,
    postHookRunner,
    discovery: { botmuxHome, dataDir },
    allowInsecureLocalApiForTests: true,
  });

  return {
    tmp,
    pluginHome,
    config,
    watcher,
    stateStore,
    registry,
    postedMessages,
    makeConfig,
    setCurrentPr(raw) {
      currentPr = raw;
    },
    async close() {
      await watcher.stop(1_000);
      await Promise.all([
        new Promise<void>(resolvePromise => githubServer.close(() => resolvePromise())),
        new Promise<void>(resolvePromise => daemonServer.close(() => resolvePromise())),
      ]);
      await fsp.rm(tmp, { recursive: true, force: true });
    },
  };
}

describe('GitHubWatcher postHooks lifecycle integration', () => {
  it('manual group creation and dry-run preserve activation semantics and never wait for a gated script', async () => {
    const tmp = await fsp.mkdtemp(join(tmpdir(), 'botmux-post-hook-gate-'));
    const gateFile = join(tmp, 'release-group-hook');
    const capture = join(tmp, 'group-created.jsonl');
    const harness = await createHarness({
      seedActiveGroup: false,
      onNewCommit: true,
      postHooks: [
        {
          id: 'created-gate',
          events: ['group_created'],
          command: process.execPath,
          args: [fixturePath, '--capture-file', capture, '--gate-file', gateFile],
          timeoutMs: 10_000,
        },
      ],
    });
    try {
      const dry = await harness.watcher.openPr({ repo: REPO, prNumber: PR_NUMBER, dryRun: true });
      expect(dry.action).toBe('would_create');
      await harness.watcher.getPostHookRunner().drain();
      expect(await readCapture(capture)).toEqual([]);

      const startedAt = Date.now();
      const created = await expectMainPathNotBlocked(
        harness.watcher.openPr({ repo: REPO, prNumber: PR_NUMBER, dryRun: false }),
        gateFile,
      );
      expect(created.ok).toBe(true);
      expect(created.action).toBe('created');
      expect(created.kickoffVerified).toBe(true);
      expect(created.chatId).toBe(CHAT_ID);
      expect((await harness.stateStore.load()).prGroups[PR_KEY]?.status).toBe('active');
      expect((await readCapture(capture)).filter(record => record.type === 'end').length, 'Group creation returned only while the external script was still blocked').toBe(0);
      expect(Date.now() - startedAt < 2_000).toBeTruthy();
      await fsp.writeFile(gateFile, 'released\n', { mode: 0o600 });
      await harness.watcher.getPostHookRunner().drain();
      const records = await readCapture(capture);
      expect(records.length).toBe(2);
      const payload = records[0]?.payload as Record<string, unknown>;
      expect(payload.event).toBe('group_created');
      expect(payload.chatId).toBe(CHAT_ID);
      expect(payload.headSha).toBe(NEW_HEAD);
      expect((await harness.stateStore.readRecentEvents(20)).some(
          event =>
            event.kind === 'post_hook_succeeded' && event.details?.hookId === 'created-gate',
        )).toBeTruthy();
    } finally {
      await fsp.writeFile(gateFile, 'released\n', { mode: 0o600 }).catch(() => {});
      await harness.close();
      await fsp.rm(tmp, { recursive: true, force: true });
    }
  });

  it('pr_updated is scheduled only after the model follow-up and never changes post-main state', async () => {
    const gateDir = await fsp.mkdtemp(join(tmpdir(), 'botmux-post-hook-update-'));
    const gateFile = join(gateDir, 'release-update-hook');
    const capture = join(gateDir, 'updated.jsonl');
    const harness = await createHarness({
      seedActiveGroup: true,
      onNewCommit: true,
      postHooks: [
        {
          id: 'updated-gate',
          events: ['pr_updated'],
          command: process.execPath,
          args: [fixturePath, '--capture-file', capture, '--gate-file', gateFile],
          timeoutMs: 10_000,
        },
      ],
    });
    try {
      const result = await expectMainPathNotBlocked(harness.watcher.sync(), gateFile);
      expect(result.ok).toBe(true);
      expect(result.actions[0]?.action).toBe('notify_new_commit');
      expect(harness.postedMessages.length).toBe(1);
      const beforeHook = await harness.stateStore.load();
      expect(beforeHook.prGroups[PR_KEY]?.lastHeadSha).toBe(NEW_HEAD);
      expect((await readCapture(capture)).filter(record => record.type === 'end').length).toBe(0);
      await fsp.writeFile(gateFile, 'released\n', { mode: 0o600 });
      await harness.watcher.getPostHookRunner().drain();
      expect(await harness.stateStore.load()).toEqual(beforeHook);
      const records = await readCapture(capture);
      const payload = records[0]?.payload as Record<string, unknown>;
      expect(payload.event).toBe('pr_updated');
      expect(payload.previousHeadSha).toBe(OLD_HEAD);
      expect(payload.headSha).toBe(NEW_HEAD);
      expect(Number(records[0]?.at) >= harness.postedMessages[0]!.at).toBeTruthy();
    } finally {
      await fsp.writeFile(gateFile, 'released\n', { mode: 0o600 }).catch(() => {});
      await harness.close();
      await fsp.rm(gateDir, { recursive: true, force: true });
    }
  });

  it('contains and audits an unexpected scheduler exception without disturbing model notification', async () => {
    const harness = await createHarness({
      seedActiveGroup: true,
      onNewCommit: true,
      postHooks: [
        {
          id: 'scheduler-fault',
          events: ['pr_updated'],
          command: process.execPath,
          args: [fixturePath],
        },
      ],
    });
    try {
      const runner = harness.watcher.getPostHookRunner();
      runner.schedule = () => {
        throw new Error('injected schedule fault');
      };
      const result = await harness.watcher.sync();
      expect(result.ok).toBe(true);
      expect(harness.postedMessages.length).toBe(1);
      expect((await harness.stateStore.load()).prGroups[PR_KEY]?.lastHeadSha).toBe(NEW_HEAD);
      await waitFor(async () =>
        (await harness.stateStore.readRecentEvents(20)).some(
          event =>
            event.kind === 'post_hook_failed' &&
            event.details?.stage === 'schedule' &&
            event.details?.hookId === 'scheduler',
        ),
      );
    } finally {
      await harness.close();
    }
  });

  it('supports pr_updated with onNewCommit:false, advances cursors without messages, and skips ignored authors', async () => {
    const harness = await createHarness({
      seedActiveGroup: true,
      onNewCommit: false,
      postHooks: [],
    });
    const capture = join(harness.tmp, 'hook-only-update.jsonl');
    const hook: PostHookConfig = {
      id: 'hook-only-update',
      events: ['pr_updated'],
      command: process.execPath,
      args: [fixturePath, '--capture-file', capture],
    };
    try {
      await harness.watcher.reloadConfig(harness.makeConfig({ postHooks: [hook] }));
      const result = await harness.watcher.sync();
      expect(result.ok).toBe(true);
      expect(result.actions[0]?.action).toBe('skip_filtered');
      expect(result.actions[0]?.reason).toBe('on_new_commit_disabled');
      expect(harness.postedMessages.length).toBe(0);
      expect((await harness.stateStore.load()).prGroups[PR_KEY]?.lastHeadSha).toBe(NEW_HEAD);
      await harness.watcher.getPostHookRunner().drain();
      expect((await readCapture(capture)).filter(record => record.type === 'start').length).toBe(1);

      await harness.watcher.reloadConfig(
        harness.makeConfig({ postHooks: [hook], ignoreCommitAuthors: ['review-bot'] }),
      );
      harness.setCurrentPr(makeRawPr('c'.repeat(40)));
      const ignored = await harness.watcher.sync();
      expect(ignored.ok).toBe(true);
      expect(ignored.actions[0]?.reason).toBe('ignored_commit_author');
      await harness.watcher.getPostHookRunner().drain();
      expect(harness.postedMessages.length).toBe(0);
      expect((await harness.stateStore.load()).prGroups[PR_KEY]?.lastHeadSha).toBe('c'.repeat(40));
      expect((await readCapture(capture)).filter(record => record.type === 'start').length, 'Ignored commit authors must suppress both model notification and pr_updated hook').toBe(1);
    } finally {
      await harness.close();
    }
  });

  it('fires pr_closed after close processing even when onPrClosed is false', async () => {
    const harness = await createHarness({
      seedActiveGroup: true,
      onNewCommit: false,
      onPrClosed: false,
      postHooks: [],
    });
    const capture = join(harness.tmp, 'closed.jsonl');
    try {
      await harness.watcher.reloadConfig(
        harness.makeConfig({
          postHooks: [
            {
              id: 'closed',
              events: ['pr_closed'],
              command: process.execPath,
              args: [fixturePath, '--capture-file', capture],
            },
          ],
        }),
      );
      harness.setCurrentPr(makeRawPr(NEW_HEAD, 'closed', true));
      const result = await harness.watcher.sync();
      expect(result.ok).toBe(true);
      expect(harness.postedMessages.length).toBe(0);
      expect((await harness.stateStore.load()).prGroups[PR_KEY]?.status).toBe('closed');
      await harness.watcher.getPostHookRunner().drain();
      const records = await readCapture(capture);
      const payload = records[0]?.payload as Record<string, unknown>;
      expect(payload.event).toBe('pr_closed');
      expect(payload.state).toBe('closed');
      expect(payload.merged).toBe(true);
      expect(payload.previousHeadSha).toBe(OLD_HEAD);
    } finally {
      await harness.close();
    }
  });

  it('reload and stop terminate their respective active children without leaking processes', async () => {
    const harness = await createHarness({
      seedActiveGroup: true,
      onNewCommit: false,
      postHooks: [],
    });
    const capture = join(harness.tmp, 'restart.jsonl');
    const hook: PostHookConfig = {
      id: 'restart',
      events: ['pr_updated'],
      command: process.execPath,
      args: [fixturePath, '--capture-file', capture, '--delay-ms', '10000'],
      timeoutMs: 60_000,
    };
    try {
      await harness.watcher.reloadConfig(harness.makeConfig({ postHooks: [hook] }));
      const firstRunner = harness.watcher.getPostHookRunner();
      await harness.watcher.sync();
      await waitFor(async () => (await readCapture(capture)).some(record => record.type === 'start'));
      const firstPid = Number((await readCapture(capture))[0]?.pid);
      const secondRunnerBeforeReload = harness.watcher.getPostHookRunner();
      await harness.watcher.reloadConfig(harness.makeConfig({ postHooks: [hook] }));
      expect(harness.watcher.getPostHookRunner()).not.toBe(secondRunnerBeforeReload);
      await waitFor(() => !processExists(firstPid));
      expect(firstRunner.stats().childProcesses).toBe(0);

      harness.setCurrentPr(makeRawPr('c'.repeat(40)));
      await harness.watcher.sync();
      await waitFor(async () =>
        (await readCapture(capture)).filter(record => record.type === 'start').length === 2,
      );
      const second = (await readCapture(capture)).filter(record => record.type === 'start')[1]!;
      const secondPid = Number(second.pid);
      await harness.watcher.stop(1_000);
      await waitFor(() => !processExists(secondPid));
      expect(harness.watcher.getPostHookRunner().stats().childProcesses).toBe(0);
    } finally {
      await harness.close();
    }
  });
});

describe('Settings API postHooks round-trip', () => {
  it('preserves postHooks when saving unrelated global settings', async () => {
    const tmp = await fsp.mkdtemp(join(tmpdir(), 'botmux-post-hooks-settings-'));
    const pluginHome = join(tmp, 'plugin-home');
    await fsp.mkdir(pluginHome, { recursive: true, mode: 0o700 });
    const configPath = join(pluginHome, 'config.json');
    let stored: Record<string, unknown> = {};
    const api = {
      config: {
        path: configPath,
        get: () => stored,
        set: (key: string, value: unknown) => {
          stored[key] = value;
        },
        replace: (value: Record<string, unknown>) => {
          stored = value;
        },
      },
    };
    try {
      const settings = await import(
        pathToFileURL(resolve(import.meta.dirname, '..', '..', 'dist', 'server', 'settings.js')).href
      );
      const postHooks = [
        {
          id: 'settings-round-trip',
          enabled: true,
          events: ['group_created', 'pr_updated', 'pr_closed'],
          command: process.execPath,
          args: [fixturePath, '--static'],
          timeoutMs: 12_345,
          cwd: '/tmp',
        },
      ];
      const first = await settings.saveSettings(api, {
        action: 'saveConfig',
        patch: {
          repos: [
            {
              repo: REPO,
              enabled: true,
              creatorBotAppId: 'cli_creator',
              postHooks,
            },
          ],
        },
      });
      expect(first.ok).toBe(true);
      const second = await settings.saveSettings(api, {
        action: 'saveConfig',
        patch: { service: { pollIntervalSec: 45 } },
      });
      expect(second.ok).toBe(true);
      expect((stored as { repos: Array<{ postHooks: unknown }> }).repos[0]?.postHooks).toEqual(postHooks);
    } finally {
      await fsp.rm(tmp, { recursive: true, force: true });
    }
  });
});

describe('One-shot CLI postHook lifecycle', () => {
  it('drains and shuts down the in-process live fallback, while dry-run stays side-effect free', async () => {
    const harness = await createHarness({
      seedActiveGroup: true,
      onNewCommit: false,
      postHooks: [],
    });
    const capture = join(harness.tmp, 'one-shot-cli.jsonl');
    const previousAllow = process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API;
    try {
      process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API = '1';
      const config = harness.makeConfig({
        postHooks: [
          {
            id: 'one-shot-cli',
            events: ['pr_updated'],
            command: process.execPath,
            args: [fixturePath, '--capture-file', capture, '--delay-ms', '400'],
          },
        ],
      });
      await savePluginConfig(harness.pluginHome, config, {
        allowInsecureLocalApiForTests: true,
      });
      const cliModule = await import(
        pathToFileURL(resolve(import.meta.dirname, '..', '..', 'dist', 'cli', 'index.js')).href
      );
      const api = { config: { path: join(harness.pluginHome, 'config.json') } };
      const startedAt = Date.now();
      const code = await cliModule.default['github:sync'].run(
        { args: ['--json'], api },
        api,
      );
      expect(code).toBe(0);
      expect(Date.now() - startedAt >= 300, 'CLI must give the accepted hook a chance to drain').toBeTruthy();
      const records = await readCapture(capture);
      expect(records.map(record => record.type)).toEqual(['start', 'end']);
      const pid = Number(records[0]?.pid);
      expect(processExists(pid)).toBe(false);
      expect((await harness.stateStore.readRecentEvents(20)).some(
          event =>
            event.kind === 'post_hook_succeeded' && event.details?.hookId === 'one-shot-cli',
        )).toBeTruthy();

      harness.setCurrentPr(makeRawPr('c'.repeat(40)));
      const dryCode = await cliModule.default['github:sync'].run(
        { args: ['--dry-run', '--json'], api },
        api,
      );
      expect(dryCode).toBe(0);
      expect((await readCapture(capture)).length, 'Dry-run must not execute another hook').toBe(2);
    } finally {
      if (previousAllow === undefined) delete process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API;
      else process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API = previousAllow;
      await harness.close();
    }
  });
});
