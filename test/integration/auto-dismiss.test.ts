import { describe, it, expect } from 'bun:test';
import http from 'node:http';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { promises as fsp } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { PluginConfig, PrGroupRecord, PullRequestInfo, RepoRule } from '../../src/types.ts';
import { applyConfigPatch, createDefaultConfig } from '../../src/config/schema.ts';
import { savePluginConfig } from '../../src/config/store.ts';
import { GitHubWatcher } from '../../src/engine/watcher.ts';
import { verifyDaemonIpcHeaders } from '../../src/host/discovery.ts';
import { StateStore } from '../../src/state/store.ts';
import commands from '../../src/cli/index.ts';
import type { LarkOpenApiClient } from '../../src/host/lark.ts';

const REPO = 'acme/dismiss';
const PR_NUMBER = 42;
const PR_KEY = 'acme/dismiss#42';
const HEAD_SHA = 'a'.repeat(40);

function makeRawPr(state: 'open' | 'closed' = 'closed') {
  return {
    number: PR_NUMBER,
    title: 'Auto dismiss lifecycle',
    body: 'Lifecycle fixture',
    state,
    draft: false,
    merged: state === 'closed',
    html_url: `https://github.com/${REPO}/pull/${PR_NUMBER}`,
    user: { login: 'octocat' },
    base: { ref: 'main', repo: { full_name: REPO } },
    head: {
      ref: 'feature/dismiss',
      sha: HEAD_SHA,
      repo: { full_name: REPO, fork: false },
    },
    labels: [],
    maintainer_can_modify: true,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:05:00Z',
  };
}

function makePrInfo(state: 'open' | 'closed' = 'closed'): PullRequestInfo {
  return {
    repo: REPO,
    number: PR_NUMBER,
    title: 'Auto dismiss lifecycle',
    body: 'Lifecycle fixture',
    state,
    draft: false,
    merged: state === 'closed',
    htmlUrl: `https://github.com/${REPO}/pull/${PR_NUMBER}`,
    author: 'octocat',
    baseBranch: 'main',
    headBranch: 'feature/dismiss',
    headSha: HEAD_SHA,
    headRepoFullName: REPO,
    labels: [],
    isFork: false,
    maintainerCanModify: true,
    createdAt: '2026-12-01T00:00:00Z',
    updatedAt: '2026-12-01T00:05:00Z',
  };
}

async function waitFor(predicate: () => Promise<boolean> | boolean, timeoutMs = 5000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await predicate()) return;
    await new Promise(resolve => setTimeout(resolve, 20));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for condition`);
}

function git(cwd: string, args: string[]): string {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    timeout: 10_000,
    env: { ...process.env, GIT_OPTIONAL_LOCKS: '0' },
  }).trim();
}

interface DismissCall {
  body: {
    disbandChat?: boolean;
    cleanupWorktrees?: string;
    cardVisibility?: string;
  };
}

interface FixtureOptions {
  onlineBot?: 'creator' | 'member' | 'none';
  dismissResponse?: () => { status: number; body: unknown };
  sessionDelayMs?: number;
  sessionListStatus?: number;
}

async function createFixture(opts: FixtureOptions = {}) {
  const tmp = await fsp.mkdtemp(join(tmpdir(), 'botmux-gh-auto-dismiss-'));
  const pluginHome = join(tmp, 'plugin');
  const botmuxHome = join(tmp, 'botmux');
  const dataDir = join(tmp, 'data');
  const daemonsDir = join(dataDir, 'dashboard-daemons');
  await fsp.mkdir(daemonsDir, { recursive: true, mode: 0o700 });
  await fsp.mkdir(botmuxHome, { recursive: true, mode: 0o700 });
  const dashSecret = 'd'.repeat(43);
  await fsp.writeFile(join(botmuxHome, '.dashboard-secret'), `${dashSecret}\n`, { mode: 0o600 });
  await fsp.writeFile(
    join(botmuxHome, 'bots.json'),
    JSON.stringify([
      { larkAppId: 'cli_creator', larkAppSecret: 'creator-secret', brand: 'feishu' },
      { larkAppId: 'cli_member', larkAppSecret: 'member-secret', brand: 'feishu' },
    ]),
    { mode: 0o600 },
  );

  let currentPr = makeRawPr('closed');
  const githubServer = http.createServer((req, res) => {
    if (req.url?.startsWith('/repos/acme/dismiss/pulls?')) {
      res.writeHead(200, { 'Content-Type': 'application/json', ETag: '"dismiss-fixture"' });
      res.end(JSON.stringify(currentPr.state === 'open' ? [currentPr] : []));
      return;
    }
    if (req.url === '/repos/acme/dismiss/pulls/42') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(currentPr));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end('{}');
  });

  const order: string[] = [];
  const dismissCalls: DismissCall[] = [];
  const postedMessages: Array<{ messageId: string; content: string; requestId?: string }> = [];
  const resumeCalls: Array<{ sessionId: string; url: string }> = [];
  const goneChatIds: string[] = [];
  const removedChatIds: string[] = [];
  const unavailableChatIds: string[] = [];
  const conflictResumeSessionIds: string[] = [];
  const topNoticeCalls: Array<{ chatId: string; messageId: string }> = [];
  const sessionRequests: number[] = [];
  const sessionRows: Array<{
    sessionId: string;
    chatId: string;
    status: 'active' | 'closed';
    workingDir?: string;
  }> = [];
  const createCalls: Array<{ chatId: string; kickoffPrompt: string }> = [];
  const seenNonces = new Map<string, number>();
  let daemonPort = 0;
  let messageCounter = 0;
  const daemonServer = http.createServer((req, res) => {
    const authenticated = verifyDaemonIpcHeaders(
      req.headers,
      dashSecret,
      req.method ?? 'GET',
      req.url ?? '/',
      daemonPort,
      seenNonces,
    );
    if (!authenticated) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'unauthorized' }));
      return;
    }
    const chunks: Buffer[] = [];
    req.on('data', chunk => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
    req.on('end', async () => {
      const body = chunks.length > 0 ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
      if (req.method === 'GET' && req.url === '/api/sessions') {
        sessionRequests.push(Date.now());
        if (opts.sessionDelayMs) {
          await new Promise(resolve => setTimeout(resolve, opts.sessionDelayMs));
        }
        if (opts.sessionListStatus && opts.sessionListStatus !== 200) {
          res.writeHead(opts.sessionListStatus, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'sessions_unavailable' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ sessions: sessionRows }));
        return;
      }
      const resumeSession = /^\/api\/sessions\/([^/]+)\/resume(?:\?.*)?$/.exec(req.url ?? '');
      if (req.method === 'POST' && resumeSession) {
        resumeCalls.push({ sessionId: resumeSession[1]!, url: req.url ?? '' });
        if (conflictResumeSessionIds.includes(resumeSession[1]!)) {
          res.writeHead(409, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            ok: false,
            error: 'anchor_occupied',
            activeSessionId: 'session-other-anchor',
          }));
          return;
        }
        const session = sessionRows.find(row => row.sessionId === resumeSession[1]);
        if (!session) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'not_found' }));
          return;
        }
        session.status = 'active';
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, sessionId: session.sessionId, woke: true }));
        return;
      }
      if (req.method === 'GET' && (req.url === '/api/groups' || req.url?.startsWith('/api/groups?'))) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, chats: [] }));
        return;
      }
      if (req.method === 'POST' && req.url === '/api/groups/create') {
        const chatId = `oc_new_${createCalls.length + 1}`;
        const kickoffMessageId = `om_kick_${createCalls.length + 1}`;
        createCalls.push({ chatId, kickoffPrompt: body.kickoffPrompt });
        order.push('create');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, chatId, kickoffMessageId, shareLink: null }));
        return;
      }
      const readMessage = /^\/api\/groups\/(oc_[^/]+)\/messages\/(om_[^/]+)$/.exec(req.url ?? '');
      if (req.method === 'GET' && readMessage) {
        const chatId = readMessage[1]!;
        if (goneChatIds.includes(chatId)) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'not_found' }));
          return;
        }
        if (unavailableChatIds.includes(chatId)) {
          res.writeHead(502, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'read_failed' }));
          return;
        }
        const created = createCalls.find(call => call.chatId === chatId);
        const posted = postedMessages.find(message => message.messageId === readMessage[2]);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            messageId: readMessage[2],
            chatId,
            deleted: false,
            text: posted?.content ?? created?.kickoffPrompt ?? '',
          }),
        );
        return;
      }
      if (req.method === 'POST' && req.url === '/api/groups/oc_pr_42/messages') {
        const messageId = `om_close_${++messageCounter}`;
        postedMessages.push({ messageId, content: body.content, requestId: body.requestId });
        order.push('message');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            chatId: 'oc_pr_42',
            messageId,
            requestId: body.requestId,
            replayed: false,
          }),
        );
        return;
      }
      if (req.method === 'POST' && req.url === '/api/groups/oc_pr_42/top-notice') {
        topNoticeCalls.push({ chatId: 'oc_pr_42', messageId: body.messageId });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.method === 'POST' && req.url === '/api/groups/oc_pr_42/dismiss') {
        dismissCalls.push({ body });
        order.push('dismiss');
        const response = opts.dismissResponse?.() ?? {
          status: 200,
          body: {
            ok: true,
            status: 'dismissed',
            closedSessionCount: 3,
            chatDisbanded: true,
            cleanup: { removed: ['/worktree/a'], skipped: ['/worktree/b', '/worktree/c'] },
          },
        };
        res.writeHead(response.status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(response.body));
        return;
      }
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'not_found' }));
    });
  });

  await Promise.all([
    new Promise<void>(resolve => githubServer.listen(0, '127.0.0.1', () => resolve())),
    new Promise<void>(resolve => daemonServer.listen(0, '127.0.0.1', () => resolve())),
  ]);
  const githubPort = (githubServer.address() as { port: number }).port;
  daemonPort = (daemonServer.address() as { port: number }).port;
  const onlineBot = opts.onlineBot ?? 'creator';
  if (onlineBot !== 'none') {
    const larkAppId = onlineBot === 'member' ? 'cli_member' : 'cli_creator';
    await fsp.writeFile(
      join(daemonsDir, `${larkAppId}.json`),
      JSON.stringify({
        larkAppId,
        ipcPort: daemonPort,
        lastHeartbeat: Date.now(),
        resolvedAllowedUsers: [],
      }),
      { mode: 0o600 },
    );
  }

  const makeConfig = (ruleOverrides: Partial<RepoRule> = {}): PluginConfig =>
    applyConfigPatch(
      createDefaultConfig(),
      {
        github: {
          mode: 'pat',
          apiBaseUrl: `http://127.0.0.1:${githubPort}`,
          pat: 'github_pat_autoDismissFixtureToken1234567890',
        },
        repos: [
          {
            repo: REPO,
            enabled: true,
            creatorBotAppId: 'cli_creator',
            memberBotAppIds: ['cli_member'],
            kickoffBotAppId: 'cli_member',
            setTopNotice: false,
            postShareLinkToPr: false,
            onPrClosed: false,
            autoDismissOnClose: true,
            dismissDelayMinutes: 0,
            ...ruleOverrides,
          },
        ],
      },
      { allowInsecureLocalApiForTests: true },
    );

  const stateStore = new StateStore(pluginHome);
  const watchers: GitHubWatcher[] = [];
  const makeWatcher = (
    config: PluginConfig,
    dismissRetryBaseMs?: number,
    maxGlobalPending?: number,
  ): GitHubWatcher => {
    const watcher = new GitHubWatcher({
      config,
      stateStore,
      discovery: { botmuxHome, dataDir },
      allowInsecureLocalApiForTests: true,
      ...(dismissRetryBaseMs !== undefined ? { dismissRetryBaseMs } : {}),
      ...(maxGlobalPending !== undefined ? { maxGlobalPending } : {}),
      larkClient: {
        getChatPresence: async ({ chatId }: { chatId: string }) => {
          if (goneChatIds.includes(chatId)) return { status: 'dissolved' as const };
          if (removedChatIds.includes(chatId)) return { status: 'bot_removed' as const };
          if (unavailableChatIds.includes(chatId)) {
            return { status: 'unknown' as const, reason: 'transient_failure' };
          }
          return { status: 'exists' as const, inChat: true as const };
        },
      } as unknown as LarkOpenApiClient,
    });
    watchers.push(watcher);
    return watcher;
  };
  const seedGroup = async (overrides: Partial<PrGroupRecord> = {}) => {
    await stateStore.update(state => {
      state.repos['acme/dismiss'] = {
        baselineCapturedAt: '2026-12-01T00:00:00Z',
        knownPrs: {
          '42': {
            headSha: HEAD_SHA,
            draft: false,
            state: 'open',
            updatedAt: '2026-12-01T00:00:00Z',
          },
        },
      };
      state.prGroups[PR_KEY] = {
        status: 'active',
        repo: REPO,
        prNumber: PR_NUMBER,
        chatId: 'oc_pr_42',
        groupName: 'PR #42 acme/dismiss - Auto dismiss lifecycle',
        creatorLarkAppId: 'cli_creator',
        kickoffMessageId: 'om_seed',
        kickoffVerified: true,
        topNoticeSet: false,
        lifecycleGeneration: 1,
        lastHeadSha: HEAD_SHA,
        createdAt: '2026-12-01T00:00:00Z',
        updatedAt: '2026-12-01T00:00:00Z',
        ...overrides,
      };
    });
  };
  const enqueue = (
    watcher: GitHubWatcher,
    deliveryId: string,
    action: 'closed' | 'reopened',
    state: 'open' | 'closed',
  ) => {
    currentPr = makeRawPr(state);
    const admission = watcher.enqueueWebhookPrEvent({
      deliveryId,
      action,
      pr: makePrInfo(state),
    });
    expect(admission.accepted).toBe(true);
  };

  return {
    tmp,
    pluginHome,
    botmuxHome,
    dataDir,
    stateStore,
    makeConfig,
    makeWatcher,
    seedGroup,
    enqueue,
    order,
    dismissCalls,
    postedMessages,
    resumeCalls,
    goneChatIds,
    removedChatIds,
    unavailableChatIds,
    conflictResumeSessionIds,
    topNoticeCalls,
    sessionRequests,
    setPrState: (state: 'open' | 'closed') => {
      currentPr = makeRawPr(state);
    },
    sessionRows,
    createCalls,
    async close() {
      for (const watcher of watchers) await watcher.stop(100).catch(() => {});
      await Promise.all([
        new Promise<void>(resolve => githubServer.close(() => resolve())),
        new Promise<void>(resolve => daemonServer.close(() => resolve())),
      ]);
      await fsp.rm(tmp, { recursive: true, force: true });
    },
  };
}

describe('PR group automatic dismiss lifecycle', () => {
  it('notifies before immediate dismiss, persists counts/audit, deduplicates, and recreates a disbanded group on reopen', async () => {
    const fixture = await createFixture();
    try {
      await fixture.seedGroup();
      const watcher = fixture.makeWatcher(
        fixture.makeConfig({ onPrClosed: true, cleanupWorktreesOnDismiss: 'clean-only' }),
      );
      fixture.enqueue(watcher, 'close-success', 'closed', 'closed');
      await waitFor(async () => Boolean((await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissedAt));

      const state = await fixture.stateStore.load();
      const group = state.prGroups[PR_KEY]!;
      expect(fixture.order.slice(0, 2)).toEqual(['message', 'dismiss']);
      expect(fixture.dismissCalls.length).toBe(1);
      expect(fixture.dismissCalls[0]?.body).toEqual({
        disbandChat: true,
        cleanupWorktrees: 'clean-only',
        cardVisibility: 'private',
      });
      expect(group.dismissOutcome?.status).toBe('dismissed');
      expect(group.dismissOutcome?.closedSessionCount).toBe(3);
      expect(group.dismissOutcome?.chatDisbanded).toBe(true);
      expect(group.dismissOutcome?.worktreesRemoved).toBe(1);
      expect(group.dismissOutcome?.worktreesSkipped).toBe(2);
      expect(group.pendingDismissAt).toBe(undefined);
      await waitFor(async () =>
        (await fixture.stateStore.readRecentEvents(30)).some(event => event.kind === 'pr_group_dismissed'),
      );
      const events = await fixture.stateStore.readRecentEvents(30);
      expect(events.some(event => event.kind === 'pr_closed_notified')).toBeTruthy();
      expect(events.some(event => event.kind === 'pr_group_dismissed')).toBeTruthy();

      fixture.enqueue(watcher, 'close-duplicate', 'closed', 'closed');
      await waitFor(async () => Boolean((await fixture.stateStore.load()).processedDeliveries['close-duplicate']));
      expect(fixture.dismissCalls.length, 'same generation must never dismiss twice').toBe(1);

      fixture.enqueue(watcher, 'reopen-after-dismiss', 'reopened', 'open');
      await waitFor(async () => {
        const current = (await fixture.stateStore.load()).prGroups[PR_KEY];
        return current?.status === 'active' && current.chatId === 'oc_new_1';
      });
      const reopened = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(reopened.lifecycleGeneration).toBe(2);
      expect(reopened.dismissedAt).toBe(undefined);
      expect(fixture.createCalls.length, 'a disbanded chat must be recreated, not reactivated').toBe(1);
    } finally {
      await fixture.close();
    }
  });

  it('keeps the Feishu/Lark chat when keepChatOnDismiss is enabled and persists a terminal closed outcome', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({
        status: 200,
        body: {
          ok: true,
          status: 'closed',
          closedSessionCount: 4,
          disbanded: false,
          worktreesRemoved: ['/tmp/clean-worktree'],
          worktreesSkipped: ['/tmp/busy-worktree'],
        },
      }),
    });
    try {
      await fixture.seedGroup();
      const watcher = fixture.makeWatcher(
        fixture.makeConfig({
          keepChatOnDismiss: true,
          cleanupWorktreesOnDismiss: 'clean-only',
        }),
      );
      fixture.enqueue(watcher, 'close-keep-chat', 'closed', 'closed');
      await waitFor(async () => Boolean((await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissedAt));

      const state = await fixture.stateStore.load();
      const group = state.prGroups[PR_KEY]!;
      expect(fixture.dismissCalls.length).toBe(1);
      expect(fixture.dismissCalls[0]?.body).toEqual({
        disbandChat: false,
        cleanupWorktrees: 'clean-only',
        cardVisibility: 'private',
      });
      expect(group.dismissOutcome?.status).toBe('closed');
      expect(group.dismissOutcome?.chatDisbanded).toBe(false);
      expect(group.dismissOutcome?.closedSessionCount).toBe(4);
      expect(group.dismissOutcome?.worktreesRemoved).toBe(1);
      expect(group.dismissOutcome?.worktreesSkipped).toBe(1);
      expect(group.pendingDismissAt).toBe(undefined);
      expect(group.dismissNextAttemptAt).toBe(undefined);
      await waitFor(async () =>
        (await fixture.stateStore.readRecentEvents(30)).some(
          event => event.kind === 'pr_group_dismissed' && event.details?.chatDisbanded === false,
        ),
      );

      fixture.enqueue(watcher, 'close-keep-chat-duplicate', 'closed', 'closed');
      await waitFor(async () => Boolean((await fixture.stateStore.load()).processedDeliveries['close-keep-chat-duplicate']));
      expect(fixture.dismissCalls.length, 'a retained-chat close is still terminal').toBe(1);
    } finally {
      await fixture.close();
    }
  });

  it('reuses a retained chat on reopen even when the daemon group listing is empty', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({
        status: 200,
        body: {
          ok: true,
          status: 'closed',
          closedSessionCount: 1,
          disbanded: false,
        },
      }),
    });
    try {
      // The mock daemon's GET /api/groups handler returns an empty list, which
      // must not override the persisted chatId of a retained chat.
      await fixture.seedGroup({ topNoticeSet: true });
      const watcher = fixture.makeWatcher(
        fixture.makeConfig({ keepChatOnDismiss: true, setTopNotice: true }),
      );
      const historicalSession = {
        sessionId: 'session-historical',
        chatId: 'oc_pr_42',
        status: 'closed' as const,
        workingDir: '/tmp/historical-worktree',
      };
      const currentSession: {
        sessionId: string;
        chatId: string;
        status: 'active' | 'closed';
        workingDir?: string;
      } = {
        sessionId: 'session-current',
        chatId: 'oc_pr_42',
        status: 'active' as const,
        workingDir: '/tmp/retained-worktree',
      };
      fixture.sessionRows.push(historicalSession, currentSession);
      fixture.enqueue(watcher, 'close-retain-before-reopen', 'closed', 'closed');
      await waitFor(async () => Boolean((await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissedAt));
      currentSession.status = 'closed';
      fixture.enqueue(watcher, 'reopen-retained-chat', 'reopened', 'open');
      await waitFor(async () => {
        const group = (await fixture.stateStore.load()).prGroups[PR_KEY];
        return (
          group?.status === 'active' &&
          group.chatId === 'oc_pr_42' &&
          group.lifecycleGeneration === 2 &&
          !group.dismissedAt &&
          !group.dismissOutcome
        );
      });

      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.chatId).toBe('oc_pr_42');
      expect(group.status).toBe('active');
      expect(group.lifecycleGeneration).toBe(2);
      expect(group.dismissedAt).toBeUndefined();
      expect(group.dismissOutcome).toBeUndefined();
      expect(fixture.createCalls, 'retained chat must not be recreated').toHaveLength(0);
      expect(fixture.dismissCalls).toHaveLength(1);
      expect(fixture.resumeCalls).toEqual([
        { sessionId: 'session-current', url: '/api/sessions/session-current/resume?wake=1' },
      ]);
      const expectedReopenRequestId = `gh_${createHash('sha256')
        .update(`${PR_KEY}:oc_pr_42:reopen-kickoff:g2`)
        .digest('hex')
        .slice(0, 32)}`;
      const reopenMessage = fixture.postedMessages.find(
        message => message.requestId === expectedReopenRequestId,
      );
      expect(reopenMessage, 'reopen must send a generation-scoped wake message').toBeTruthy();
      expect(reopenMessage?.messageId).toBeTruthy();
      expect(group.kickoffMessageId).toBe(reopenMessage?.messageId);
      expect(reopenMessage?.content).toContain(REPO);
      expect(fixture.topNoticeCalls).toHaveLength(1);
      expect(fixture.topNoticeCalls[0]?.messageId).toBe(reopenMessage?.messageId);
      expect(group.topNoticeSet).toBe(true);
    } finally {
      await fixture.close();
    }
  });

  it('records disband_failed when keepChatOnDismiss is requested but the daemon confirms disbandment', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({
        status: 200,
        body: {
          ok: true,
          status: 'dismissed',
          closedSessionCount: 2,
          disbanded: true,
        },
      }),
    });
    try {
      await fixture.seedGroup();
      const watcher = fixture.makeWatcher(
        fixture.makeConfig({ keepChatOnDismiss: true }),
        60_000,
      );
      fixture.enqueue(watcher, 'close-keep-but-disbanded', 'closed', 'closed');
      await waitFor(async () => (await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissOutcome?.status === 'disband_failed');

      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(fixture.dismissCalls[0]?.body.disbandChat).toBe(false);
      expect(group.dismissedAt).toBeUndefined();
      expect(group.dismissOutcome?.chatDisbanded).toBe(true);
      expect(group.pendingDismissAt).toBeTruthy();
      expect(group.dismissNextAttemptAt).toBeTruthy();
      expect(Date.parse(group.dismissNextAttemptAt!)).toBeGreaterThan(Date.now());
      expect(fixture.dismissCalls.length).toBe(1);
    } finally {
      await fixture.close();
    }
  });

  it('recreates the group when a reopen follows a confirmed disband mismatch without dismissedAt', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({
        status: 200,
        body: {
          ok: true,
          status: 'dismissed',
          closedSessionCount: 2,
          disbanded: true,
        },
      }),
    });
    try {
      await fixture.seedGroup();
      const watcher = fixture.makeWatcher(
        fixture.makeConfig({ keepChatOnDismiss: true }),
        60_000,
      );
      fixture.enqueue(watcher, 'close-keep-mismatch-before-reopen', 'closed', 'closed');
      await waitFor(async () => (await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissOutcome?.status === 'disband_failed');

      fixture.enqueue(watcher, 'reopen-after-disband-mismatch', 'reopened', 'open');
      await waitFor(async () => {
        const group = (await fixture.stateStore.load()).prGroups[PR_KEY];
        return group?.status === 'active' && group.chatId === 'oc_new_1' && group.lifecycleGeneration === 2;
      });

      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.chatId).toBe('oc_new_1');
      expect(group.dismissOutcome).toBeUndefined();
      expect(fixture.createCalls).toHaveLength(1);
      expect(fixture.createCalls[0]?.chatId).toBe('oc_new_1');
      expect(fixture.dismissCalls).toHaveLength(1);
    } finally {
      await fixture.close();
    }
  });

  it('resumes sessions after a disband request is contradicted by a confirmed retained close', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({
        status: 200,
        body: {
          ok: true,
          status: 'closed',
          closedSessionCount: 1,
          disbanded: false,
        },
      }),
    });
    try {
      await fixture.seedGroup();
      const currentSession: {
        sessionId: string;
        chatId: string;
        status: 'active' | 'closed';
      } = {
        sessionId: 'session-mismatch-current',
        chatId: 'oc_pr_42',
        status: 'active' as const,
      };
      fixture.sessionRows.push(currentSession);
      const watcher = fixture.makeWatcher(fixture.makeConfig(), 60_000);
      fixture.enqueue(watcher, 'close-disband-request-retained-close', 'closed', 'closed');
      await waitFor(async () => {
        const outcome = (await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissOutcome;
        return outcome?.status === 'disband_failed' && outcome.sessionCloseConfirmed === true;
      });
      currentSession.status = 'closed';

      fixture.enqueue(watcher, 'reopen-after-retained-close-mismatch', 'reopened', 'open');
      await waitFor(async () => {
        const group = (await fixture.stateStore.load()).prGroups[PR_KEY];
        return group?.status === 'active' && group.chatId === 'oc_pr_42' && group.lifecycleGeneration === 2;
      });

      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.dismissOutcome).toBeUndefined();
      expect(fixture.createCalls).toHaveLength(0);
      expect(fixture.resumeCalls).toEqual([
        {
          sessionId: 'session-mismatch-current',
          url: '/api/sessions/session-mismatch-current/resume?wake=1',
        },
      ]);
      expect(fixture.postedMessages.length).toBe(1);
    } finally {
      await fixture.close();
    }
  });

  it('does not treat an unverified session resume 409 as success', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({
        status: 200,
        body: {
          ok: true,
          status: 'closed',
          closedSessionCount: 1,
          disbanded: false,
        },
      }),
    });
    try {
      await fixture.seedGroup();
      const currentSession: {
        sessionId: string;
        chatId: string;
        status: 'active' | 'closed';
      } = {
        sessionId: 'session-conflict',
        chatId: 'oc_pr_42',
        status: 'active' as const,
      };
      fixture.sessionRows.push(currentSession);
      fixture.conflictResumeSessionIds.push('session-conflict');
      const watcher = fixture.makeWatcher(fixture.makeConfig({ keepChatOnDismiss: true }));
      fixture.enqueue(watcher, 'close-before-resume-conflict', 'closed', 'closed');
      await waitFor(async () => Boolean((await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissedAt));
      currentSession.status = 'closed';

      fixture.enqueue(watcher, 'reopen-resume-conflict', 'reopened', 'open');
      await waitFor(async () =>
        (await fixture.stateStore.readRecentEvents(20)).some(event => event.kind === 'webhook_process_error'),
      );
      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.status).toBe('creating');
      expect(group.chatId).toBe('oc_pr_42');
      expect(fixture.createCalls).toHaveLength(0);
      expect(fixture.resumeCalls).toHaveLength(1);
    } finally {
      await fixture.close();
    }
  });

  it('revalidates PR state after the pre-dismiss session inventory window', async () => {
    const fixture = await createFixture({ sessionDelayMs: 300 });
    try {
      await fixture.seedGroup();
      fixture.sessionRows.push({
        sessionId: 'session-race',
        chatId: 'oc_pr_42',
        status: 'active',
      });
      const watcher = fixture.makeWatcher(fixture.makeConfig());
      fixture.enqueue(watcher, 'close-during-session-inventory', 'closed', 'closed');
      await waitFor(() => fixture.sessionRequests.length > 0);
      fixture.setPrState('open');

      await waitFor(async () =>
        (await fixture.stateStore.readRecentEvents(20)).some(
          event => event.kind === 'pr_group_dismiss_cancelled' && event.details?.reason === 'pr_reopened',
        ),
      );
      expect(fixture.dismissCalls, 'must not dismiss after reopen during inventory').toHaveLength(0);
      await waitFor(async () => {
        const group = (await fixture.stateStore.load()).prGroups[PR_KEY];
        return group?.status === 'active' && group.chatId === 'oc_pr_42';
      });
    } finally {
      await fixture.close();
    }
  });

  it('preserves confirmed close evidence when a later retry fails before reopen', async () => {
    let dismissAttempt = 0;
    const fixture = await createFixture({
      dismissResponse: () => {
        dismissAttempt += 1;
        if (dismissAttempt === 1) {
          return {
            status: 200,
            body: {
              ok: true,
              status: 'closed',
              closedSessionCount: 1,
              disbanded: false,
            },
          };
        }
        return { status: 502, body: { ok: false, error: 'unavailable' } };
      },
    });
    try {
      await fixture.seedGroup();
      const currentSession: {
        sessionId: string;
        chatId: string;
        status: 'active' | 'closed';
      } = {
        sessionId: 'session-retry-evidence',
        chatId: 'oc_pr_42',
        status: 'active' as const,
      };
      fixture.sessionRows.push(currentSession);
      const watcher = fixture.makeWatcher(fixture.makeConfig(), 10);
      await watcher.start();
      fixture.enqueue(watcher, 'close-confirmed-then-retry-error', 'closed', 'closed');
      await waitFor(() => fixture.dismissCalls.length === 2);
      await waitFor(async () => {
        const outcome = (await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissOutcome;
        return outcome?.status === 'unavailable';
      });
      currentSession.status = 'closed';

      const stateAfterRetry = await fixture.stateStore.load();
      const outcomeAfterRetry = stateAfterRetry.prGroups[PR_KEY]!.dismissOutcome!;
      expect(outcomeAfterRetry.status).toBe('unavailable');
      expect(outcomeAfterRetry.sessionCloseConfirmed).toBe(true);
      expect(outcomeAfterRetry.disbandChatRequested).toBe(true);
      expect(outcomeAfterRetry.targetSessionIds).toEqual(['session-retry-evidence']);

      fixture.enqueue(watcher, 'reopen-after-retry-error', 'reopened', 'open');
      await waitFor(async () => {
        const group = (await fixture.stateStore.load()).prGroups[PR_KEY];
        return group?.status === 'active' && group.chatId === 'oc_pr_42';
      });
      expect(fixture.resumeCalls).toEqual([
        {
          sessionId: 'session-retry-evidence',
          url: '/api/sessions/session-retry-evidence/resume?wake=1',
        },
      ]);
      expect(fixture.postedMessages.length).toBe(1);
    } finally {
      await fixture.close();
    }
  });

  it('resumes persisted targets when a retry reports zero newly closed sessions', async () => {
    let dismissAttempt = 0;
    const fixture = await createFixture({
      dismissResponse: () => {
        dismissAttempt += 1;
        return {
          status: 200,
          body: {
            ok: true,
            status: 'closed',
            // First attempt closes the target; a retry sees it already closed.
            closedSessionCount: dismissAttempt === 1 ? 1 : 0,
            disbanded: false,
          },
        };
      },
    });
    try {
      await fixture.seedGroup();
      const currentSession: {
        sessionId: string;
        chatId: string;
        status: 'active' | 'closed';
      } = {
        sessionId: 'session-already-closed-retry',
        chatId: 'oc_pr_42',
        status: 'active',
      };
      fixture.sessionRows.push(currentSession);
      const watcher = fixture.makeWatcher(fixture.makeConfig(), 10);
      await watcher.start();
      fixture.enqueue(watcher, 'close-retry-zero-newly-closed', 'closed', 'closed');
      await waitFor(async () => {
        const outcome = (await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissOutcome;
        return outcome?.sessionCloseConfirmed === true && outcome.status === 'disband_failed';
      });
      currentSession.status = 'closed';
      await waitFor(() => fixture.dismissCalls.length === 2);
      await waitFor(async () => {
        const outcome = (await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissOutcome;
        return outcome?.targetSessionIds?.length === 1;
      });

      fixture.enqueue(watcher, 'reopen-after-zero-newly-closed', 'reopened', 'open');
      await waitFor(async () => {
        const group = (await fixture.stateStore.load()).prGroups[PR_KEY];
        return group?.status === 'active' && group.chatId === 'oc_pr_42';
      });
      expect(fixture.resumeCalls).toEqual([
        {
          sessionId: 'session-already-closed-retry',
          url: '/api/sessions/session-already-closed-retry/resume?wake=1',
        },
      ]);
    } finally {
      await fixture.close();
    }
  });

  it('reconciles an unknown post-request failure before marking reopen active', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({ status: 502, body: { ok: false, error: 'unavailable' } }),
    });
    try {
      await fixture.seedGroup();
      const currentSession: {
        sessionId: string;
        chatId: string;
        status: 'active' | 'closed';
      } = {
        sessionId: 'session-unknown-request',
        chatId: 'oc_pr_42',
        status: 'active',
      };
      fixture.sessionRows.push(currentSession);
      const watcher = fixture.makeWatcher(fixture.makeConfig(), 60_000);
      fixture.enqueue(watcher, 'close-unknown-request', 'closed', 'closed');
      await waitFor(async () => {
        const outcome = (await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissOutcome;
        return outcome?.status === 'unavailable' && outcome.dismissRequestSent === true;
      });
      currentSession.status = 'closed';

      fixture.enqueue(watcher, 'reopen-unknown-request', 'reopened', 'open');
      await waitFor(async () => {
        const group = (await fixture.stateStore.load()).prGroups[PR_KEY];
        return group?.status === 'active' && group.chatId === 'oc_pr_42';
      });
      expect(fixture.resumeCalls).toEqual([
        {
          sessionId: 'session-unknown-request',
          url: '/api/sessions/session-unknown-request/resume?wake=1',
        },
      ]);
    } finally {
      await fixture.close();
    }
  });

  it('reconciles an unknown retained request when the session snapshot is empty', async () => {
    const fixture = await createFixture({
      sessionListStatus: 502,
      dismissResponse: () => ({ status: 502, body: { ok: false, error: 'unavailable' } }),
    });
    try {
      await fixture.seedGroup();
      const watcher = fixture.makeWatcher(fixture.makeConfig({ keepChatOnDismiss: true }), 60_000);
      fixture.enqueue(watcher, 'close-empty-snapshot-unknown', 'closed', 'closed');
      await waitFor(async () => {
        const outcome = (await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissOutcome;
        return outcome?.status === 'unavailable' && outcome.dismissRequestSent === true;
      });

      fixture.enqueue(watcher, 'reopen-empty-snapshot-unknown', 'reopened', 'open');
      await waitFor(async () => {
        const group = (await fixture.stateStore.load()).prGroups[PR_KEY];
        return group?.status === 'active' && group.chatId === 'oc_pr_42';
      });
      expect(fixture.resumeCalls).toHaveLength(0);
      expect(fixture.createCalls).toHaveLength(0);
      expect(fixture.postedMessages.length).toBe(1);
      expect(fixture.postedMessages[0]?.requestId).toContain('gh_');
    } finally {
      await fixture.close();
    }
  });

  it('clears the old target snapshot after reopen and captures a new lifecycle set', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({ status: 502, body: { ok: false, error: 'unavailable' } }),
    });
    try {
      await fixture.seedGroup();
      const oldSession: {
        sessionId: string;
        chatId: string;
        status: 'active' | 'closed';
      } = { sessionId: 'session-old-lifecycle', chatId: 'oc_pr_42', status: 'active' };
      fixture.sessionRows.push(oldSession);
      const watcher = fixture.makeWatcher(fixture.makeConfig(), 60_000);
      await watcher.start();
      fixture.enqueue(watcher, 'close-old-lifecycle', 'closed', 'closed');
      await waitFor(async () => {
        const outcome = (await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissOutcome;
        return outcome?.status === 'unavailable';
      });

      fixture.enqueue(watcher, 'reopen-old-lifecycle', 'reopened', 'open');
      await waitFor(async () => {
        const group = (await fixture.stateStore.load()).prGroups[PR_KEY];
        return group?.status === 'active' && group.lifecycleGeneration === 2;
      });
      expect((await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissTargetSessionIds).toBeUndefined();

      oldSession.status = 'closed';
      const newSession = {
        sessionId: 'session-new-lifecycle',
        chatId: 'oc_pr_42',
        status: 'active' as const,
      };
      fixture.sessionRows.push(newSession);
      fixture.enqueue(watcher, 'close-new-lifecycle', 'closed', 'closed');
      await waitFor(async () => {
        const outcome = (await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissOutcome;
        return outcome?.generation === 2 && outcome.targetSessionIds?.length === 1;
      });
      const outcome = (await fixture.stateStore.load()).prGroups[PR_KEY]!.dismissOutcome!;
      expect(outcome.targetSessionIds).toEqual(['session-new-lifecycle']);
    } finally {
      await fixture.close();
    }
  });

  it('keeps reopen creating when a captured target session cannot be confirmed', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({
        status: 200,
        body: {
          ok: true,
          status: 'closed',
          closedSessionCount: 1,
          disbanded: false,
        },
      }),
    });
    try {
      await fixture.seedGroup();
      const currentSession = {
        sessionId: 'session-missing-on-reopen',
        chatId: 'oc_pr_42',
        status: 'active' as const,
      };
      fixture.sessionRows.push(currentSession);
      const watcher = fixture.makeWatcher(fixture.makeConfig({ keepChatOnDismiss: true }));
      fixture.enqueue(watcher, 'close-missing-target', 'closed', 'closed');
      await waitFor(async () => Boolean((await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissedAt));
      fixture.sessionRows.splice(fixture.sessionRows.indexOf(currentSession), 1);

      fixture.enqueue(watcher, 'reopen-missing-target', 'reopened', 'open');
      await waitFor(async () =>
        (await fixture.stateStore.readRecentEvents(20)).some(event => event.kind === 'webhook_process_error'),
      );
      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.status).toBe('creating');
      expect(fixture.createCalls).toHaveLength(0);
      expect(fixture.postedMessages).toHaveLength(0);
    } finally {
      await fixture.close();
    }
  });

  it('recreates a retained chat after explicit chat-not-found on reopen', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({
        status: 200,
        body: {
          ok: true,
          status: 'closed',
          closedSessionCount: 3,
          disbanded: false,
        },
      }),
    });
    try {
      await fixture.seedGroup();
      const watcher = fixture.makeWatcher(
        fixture.makeConfig({ keepChatOnDismiss: true }),
      );
      fixture.enqueue(watcher, 'close-retain-gone-chat', 'closed', 'closed');
      await waitFor(async () => Boolean((await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissedAt));

      fixture.goneChatIds.push('oc_pr_42');
      fixture.enqueue(watcher, 'reopen-gone-chat', 'reopened', 'open');
      await waitFor(async () => {
        const group = (await fixture.stateStore.load()).prGroups[PR_KEY];
        return group?.status === 'active' && group.chatId === 'oc_new_1';
      });

      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.chatId).toBe('oc_new_1');
      expect(fixture.createCalls).toHaveLength(1);
      expect(fixture.resumeCalls).toHaveLength(0);
    } finally {
      await fixture.close();
    }
  });

  it('recreates a retained chat after authoritative bot-removed signal', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({
        status: 200,
        body: {
          ok: true,
          status: 'closed',
          closedSessionCount: 3,
          disbanded: false,
        },
      }),
    });
    try {
      await fixture.seedGroup();
      const watcher = fixture.makeWatcher(
        fixture.makeConfig({ keepChatOnDismiss: true }),
      );
      fixture.enqueue(watcher, 'close-retain-removed-chat', 'closed', 'closed');
      await waitFor(async () => Boolean((await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissedAt));

      fixture.removedChatIds.push('oc_pr_42');
      fixture.enqueue(watcher, 'reopen-removed-chat', 'reopened', 'open');
      await waitFor(async () => {
        const group = (await fixture.stateStore.load()).prGroups[PR_KEY];
        return group?.status === 'active' && group.chatId === 'oc_new_1';
      });
      expect(fixture.createCalls).toHaveLength(1);
    } finally {
      await fixture.close();
    }
  });

  it('keeps a retained reopen in creating when chat existence is uncertain', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({
        status: 200,
        body: {
          ok: true,
          status: 'closed',
          closedSessionCount: 3,
          disbanded: false,
        },
      }),
    });
    try {
      await fixture.seedGroup();
      const watcher = fixture.makeWatcher(
        fixture.makeConfig({ keepChatOnDismiss: true }),
      );
      fixture.enqueue(watcher, 'close-retain-uncertain-chat', 'closed', 'closed');
      await waitFor(async () => Boolean((await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissedAt));

      fixture.unavailableChatIds.push('oc_pr_42');
      fixture.enqueue(watcher, 'reopen-uncertain-chat', 'reopened', 'open');
      await waitFor(async () =>
        (await fixture.stateStore.readRecentEvents(20)).some(
          event => event.kind === 'webhook_process_error',
        ),
      );

      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.status).toBe('creating');
      expect(group.chatId).toBe('oc_pr_42');
      expect(fixture.createCalls).toHaveLength(0);
      expect(fixture.resumeCalls).toHaveLength(0);
    } finally {
      await fixture.close();
    }
  });

  it('does not treat status closed without disbanded confirmation as success when chat deletion was requested', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({
        status: 200,
        body: {
          ok: true,
          status: 'closed',
          closedSessionCount: 2,
          disbanded: false,
        },
      }),
    });
    try {
      await fixture.seedGroup();
      const watcher = fixture.makeWatcher(fixture.makeConfig(), 60_000);
      fixture.enqueue(watcher, 'close-disband-confirmation-missing', 'closed', 'closed');
      await waitFor(async () => (await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissOutcome?.status === 'disband_failed');

      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(fixture.dismissCalls[0]?.body.disbandChat).toBe(true);
      expect(group.dismissedAt).toBe(undefined);
      expect(group.dismissOutcome?.chatDisbanded).toBe(false);
      expect(group.dismissOutcome?.closedSessionCount).toBe(2);
      expect(group.pendingDismissAt).toBeTruthy();
      expect(fixture.dismissCalls.length).toBe(1);
    } finally {
      await fixture.close();
    }
  });

  it('sends a missing close receipt before dismissing an already-closed legacy record', async () => {
    const fixture = await createFixture();
    try {
      await fixture.seedGroup({ status: 'closed' });
      const watcher = fixture.makeWatcher(fixture.makeConfig({ onPrClosed: true }));
      fixture.enqueue(watcher, 'close-legacy-receipt', 'closed', 'closed');
      await waitFor(async () => Boolean((await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissedAt));
      expect(fixture.order.slice(0, 2)).toEqual(['message', 'dismiss']);
      expect(fixture.postedMessages.length).toBe(1);
      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.dismissOutcome?.status).toBe('dismissed');
      const closeDedupKey = `${PR_KEY}@${HEAD_SHA}:pr_closed:g1`;
      expect((await fixture.stateStore.load()).processedEvents[closeDedupKey]).toBeTruthy();
    } finally {
      await fixture.close();
    }
  });

  it('persists delayed work, cancels on reopen, and safely cancels on auto-dismiss/rule disable reloads', async () => {
    const fixture = await createFixture();
    try {
      await fixture.seedGroup();
      const watcher = fixture.makeWatcher(fixture.makeConfig({ dismissDelayMinutes: 5 }));
      fixture.enqueue(watcher, 'close-delayed', 'closed', 'closed');
      await waitFor(async () => Boolean((await fixture.stateStore.load()).prGroups[PR_KEY]?.pendingDismissAt));
      let group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.status).toBe('closed');
      expect(group.pendingDismissGeneration).toBe(1);
      expect(Date.parse(group.pendingDismissAt!) > Date.now() + 4 * 60_000).toBeTruthy();
      expect(fixture.dismissCalls.length).toBe(0);
      expect(fixture.postedMessages.length, 'auto-dismiss does not depend on onPrClosed').toBe(0);

      fixture.enqueue(watcher, 'reopen-cancel', 'reopened', 'open');
      await waitFor(async () => (await fixture.stateStore.load()).prGroups[PR_KEY]?.status === 'active');
      group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.lifecycleGeneration).toBe(2);
      expect(group.pendingDismissAt).toBe(undefined);
      expect(fixture.dismissCalls.length).toBe(0);

      fixture.enqueue(watcher, 'close-generation-2', 'closed', 'closed');
      await waitFor(async () => (await fixture.stateStore.load()).prGroups[PR_KEY]?.pendingDismissGeneration === 2);
      await watcher.reloadConfig(fixture.makeConfig({ dismissDelayMinutes: 5, autoDismissOnClose: false }));
      expect((await fixture.stateStore.load()).prGroups[PR_KEY]?.pendingDismissAt).toBe(undefined);
      expect(fixture.dismissCalls.length).toBe(0);

      await watcher.reloadConfig(fixture.makeConfig({ dismissDelayMinutes: 5 }));
      fixture.enqueue(watcher, 'close-after-reenable', 'closed', 'closed');
      await waitFor(async () => Boolean((await fixture.stateStore.load()).prGroups[PR_KEY]?.pendingDismissAt));
      await watcher.reloadConfig(
        fixture.makeConfig({ dismissDelayMinutes: 5, enabled: false }),
      );
      expect((await fixture.stateStore.load()).prGroups[PR_KEY]?.pendingDismissAt).toBe(undefined);
      expect(fixture.dismissCalls.length).toBe(0);
      const events = await fixture.stateStore.readRecentEvents(30);
      expect(events.some(event => event.kind === 'pr_group_dismiss_cancelled' && event.details?.reason === 'pr_reopened')).toBeTruthy();
      expect(events.some(event => event.kind === 'pr_group_dismiss_cancelled' && event.details?.reason === 'rule_disabled')).toBeTruthy();
    } finally {
      await fixture.close();
    }
  });

  it('recovers an overdue persisted pendingDismissAt after restart', async () => {
    const fixture = await createFixture();
    try {
      const due = new Date(Date.now() - 1000).toISOString();
      await fixture.seedGroup({
        status: 'closed',
        pendingDismissAt: due,
        pendingDismissGeneration: 1,
        dismissNextAttemptAt: due,
      });
      const watcher = fixture.makeWatcher(fixture.makeConfig({ dismissDelayMinutes: 5 }));
      await watcher.start();
      await waitFor(async () => Boolean((await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissedAt));
      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.dismissOutcome?.status).toBe('dismissed');
      expect(group.pendingDismissAt).toBe(undefined);
      expect(fixture.dismissCalls.length).toBe(1);
    } finally {
      await fixture.close();
    }
  });

  it('pollSync also dismisses a non-active creating group after confirming PR closure', async () => {
    const fixture = await createFixture();
    try {
      await fixture.seedGroup({ status: 'creating' });
      const watcher = fixture.makeWatcher(fixture.makeConfig());
      const result = await watcher.sync();
      expect(result.ok).toBe(true);
      expect(result.actions.some(action => action.action === 'dismiss_pr_group')).toBeTruthy();
      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.status).toBe('closed');
      expect(group.dismissOutcome?.status).toBe('dismissed');
      expect(fixture.dismissCalls.length).toBe(1);
      expect(fixture.dismissCalls[0]?.body.cleanupWorktrees).toBe('none');
      expect(fixture.postedMessages.length).toBe(0);
    } finally {
      await fixture.close();
    }
  });

  it('degrades old-daemon 404 to a terminal structured warning without retry storms', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({ status: 404, body: { ok: false, error: 'not_found' } }),
    });
    try {
      await fixture.seedGroup();
      const watcher = fixture.makeWatcher(fixture.makeConfig());
      fixture.enqueue(watcher, 'close-old-daemon', 'closed', 'closed');
      await waitFor(async () => (await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissOutcome?.status === 'unsupported');
      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.dismissedAt).toBe(undefined);
      expect(group.pendingDismissAt).toBe(undefined);
      expect(group.dismissOutcome?.attempts).toBe(1);
      expect(fixture.dismissCalls.length).toBe(1);
      await waitFor(async () =>
        (await fixture.stateStore.readRecentEvents(20)).some(
          event => event.kind === 'pr_group_dismiss_failed' && event.level === 'warn',
        ),
      );
      const events = await fixture.stateStore.readRecentEvents(20);
      expect(events.some(event => event.kind === 'pr_group_dismiss_failed' && event.level === 'warn')).toBeTruthy();
      expect(!events.some(event => event.kind === 'webhook_process_error')).toBeTruthy();

      fixture.enqueue(watcher, 'close-old-daemon-duplicate', 'closed', 'closed');
      await waitFor(async () => Boolean((await fixture.stateStore.load()).processedDeliveries['close-old-daemon-duplicate']));
      expect(fixture.dismissCalls.length).toBe(1);
    } finally {
      await fixture.close();
    }
  });

  it('bounds peer_offline retries with persisted exponential backoff and then stops', async () => {
    const fixture = await createFixture({ onlineBot: 'none' });
    try {
      const due = new Date(Date.now() - 1000).toISOString();
      await fixture.seedGroup({
        status: 'closed',
        pendingDismissAt: due,
        pendingDismissGeneration: 1,
        dismissNextAttemptAt: due,
      });
      const watcher = fixture.makeWatcher(fixture.makeConfig(), 10);
      await watcher.start();
      await waitFor(async () => {
        const group = (await fixture.stateStore.load()).prGroups[PR_KEY];
        return group?.dismissOutcome?.status === 'peer_offline' && group.dismissOutcome.attempts === 3;
      });
      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.pendingDismissAt).toBe(undefined);
      expect(group.dismissOutcome?.attempts).toBe(3);
      await new Promise(resolve => setTimeout(resolve, 80));
      expect((await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissOutcome?.attempts).toBe(3);
      const events = await fixture.stateStore.readRecentEvents(30);
      expect(events.filter(event => event.kind === 'pr_group_dismiss_failed').length).toBe(3);
      expect(!events.some(event => event.kind === 'webhook_process_error')).toBeTruthy();
    } finally {
      await fixture.close();
    }
  });

  it('applies bounded backoff when an overdue task cannot enter a saturated queue', async () => {
    const fixture = await createFixture();
    let releaseBlockers!: () => void;
    const gate = new Promise<void>(resolve => {
      releaseBlockers = resolve;
    });
    const blockers: Promise<void>[] = [];
    try {
      const due = new Date(Date.now() - 1000).toISOString();
      await fixture.seedGroup({
        status: 'closed',
        pendingDismissAt: due,
        pendingDismissGeneration: 1,
        dismissNextAttemptAt: due,
      });
      const watcher = fixture.makeWatcher(fixture.makeConfig(), 5, 1);
      const queue = (watcher as unknown as {
        queue: { enqueue(key: string, fn: () => Promise<void>): Promise<void> };
      }).queue;
      // Four active tasks exhaust concurrency; the fifth fills maxGlobalPending=1.
      for (let i = 0; i < 5; i++) {
        blockers.push(queue.enqueue(`fixture/blocker-${i}`, async () => gate));
      }
      await watcher.start();
      await waitFor(async () => {
        const group = (await fixture.stateStore.load()).prGroups[PR_KEY];
        return group?.dismissOutcome?.status === 'unavailable' && group.dismissOutcome.attempts === 3;
      });
      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.pendingDismissAt).toBe(undefined);
      expect(group.dismissOutcome?.attempts).toBe(3);
      expect(fixture.dismissCalls.length).toBe(0);
      await new Promise(resolve => setTimeout(resolve, 60));
      expect((await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissOutcome?.attempts).toBe(3);
      const events = await fixture.stateStore.readRecentEvents(30);
      const failures = events.filter(
        event => event.kind === 'pr_group_dismiss_failed' && event.details?.stage === 'queue_or_lock',
      );
      expect(failures.length).toBe(3);
    } finally {
      releaseBlockers();
      await Promise.all(blockers);
      await fixture.close();
    }
  });

  it('records disband_failed without throwing and keeps a bounded retry deadline', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({
        status: 502,
        body: { ok: false, error: 'disband_failed', closedSessionCount: 2 },
      }),
    });
    try {
      await fixture.seedGroup();
      const watcher = fixture.makeWatcher(fixture.makeConfig(), 60_000);
      fixture.enqueue(watcher, 'close-disband-failed', 'closed', 'closed');
      await waitFor(async () => (await fixture.stateStore.load()).prGroups[PR_KEY]?.dismissOutcome?.status === 'disband_failed');
      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.dismissOutcome?.closedSessionCount).toBe(2);
      expect(group.dismissedAt).toBe(undefined);
      expect(group.pendingDismissAt).toBeTruthy();
      expect(group.dismissNextAttemptAt && Date.parse(group.dismissNextAttemptAt) > Date.now()).toBeTruthy();
      expect(fixture.dismissCalls.length).toBe(1);
    } finally {
      await fixture.close();
    }
  });

  it('clean-only dry-run lists real linked-worktree decisions without deleting or dismissing', async () => {
    const fixture = await createFixture();
    try {
      const origin = join(fixture.tmp, 'origin.git');
      const main = join(fixture.tmp, 'main-repo');
      git(fixture.tmp, ['init', '--bare', '--initial-branch=main', origin]);
      git(fixture.tmp, ['clone', origin, main]);
      git(main, ['config', 'user.name', 'Fixture']);
      git(main, ['config', 'user.email', 'fixture@example.invalid']);
      await fsp.writeFile(join(main, 'README.md'), 'fixture\n');
      git(main, ['add', 'README.md']);
      git(main, ['commit', '-m', 'initial']);
      git(main, ['push', '-u', 'origin', 'main']);
      const addWorktree = (name: string): string => {
        const dir = join(fixture.tmp, name);
        git(main, ['worktree', 'add', '-b', name, dir]);
        git(dir, ['branch', '--set-upstream-to=origin/main', name]);
        return dir;
      };
      const clean = addWorktree('clean');
      const dirty = addWorktree('dirty');
      const busy = addWorktree('busy');
      const unpushed = addWorktree('unpushed');
      await fsp.writeFile(join(dirty, 'dirty.txt'), 'keep me\n');
      await fsp.writeFile(join(unpushed, 'commit.txt'), 'unpushed\n');
      git(unpushed, ['add', 'commit.txt']);
      git(unpushed, ['commit', '-m', 'unpushed']);
      const [realClean, realDirty, realBusy, realUnpushed, realMain] = await Promise.all([
        fsp.realpath(clean),
        fsp.realpath(dirty),
        fsp.realpath(busy),
        fsp.realpath(unpushed),
        fsp.realpath(main),
      ]);
      fixture.sessionRows.push(
        { sessionId: 'clean', chatId: 'oc_pr_42', status: 'active', workingDir: clean },
        { sessionId: 'dirty', chatId: 'oc_pr_42', status: 'active', workingDir: dirty },
        { sessionId: 'busy', chatId: 'oc_pr_42', status: 'active', workingDir: busy },
        { sessionId: 'unpushed', chatId: 'oc_pr_42', status: 'active', workingDir: unpushed },
        { sessionId: 'main', chatId: 'oc_pr_42', status: 'active', workingDir: main },
        { sessionId: 'other', chatId: 'oc_other', status: 'active', workingDir: busy },
      );
      await fixture.seedGroup({ status: 'closed' });
      const watcher = fixture.makeWatcher(fixture.makeConfig({
        cleanupWorktreesOnDismiss: 'clean-only',
        memberBotAppIds: [],
        kickoffBotAppId: undefined,
      }));
      const before = JSON.stringify(await fixture.stateStore.load());
      const result = await watcher.dismissClosed();
      expect(result.ok).toBe(true);
      const preview = result.items[0]?.worktreePreview;
      expect(preview?.policy).toBe('clean-only');
      expect(preview?.worktreesToClean).toEqual([realClean]);
      expect(Object.fromEntries(preview?.worktreesSkipped.map(item => [item.dir, item.reason]) ?? [])).toEqual({
          [realBusy]: 'busy',
          [realDirty]: 'dirty',
          [realMain]: 'main_worktree',
          [realUnpushed]: 'unpushed',
        });
      expect(preview?.worktreesSkipped.find(item => item.dir === realBusy)?.activeCount).toBe(1);
      expect(fixture.dismissCalls.length).toBe(0);
      expect(JSON.stringify(await fixture.stateStore.load())).toBe(before);
      await fsp.access(join(clean, 'README.md'));
    } finally {
      await fixture.close();
    }
  });

  it('github:dismiss-closed defaults to read-only dry-run and explicit execution falls back to an online group member', async () => {
    const fixture = await createFixture({ onlineBot: 'member' });
    try {
      await fixture.seedGroup({ status: 'closed' });
      const config = fixture.makeConfig({
        autoDismissOnClose: false,
        cleanupWorktreesOnDismiss: 'none',
      });
      fixture.sessionRows.push({
        sessionId: 'session-disabled',
        chatId: 'oc_pr_42',
        status: 'active',
        workingDir: '/worktree/disabled',
      });
      await savePluginConfig(fixture.pluginHome, config, { allowInsecureLocalApiForTests: true });
      const api = { config: { path: join(fixture.pluginHome, 'config.json') } };
      const logs: string[] = [];
      const originalLog = console.log;
      const previousAllowInsecure = process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API;
      const previousBotmuxHome = process.env.BOTMUX_HOME;
      const previousDataDir = process.env.BOTMUX_DATA_DIR;
      process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API = '1';
      process.env.BOTMUX_HOME = fixture.botmuxHome;
      process.env.BOTMUX_DATA_DIR = fixture.dataDir;
      console.log = (value?: unknown) => logs.push(String(value ?? ''));
      let previewCode: string | number;
      let executeCode: string | number;
      const stateBeforePreview = JSON.stringify(await fixture.stateStore.load());
      let stateAfterPreview = '';
      try {
        const textPreview = await commands['github:dismiss-closed'].run({ args: ['--dry-run'], api });
        expect(String(textPreview)).toContain('disbandChat=true');
        previewCode = await commands['github:dismiss-closed'].run({ args: ['--json'], api });
        stateAfterPreview = JSON.stringify(await fixture.stateStore.load());
        executeCode = await commands['github:dismiss-closed'].run({
          args: ['--dry-run=false', '--json'],
          api,
        });
      } finally {
        console.log = originalLog;
        if (previousAllowInsecure === undefined) {
          delete process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API;
        } else {
          process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API = previousAllowInsecure;
        }
        if (previousBotmuxHome === undefined) delete process.env.BOTMUX_HOME;
        else process.env.BOTMUX_HOME = previousBotmuxHome;
        if (previousDataDir === undefined) delete process.env.BOTMUX_DATA_DIR;
        else process.env.BOTMUX_DATA_DIR = previousDataDir;
      }
      expect(previewCode, logs.join('\n')).toBe(0);
      expect(executeCode, logs.join('\n')).toBe(0);
      expect(stateAfterPreview, 'dry-run must not mutate state.json').toBe(stateBeforePreview);
      const preview = JSON.parse(logs[0]!) as {
        dryRun: boolean;
        summary: { wouldDismiss: number };
        items: Array<{
          worktreePreview?: {
            policy: string;
            worktreesToClean: string[];
            worktreesSkipped: Array<{ dir: string; reason: string }>;
          };
        }>;
      };
      const executed = JSON.parse(logs[1]!) as { dryRun: boolean; summary: { dismissed: number } };
      expect(preview.dryRun).toBe(true);
      expect(preview.summary.wouldDismiss).toBe(1);
      expect(preview.items[0]?.worktreePreview?.policy).toBe('none');
      expect(preview.items[0]?.worktreePreview?.worktreesToClean).toEqual([]);
      expect(preview.items[0]?.worktreePreview?.worktreesSkipped).toEqual([
        { dir: '/worktree/disabled', reason: 'cleanup_disabled' },
      ]);
      expect(executed.dryRun).toBe(false);
      expect(executed.summary.dismissed).toBe(1);
      expect(fixture.dismissCalls.length, 'dry-run must not call daemon dismiss IPC').toBe(1);
      expect(fixture.dismissCalls[0]?.body.cleanupWorktrees).toBe('none');
      const group = (await fixture.stateStore.load()).prGroups[PR_KEY]!;
      expect(group.dismissOutcome?.status).toBe('dismissed');
      expect(group.dismissOutcome?.daemonLarkAppId).toBe('cli_member');
    } finally {
      await fixture.close();
    }
  });

  it('github:dismiss-closed text output states whether the chat is retained in dry-run and execution', async () => {
    const fixture = await createFixture({
      dismissResponse: () => ({
        status: 200,
        body: {
          ok: true,
          status: 'closed',
          closedSessionCount: 2,
          disbanded: false,
        },
      }),
    });
    try {
      await fixture.seedGroup({ status: 'closed' });
      const config = fixture.makeConfig({
        keepChatOnDismiss: true,
        cleanupWorktreesOnDismiss: 'none',
      });
      await savePluginConfig(fixture.pluginHome, config, { allowInsecureLocalApiForTests: true });
      const api = { config: { path: join(fixture.pluginHome, 'config.json') } };
      const previousAllowInsecure = process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API;
      const previousBotmuxHome = process.env.BOTMUX_HOME;
      const previousDataDir = process.env.BOTMUX_DATA_DIR;
      process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API = '1';
      process.env.BOTMUX_HOME = fixture.botmuxHome;
      process.env.BOTMUX_DATA_DIR = fixture.dataDir;
      try {
        const preview = await commands['github:dismiss-closed'].run({ args: ['--dry-run'], api });
        expect(String(preview)).toContain('保留群聊与历史消息');
        expect(String(preview)).toContain('disbandChat=false');

        const executed = await commands['github:dismiss-closed'].run({
          args: ['--dry-run=false'],
          api,
        });
        expect(String(executed)).toContain('保留群聊与历史消息');
        expect(String(executed)).toContain('disbandChat=false');
        expect(fixture.dismissCalls.length).toBe(1);
        expect(fixture.dismissCalls[0]?.body).toEqual({
          disbandChat: false,
          cleanupWorktrees: 'none',
          cardVisibility: 'private',
        });
      } finally {
        if (previousAllowInsecure === undefined) delete process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API;
        else process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API = previousAllowInsecure;
        if (previousBotmuxHome === undefined) delete process.env.BOTMUX_HOME;
        else process.env.BOTMUX_HOME = previousBotmuxHome;
        if (previousDataDir === undefined) delete process.env.BOTMUX_DATA_DIR;
        else process.env.BOTMUX_DATA_DIR = previousDataDir;
      }
    } finally {
      await fixture.close();
    }
  });
});
