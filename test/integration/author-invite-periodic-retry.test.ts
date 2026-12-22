import { it, expect } from 'bun:test';
import { expectRejectsError } from '../helpers/expect-error.ts';
import { createHash } from 'node:crypto';
import http from 'node:http';
import { promises as fsp } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type {
  PluginConfig,
  PrAuthorInviteState,
  PrGroupRecord,
  PullRequestInfo,
  RepoRule,
} from '../../src/types.ts';
import { StateStore } from '../../src/state/store.ts';
import { GitHubWatcher } from '../../src/engine/watcher.ts';
import type {
  AuthorInviteOutcome,
  AuthorInviteService,
} from '../../src/host/author-invite.ts';
import { HostBridge, makeShareLinkCommentMarker } from '../../src/host/bridge.ts';
import type { GitHubClient } from '../../src/github/client.ts';
import { acquireSecureLock } from '../../src/security/fs.ts';

const REPO = 'acme/example-repo';
const PR_NUMBER = 70;
const PR_KEY = `${REPO}#${PR_NUMBER}`;
const CHAT_ID = 'oc_test_periodic_retry';
const START_MS = Date.parse('2026-01-01T00:00:00.000Z');

function makePr(overrides: Partial<PullRequestInfo> = {}): PullRequestInfo {
  return {
    repo: REPO,
    number: PR_NUMBER,
    title: 'Synthetic periodic retry fixture',
    body: '',
    state: 'open',
    draft: false,
    merged: false,
    htmlUrl: `https://github.com/${REPO}/pull/${PR_NUMBER}`,
    author: 'AliceDev',
    baseBranch: 'main',
    headBranch: 'feature/periodic-retry',
    headSha: 'a'.repeat(40),
    headRepoFullName: REPO,
    labels: [],
    isFork: false,
    maintainerCanModify: true,
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:00Z',
    ...overrides,
  };
}

function makeRawPr(pr: PullRequestInfo) {
  return {
    number: pr.number,
    title: pr.title,
    body: pr.body,
    state: pr.state,
    draft: pr.draft,
    merged: pr.merged,
    html_url: pr.htmlUrl,
    user: { login: pr.author },
    base: { ref: pr.baseBranch, repo: { full_name: pr.repo } },
    head: {
      ref: pr.headBranch,
      sha: pr.headSha,
      repo: { full_name: pr.headRepoFullName, fork: false },
    },
    labels: [],
    maintainer_can_modify: true,
    created_at: pr.createdAt,
    updated_at: pr.updatedAt,
  };
}

function makeRule(): RepoRule {
  return {
    id: REPO,
    repo: REPO,
    enabled: true,
    baseBranches: [],
    triggerOn: ['opened'],
    ignoreDrafts: true,
    authorAllowlist: [],
    authorDenylist: [],
    labelAllowlist: [],
    labelDenylist: [],
    creatorBotAppId: 'cli_creator_test',
    memberBotAppIds: [],
    chatMode: 'group',
    groupNameTemplate: '{{repoName}}#{{prNumber}}',
    kickoffPromptTemplate: 'Review',
    setTopNotice: false,
    postShareLinkToPr: true,
    onNewCommit: false,
    onPrClosed: false,
    authorInvite: {
      enabled: true,
      staticMap: { alicedev: 'ou_test_alice' },
      inviter: { mode: 'lark_cli_user', readbackDelayMs: 0 },
    },
  };
}

async function createHarness(opts: {
  initialInvite: PrAuthorInviteState;
  invite: () => Promise<AuthorInviteOutcome>;
}) {
  const tmp = await fsp.mkdtemp(join(tmpdir(), 'botmux-gh-periodic-invite-'));
  const pluginHome = join(tmp, 'plugin-home');
  const stateStore = new StateStore(pluginHome);
  let now = START_MS;
  let openPrs = [makePr()];
  let etagVersion = 1;
  let inviteCalls = 0;
  let createCommentCalls = 0;
  const listRequestEtags: Array<string | undefined> = [];
  const comments = [
    {
      id: 101,
      body: `Existing synthetic review link\n\n${makeShareLinkCommentMarker(CHAT_ID)}`,
    },
  ];

  const githubServer = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', chunk => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
    req.on('end', () => {
      if (req.method === 'GET' && req.url?.startsWith(`/repos/${REPO}/pulls?`)) {
        const etag = req.headers['if-none-match'];
        listRequestEtags.push(typeof etag === 'string' ? etag : undefined);
        const currentEtag = `"synthetic-open-prs-v${etagVersion}"`;
        res.setHeader('ETag', currentEtag);
        if (etag === currentEtag) {
          res.writeHead(304);
          res.end();
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(openPrs.map(makeRawPr)));
        return;
      }
      if (req.method === 'GET' && req.url === `/repos/${REPO}/pulls/${PR_NUMBER}`) {
        const pr = openPrs[0] ?? makePr({ state: 'closed' });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(makeRawPr(pr)));
        return;
      }
      if (req.method === 'GET' && req.url?.startsWith(`/repos/${REPO}/issues/${PR_NUMBER}/comments`)) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(comments));
        return;
      }
      if (req.method === 'POST' && req.url === `/repos/${REPO}/issues/${PR_NUMBER}/comments`) {
        createCommentCalls++;
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { body: string };
        comments.push({ id: 101 + createCommentCalls, body: body.body });
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(comments.at(-1)));
        return;
      }
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end('{}');
    });
  });
  await new Promise<void>(resolve => githubServer.listen(0, '127.0.0.1', resolve));
  const port = (githubServer.address() as { port: number }).port;

  await stateStore.update(state => {
    state.repos[REPO] = {
      baselineCapturedAt: new Date(START_MS).toISOString(),
      knownPrs: {
        [PR_NUMBER]: {
          headSha: 'a'.repeat(40),
          draft: false,
          state: 'open',
          updatedAt: new Date(START_MS).toISOString(),
        },
      },
    };
    state.prGroups[PR_KEY] = {
      status: 'active',
      repo: REPO,
      prNumber: PR_NUMBER,
      chatId: CHAT_ID,
      groupName: 'example-repo#70 Synthetic',
      creatorLarkAppId: 'cli_creator_test',
      kickoffVerified: true,
      topNoticeSet: true,
      shareLink: `https://applink.feishu.cn/client/chat/open?openChatId=${CHAT_ID}`,
      shareLinkPosted: true,
      shareLinkCommentId: 101,
      authorInvite: opts.initialInvite,
      lifecycleGeneration: 1,
      lastHeadSha: 'a'.repeat(40),
      createdAt: new Date(START_MS).toISOString(),
      updatedAt: new Date(START_MS).toISOString(),
    };
  });

  const authorInviteService = {
    inviteAuthorToGroup: async () => {
      inviteCalls++;
      return opts.invite();
    },
  } as unknown as AuthorInviteService;
  const rule = makeRule();
  const config: PluginConfig = {
    schemaVersion: 1,
    github: {
      mode: 'pat',
      apiBaseUrl: `http://127.0.0.1:${port}`,
      pat: 'github_pat_syntheticPeriodicRetryFixture',
      app: { appId: '', installationId: '' },
    },
    proxy: { url: '' },
    webhook: { enabled: false, path: '/webhooks/github' },
    service: { port: 0, pollIntervalSec: 60, maxGroupCreatesPerRepoPerHour: 20 },
    repos: [rule],
  };
  const watcher = new GitHubWatcher({
    config,
    stateStore,
    authorInviteService,
    now: () => now,
    sleep: async () => {},
    allowInsecureLocalApiForTests: true,
  });

  return {
    stateStore,
    watcher,
    listRequestEtags,
    getInviteCalls: () => inviteCalls,
    getCreateCommentCalls: () => createCommentCalls,
    getCommentCount: () => comments.length,
    setNow: (value: number) => { now = value; },
    getNow: () => now,
    setOpenPrs: (prs: PullRequestInfo[]) => {
      openPrs = prs;
      etagVersion++;
    },
    cleanup: async () => {
      await new Promise<void>(resolve => githubServer.close(() => resolve()));
      await fsp.rm(tmp, { recursive: true, force: true });
    },
  };
}

function transientFailure(): AuthorInviteOutcome {
  return {
    status: 'failed',
    login: 'AliceDev',
    openId: 'ou_test_alice',
    code: 'ECONNRESET',
    error: 'socket hang up after ECONNRESET',
  };
}

it('retries a due transient failure on an unchanged open PR, bypasses ETag, and clears metadata on success', async () => {
  const nextRetryAt = new Date(START_MS + 3 * 60_000).toISOString();
  const harness = await createHarness({
    initialInvite: {
      status: 'failed',
      login: 'AliceDev',
      code: 'NETWORK_EOF',
      error: 'unexpected EOF while reading response',
      retryCount: 0,
      nextRetryAt,
      updatedAt: new Date(START_MS).toISOString(),
    },
    invite: async () => ({
      status: 'invited',
      login: 'AliceDev',
      openId: 'ou_test_alice',
      name: 'Synthetic User',
    }),
  });
  try {
    expect((await harness.watcher.sync()).ok).toBe(true);
    expect(harness.getInviteCalls(), 'retry must wait until nextRetryAt').toBe(0);

    harness.setNow(START_MS + 60_000);
    const notModified = await harness.watcher.sync();
    expect(notModified.actions[0]?.action).toBe('skip_not_modified');
    expect(harness.getInviteCalls()).toBe(0);

    harness.setNow(Date.parse(nextRetryAt));
    const due = await harness.watcher.sync();
    expect(due.ok).toBe(true);
    expect(due.actions.some(action => action.action === 'retry_author_invite')).toBeTruthy();
    expect(harness.getInviteCalls()).toBe(1);
    expect(harness.listRequestEtags.length).toBe(3);
    expect(harness.listRequestEtags[2], 'a due retry must bypass ETag instead of trusting a 304').toBe(undefined);

    const state = await harness.stateStore.load();
    const invite = state.prGroups[PR_KEY]?.authorInvite;
    expect(invite?.status).toBe('invited');
    expect(invite?.retryCount).toBe(undefined);
    expect(invite?.nextRetryAt).toBe(undefined);
    expect(state.prGroups[PR_KEY]?.status).toBe('active');
    expect(harness.getCreateCommentCalls()).toBe(0);
    expect(harness.getCommentCount(), 'successful backfill must not repeat the old PR comment').toBe(1);

    const eventsText = await fsp.readFile(join(harness.stateStore.pluginHome, 'events.jsonl'), 'utf8');
    const events = eventsText.trim().split('\n').map(line => JSON.parse(line) as {
      kind: string;
      details?: { trigger?: string };
    });
    expect(events.some(event =>
      event.kind === 'author_invite_succeeded' && event.details?.trigger === 'periodic_retry'
    )).toBeTruthy();
  } finally {
    await harness.cleanup();
  }
});

it('uses bounded 3/6/12/24/48-minute backoff and stops permanently after five automatic failures', async () => {
  const harness = await createHarness({
    initialInvite: {
      status: 'failed',
      login: 'AliceDev',
      code: 'ECONNRESET',
      error: 'socket hang up after ECONNRESET',
      retryCount: 0,
      nextRetryAt: new Date(START_MS + 3 * 60_000).toISOString(),
      updatedAt: new Date(START_MS).toISOString(),
    },
    invite: async () => transientFailure(),
  });
  try {
    const followingDelaysMinutes = [6, 12, 24, 48];
    for (let attempt = 1; attempt <= 5; attempt++) {
      const before = (await harness.stateStore.load()).prGroups[PR_KEY]?.authorInvite;
      expect(before?.nextRetryAt, `attempt ${attempt} must have a scheduled retry`).toBeTruthy();
      if (!before?.nextRetryAt) throw new Error(`attempt ${attempt}: missing scheduled nextRetryAt`);
      harness.setNow(Date.parse(before.nextRetryAt));
      const result = await harness.watcher.sync();
      expect(result.ok, 'invite retry failure must not fail repository polling').toBe(true);
      expect(harness.getInviteCalls()).toBe(attempt);

      const after = (await harness.stateStore.load()).prGroups[PR_KEY]?.authorInvite;
      expect(after?.status).toBe('failed');
      expect(after?.retryCount).toBe(attempt);
      if (!after) throw new Error(`attempt ${attempt}: missing authorInvite state`);
      if (attempt <= 5 - 1) {
        expect(after.nextRetryAt).toBeTruthy();
        const expectedDelayMinutes = followingDelaysMinutes[attempt - 1]!;
        const actualDelayMinutes = (Date.parse(after.nextRetryAt!) - harness.getNow()) / 60_000;
        expect(actualDelayMinutes).toBe(expectedDelayMinutes);
      } else {
        expect(after.nextRetryAt, 'retry cap must clear future scheduling').toBeUndefined();
      }
      expect(harness.getCreateCommentCalls()).toBe(0);
      expect(harness.getCommentCount(), 'failed retries must not spam duplicate comments').toBe(1);
    }

    harness.setNow(harness.getNow() + 30 * 24 * 60 * 60_000);
    await harness.watcher.sync();
    expect(harness.getInviteCalls(), 'no further calls are allowed after the retry cap').toBe(5);
  } finally {
    await harness.cleanup();
  }
});

it('never auto-retries permanent invalid_id_list failures or PRs that are no longer open', async () => {
  const harness = await createHarness({
    initialInvite: {
      status: 'failed',
      login: 'AliceDev',
      code: 'invalid_id_list',
      error: 'Invite rejected member ID (ou_test_invalid)',
      retryCount: 0,
      nextRetryAt: new Date(START_MS - 1).toISOString(),
      updatedAt: new Date(START_MS).toISOString(),
    },
    invite: async () => {
      throw new Error('permanent or closed PR must not invoke the invite service');
    },
  });
  try {
    const permanent = await harness.watcher.sync();
    expect(permanent.ok).toBe(true);
    expect(harness.getInviteCalls()).toBe(0);

    await harness.stateStore.update(state => {
      const group = state.prGroups[PR_KEY]!;
      group.authorInvite = {
        status: 'failed',
        login: 'AliceDev',
        code: 'NETWORK_EOF',
        error: 'unexpected EOF',
        retryCount: 0,
        nextRetryAt: new Date(START_MS - 1).toISOString(),
        updatedAt: new Date(START_MS).toISOString(),
      };
    });
    harness.setOpenPrs([]);
    const closed = await harness.watcher.sync();
    expect(closed.ok).toBe(true);
    expect(harness.getInviteCalls(), 'closed PR must not be retried').toBe(0);
    expect((await harness.stateStore.load()).prGroups[PR_KEY]?.status).toBe('closed');
    expect(harness.getCreateCommentCalls()).toBe(0);
    expect(harness.getCommentCount()).toBe(1);
  } finally {
    await harness.cleanup();
  }
});

it('resets an exhausted retry budget on close → reopen and backfills on the next poll', async () => {
  const harness = await createHarness({
    initialInvite: {
      status: 'failed',
      login: 'AliceDev',
      code: 'ECONNRESET',
      error: 'socket hang up after ECONNRESET',
      retryCount: 5,
      updatedAt: new Date(START_MS).toISOString(),
    },
    invite: async () => ({
      status: 'invited',
      login: 'AliceDev',
      openId: 'ou_test_alice',
      name: 'Synthetic User',
    }),
  });
  try {
    harness.setOpenPrs([]);
    await harness.watcher.sync();
    const closed = (await harness.stateStore.load()).prGroups[PR_KEY];
    expect(closed?.status).toBe('closed');
    expect(closed?.authorInvite?.retryCount).toBe(5);

    harness.setOpenPrs([makePr()]);
    await harness.watcher.sync();
    const reopened = (await harness.stateStore.load()).prGroups[PR_KEY];
    expect(reopened?.status).toBe('active');
    expect(reopened?.lifecycleGeneration).toBe(2);
    expect(reopened?.authorInvite?.retryCount).toBe(0);
    expect(reopened?.authorInvite?.nextRetryAt).toBe(undefined);
    expect(harness.getInviteCalls(), 'direct reactivation itself does not invite').toBe(0);

    const retried = await harness.watcher.sync();
    expect(retried.actions.some(action => action.action === 'retry_author_invite')).toBeTruthy();
    expect(harness.getInviteCalls(), 'the new lifecycle must restore automatic retry eligibility').toBe(1);
    const invited = (await harness.stateStore.load()).prGroups[PR_KEY]?.authorInvite;
    expect(invited?.status).toBe('invited');
    expect(invited?.retryCount).toBe(undefined);
    expect(invited?.nextRetryAt).toBe(undefined);
    expect(harness.getCreateCommentCalls()).toBe(0);
  } finally {
    await harness.cleanup();
  }
});

it('blocks an in-flight periodic retry when reload disables authorInvite during the state-read window', async () => {
  const harness = await createHarness({
    initialInvite: {
      status: 'failed',
      login: 'AliceDev',
      code: 'NETWORK_EOF',
      error: 'unexpected EOF',
      retryCount: 0,
      nextRetryAt: new Date(START_MS - 1).toISOString(),
      updatedAt: new Date(START_MS).toISOString(),
    },
    invite: async () => {
      throw new Error('disabled live rule must not reach the invite service');
    },
  });
  const originalLoad = harness.stateStore.load.bind(harness.stateStore);
  let releaseGate: (() => void) | undefined;
  const gate = new Promise<void>(resolve => { releaseGate = resolve; });
  let markPaused: (() => void) | undefined;
  const paused = new Promise<void>(resolve => { markPaused = resolve; });
  let shouldPause = true;
  const current = harness.watcher.getConfig();
  const currentRule = current.repos[0]!;
  const group = (await originalLoad()).prGroups[PR_KEY]!;
  const internal = harness.watcher as unknown as {
    generation: number;
    generationAbort: AbortController;
    handlePeriodicAuthorInviteRetry(
      rule: RepoRule,
      pr: PullRequestInfo,
      group: PrGroupRecord,
      guard: { gen: number; repoKey: string; signal: AbortSignal },
    ): Promise<unknown>;
  };
  try {
    harness.stateStore.load = async () => {
      if (shouldPause) {
        shouldPause = false;
        markPaused?.();
        await gate;
      }
      return originalLoad();
    };
    const handlerPromise = internal.handlePeriodicAuthorInviteRetry(
      currentRule,
      makePr(),
      group,
      {
        gen: internal.generation,
        repoKey: REPO,
        signal: internal.generationAbort.signal,
      },
    );
    await paused;
    await harness.watcher.reloadConfig({
      ...current,
      repos: [{
        ...currentRule,
        authorInvite: { ...currentRule.authorInvite!, enabled: false },
      }],
    });
    releaseGate?.();
    const abortErr = await expectRejectsError(() => handlerPromise);
    expect(abortErr instanceof Error && abortErr.name === 'AbortError').toBe(true);
    expect(harness.getInviteCalls()).toBe(0);
  } finally {
    releaseGate?.();
    harness.stateStore.load = originalLoad;
    await harness.cleanup();
  }
});

it('rechecks liveGuard after the per-PR lock wait and never invites after disable', async () => {
  const harness = await createHarness({
    initialInvite: {
      status: 'failed',
      login: 'AliceDev',
      code: 'NETWORK_EOF',
      error: 'unexpected EOF',
      retryCount: 0,
      nextRetryAt: new Date(START_MS - 1).toISOString(),
      updatedAt: new Date(START_MS).toISOString(),
    },
    invite: async () => transientFailure(),
  });
  let liveEnabled = true;
  let inviteCalls = 0;
  const service = {
    inviteAuthorToGroup: async (): Promise<AuthorInviteOutcome> => {
      inviteCalls++;
      return {
        status: 'invited',
        login: 'AliceDev',
        openId: 'ou_test_alice',
      };
    },
  } as unknown as AuthorInviteService;
  const bridge = new HostBridge({
    stateStore: harness.stateStore,
    authorInviteService: service,
    now: () => START_MS,
  });
  const lockHash = createHash('sha256').update(PR_KEY).digest('hex').slice(0, 24);
  const lockPath = join(harness.stateStore.pluginHome, 'locks', `pr-${lockHash}.lock`);
  const heldLock = await acquireSecureLock(lockPath, {
    timeoutMs: 1_000,
    staleMs: 90_000,
    pollMs: 10,
    heartbeatIntervalMs: 0,
    now: () => START_MS,
  });
  try {
    const pending = bridge.ensureAuthorInvitedForExistingGroup({
      rule: makeRule(),
      pr: makePr(),
      chatId: CHAT_ID,
      githubClient: {} as GitHubClient,
      trigger: 'periodic_retry',
      liveGuard: () => liveEnabled,
    });
    await new Promise(resolve => setTimeout(resolve, 30));
    liveEnabled = false;
    await heldLock.release();
    const outcome = await pending;
    expect(outcome).toBe(null);
    expect(inviteCalls, 'the final lock-inner live guard must block the side effect').toBe(0);
  } finally {
    await heldLock.release();
    await harness.cleanup();
  }
});

it('rechecks retry eligibility under the per-PR lock across overlapping HostBridge calls', async () => {
  const harness = await createHarness({
    initialInvite: {
      status: 'failed',
      login: 'AliceDev',
      code: 'ECONNRESET',
      error: 'socket hang up after ECONNRESET',
      retryCount: 0,
      nextRetryAt: new Date(START_MS - 1).toISOString(),
      updatedAt: new Date(START_MS).toISOString(),
    },
    invite: async () => transientFailure(),
  });
  let inviteCalls = 0;
  let releaseFirst: (() => void) | undefined;
  const firstGate = new Promise<void>(resolve => { releaseFirst = resolve; });
  let markFirstStarted: (() => void) | undefined;
  const firstStarted = new Promise<void>(resolve => { markFirstStarted = resolve; });
  const service = {
    inviteAuthorToGroup: async (): Promise<AuthorInviteOutcome> => {
      inviteCalls++;
      if (inviteCalls === 1) {
        markFirstStarted?.();
        await firstGate;
      }
      return transientFailure();
    },
  } as unknown as AuthorInviteService;
  const bridgeA = new HostBridge({
    stateStore: harness.stateStore,
    authorInviteService: service,
    now: () => START_MS,
  });
  const bridgeB = new HostBridge({
    stateStore: harness.stateStore,
    authorInviteService: service,
    now: () => START_MS,
  });
  const opts = {
    rule: makeRule(),
    pr: makePr(),
    chatId: CHAT_ID,
    githubClient: {} as GitHubClient,
    trigger: 'periodic_retry' as const,
  };
  try {
    const first = bridgeA.ensureAuthorInvitedForExistingGroup(opts);
    await firstStarted;
    const second = bridgeB.ensureAuthorInvitedForExistingGroup(opts);
    await new Promise(resolve => setTimeout(resolve, 30));
    releaseFirst?.();
    const [firstOutcome, secondOutcome] = await Promise.all([first, second]);
    expect(firstOutcome?.status).toBe('failed');
    expect(secondOutcome, 'the second caller must observe the newly scheduled backoff').toBe(null);
    expect(inviteCalls).toBe(1);
    const invite = (await harness.stateStore.load()).prGroups[PR_KEY]?.authorInvite;
    expect(invite?.retryCount).toBe(1);
    expect(invite?.nextRetryAt).toBe(new Date(START_MS + 6 * 60_000).toISOString());
    expect(harness.getCreateCommentCalls()).toBe(0);
  } finally {
    releaseFirst?.();
    await harness.cleanup();
  }
});
