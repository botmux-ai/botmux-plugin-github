import { it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { promises as fsp } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type {
  PluginConfig,
  PrAuthorInviteState,
  PullRequestInfo,
  RepoRule,
} from '../../src/types.ts';
import { StateStore } from '../../src/state/store.ts';
import { GitHubWatcher } from '../../src/engine/watcher.ts';
import type {
  AuthorInviteOutcome,
  AuthorInviteService,
} from '../../src/host/author-invite.ts';
import { makeShareLinkCommentMarker } from '../../src/host/bridge.ts';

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
        res.setHeader('ETag', '"synthetic-open-prs-v1"');
        if (etag === '"synthetic-open-prs-v1"') {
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
    setOpenPrs: (prs: PullRequestInfo[]) => { openPrs = prs; },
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
    assert.equal((await harness.watcher.sync()).ok, true);
    assert.equal(harness.getInviteCalls(), 0, 'retry must wait until nextRetryAt');

    harness.setNow(START_MS + 60_000);
    const notModified = await harness.watcher.sync();
    assert.equal(notModified.actions[0]?.action, 'skip_not_modified');
    assert.equal(harness.getInviteCalls(), 0);

    harness.setNow(Date.parse(nextRetryAt));
    const due = await harness.watcher.sync();
    assert.equal(due.ok, true);
    assert.ok(due.actions.some(action => action.action === 'retry_author_invite'));
    assert.equal(harness.getInviteCalls(), 1);
    assert.equal(harness.listRequestEtags.length, 3);
    assert.equal(
      harness.listRequestEtags[2],
      undefined,
      'a due retry must bypass ETag instead of trusting a 304',
    );

    const state = await harness.stateStore.load();
    const invite = state.prGroups[PR_KEY]?.authorInvite;
    assert.equal(invite?.status, 'invited');
    assert.equal(invite?.retryCount, undefined);
    assert.equal(invite?.nextRetryAt, undefined);
    assert.equal(state.prGroups[PR_KEY]?.status, 'active');
    assert.equal(harness.getCreateCommentCalls(), 0);
    assert.equal(harness.getCommentCount(), 1, 'successful backfill must not repeat the old PR comment');

    const eventsText = await fsp.readFile(join(harness.stateStore.pluginHome, 'events.jsonl'), 'utf8');
    const events = eventsText.trim().split('\n').map(line => JSON.parse(line) as {
      kind: string;
      details?: { trigger?: string };
    });
    assert.ok(events.some(event =>
      event.kind === 'author_invite_succeeded' && event.details?.trigger === 'periodic_retry'
    ));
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
      assert.ok(before?.nextRetryAt, `attempt ${attempt} must have a scheduled retry`);
      harness.setNow(Date.parse(before.nextRetryAt));
      const result = await harness.watcher.sync();
      assert.equal(result.ok, true, 'invite retry failure must not fail repository polling');
      assert.equal(harness.getInviteCalls(), attempt);

      const after = (await harness.stateStore.load()).prGroups[PR_KEY]?.authorInvite;
      assert.equal(after?.status, 'failed');
      assert.equal(after?.retryCount, attempt);
      if (attempt <= 5 - 1) {
        assert.ok(after?.nextRetryAt);
        const actualDelayMinutes = (Date.parse(after.nextRetryAt!) - harness.getNow()) / 60_000;
        assert.equal(actualDelayMinutes, followingDelaysMinutes[attempt - 1]);
      } else {
        assert.equal(after?.nextRetryAt, undefined, 'retry cap must clear future scheduling');
      }
      assert.equal(harness.getCreateCommentCalls(), 0);
      assert.equal(harness.getCommentCount(), 1, 'failed retries must not spam duplicate comments');
    }

    harness.setNow(harness.getNow() + 30 * 24 * 60 * 60_000);
    await harness.watcher.sync();
    assert.equal(harness.getInviteCalls(), 5, 'no further calls are allowed after the retry cap');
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
    assert.equal(permanent.ok, true);
    assert.equal(harness.getInviteCalls(), 0);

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
    assert.equal(closed.ok, true);
    assert.equal(harness.getInviteCalls(), 0, 'closed PR must not be retried');
    assert.equal((await harness.stateStore.load()).prGroups[PR_KEY]?.status, 'closed');
    assert.equal(harness.getCreateCommentCalls(), 0);
    assert.equal(harness.getCommentCount(), 1);
  } finally {
    await harness.cleanup();
  }
});
