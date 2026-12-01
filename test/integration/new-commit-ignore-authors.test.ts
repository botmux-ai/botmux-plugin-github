import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createHmac } from 'node:crypto';
import { promises as fsp } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { PluginConfig } from '../../src/types.ts';
import { applyConfigPatch, computeRuleFilterHash, createDefaultConfig } from '../../src/config/schema.ts';
import { GitHubWatcher } from '../../src/engine/watcher.ts';
import { verifyAndParseWebhookPayload } from '../../src/engine/webhook.ts';
import { verifyDaemonIpcHeaders } from '../../src/host/discovery.ts';
import { StateStore, makeEventDedupKey, makePrKey } from '../../src/state/store.ts';

const REPO = 'acme/echo-repo';
const PR_NUMBER = 42;
const PR_KEY = makePrKey(REPO, PR_NUMBER);
const OLD_HEAD = 'a'.repeat(40);
const NEW_HEAD = 'b'.repeat(40);
const WEBHOOK_SECRET = 'whsec_Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4';

function makeRawPr(headSha: string) {
  return {
    number: PR_NUMBER,
    title: 'Avoid review echo',
    body: 'Exercise commit author filtering.',
    state: 'open',
    draft: false,
    merged: false,
    html_url: `https://github.com/${REPO}/pull/${PR_NUMBER}`,
    user: { login: 'alice' },
    base: { ref: 'main', repo: { full_name: REPO } },
    head: {
      ref: 'feat/avoid-review-echo',
      sha: headSha,
      repo: { full_name: REPO, fork: false },
    },
    labels: [],
    maintainer_can_modify: true,
    created_at: '2026-11-28T00:00:00Z',
    updated_at: '2026-11-28T01:00:00Z',
  };
}

function nonMatchingCommitPayload() {
  return {
    author: { login: 'alice' },
    committer: { login: 'alice' },
    commit: {
      author: { name: 'Alice', email: 'alice@example.invalid' },
      committer: { name: 'Alice', email: 'alice@example.invalid' },
    },
  };
}

async function waitFor(predicate: () => Promise<boolean>, timeoutMs = 4000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await predicate()) return;
    await new Promise(resolve => setTimeout(resolve, 30));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for condition`);
}

interface Harness {
  watcher: GitHubWatcher;
  stateStore: StateStore;
  commitRequests: string[];
  postedMessages: Array<{ chatId: string; content: string }>;
  setHeadSha(headSha: string): void;
  setCommitPayload(payload: unknown): void;
  setCommitStatus(status: number): void;
  setCoreRemaining(remaining: number | undefined): void;
  reloadIgnoreCommitAuthors(ignoreCommitAuthors: string[]): Promise<void>;
  getRawPr(): ReturnType<typeof makeRawPr>;
  close(): Promise<void>;
}

async function createHarness(ignoreCommitAuthors: string[]): Promise<Harness> {
  const tmp = await fsp.mkdtemp(join(tmpdir(), 'botmux-gh-ignore-authors-'));
  const pluginHome = join(tmp, 'plugin-home');
  const botmuxHome = join(tmp, 'botmux-home');
  const dataDir = join(tmp, 'data');
  const daemonsDir = join(dataDir, 'dashboard-daemons');
  await fsp.mkdir(daemonsDir, { recursive: true, mode: 0o700 });
  await fsp.mkdir(botmuxHome, { recursive: true, mode: 0o700 });

  const dashSecret = 'd'.repeat(43);
  await fsp.writeFile(join(botmuxHome, '.dashboard-secret'), `${dashSecret}\n`, { mode: 0o600 });

  let currentPull = makeRawPr(NEW_HEAD);
  let commitPayload: unknown = nonMatchingCommitPayload();
  let commitStatus = 200;
  let coreRemaining: number | undefined;
  let listRequestCount = 0;
  const commitRequests: string[] = [];
  const postedMessages: Array<{ chatId: string; content: string }> = [];

  const githubServer = http.createServer((req, res) => {
    if (req.url?.startsWith(`/repos/${REPO}/pulls?`)) {
      listRequestCount++;
      const headers: Record<string, string | number> = {
        'Content-Type': 'application/json',
        ETag: `"ignore-authors-etag-${listRequestCount}"`,
      };
      if (coreRemaining !== undefined) {
        headers['X-RateLimit-Resource'] = 'core';
        headers['X-RateLimit-Limit'] = '5000';
        headers['X-RateLimit-Remaining'] = String(coreRemaining);
        headers['X-RateLimit-Reset'] = String(Math.floor(Date.now() / 1000) + 3600);
      }
      res.writeHead(200, headers);
      res.end(JSON.stringify([currentPull]));
      return;
    }

    const commitMatch = /^\/repos\/acme\/echo-repo\/commits\/([a-f0-9]{40})$/.exec(req.url ?? '');
    if (commitMatch) {
      commitRequests.push(req.url!);
      res.writeHead(commitStatus, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify(
          commitStatus === 200 ? commitPayload : { message: 'temporary commit lookup failure' },
        ),
      );
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end('{}');
  });

  const seenNonces = new Map<string, number>();
  let daemonPort = 0;
  const daemonServer = http.createServer((req, res) => {
    const authorized = verifyDaemonIpcHeaders(
      req.headers,
      dashSecret,
      req.method ?? 'GET',
      req.url ?? '/',
      daemonPort,
      seenNonces,
    );
    if (!authorized) {
      res.writeHead(401);
      res.end('{}');
      return;
    }
    const chunks: Buffer[] = [];
    req.on('data', chunk => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
    req.on('end', () => {
      const body = chunks.length > 0 ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
      const messageMatch = /^\/api\/groups\/(oc_[^/]+)\/messages$/.exec(req.url ?? '');
      if (req.method === 'POST' && messageMatch) {
        postedMessages.push({ chatId: messageMatch[1]!, content: String(body.content) });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            chatId: messageMatch[1],
            messageId: `om_${postedMessages.length}`,
            requestId: body.requestId,
            replayed: false,
          }),
        );
        return;
      }
      res.writeHead(404);
      res.end('{}');
    });
  });

  await Promise.all([
    new Promise<void>(resolve => githubServer.listen(0, '127.0.0.1', () => resolve())),
    new Promise<void>(resolve => daemonServer.listen(0, '127.0.0.1', () => resolve())),
  ]);
  const ghPort = (githubServer.address() as { port: number }).port;
  daemonPort = (daemonServer.address() as { port: number }).port;
  await fsp.writeFile(
    join(daemonsDir, 'cli_creator_1.json'),
    JSON.stringify({
      larkAppId: 'cli_creator_1',
      ipcPort: daemonPort,
      lastHeartbeat: Date.now(),
      resolvedAllowedUsers: [],
    }),
    { mode: 0o600 },
  );

  const makeConfig = (authors: string[]): PluginConfig =>
    applyConfigPatch(
      createDefaultConfig(),
      {
        github: {
          mode: 'pat',
          apiBaseUrl: `http://127.0.0.1:${ghPort}`,
          pat: 'github_pat_ignoreAuthorsTestToken1234567890',
        },
        service: { pollIntervalSec: 60 },
        repos: [
          {
            repo: REPO,
            enabled: true,
            creatorBotAppId: 'cli_creator_1',
            setTopNotice: false,
            postShareLinkToPr: false,
            onNewCommit: true,
            ignoreCommitAuthors: authors,
          },
        ],
      },
      { allowInsecureLocalApiForTests: true },
    );

  const config = makeConfig(ignoreCommitAuthors);
  const stateStore = new StateStore(pluginHome);
  await stateStore.update(state => {
    state.repos[REPO] = {
      baselineCapturedAt: '2026-11-28T00:00:00Z',
      filterHash: computeRuleFilterHash(config.repos[0]!),
      knownPrs: {
        [String(PR_NUMBER)]: {
          headSha: OLD_HEAD,
          draft: false,
          state: 'open',
          updatedAt: '2026-11-28T00:00:00Z',
        },
      },
    };
    state.prGroups[PR_KEY] = {
      status: 'active',
      repo: REPO,
      prNumber: PR_NUMBER,
      chatId: 'oc_echo_pr_42',
      groupName: 'PR #42 Avoid review echo',
      creatorLarkAppId: 'cli_creator_1',
      adopted: true,
      kickoffVerified: true,
      topNoticeSet: true,
      lifecycleGeneration: 1,
      lastHeadSha: OLD_HEAD,
      createdAt: '2026-11-28T00:00:00Z',
      updatedAt: '2026-11-28T00:00:00Z',
    };
  });

  const watcher = new GitHubWatcher({
    config,
    stateStore,
    discovery: { botmuxHome, dataDir },
    allowInsecureLocalApiForTests: true,
  });

  return {
    watcher,
    stateStore,
    commitRequests,
    postedMessages,
    setHeadSha(headSha) {
      currentPull = makeRawPr(headSha);
    },
    setCommitPayload(payload) {
      commitPayload = payload;
    },
    setCommitStatus(status) {
      commitStatus = status;
    },
    setCoreRemaining(remaining) {
      coreRemaining = remaining;
    },
    async reloadIgnoreCommitAuthors(authors) {
      await watcher.reloadConfig(makeConfig(authors));
    },
    getRawPr() {
      return currentPull;
    },
    async close() {
      await watcher.stop();
      await Promise.all([
        new Promise<void>(resolve => githubServer.close(() => resolve())),
        new Promise<void>(resolve => daemonServer.close(() => resolve())),
      ]);
      await fsp.rm(tmp, { recursive: true, force: true });
    },
  };
}

async function withHarness(
  ignoreCommitAuthors: string[],
  fn: (harness: Harness) => Promise<void>,
): Promise<void> {
  const harness = await createHarness(ignoreCommitAuthors);
  try {
    await fn(harness);
  } finally {
    await harness.close();
  }
}

describe('onNewCommit ignoreCommitAuthors', () => {
  it('matches every GitHub/git identity field case-insensitively on polling and deduplicates skipped heads', async t => {
    const cases: Array<{
      name: string;
      configured: string;
      field: string;
      payload: unknown;
    }> = [
      {
        name: 'author.login',
        configured: '  REVIEW-BOT  ',
        field: 'author.login',
        payload: {
          ...nonMatchingCommitPayload(),
          author: { login: 'review-bot' },
        },
      },
      {
        name: 'committer.login',
        configured: 'SYNC-BOT',
        field: 'committer.login',
        payload: {
          ...nonMatchingCommitPayload(),
          committer: { login: 'sync-bot' },
        },
      },
      {
        name: 'commit.author.name with null GitHub author',
        configured: 'review bot',
        field: 'commit.author.name',
        payload: {
          author: null,
          committer: null,
          commit: {
            author: { name: 'Review Bot', email: 'other@example.invalid' },
            committer: { name: 'Alice', email: 'alice@example.invalid' },
          },
        },
      },
      {
        name: 'commit.author.email with null GitHub author',
        configured: 'BOT@EXAMPLE.INVALID',
        field: 'commit.author.email',
        payload: {
          author: null,
          committer: null,
          commit: {
            author: { name: 'Another Name', email: 'bot@example.invalid' },
            committer: { name: 'Alice', email: 'alice@example.invalid' },
          },
        },
      },
      {
        name: 'commit.committer.name with null GitHub committer',
        configured: 'sync bot',
        field: 'commit.committer.name',
        payload: {
          author: null,
          committer: null,
          commit: {
            author: { name: 'Alice', email: 'alice@example.invalid' },
            committer: { name: 'Sync Bot', email: 'other@example.invalid' },
          },
        },
      },
      {
        name: 'commit.committer.email with null GitHub committer',
        configured: 'SYNC@EXAMPLE.INVALID',
        field: 'commit.committer.email',
        payload: {
          author: null,
          committer: null,
          commit: {
            author: { name: 'Alice', email: 'alice@example.invalid' },
            committer: { name: 'Another Name', email: 'sync@example.invalid' },
          },
        },
      },
    ];

    for (const testCase of cases) {
      await t.test(testCase.name, async () => {
        await withHarness([testCase.configured], async harness => {
          harness.setCommitPayload(testCase.payload);
          const result = await harness.watcher.sync();
          assert.equal(result.ok, true);
          assert.equal(result.actions[0]?.action, 'skip_filtered');
          assert.equal(result.actions[0]?.reason, 'ignored_commit_author');
          assert.deepEqual(harness.commitRequests, [
            `/repos/${REPO}/commits/${NEW_HEAD}`,
          ]);
          assert.equal(harness.postedMessages.length, 0);

          const state = await harness.stateStore.load();
          assert.equal(state.prGroups[PR_KEY]?.lastHeadSha, NEW_HEAD);
          const dedupKey = makeEventDedupKey(REPO, PR_NUMBER, NEW_HEAD, 'new_commit', 1);
          assert.ok(Object.hasOwn(state.processedEvents, dedupKey));

          const events = await harness.stateStore.readRecentEvents(20);
          const audit = events.find(event => event.kind === 'pr_new_commit_ignored_author');
          assert.equal(audit?.level, 'info');
          assert.equal(audit?.prNumber, PR_NUMBER);
          assert.equal(audit?.details?.headSha, NEW_HEAD);
          assert.equal(audit?.details?.matchedRuleItem, testCase.configured.trim());
          assert.equal(audit?.details?.matchedField, testCase.field);

          await harness.watcher.sync();
          assert.equal(
            harness.commitRequests.length,
            1,
            'An ignored head must not be fetched again on the next poll',
          );
          assert.equal(harness.postedMessages.length, 0);
        });
      });
    }
  });

  it('applies the same skip and state progression to webhook synchronize events', async () => {
    await withHarness(['BOT@EXAMPLE.INVALID'], async harness => {
      harness.setCommitPayload({
        author: null,
        committer: null,
        commit: {
          author: { name: 'Review Bot', email: 'bot@example.invalid' },
          committer: { name: 'Review Bot', email: 'other@example.invalid' },
        },
      });
      const rawBody = Buffer.from(
        JSON.stringify({
          action: 'synchronize',
          repository: { full_name: REPO },
          pull_request: harness.getRawPr(),
        }),
        'utf8',
      );
      const parsed = verifyAndParseWebhookPayload({
        headers: {
          'content-type': 'application/json',
          'x-github-event': 'pull_request',
          'x-github-delivery': 'delivery-ignore-author-1',
          'x-hub-signature-256': `sha256=${createHmac('sha256', WEBHOOK_SECRET).update(rawBody).digest('hex')}`,
        },
        rawBody,
        webhookEnabled: true,
        webhookSecret: WEBHOOK_SECRET,
        allowedRepoKeys: harness.watcher.getAllowedRepoKeys(),
        dedupCache: harness.watcher.deliveryDedup,
      });
      assert.equal(parsed.status, 202);
      assert.ok(parsed.parsed?.pr);
      const verdict = harness.watcher.enqueueWebhookPrEvent({
        deliveryId: parsed.parsed.deliveryId,
        action: parsed.parsed.action!,
        pr: parsed.parsed.pr,
      });
      assert.deepEqual(verdict, { accepted: true });

      await waitFor(async () => {
        const state = await harness.stateStore.load();
        return Boolean(state.processedDeliveries['delivery-ignore-author-1']);
      });
      const state = await harness.stateStore.load();
      assert.equal(state.prGroups[PR_KEY]?.lastHeadSha, NEW_HEAD);
      assert.equal(state.repos[REPO]?.knownPrs[String(PR_NUMBER)]?.headSha, NEW_HEAD);
      assert.ok(
        Object.hasOwn(
          state.processedEvents,
          makeEventDedupKey(REPO, PR_NUMBER, NEW_HEAD, 'new_commit', 1),
        ),
      );
      assert.equal(harness.commitRequests.length, 1);
      assert.equal(harness.postedMessages.length, 0);

      await harness.watcher.sync();
      assert.equal(harness.commitRequests.length, 1);
      assert.equal(harness.postedMessages.length, 0);
    });
  });

  it('preserves normal notifications with zero lookup for an empty list and exact non-matches', async () => {
    await withHarness([], async harness => {
      const emptyResult = await harness.watcher.sync();
      assert.equal(emptyResult.ok, true);
      assert.equal(emptyResult.actions[0]?.action, 'notify_new_commit');
      assert.equal(harness.commitRequests.length, 0);
      assert.equal(harness.postedMessages.length, 1);

      await harness.reloadIgnoreCommitAuthors(['review-bot']);
      harness.setHeadSha('c'.repeat(40));
      harness.setCommitPayload({
        author: { login: 'review-bot-extra' },
        committer: { login: 'alice' },
        commit: {
          author: { name: 'Review Bot Extended', email: 'other@example.invalid' },
          committer: { name: 'Alice', email: 'alice@example.invalid' },
        },
      });
      const nonMatchResult = await harness.watcher.sync();
      assert.equal(nonMatchResult.ok, true);
      assert.equal(nonMatchResult.actions[0]?.action, 'notify_new_commit');
      assert.equal(harness.commitRequests.length, 1);
      assert.equal(harness.postedMessages.length, 2);
    });
  });

  it('warns and retries a failed lookup without advancing lastHeadSha or processedEvents', async () => {
    await withHarness(['review-bot'], async harness => {
      harness.setCommitStatus(500);
      const failed = await harness.watcher.sync();
      assert.equal(failed.ok, false);
      assert.equal(failed.actions[0]?.action, 'error');
      assert.equal(harness.commitRequests.length, 1);
      assert.equal(harness.postedMessages.length, 0);

      const failedState = await harness.stateStore.load();
      assert.equal(failedState.prGroups[PR_KEY]?.lastHeadSha, OLD_HEAD);
      assert.equal(failedState.repos[REPO]?.knownPrs[String(PR_NUMBER)]?.headSha, OLD_HEAD);
      assert.equal(failedState.repos[REPO]?.etag, undefined);
      assert.ok(
        !Object.hasOwn(
          failedState.processedEvents,
          makeEventDedupKey(REPO, PR_NUMBER, NEW_HEAD, 'new_commit', 1),
        ),
      );
      const failedEvents = await harness.stateStore.readRecentEvents(20);
      assert.ok(
        failedEvents.some(
          event => event.level === 'warn' && event.kind === 'pr_new_commit_author_lookup_failed',
        ),
      );

      harness.setCommitStatus(200);
      const retried = await harness.watcher.sync();
      assert.equal(retried.ok, true);
      assert.equal(retried.actions[0]?.action, 'notify_new_commit');
      assert.equal(harness.commitRequests.length, 2);
      assert.equal(harness.postedMessages.length, 1);
      assert.equal((await harness.stateStore.load()).prGroups[PR_KEY]?.lastHeadSha, NEW_HEAD);
    });
  });

  it('defers on GitHubRateLimitPausedError without a lookup request, warning, or state loss', async () => {
    await withHarness(['review-bot'], async harness => {
      // A healthy core-priority list can complete while the auxiliary non-core
      // identity lookup is paused by the <10% core quota guard.
      harness.setCoreRemaining(400);
      const paused = await harness.watcher.sync();
      assert.equal(paused.ok, true);
      assert.equal(paused.actions[0]?.action, 'skip_rate_limited');
      assert.equal(harness.commitRequests.length, 0);
      assert.equal(harness.postedMessages.length, 0);

      const pausedState = await harness.stateStore.load();
      assert.equal(pausedState.prGroups[PR_KEY]?.lastHeadSha, OLD_HEAD);
      assert.equal(pausedState.repos[REPO]?.lastPollStatus, 'rate_limited');
      assert.ok(
        !Object.hasOwn(
          pausedState.processedEvents,
          makeEventDedupKey(REPO, PR_NUMBER, NEW_HEAD, 'new_commit', 1),
        ),
      );
      const pausedEvents = await harness.stateStore.readRecentEvents(20);
      assert.ok(!pausedEvents.some(event => event.kind === 'pr_new_commit_author_lookup_failed'));

      harness.setCoreRemaining(4990);
      const retried = await harness.watcher.sync();
      assert.equal(retried.ok, true);
      assert.equal(retried.actions[0]?.action, 'notify_new_commit');
      assert.equal(harness.commitRequests.length, 1);
      assert.equal(harness.postedMessages.length, 1);
      assert.equal((await harness.stateStore.load()).prGroups[PR_KEY]?.lastHeadSha, NEW_HEAD);
    });
  });
});
