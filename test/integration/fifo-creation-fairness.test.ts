import { describe, it, expect } from 'bun:test';
import http from 'node:http';
import { createHmac } from 'node:crypto';
import { promises as fsp } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { applyConfigPatch, createDefaultConfig } from '../../src/config/schema.ts';
import { StateStore } from '../../src/state/store.ts';
import { GitHubWatcher } from '../../src/engine/watcher.ts';
import { verifyDaemonIpcHeaders } from '../../src/host/discovery.ts';
import type {
  PluginState,
  PullRequestInfo,
  RepoRule,
  SyncResult,
  TriggerKind,
} from '../../src/types.ts';

const REPO = 'acme/fifo';
const BASE_TS = Date.parse('2026-12-01T00:00:00Z');
const CREATOR_APP = 'cli_creator1';
const KICKOFF_APP = 'cli_reviewer2';

interface RawPr {
  number: number;
  title: string;
  body: string;
  state: 'open' | 'closed';
  draft: boolean;
  merged: boolean;
  html_url: string;
  user: { login: string };
  base: { ref: string; repo: { full_name: string } };
  head: {
    ref: string;
    sha: string;
    repo: { full_name: string; fork: boolean };
  };
  labels: Array<{ name: string }>;
  maintainer_can_modify: boolean;
  created_at: string;
  updated_at: string;
}

interface RawPrOpts {
  number: number;
  ageMin?: number;
  author?: string;
  draft?: boolean;
  state?: 'open' | 'closed';
  headSha?: string;
  updatedAgeMin?: number;
  labels?: string[];
}

function shaFor(number: number): string {
  return String(number).padStart(40, 'a').slice(0, 40);
}

function makeRawPr(opts: RawPrOpts): RawPr {
  const age = opts.ageMin ?? opts.number;
  const created = new Date(BASE_TS + age * 60_000).toISOString();
  const updated = new Date(
    BASE_TS + (opts.updatedAgeMin ?? age) * 60_000,
  ).toISOString();
  return {
    number: opts.number,
    title: `PR #${opts.number}`,
    body: `Body for #${opts.number}`,
    state: opts.state ?? 'open',
    draft: opts.draft === true,
    merged: false,
    html_url: `https://github.com/${REPO}/pull/${opts.number}`,
    user: { login: opts.author ?? 'alice' },
    base: { ref: 'main', repo: { full_name: REPO } },
    head: {
      ref: `feat/pr-${opts.number}`,
      sha: opts.headSha ?? shaFor(opts.number),
      repo: { full_name: REPO, fork: false },
    },
    labels: (opts.labels ?? []).map(name => ({ name })),
    maintainer_can_modify: true,
    created_at: created,
    updated_at: updated,
  };
}

function rawToInfo(raw: RawPr): PullRequestInfo {
  return {
    repo: REPO,
    number: raw.number,
    title: raw.title,
    body: raw.body,
    state: raw.state,
    draft: raw.draft,
    merged: raw.merged,
    htmlUrl: raw.html_url,
    author: raw.user.login,
    baseBranch: 'main',
    headBranch: raw.head.ref,
    headSha: raw.head.sha,
    headRepoFullName: REPO,
    labels: [],
    isFork: false,
    maintainerCanModify: true,
    createdAt: raw.created_at,
    updatedAt: raw.updated_at,
  };
}

interface DaemonCall {
  chatId: string;
  name: string;
  kickoffPrompt: string;
}

interface RuleOverrides {
  denylist?: string[];
  triggerOn?: TriggerKind[];
  ignoreDrafts?: boolean;
  onNewCommit?: boolean;
  onPrClosed?: boolean;
  labelDenylist?: string[];
}

interface HarnessOptions extends RuleOverrides {
  cap?: number;
  nowMs?: number;
}

interface Harness {
  watcher: GitHubWatcher;
  stateStore: StateStore;
  createdGroups: DaemonCall[];
  messages: Array<{ chatId: string; content: string }>;
  sync: () => Promise<SyncResult>;
  reload: (overrides: RuleOverrides) => Promise<void>;
  publish: (prs: RawPr[]) => void;
  markClosed: (number: number, merged?: boolean) => void;
  prInfo: (number: number) => PullRequestInfo;
  advance: (ms: number) => Promise<void>;
  state: () => Promise<PluginState>;
  waitFor: (predicate: (s: PluginState) => boolean, timeoutMs?: number) => Promise<void>;
  createdNumbers: () => number[];
  close: () => Promise<void>;
}

async function createHarness(opts: HarnessOptions = {}): Promise<Harness> {
  const tmp = await fsp.mkdtemp(join(tmpdir(), 'botmux-fifo-'));
  const pluginHome = join(tmp, 'plugin');
  const botmuxHome = join(tmp, 'botmux');
  const dataDir = join(tmp, 'data');
  const daemonsDir = join(dataDir, 'dashboard-daemons');
  await fsp.mkdir(daemonsDir, { recursive: true, mode: 0o700 });
  await fsp.mkdir(botmuxHome, { recursive: true, mode: 0o700 });

  const dashSecret = 'f'.repeat(43);
  await fsp.writeFile(join(botmuxHome, '.dashboard-secret'), `${dashSecret}\n`, {
    mode: 0o600,
  });
  await fsp.writeFile(
    join(botmuxHome, 'bots.json'),
    JSON.stringify([
      { larkAppId: CREATOR_APP, larkAppSecret: 's1', brand: 'feishu' },
      { larkAppId: KICKOFF_APP, larkAppSecret: 's2', brand: 'feishu' },
    ]),
    { mode: 0o600 },
  );

  let nowMs = opts.nowMs ?? 1_796_000_000_000;
  const prStore = new Map<number, RawPr>();
  const openNumbers = new Set<number>();
  const createdGroups: DaemonCall[] = [];
  const messages: Array<{ chatId: string; content: string }> = [];
  const seenNonces = new Map<string, number>();
  let daemonPort = 0;
  let msgCounter = 0;

  const writeHeartbeat = async () => {
    await fsp.writeFile(
      join(daemonsDir, `${CREATOR_APP}.json`),
      JSON.stringify({
        larkAppId: CREATOR_APP,
        ipcPort: daemonPort,
        lastHeartbeat: nowMs,
        resolvedAllowedUsers: [],
      }),
      { mode: 0o600 },
    );
  };

  const ghServer = http.createServer((req, res) => {
    const url = req.url ?? '';
    if (url.startsWith(`/repos/${REPO}/pulls?`)) {
      // Faithfully reproduce GitHub's sort=updated&direction=desc (newest first).
      const open = [...prStore.values()]
        .filter(p => openNumbers.has(p.number) && p.state === 'open')
        .sort((a, b) => {
          if (a.updated_at !== b.updated_at) return b.updated_at < a.updated_at ? -1 : 1;
          return b.number - a.number;
        });
      res.writeHead(200, {
        'Content-Type': 'application/json',
        ETag: '"fifo-etag-v1"',
      });
      res.end(JSON.stringify(open));
      return;
    }
    const single = new RegExp(`^/repos/${REPO}/pulls/(\\d+)$`).exec(url);
    if (single) {
      const pr = prStore.get(Number(single[1]));
      if (!pr) {
        res.writeHead(404);
        res.end('{}');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(pr));
      return;
    }
    res.writeHead(404);
    res.end('{}');
  });

  const daemonServer = http.createServer((req, res) => {
    const ok = verifyDaemonIpcHeaders(
      req.headers,
      dashSecret,
      req.method ?? 'GET',
      req.url ?? '/',
      daemonPort,
      seenNonces,
      nowMs,
    );
    if (!ok) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'unauthorized' }));
      return;
    }
    const chunks: Buffer[] = [];
    req.on('data', c => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    req.on('end', () => {
      const body =
        chunks.length > 0 ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
      const url = req.url ?? '';
      if (req.method === 'GET' && (url === '/api/groups' || url.startsWith('/api/groups?'))) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            chats: createdGroups.map(g => ({
              chatId: g.chatId,
              name: g.name,
              chatStatus: 'normal',
            })),
          }),
        );
        return;
      }
      if (req.method === 'POST' && url === '/api/groups/create') {
        const chatId = `oc_fifo_${createdGroups.length + 1}`;
        const kickoffMessageId = `om_fifo_${createdGroups.length + 1}`;
        createdGroups.push({
          chatId,
          name: body.name ?? '',
          kickoffPrompt: body.kickoffPrompt ?? '',
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            chatId,
            kickoffMessageId,
            kickoffError: null,
          }),
        );
        return;
      }
      const msgMatch = /^\/api\/groups\/(oc_[^/]+)\/messages$/.exec(url);
      if (req.method === 'POST' && msgMatch) {
        const chatId = msgMatch[1]!;
        messages.push({ chatId, content: String(body.content ?? '') });
        msgCounter += 1;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            messageId: `om_fifo_msg_${msgCounter}`,
            chatId,
            requestId: body.requestId,
            replayed: false,
          }),
        );
        return;
      }
      const getMsgMatch = /^\/api\/groups\/(oc_[^/]+)\/messages\/(om_[^/]+)$/.exec(url);
      if (req.method === 'GET' && getMsgMatch) {
        const chatId = getMsgMatch[1]!;
        const group = createdGroups.find(g => g.chatId === chatId);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            messageId: getMsgMatch[2],
            chatId,
            deleted: false,
            text: group?.kickoffPrompt ?? '',
          }),
        );
        return;
      }
      if (req.method === 'POST' && url.endsWith('/top-notice')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(404);
      res.end('{}');
    });
  });

  await Promise.all([
    new Promise<void>(r => ghServer.listen(0, '127.0.0.1', () => r())),
    new Promise<void>(r => daemonServer.listen(0, '127.0.0.1', () => r())),
  ]);
  const ghPort = (ghServer.address() as { port: number }).port;
  daemonPort = (daemonServer.address() as { port: number }).port;
  await writeHeartbeat();

  const ruleOpts: Required<RuleOverrides> = {
    denylist: opts.denylist ?? [],
    triggerOn: opts.triggerOn ?? ['opened', 'ready_for_review'],
    ignoreDrafts: opts.ignoreDrafts ?? true,
    onNewCommit: opts.onNewCommit ?? true,
    onPrClosed: opts.onPrClosed ?? true,
    labelDenylist: opts.labelDenylist ?? [],
  };

  const buildConfig = (): ReturnType<typeof applyConfigPatch> => {
    const rule: RepoRule = {
      id: REPO,
      repo: REPO,
      enabled: true,
      baseBranches: ['main'],
      triggerOn: ruleOpts.triggerOn,
      ignoreDrafts: ruleOpts.ignoreDrafts,
      authorAllowlist: [],
      authorDenylist: ruleOpts.denylist,
      labelAllowlist: [],
      labelDenylist: ruleOpts.labelDenylist,
      creatorBotAppId: CREATOR_APP,
      memberBotAppIds: [KICKOFF_APP],
      kickoffBotAppId: KICKOFF_APP,
      chatMode: 'group',
      groupNameTemplate: 'PR #{{prNumber}} {{repo}} - {{title}}',
      kickoffPromptTemplate: 'Review {{prKey}}.',
      setTopNotice: false,
      postShareLinkToPr: false,
      onNewCommit: ruleOpts.onNewCommit,
      onPrClosed: ruleOpts.onPrClosed,
    };
    return applyConfigPatch(
      createDefaultConfig(),
      {
        github: {
          mode: 'pat',
          apiBaseUrl: `http://127.0.0.1:${ghPort}`,
          pat: 'github_pat_fifoToken1234567890abcdef',
        },
        service: {
          pollIntervalSec: 60,
          maxGroupCreatesPerRepoPerHour: opts.cap ?? 20,
        },
        repos: [rule],
      },
      { allowInsecureLocalApiForTests: true },
    );
  };

  const stateStore = new StateStore(pluginHome);
  const watcher = new GitHubWatcher({
    config: buildConfig(),
    stateStore,
    discovery: { botmuxHome, dataDir, now: () => nowMs },
    allowInsecureLocalApiForTests: true,
    now: () => nowMs,
  });

  const sync = () => watcher.sync();

  return {
    watcher,
    stateStore,
    createdGroups,
    messages,
    sync,
    async reload(overrides) {
      Object.assign(ruleOpts, overrides);
      await watcher.reloadConfig(buildConfig());
    },
    publish(prs) {
      openNumbers.clear();
      for (const pr of prs) {
        prStore.set(pr.number, pr);
        if (pr.state === 'open') openNumbers.add(pr.number);
      }
    },
    markClosed(number, merged = false) {
      const pr = prStore.get(number);
      if (pr) {
        pr.state = 'closed';
        pr.merged = merged;
      }
      openNumbers.delete(number);
    },
    prInfo(number) {
      const pr = prStore.get(number);
      if (!pr) throw new Error(`PR #${number} not published`);
      return rawToInfo(pr);
    },
    async advance(ms) {
      nowMs += ms;
      await writeHeartbeat();
    },
    async state() {
      return stateStore.load();
    },
    async waitFor(predicate, timeoutMs = 4000) {
      const start = Date.now();
      while (Date.now() - start < timeoutMs) {
        if (predicate(await stateStore.load())) return;
        await new Promise(r => setTimeout(r, 20));
      }
      throw new Error('Timed out waiting for state predicate');
    },
    createdNumbers() {
      return createdGroups
        .map(g => /PR #(\d+)/.exec(g.name)?.[1])
        .filter((n): n is string => Boolean(n))
        .map(Number);
    },
    async close() {
      await watcher.stop();
      await new Promise<void>(r => ghServer.close(() => r()));
      await new Promise<void>(r => daemonServer.close(() => r()));
      await fsp.rm(tmp, { recursive: true, force: true });
    },
  };
}

function capNumbers(actions: Array<{ prNumber?: number; action: string }>): number[] {
  return actions
    .filter(a => a.action === 'skip_rate_limited')
    .map(a => a.prNumber ?? -1);
}

describe('P2 FIFO scheduling fairness for per-repo hourly group creation cap', () => {
  it('allocates hourly quota oldest-PR-first across bursts and later rounds', async () => {
    const h = await createHarness({ cap: 2 });
    try {
      await h.publish([]);
      await h.sync(); // baseline: no groups

      const firstBurst = [1, 2, 3, 4, 5].map(n => makeRawPr({ number: n, ageMin: n - 1 }));
      h.publish(firstBurst);

      const poll1 = await h.sync();
      expect(h.createdNumbers(), 'oldest 2 PRs get the first hourly quota').toEqual([1, 2]);
      expect(capNumbers(poll1.actions), 'remaining PRs are deferred in age order').toEqual([
        3, 4, 5,
      ]);
      const st1 = await h.state();
      expect(Object.keys(st1.repos[REPO]!.knownPrs).sort((a, b) => Number(a) - Number(b))).toEqual([
        '1',
        '2',
      ]);

      // A second burst of NEWER PRs arrives while the hourly window is still exhausted.
      h.publish([
        ...firstBurst,
        makeRawPr({ number: 6, ageMin: 6 }),
        makeRawPr({ number: 7, ageMin: 7 }),
      ]);
      const poll2 = await h.sync();
      expect(h.createdNumbers(), 'newer PRs must NOT jump the queue').toEqual([1, 2]);
      expect(capNumbers(poll2.actions), 'oldest pending PRs are evaluated first').toEqual([
        3, 4, 5, 6, 7,
      ]);

      // Window rolls forward: oldest pending (#3, #4) win the refreshed quota.
      await h.advance(3_601_000);
      const poll3 = await h.sync();
      expect(h.createdNumbers()).toEqual([1, 2, 3, 4]);
      expect(capNumbers(poll3.actions)).toEqual([5, 6, 7]);

      await h.advance(3_601_000);
      await h.sync();
      expect(h.createdNumbers()).toEqual([1, 2, 3, 4, 5, 6]);

      await h.advance(3_601_000);
      await h.sync();
      expect(h.createdNumbers()).toEqual([1, 2, 3, 4, 5, 6, 7]);
    } finally {
      await h.close();
    }
  });

  it('new-commit notifications and closed-group cleanup are never blocked by the creation cap', async () => {
    const h = await createHarness({ cap: 1, onNewCommit: true, onPrClosed: true });
    try {
      const oldSha = 'a'.repeat(40);
      const newSha = 'b'.repeat(40);
      await h.stateStore.update(s => {
        const nowIso = new Date(1_796_000_000_000).toISOString();
        s.repos[REPO] = {
          baselineCapturedAt: nowIso,
          filterHash: 'seed-hash',
          knownPrs: {
            '1': { headSha: oldSha, draft: false, state: 'open', updatedAt: nowIso },
          },
          // Hourly quota already consumed, so any new group creation is capped.
          recentCreations: [1_796_000_000_000],
        };
        s.prGroups[`${REPO}#1`] = {
          status: 'active',
          repo: REPO,
          prNumber: 1,
          chatId: 'oc_seed_1',
          groupName: 'PR #1 existing',
          creatorLarkAppId: CREATOR_APP,
          adopted: true,
          kickoffVerified: true,
          topNoticeSet: true,
          lastHeadSha: oldSha,
          createdAt: nowIso,
          updatedAt: nowIso,
        };
      });

      h.publish([
        makeRawPr({ number: 1, ageMin: 0, headSha: newSha }),
        makeRawPr({ number: 2, ageMin: 1 }),
      ]);
      const poll1 = await h.sync();

      const commitAction = poll1.actions.find(a => a.prNumber === 1);
      expect(commitAction?.action, 'existing group commit notification still runs').toBe(
        'notify_new_commit',
      );
      expect(
        h.messages.some(m => m.chatId === 'oc_seed_1' && m.content.includes('commit')),
        'commit follow-up message is delivered despite cap',
      ).toBeTruthy();
      expect(
        poll1.actions.find(a => a.prNumber === 2)?.action,
        'new PR creation still respects the cap',
      ).toBe('skip_rate_limited');

      // PR #1 disappears from the open list -> Case 6 close reconciliation runs
      // independently of the cap and of the deferred PR #2.
      h.publish([makeRawPr({ number: 2, ageMin: 1 })]);
      h.markClosed(1, true);
      const poll2 = await h.sync();

      const closeAction = poll2.actions.find(a => a.prNumber === 1);
      expect(closeAction?.action, 'close cleanup runs despite cap').toBe('notify_pr_closed');
      const st = await h.state();
      expect(st.prGroups[`${REPO}#1`]?.status).toBe('closed');
      expect(
        h.messages.some(m => m.chatId === 'oc_seed_1' && /(merged|closed)/i.test(m.content)),
        'close receipt delivered despite cap',
      ).toBeTruthy();
      expect(poll2.actions.find(a => a.prNumber === 2)?.action).toBe('skip_rate_limited');
    } finally {
      await h.close();
    }
  });

  it('re-enqueues filteredOut PRs FIFO after filterHash change without replaying baseline/draft/closed PRs', async () => {
    const h = await createHarness({ cap: 20, denylist: [] });
    try {
      // Baseline historical PR #1 must never be replayed even after filters loosen.
      h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'alice' })]);
      await h.sync();
      expect(h.createdNumbers()).toEqual([]);

      // Denylist bob/carol/dave; draft PR #5 ignored by ignoreDrafts.
      await h.reload({ denylist: ['bob', 'carol', 'dave'] });
      h.publish([
        makeRawPr({ number: 1, ageMin: 0, author: 'alice' }),
        makeRawPr({ number: 2, ageMin: 1, author: 'bob' }),
        makeRawPr({ number: 3, ageMin: 2, author: 'carol' }),
        makeRawPr({ number: 4, ageMin: 3, author: 'dave' }),
        makeRawPr({ number: 5, ageMin: 4, author: 'alice', draft: true }),
        makeRawPr({ number: 6, ageMin: 5, author: 'dave' }),
      ]);
      const poll2 = await h.sync();
      expect(h.createdNumbers()).toEqual([]);
      expect(
        poll2.actions
          .filter(a => a.action === 'skip_filtered')
          .map(a => a.prNumber)
          .sort((a, b) => (a ?? 0) - (b ?? 0)),
      ).toEqual([2, 3, 4, 5, 6]);

      const st2 = await h.state();
      for (const n of [2, 3, 4, 5, 6]) {
        expect(
          st2.repos[REPO]!.knownPrs[String(n)]?.filteredOut,
          `PR #${n} cursor marked filteredOut`,
        ).toBe(true);
      }
      expect(st2.repos[REPO]!.knownPrs['1']?.filteredOut).toBeUndefined();

      // PR #4 closes while still filtered -> closed cursor keeps the marker, but no group.
      h.publish([
        makeRawPr({ number: 1, ageMin: 0, author: 'alice' }),
        makeRawPr({ number: 2, ageMin: 1, author: 'bob' }),
        makeRawPr({ number: 3, ageMin: 2, author: 'carol' }),
        makeRawPr({ number: 5, ageMin: 4, author: 'alice', draft: true }),
        makeRawPr({ number: 6, ageMin: 5, author: 'dave' }),
      ]);
      await h.sync();
      const st3 = await h.state();
      expect(st3.repos[REPO]!.knownPrs['4']?.state).toBe('closed');
      expect(st3.repos[REPO]!.knownPrs['4']?.filteredOut).toBe(true);
      expect(h.createdNumbers()).toEqual([]);

      // Filter loosens for bob/carol only; dave stays denied; draft #5 stays ignored.
      await h.reload({ denylist: ['dave'] });
      const poll4 = await h.sync();
      expect(h.createdNumbers(), 'allowed filteredOut PRs enter FIFO creation order').toEqual([
        2, 3,
      ]);
      const st4 = await h.state();
      expect(st4.repos[REPO]!.knownPrs['2']?.filteredOut).toBeUndefined();
      expect(st4.repos[REPO]!.knownPrs['3']?.filteredOut).toBeUndefined();
      expect(st4.repos[REPO]!.knownPrs['5']?.filteredOut).toBe(true);
      expect(st4.repos[REPO]!.knownPrs['6']?.filteredOut).toBe(true);
      expect(st4.repos[REPO]!.knownPrs['4']?.state).toBe('closed');
      // Non-relaxed markers (still-draft #5, still-denied #6) are silently held
      // without re-emitting skip actions; only #2/#3 are created.
      expect(
        poll4.actions.some(a => a.prNumber === 5 || a.prNumber === 6),
        'draft #5 and still-denied #6 must not be created or re-queued',
      ).toBe(false);

      // Dave (#4) is closed (absent from open list); baseline #1 and closed #4 never create.
      expect(st4.prGroups[`${REPO}#1`]).toBeUndefined();
      expect(st4.prGroups[`${REPO}#4`]).toBeUndefined();

      // Draft #5 becomes ready in the same poll that removes the last denylist entry.
      await h.reload({ denylist: [] });
      h.publish([
        makeRawPr({ number: 1, ageMin: 0, author: 'alice' }),
        makeRawPr({ number: 2, ageMin: 1, author: 'bob' }),
        makeRawPr({ number: 3, ageMin: 2, author: 'carol' }),
        makeRawPr({ number: 5, ageMin: 4, author: 'alice', draft: false }),
        makeRawPr({ number: 6, ageMin: 5, author: 'dave' }),
      ]);
      await h.sync();
      expect(h.createdNumbers(), 'draft transition and relaxed filter create pending PRs FIFO').toEqual([
        2, 3, 5, 6,
      ]);
      const st5 = await h.state();
      expect(st5.prGroups[`${REPO}#1`]).toBeUndefined();
      expect(st5.prGroups[`${REPO}#4`]).toBeUndefined();
    } finally {
      await h.close();
    }
  });

  it('webhook synchronize preserves filteredOut marker so later filter relaxation re-enqueues', async () => {
    const h = await createHarness({ cap: 20, denylist: ['bob'] });
    try {
      h.publish([]);
      await h.sync(); // baseline

      h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'bob' })]);
      await h.sync(); // denied by denylist
      expect((await h.state()).repos[REPO]!.knownPrs['1']?.filteredOut).toBe(true);

      const newSha = 'f'.repeat(40);
      const updated = makeRawPr({ number: 1, ageMin: 0, author: 'bob', headSha: newSha });
      h.publish([updated]);
      const verdict = h.watcher.enqueueWebhookPrEvent({
        deliveryId: 'delivery-sync-1',
        action: 'synchronize',
        pr: h.prInfo(1),
      });
      expect(verdict.accepted).toBe(true);
      await h.waitFor(
        s => s.repos[REPO]!.knownPrs['1']?.headSha === newSha,
      );
      const afterWebhook = await h.state();
      expect(
        afterWebhook.repos[REPO]!.knownPrs['1']?.filteredOut,
        'synchronize must not wipe the filter-skip marker',
      ).toBe(true);

      await h.reload({ denylist: [] });
      await h.sync();
      expect(h.createdNumbers(), 'webhook-known filtered PR re-enters FIFO queue').toEqual([1]);
    } finally {
      await h.close();
    }
  });

  it('retries filter-relaxed PRs deferred by the hourly cap after the window rolls', async () => {
    const h = await createHarness({ cap: 1, denylist: ['bob', 'carol'] });
    try {
      h.publish([]);
      await h.sync(); // baseline

      h.publish([
        makeRawPr({ number: 1, ageMin: 0, author: 'bob' }),
        makeRawPr({ number: 2, ageMin: 1, author: 'carol' }),
      ]);
      await h.sync(); // both filteredOut
      expect(h.createdNumbers()).toEqual([]);

      // Relax the filter in the same poll that the cap binds: #1 creates, #2 deferred.
      await h.reload({ denylist: [] });
      const poll1 = await h.sync();
      expect(h.createdNumbers()).toEqual([1]);
      expect(capNumbers(poll1.actions)).toEqual([2]);

      // The hash must stay "changed" while a candidate is deferred so the next
      // poll re-evaluates Case 2b even before the hourly window refreshes.
      const heldHash = (await h.state()).repos[REPO]!.filterHash;
      expect(heldHash, 'filterHash not advanced while re-enqueue is deferred').toBeTruthy();

      // Same hour: still capped, #2 is not created and remains retryable.
      const poll2 = await h.sync();
      expect(h.createdNumbers()).toEqual([1]);
      expect(capNumbers(poll2.actions)).toEqual([2]);

      // Window rolls forward -> #2 wins the refreshed quota without another filter edit.
      await h.advance(3_601_000);
      const poll3 = await h.sync();
      expect(h.createdNumbers()).toEqual([1, 2]);
      expect(capNumbers(poll3.actions)).toEqual([]);
      const st = await h.state();
      expect(st.repos[REPO]!.knownPrs['2']?.filteredOut).toBeUndefined();
    } finally {
      await h.close();
    }
  });

  it('ready_for_review-only: webhook ready_for_review marker re-enqueues after denylist relaxation', async () => {
    const h = await createHarness({
      cap: 20,
      triggerOn: ['ready_for_review'],
      denylist: ['bob'],
    });
    try {
      h.publish([]);
      await h.sync(); // baseline

      h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'bob' })]);
      const verdict = h.watcher.enqueueWebhookPrEvent({
        deliveryId: 'delivery-ready-1',
        action: 'ready_for_review',
        pr: h.prInfo(1),
      });
      expect(verdict.accepted).toBe(true);
      await h.waitFor(s => s.repos[REPO]!.knownPrs['1']?.filterSkip?.trigger === 'ready_for_review');

      await h.reload({ denylist: [] });
      await h.sync();
      expect(h.createdNumbers()).toEqual([1]);
      expect((await h.state()).repos[REPO]!.knownPrs['1']?.filteredOut).toBeUndefined();
    } finally {
      await h.close();
    }
  });

  it('ready_for_review-only: polling Case 2 non-draft marker re-enqueues after denylist relaxation', async () => {
    const h = await createHarness({
      cap: 20,
      triggerOn: ['ready_for_review'],
      denylist: ['bob'],
    });
    try {
      h.publish([]);
      await h.sync(); // baseline

      h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'bob' })]);
      await h.sync(); // discovered already-ready PR -> ready_for_review rejection
      const skipped = await h.state();
      expect(skipped.repos[REPO]!.knownPrs['1']?.filterSkip?.trigger).toBe('ready_for_review');
      expect(h.createdNumbers()).toEqual([]);

      await h.reload({ denylist: [] });
      await h.sync();
      expect(h.createdNumbers()).toEqual([1]);
      expect((await h.state()).repos[REPO]!.knownPrs['1']?.filteredOut).toBeUndefined();
    } finally {
      await h.close();
    }
  });

  it('ready_for_review-only: draft->ready marker re-enqueues after denylist relaxation', async () => {
    const h = await createHarness({
      cap: 20,
      triggerOn: ['ready_for_review'],
      ignoreDrafts: true,
      denylist: ['bob'],
    });
    try {
      h.publish([]);
      await h.sync(); // baseline

      // Draft under ready-only: no marker, waits for the ready transition.
      h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'bob', draft: true })]);
      await h.sync();
      expect((await h.state()).repos[REPO]!.knownPrs['1']?.filteredOut).toBeUndefined();

      // Draft -> ready transition is denied by denylist and records the trigger.
      h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'bob', draft: false })]);
      await h.sync();
      const skipped = await h.state();
      expect(skipped.repos[REPO]!.knownPrs['1']?.filterSkip?.trigger).toBe('ready_for_review');
      expect(h.createdNumbers()).toEqual([]);

      await h.reload({ denylist: [] });
      await h.sync();
      expect(h.createdNumbers()).toEqual([1]);
      expect((await h.state()).repos[REPO]!.knownPrs['1']?.filteredOut).toBeUndefined();
    } finally {
      await h.close();
    }
  });

  it('opened-only: lifecycle transition and unrelated hash changes never bypass triggerOn', async () => {
    const h = await createHarness({
      cap: 20,
      triggerOn: ['opened'],
      ignoreDrafts: true,
    });
    try {
      h.publish([]);
      await h.sync(); // baseline

      // Draft opened under opened-only + ignoreDrafts -> draft_ignored marker.
      h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'alice', draft: true })]);
      await h.sync();
      expect(h.createdNumbers()).toEqual([]);
      expect((await h.state()).repos[REPO]!.knownPrs['1']?.filterSkip?.reason).toBe('draft_ignored');

      // Behavior-only hash change (not a creation-filter field) must not re-enqueue.
      await h.reload({ onNewCommit: false });
      await h.sync();
      expect(h.createdNumbers()).toEqual([]);

      // Unrelated denylist entry changes the matcher hash but does not relax the
      // draft gate for this PR while it is still a draft.
      await h.reload({ denylist: ['unrelated-author'] });
      await h.sync();
      expect(h.createdNumbers()).toEqual([]);
      expect((await h.state()).repos[REPO]!.knownPrs['1']?.filteredOut).toBe(true);

      // Draft -> ready under opened-only: ready_for_review is disabled, so the
      // draft-era marker is cleared and no group is created.
      h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'alice', draft: false })]);
      await h.sync();
      expect(h.createdNumbers()).toEqual([]);
      const afterReady = await h.state();
      expect(afterReady.repos[REPO]!.knownPrs['1']?.filteredOut).toBeUndefined();

      // Further unrelated behavior/filter hash changes must not retroactively create.
      await h.reload({ onPrClosed: false });
      await h.sync();
      expect(h.createdNumbers()).toEqual([]);
      expect(afterReady.prGroups[`${REPO}#1`]).toBeUndefined();
    } finally {
      await h.close();
    }
  });

  it('opened-only: same-poll ready transition + filtersChanged fall-through does not create', async () => {
    const h = await createHarness({
      cap: 20,
      triggerOn: ['opened'],
      ignoreDrafts: true,
    });
    try {
      h.publish([]);
      await h.sync(); // baseline

      h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'alice', draft: true })]);
      await h.sync(); // draft_ignored marker

      // Change an unrelated filter AND transition draft->ready in the same poll.
      await h.reload({ denylist: ['unrelated-author'] });
      h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'alice', draft: false })]);
      await h.sync();

      expect(h.createdNumbers()).toEqual([]);
      const st = await h.state();
      expect(st.prGroups[`${REPO}#1`]).toBeUndefined();
      expect(st.repos[REPO]!.knownPrs['1']?.filteredOut).toBeUndefined();
    } finally {
      await h.close();
    }
  });

  it('does not re-enqueue on PR label-state change paired with an unrelated filter hash change', async () => {
    const h = await createHarness({
      cap: 20,
      labelDenylist: ['wip'],
    });
    try {
      h.publish([]);
      await h.sync(); // baseline

      // Blocked by labelDenylist; marker snapshots the 'wip' label state.
      h.publish([makeRawPr({ number: 1, ageMin: 0, labels: ['wip'] })]);
      await h.sync();
      expect(h.createdNumbers()).toEqual([]);
      expect((await h.state()).repos[REPO]!.knownPrs['1']?.filterSkip?.reason).toBe(
        'label_in_denylist',
      );

      // The PR removes the blocking label itself and an unrelated author filter
      // changes in the same poll: the old PR state would still be blocked, so the
      // rule did not genuinely relax this skip and no group may be created.
      await h.reload({ denylist: ['unrelated-author'] });
      h.publish([makeRawPr({ number: 1, ageMin: 0, labels: [] })]);
      await h.sync();
      expect(h.createdNumbers()).toEqual([]);
      expect((await h.state()).repos[REPO]!.knownPrs['1']?.filteredOut).toBe(true);

      // Genuine relaxation of the label filter re-evaluates the snapshot and creates.
      await h.reload({ labelDenylist: [] });
      await h.sync();
      expect(h.createdNumbers()).toEqual([1]);
      expect((await h.state()).repos[REPO]!.knownPrs['1']?.filteredOut).toBeUndefined();
    } finally {
      await h.close();
    }
  });

  async function createReadyOnlyHarness(denylist: string[]): Promise<Harness> {
    const h = await createHarness({
      cap: 20,
      triggerOn: ['ready_for_review'],
      denylist,
    });
    h.publish([]);
    await h.sync(); // baseline
    return h;
  }

  function sendWebhook(h: Harness, action: string, delivery: string): void {
    const verdict = h.watcher.enqueueWebhookPrEvent({
      deliveryId: delivery,
      action,
      pr: h.prInfo(1),
    });
    expect(verdict.accepted).toBe(true);
  }

  it('ready-only opened webhook and polling first discovery agree with empty filters', async () => {
    const viaWebhook = await createReadyOnlyHarness([]);
    const viaPoll = await createReadyOnlyHarness([]);
    try {
      viaWebhook.publish([makeRawPr({ number: 1, ageMin: 0, author: 'alice' })]);
      sendWebhook(viaWebhook, 'opened', 'deliv-open-empty-wh');
      await viaWebhook.waitFor(
        s => s.prGroups[`${REPO}#1`]?.status === 'active',
      );
      expect(viaWebhook.createdNumbers()).toEqual([1]);

      viaPoll.publish([makeRawPr({ number: 1, ageMin: 0, author: 'alice' })]);
      await viaPoll.sync();
      expect(viaPoll.createdNumbers()).toEqual([1]);
    } finally {
      await viaWebhook.close();
      await viaPoll.close();
    }
  });

  it('ready-only opened webhook deny marker matches polling and re-enqueues after relaxation', async () => {
    const viaWebhook = await createReadyOnlyHarness(['bob']);
    const viaPoll = await createReadyOnlyHarness(['bob']);
    try {
      viaWebhook.publish([makeRawPr({ number: 1, ageMin: 0, author: 'bob' })]);
      sendWebhook(viaWebhook, 'opened', 'deliv-open-deny-wh');
      await viaWebhook.waitFor(
        s => s.repos[REPO]!.knownPrs['1']?.filterSkip?.trigger === 'ready_for_review',
      );
      await viaWebhook.reload({ denylist: [] });
      await viaWebhook.sync();
      expect(viaWebhook.createdNumbers()).toEqual([1]);
      expect(
        (await viaWebhook.state()).repos[REPO]!.knownPrs['1']?.filteredOut,
      ).toBeUndefined();

      viaPoll.publish([makeRawPr({ number: 1, ageMin: 0, author: 'bob' })]);
      await viaPoll.sync();
      expect(viaPoll.createdNumbers()).toEqual([]);
      expect(
        (await viaPoll.state()).repos[REPO]!.knownPrs['1']?.filterSkip?.trigger,
      ).toBe('ready_for_review');
      await viaPoll.reload({ denylist: [] });
      await viaPoll.sync();
      expect(viaPoll.createdNumbers()).toEqual([1]);
    } finally {
      await viaWebhook.close();
      await viaPoll.close();
    }
  });

  it('ready-only close/reopen preserves the ready marker via webhook and polling', async () => {
    for (const entry of ['webhook', 'poll'] as const) {
      const h = await createReadyOnlyHarness(['bob']);
      try {
        h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'bob' })]);
        if (entry === 'webhook') {
          sendWebhook(h, 'ready_for_review', `deliv-ready-${entry}`);
          await h.waitFor(
            s => s.repos[REPO]!.knownPrs['1']?.filterSkip?.trigger === 'ready_for_review',
          );
        } else {
          await h.sync();
          expect(
            (await h.state()).repos[REPO]!.knownPrs['1']?.filterSkip?.trigger,
          ).toBe('ready_for_review');
        }

        // Close while denied: cursor becomes closed but marker is preserved.
        h.markClosed(1);
        if (entry === 'webhook') {
          sendWebhook(h, 'closed', `deliv-closed-${entry}`);
          await h.waitFor(
            s => s.repos[REPO]!.knownPrs['1']?.state === 'closed' &&
              s.repos[REPO]!.knownPrs['1']?.filteredOut === true,
          );
        } else {
          await h.sync();
          const closed = await h.state();
          expect(closed.repos[REPO]!.knownPrs['1']?.state).toBe('closed');
          expect(closed.repos[REPO]!.knownPrs['1']?.filteredOut).toBe(true);
        }

        // Reopen while still denied: ready trigger marker must survive (webhook
        // must not clear it via a disabled 'opened' evaluation).
        h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'bob' })]);
        if (entry === 'webhook') {
          sendWebhook(h, 'reopened', `deliv-reopen-${entry}`);
          await h.waitFor(
            s => s.repos[REPO]!.knownPrs['1']?.state === 'open' &&
              s.repos[REPO]!.knownPrs['1']?.filterSkip?.trigger === 'ready_for_review',
          );
        } else {
          await h.sync();
          const reopened = await h.state();
          expect(reopened.repos[REPO]!.knownPrs['1']?.state).toBe('open');
          expect(reopened.repos[REPO]!.knownPrs['1']?.filterSkip?.trigger).toBe(
            'ready_for_review',
          );
        }

        // Relax denylist -> both entries create via Case 2b with the ready trigger.
        await h.reload({ denylist: [] });
        await h.sync();
        expect(h.createdNumbers(), `${entry} entry creates after reopen + relaxation`).toEqual([1]);
        expect((await h.state()).repos[REPO]!.knownPrs['1']?.filteredOut).toBeUndefined();
      } finally {
        await h.close();
      }
    }
  });

  it('ready-only draft reopen preserves the prior ready marker when no trigger applies', async () => {
    const h = await createReadyOnlyHarness(['bob']);
    try {
      // Ready marker exists while the PR is non-draft.
      h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'bob' })]);
      sendWebhook(h, 'ready_for_review', 'deliv-ready-draft-reopen');
      await h.waitFor(
        s => s.repos[REPO]!.knownPrs['1']?.filterSkip?.trigger === 'ready_for_review',
      );

      // PR converts back to draft; polling keeps the marker but updates draft state.
      h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'bob', draft: true })]);
      await h.sync();

      // Close then reopen while still draft: selectDiscoveryTrigger is undefined,
      // so the webhook must PRESERVE the marker instead of clearing it.
      h.markClosed(1);
      sendWebhook(h, 'closed', 'deliv-closed-draft-reopen');
      await h.waitFor(s => s.repos[REPO]!.knownPrs['1']?.state === 'closed');
      h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'bob', draft: true })]);
      sendWebhook(h, 'reopened', 'deliv-reopened-draft-reopen');
      await h.waitFor(
        s =>
          s.repos[REPO]!.knownPrs['1']?.state === 'open' &&
          s.repos[REPO]!.knownPrs['1']?.filterSkip?.trigger === 'ready_for_review',
      );

      // Becoming ready after denylist relaxation creates via Case 3.
      await h.reload({ denylist: [] });
      h.publish([makeRawPr({ number: 1, ageMin: 0, author: 'bob', draft: false })]);
      await h.sync();
      expect(h.createdNumbers()).toEqual([1]);
    } finally {
      await h.close();
    }
  });
});
