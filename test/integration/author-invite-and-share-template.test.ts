import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { promises as fsp } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import type { PluginConfig, PullRequestInfo, RepoRule } from '../../src/types.ts';
import { StateStore } from '../../src/state/store.ts';
import { GitHubClient } from '../../src/github/client.ts';
import { HostBridge, isPrGroupComplete, makeShareLinkCommentMarker } from '../../src/host/bridge.ts';
import { LarkOpenApiClient } from '../../src/host/lark.ts';
import { verifyDaemonIpcHeaders } from '../../src/host/discovery.ts';
import { GitHubWatcher } from '../../src/engine/watcher.ts';
import type { SubprocessExecFn } from '../../src/host/author-invite.ts';

const rootDir = resolve(import.meta.dirname, '..', '..');

function makePr(overrides: Partial<PullRequestInfo> = {}): PullRequestInfo {
  const number = overrides.number ?? 10;
  const repo = overrides.repo ?? 'acme/demo-repo';
  return {
    repo,
    number,
    title: overrides.title ?? `Feature PR #${number}`,
    body: 'Body text',
    state: 'open',
    draft: false,
    merged: false,
    htmlUrl: `https://github.com/${repo}/pull/${number}`,
    author: overrides.author ?? 'AliceDev',
    baseBranch: 'main',
    headBranch: `feat/pr-${number}`,
    headSha: overrides.headSha ?? 'a'.repeat(40),
    headRepoFullName: repo,
    labels: [],
    isFork: false,
    maintainerCanModify: true,
    createdAt: '2026-12-01T00:00:00Z',
    updatedAt: '2026-12-01T01:00:00Z',
    ...overrides,
  };
}

function makeRawGhPr(pr: PullRequestInfo) {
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
      repo: { full_name: pr.repo, fork: false },
    },
    labels: [],
    maintainer_can_modify: true,
    created_at: pr.createdAt,
    updated_at: pr.updatedAt,
  };
}

function makeDocxBlocks(rows: Array<[string, string[]]>): unknown[] {
  const cells: string[] = [];
  const blocks: unknown[] = [];
  rows.forEach(([ghText, mentions], r) => {
    const c0 = `c_${r}_0`;
    const c1 = `c_${r}_1`;
    const p0 = `p_${r}_0`;
    const p1 = `p_${r}_1`;
    cells.push(c0, c1);
    blocks.push(
      { block_id: c0, children: [p0] },
      { block_id: p0, text: { elements: [{ text_run: { content: ghText } }] } },
      { block_id: c1, children: [p1] },
      {
        block_id: p1,
        text: { elements: mentions.map(uid => ({ mention_user: { user_id: uid } })) },
      },
    );
  });
  blocks.unshift({
    block_id: 'tbl_1',
    table: {
      cells,
      property: {
        column_size: 2,
        merge_info: Array.from({ length: cells.length }, () => ({ row_span: 1, col_span: 1 })),
      },
    },
  });
  return blocks;
}

function makeRule(overrides: Partial<RepoRule> = {}): RepoRule {
  return {
    id: 'acme/demo-repo',
    repo: 'acme/demo-repo',
    enabled: true,
    baseBranches: [],
    triggerOn: ['opened', 'ready_for_review'],
    ignoreDrafts: true,
    authorAllowlist: [],
    authorDenylist: [],
    labelAllowlist: [],
    labelDenylist: [],
    creatorBotAppId: 'cli_creator_1',
    memberBotAppIds: ['cli_reviewer_2'],
    kickoffBotAppId: 'cli_reviewer_2',
    chatMode: 'group',
    groupNameTemplate: '{{repoName}}#{{prNumber}} {{title}}',
    kickoffPromptTemplate: 'Review {{repo}}#{{prNumber}}.',
    setTopNotice: true,
    postShareLinkToPr: true,
    shareLinkCommentTemplate:
      '你好 @{{author}}，{{repoName}}#{{prNumber}} 评审群已建：{{shareLink}}\n贡献者名单：https://docs.example.com/contributors',
    onNewCommit: true,
    onPrClosed: false,
    ...overrides,
  };
}

async function waitFor(pred: () => Promise<boolean> | boolean, timeoutMs = 4000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await pred()) return;
    await new Promise(r => setTimeout(r, 15));
  }
  throw new Error(`Timed out after ${timeoutMs}ms`);
}

describe('PR author auto-invite & custom share-link comment template end-to-end', () => {
  it('handles already, invited (skip comment), skipShareLinkCommentWhenInGroup=false, conflict fail-closed, not_in_roster, 232028 external failure fallback, and IPC share-link fetch', async () => {
    const tmp = await fsp.mkdtemp(join(tmpdir(), 'botmux-gh-author-invite-'));
    const pluginHome = join(tmp, 'plugin-home');
    const botmuxHome = join(tmp, 'botmux-home');
    const dataDir = join(tmp, 'data');
    const daemonsDir = join(dataDir, 'dashboard-daemons');
    await fsp.mkdir(daemonsDir, { recursive: true, mode: 0o700 });
    await fsp.mkdir(botmuxHome, { recursive: true, mode: 0o700 });

    const dashSecret = 'k'.repeat(43);
    await fsp.writeFile(join(botmuxHome, '.dashboard-secret'), `${dashSecret}\n`, { mode: 0o600 });
    await fsp.writeFile(
      join(botmuxHome, 'bots.json'),
      JSON.stringify([
        { larkAppId: 'cli_creator_1', larkAppSecret: 'sec_creator', brand: 'feishu', name: 'Creator' },
        { larkAppId: 'cli_reviewer_2', larkAppSecret: 'sec_reviewer', brand: 'feishu', name: 'Reviewer' },
      ]),
      { mode: 0o600 },
    );

    const commentsByPr = new Map<number, Array<{ id: number; body: string }>>();
    let nextCommentId = 1;
    const githubServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', c => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
      req.on('end', () => {
        const listMatch = /^\/repos\/acme\/demo-repo\/issues\/(\d+)\/comments/.exec(req.url ?? '');
        if (req.method === 'GET' && listMatch) {
          const prNum = Number(listMatch[1]);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(commentsByPr.get(prNum) ?? []));
          return;
        }
        if (req.method === 'POST' && listMatch) {
          const prNum = Number(listMatch[1]);
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { body: string };
          const list = commentsByPr.get(prNum) ?? [];
          const entry = { id: nextCommentId++, body: body.body };
          list.push(entry);
          commentsByPr.set(prNum, list);
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(entry));
          return;
        }
        const singleCommentMatch = /^\/repos\/acme\/demo-repo\/issues\/comments\/(\d+)$/.exec(req.url ?? '');
        if (req.method === 'GET' && singleCommentMatch) {
          const id = Number(singleCommentMatch[1]);
          for (const list of commentsByPr.values()) {
            const hit = list.find(c => c.id === id);
            if (hit) {
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify(hit));
              return;
            }
          }
        }
        res.writeHead(404);
        res.end('{}');
      });
    });

    let daemonPort = 0;
    const seenNonces = new Map<string, number>();
    let chatSeq = 0;
    let omitCreateShareLink = false;
    let ipcShareLinkCalls = 0;
    const storedChats = new Map<string, { name: string; kickoff: string }>();

    const daemonServer = http.createServer((req, res) => {
      verifyDaemonIpcHeaders(req.headers, dashSecret, req.method ?? 'GET', req.url ?? '/', daemonPort, seenNonces);
      const chunks: Buffer[] = [];
      req.on('data', c => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
      req.on('end', () => {
        const body = chunks.length > 0 ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
        if (req.method === 'GET' && req.url === '/api/groups') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              chats: Array.from(storedChats.entries()).map(([chatId, info]) => ({
                chatId,
                name: info.name,
                chatStatus: 'normal',
              })),
            }),
          );
          return;
        }
        if (req.method === 'POST' && req.url === '/api/groups/create') {
          const chatId = `oc_pr_${++chatSeq}`;
          storedChats.set(chatId, { name: body.name, kickoff: body.kickoffPrompt ?? '' });
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              chatId,
              shareLink: omitCreateShareLink
                ? null
                : `https://applink.feishu.cn/client/chat/open?openChatId=${chatId}`,
              kickoffMessageId: `om_kick_${chatSeq}`,
            }),
          );
          return;
        }
        const readMsg = /^\/api\/groups\/(oc_[^/]+)\/messages\/(om_[^/]+)$/.exec(req.url ?? '');
        if (req.method === 'GET' && readMsg) {
          const chat = storedChats.get(readMsg[1]!);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              messageId: readMsg[2],
              chatId: readMsg[1],
              deleted: false,
              text: chat?.kickoff ?? '',
            }),
          );
          return;
        }
        const topMatch = /^\/api\/groups\/(oc_[^/]+)\/top-notice$/.exec(req.url ?? '');
        if (req.method === 'POST' && topMatch) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        const linkMatch = /^\/api\/groups\/(oc_[^/]+)\/share-link$/.exec(req.url ?? '');
        if (req.method === 'POST' && linkMatch) {
          ipcShareLinkCalls++;
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              shareLink: `https://applink.feishu.cn/client/chat/open?openChatId=${linkMatch[1]}&src=ipc`,
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end('{}');
      });
    });

    await Promise.all([
      new Promise<void>(r => githubServer.listen(0, '127.0.0.1', () => r())),
      new Promise<void>(r => daemonServer.listen(0, '127.0.0.1', () => r())),
    ]);
    const ghPort = (githubServer.address() as { port: number }).port;
    daemonPort = (daemonServer.address() as { port: number }).port;

    await fsp.writeFile(
      join(daemonsDir, 'cli_creator_1.json'),
      JSON.stringify({
        larkAppId: 'cli_creator_1',
        ipcPort: daemonPort,
        lastHeartbeat: Date.now(),
        resolvedAllowedUsers: ['ou_owner_1'],
      }),
      { mode: 0o600 },
    );

    // Simulated chat membership and lark-cli user API
    const chatMembers = new Map<string, Array<{ member_id: string; name: string }>>();
    const invitePosts: Array<{ chatId: string; idList: string[] }> = [];

    const docxBlocks = makeDocxBlocks([
      ['GitHub', []],
      ['https://github.com/AlreadyUser', ['ou_test_already']],
      ['https://github.com/InviteUser', ['ou_test_invite']],
      ['https://github.com/ExternalUser', ['ou_test_external']],
      ['https://github.com/ConflictUser', ['ou_test_c1']],
      ['https://github.com/conflictuser', ['ou_test_c2']],
    ]);

    const mockLarkCliExec: SubprocessExecFn = async (_bin, args, opts) => {
      const apiIdx = args.indexOf('api');
      const method = args[apiIdx + 1];
      const path = args[apiIdx + 2] ?? '';
      assert.ok(args.includes('--as') && args.includes('user'));

      if (method === 'GET' && path === '/open-apis/docx/v1/documents/doc_test_123/blocks') {
        return {
          exitCode: 0,
          stdout: JSON.stringify({ ok: true, data: { items: docxBlocks, has_more: false } }),
          stderr: '',
        };
      }
      const memberMatch = /^\/open-apis\/im\/v1\/chats\/(oc_[^/]+)\/members$/.exec(path);
      if (memberMatch && method === 'GET') {
        const chatId = memberMatch[1]!;
        const list = chatMembers.get(chatId) ?? [];
        return {
          exitCode: 0,
          stdout: JSON.stringify({ ok: true, data: { items: list, has_more: false } }),
          stderr: '',
        };
      }
      if (memberMatch && method === 'POST') {
        const chatId = memberMatch[1]!;
        const payload = JSON.parse(opts.stdin ?? '{}') as { id_list: string[] };
        assert.equal(payload.id_list.length, 1, 'Author invite MUST send an isolated single-ID call');
        invitePosts.push({ chatId, idList: payload.id_list });
        const targetId = payload.id_list[0]!;
        if (targetId === 'ou_test_external') {
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              ok: false,
              error: { code: 232028, message: 'external member cannot be added directly' },
            }),
            stderr: '',
          };
        }
        const list = chatMembers.get(chatId) ?? [];
        list.push({ member_id: targetId, name: 'Invited Author' });
        chatMembers.set(chatId, list);
        return {
          exitCode: 0,
          stdout: JSON.stringify({ ok: true, data: { invalid_id_list: [] } }),
          stderr: '',
        };
      }
      return { exitCode: 1, stdout: '', stderr: `unexpected lark-cli call: ${method} ${path}` };
    };

    try {
      const stateStore = new StateStore(pluginHome);
      const ghClient = new GitHubClient({
        auth: {
          mode: 'pat',
          apiBaseUrl: `http://127.0.0.1:${ghPort}`,
          pat: 'github_pat_authorInviteTestToken1234567890',
          app: { appId: '', installationId: '' },
        },
        allowInsecureLocalForTests: true,
      });
      const bridge = new HostBridge({
        stateStore,
        discovery: { botmuxHome, dataDir },
        larkCliExec: mockLarkCliExec,
        sleep: async () => {},
      });

      const baseRule = makeRule({
        authorInvite: {
          enabled: true,
          onNewCommit: true,
          skipShareLinkCommentWhenInGroup: true,
          larkDocxTable: { documentId: 'doc_test_123', cacheTtlSec: 300 },
          inviter: { mode: 'lark_cli_user', readbackDelayMs: 0 },
        },
      });

      // 1. Author ALREADY in group -> 0 invite POSTs, 0 PR comments, group active & complete
      chatMembers.set('oc_pr_1', [{ member_id: 'ou_test_already', name: 'Already Author' }]);
      const resAlready = await bridge.ensurePrReviewGroup({
        rule: baseRule,
        pr: makePr({ number: 1, author: 'alreadyuser' }),
        githubClient: ghClient,
      });
      assert.equal(resAlready.record.status, 'active');
      assert.equal(resAlready.record.authorInvite?.status, 'already');
      assert.equal(resAlready.record.shareLinkSkippedReason, 'author_in_group');
      assert.equal(resAlready.record.shareLinkPosted, undefined);
      assert.equal(isPrGroupComplete(resAlready.record, baseRule), true);
      assert.equal(invitePosts.length, 0);
      assert.equal((commentsByPr.get(1) ?? []).length, 0, 'Must skip PR share-link comment when author is already in group');

      // 2. Author INVITED successfully + readback confirmed -> 1 isolated single-ID POST, 0 PR comments
      const resInvited = await bridge.ensurePrReviewGroup({
        rule: baseRule,
        pr: makePr({ number: 2, author: 'INVITEUSER' }),
        githubClient: ghClient,
      });
      assert.equal(resInvited.record.status, 'active');
      assert.equal(resInvited.record.authorInvite?.status, 'invited');
      assert.equal(resInvited.record.authorInvite?.openId, 'ou_test_invite');
      assert.equal(resInvited.record.shareLinkSkippedReason, 'author_in_group');
      assert.equal(isPrGroupComplete(resInvited.record, baseRule), true);
      assert.equal(invitePosts.length, 1);
      assert.deepEqual(invitePosts[0]!.idList, ['ou_test_invite']);
      assert.equal((commentsByPr.get(2) ?? []).length, 0, 'Must skip PR share-link comment when author invite confirmed');

      // 3. skipShareLinkCommentWhenInGroup=false -> invites AND posts custom share-link comment
      const ruleNoSkip = makeRule({
        authorInvite: {
          ...baseRule.authorInvite!,
          skipShareLinkCommentWhenInGroup: false,
        },
      });
      const resInvitedWithComment = await bridge.ensurePrReviewGroup({
        rule: ruleNoSkip,
        pr: makePr({ number: 3, author: 'InviteUser' }),
        githubClient: ghClient,
      });
      assert.equal(resInvitedWithComment.record.authorInvite?.status, 'invited');
      assert.equal(resInvitedWithComment.record.shareLinkPosted, true);
      const pr3Comments = commentsByPr.get(3) ?? [];
      assert.equal(pr3Comments.length, 1);
      assert.ok(pr3Comments[0]!.body.includes('你好 @InviteUser，demo-repo#3 评审群已建：'));
      assert.ok(pr3Comments[0]!.body.includes('https://docs.example.com/contributors'));
      assert.ok(pr3Comments[0]!.body.includes(makeShareLinkCommentMarker(resInvitedWithComment.record.chatId!)));

      // 4. Roster CONFLICT -> fail-closed: ZERO invite POSTs, ZERO PR comments, conflict in state + events.jsonl
      const invitesBeforeConflict = invitePosts.length;
      const resConflict = await bridge.ensurePrReviewGroup({
        rule: baseRule,
        pr: makePr({ number: 4, author: 'ConflictUser' }),
        githubClient: ghClient,
      });
      assert.equal(resConflict.record.status, 'active');
      assert.equal(resConflict.record.authorInvite?.status, 'conflict');
      assert.equal(resConflict.record.shareLinkSkippedReason, 'author_conflict');
      assert.equal(isPrGroupComplete(resConflict.record, baseRule), true);
      assert.equal(invitePosts.length, invitesBeforeConflict, 'Conflict must NEVER invoke invite POST');
      assert.equal((commentsByPr.get(4) ?? []).length, 0, 'Conflict must NEVER post PR comment');
      const eventsAfterConflict = await stateStore.readRecentEvents(20);
      assert.ok(
        eventsAfterConflict.some(
          ev => ev.level === 'warn' && ev.kind === 'author_invite_conflict' && ev.prNumber === 4,
        ),
      );

      // 5. Author NOT_IN_ROSTER -> falls back to custom share-link PR comment (and idempotent on repeat)
      const resNotInRoster = await bridge.ensurePrReviewGroup({
        rule: baseRule,
        pr: makePr({ number: 5, author: 'unknown-dev' }),
        githubClient: ghClient,
      });
      assert.equal(resNotInRoster.record.authorInvite?.status, 'not_in_roster');
      assert.equal(resNotInRoster.record.shareLinkPosted, true);
      const pr5Comments = commentsByPr.get(5) ?? [];
      assert.equal(pr5Comments.length, 1);
      assert.ok(pr5Comments[0]!.body.includes('你好 @unknown-dev，demo-repo#5 评审群已建：'));
      assert.ok(pr5Comments[0]!.body.includes(makeShareLinkCommentMarker(resNotInRoster.record.chatId!)));

      // 6. External member invite failure (code 232028) + null shareLink on /create -> fetches via IPC /share-link and falls back to PR comment!
      omitCreateShareLink = true;
      const resExternalFail = await bridge.ensurePrReviewGroup({
        rule: baseRule,
        pr: makePr({ number: 6, author: 'ExternalUser' }),
        githubClient: ghClient,
      });
      assert.equal(resExternalFail.record.status, 'active');
      assert.equal(resExternalFail.record.authorInvite?.status, 'failed');
      assert.equal(resExternalFail.record.authorInvite?.code, 232028);
      assert.equal(resExternalFail.record.shareLinkPosted, true);
      assert.equal(ipcShareLinkCalls, 1, 'Must fetch missing shareLink via daemon IPC /share-link');
      const pr6Comments = commentsByPr.get(6) ?? [];
      assert.equal(pr6Comments.length, 1);
      assert.ok(pr6Comments[0]!.body.includes('&src=ipc'));
      assert.ok(pr6Comments[0]!.body.includes(makeShareLinkCommentMarker(resExternalFail.record.chatId!)));

      // 7. lark_user_unavailable (no requesting user in callerless env) -> falls back to PR share-link comment cleanly!
      omitCreateShareLink = false;
      const unavailableBridge = new HostBridge({
        stateStore,
        discovery: { botmuxHome, dataDir },
        larkCliExec: async () => ({
          exitCode: 1,
          stdout: '',
          stderr: 'No current requesting user; authorization required',
        }),
        sleep: async () => {},
      });
      const resNoUser = await unavailableBridge.ensurePrReviewGroup({
        rule: baseRule,
        pr: makePr({ number: 7, author: 'InviteUser' }),
        githubClient: ghClient,
      });
      assert.equal(resNoUser.record.status, 'active');
      assert.equal(resNoUser.record.authorInvite?.status, 'failed');
      assert.equal(resNoUser.record.authorInvite?.code, 'lark_user_unavailable');
      assert.equal(resNoUser.record.shareLinkPosted, true);
      assert.equal((commentsByPr.get(7) ?? []).length, 1);

      // 8. Real group_setup with transient stderr EOF persists the first 3-minute retry tier,
      // remains active, and still performs the idempotent share-link fallback.
      const groupSetupNow = Date.now();
      const transientSetupBridge = new HostBridge({
        stateStore,
        discovery: { botmuxHome, dataDir },
        now: () => groupSetupNow,
        larkCliExec: async () => ({
          exitCode: 1,
          stdout: '',
          stderr: JSON.stringify({
            ok: false,
            error: {
              type: 'network',
              subtype: 'unexpected_eof',
              code: 'NETWORK_EOF',
              message: 'unexpected EOF while reading response',
            },
          }),
        }),
        sleep: async () => {},
      });
      const resTransientSetup = await transientSetupBridge.ensurePrReviewGroup({
        rule: baseRule,
        pr: makePr({ number: 8, author: 'InviteUser' }),
        githubClient: ghClient,
      });
      assert.equal(resTransientSetup.record.status, 'active');
      assert.equal(resTransientSetup.record.authorInvite?.status, 'failed');
      assert.equal(resTransientSetup.record.authorInvite?.code, 'NETWORK_EOF');
      assert.equal(resTransientSetup.record.authorInvite?.retryCount, 0);
      assert.equal(
        resTransientSetup.record.authorInvite?.nextRetryAt,
        new Date(groupSetupNow + 3 * 60_000).toISOString(),
      );
      assert.equal(resTransientSetup.record.shareLinkPosted, true);
      assert.equal((commentsByPr.get(8) ?? []).length, 1);
    } finally {
      await Promise.all([
        new Promise<void>(r => githubServer.close(() => r())),
        new Promise<void>(r => daemonServer.close(() => r())),
      ]);
      await fsp.rm(tmp, { recursive: true, force: true });
    }
  });

  it('supports creator_bot inviter mode via Feishu Open Platform API (readback confirm + 232024 failure fallback)', async () => {
    const tmp = await fsp.mkdtemp(join(tmpdir(), 'botmux-gh-creator-bot-invite-'));
    const pluginHome = join(tmp, 'plugin-home');
    const botmuxHome = join(tmp, 'botmux-home');
    const dataDir = join(tmp, 'data');
    const daemonsDir = join(dataDir, 'dashboard-daemons');
    await fsp.mkdir(daemonsDir, { recursive: true, mode: 0o700 });
    await fsp.mkdir(botmuxHome, { recursive: true, mode: 0o700 });

    const dashSecret = 'c'.repeat(43);
    await fsp.writeFile(join(botmuxHome, '.dashboard-secret'), `${dashSecret}\n`, { mode: 0o600 });
    await fsp.writeFile(
      join(botmuxHome, 'bots.json'),
      JSON.stringify([
        { larkAppId: 'cli_creator_1', larkAppSecret: 'sec_creator', brand: 'feishu', name: 'Creator' },
      ]),
      { mode: 0o600 },
    );

    const chatMembers = new Map<string, Array<{ member_id: string; name: string }>>();
    const feishuServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', c => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
      req.on('end', () => {
        if (req.url === '/open-apis/auth/v3/tenant_access_token/internal') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ code: 0, msg: 'ok', tenant_access_token: 't-test-bot-token-1234', expire: 7200 }));
          return;
        }
        const u = new URL(req.url ?? '/', 'http://127.0.0.1');
        const memMatch = /^\/open-apis\/im\/v1\/chats\/(oc_[^/]+)\/members$/.exec(u.pathname);
        if (memMatch && req.method === 'GET') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ code: 0, msg: 'ok', data: { items: chatMembers.get(memMatch[1]!) ?? [], has_more: false } }));
          return;
        }
        if (memMatch && req.method === 'POST') {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { id_list: string[] };
          const id = body.id_list[0]!;
          if (id === 'ou_blocked_232024') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ code: 232024, msg: 'bot lacks permission to add internal employee' }));
            return;
          }
          const list = chatMembers.get(memMatch[1]!) ?? [];
          list.push({ member_id: id, name: 'Bot Invited User' });
          chatMembers.set(memMatch[1]!, list);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ code: 0, msg: 'ok', data: { invalid_id_list: [] } }));
          return;
        }
        res.writeHead(404);
        res.end('{}');
      });
    });

    const commentsByPr = new Map<number, Array<{ id: number; body: string }>>();
    const githubServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', c => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
      req.on('end', () => {
        const m = /^\/repos\/acme\/demo-repo\/issues\/(\d+)\/comments/.exec(req.url ?? '');
        if (m && req.method === 'GET') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(commentsByPr.get(Number(m[1])) ?? []));
          return;
        }
        if (m && req.method === 'POST') {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { body: string };
          const list = commentsByPr.get(Number(m[1])) ?? [];
          list.push({ id: list.length + 1, body: body.body });
          commentsByPr.set(Number(m[1]), list);
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ id: list.length, body: body.body }));
          return;
        }
        res.writeHead(404);
        res.end('{}');
      });
    });

    let daemonPort = 0;
    let chatSeq = 0;
    const seenNonces = new Map<string, number>();
    const kickoffs = new Map<string, string>();
    const daemonServer = http.createServer((req, res) => {
      verifyDaemonIpcHeaders(req.headers, dashSecret, req.method ?? 'GET', req.url ?? '/', daemonPort, seenNonces);
      const chunks: Buffer[] = [];
      req.on('data', c => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
      req.on('end', () => {
        const body = chunks.length > 0 ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
        if (req.method === 'GET' && req.url === '/api/groups') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, chats: [] }));
          return;
        }
        if (req.method === 'POST' && req.url === '/api/groups/create') {
          const chatId = `oc_bot_${++chatSeq}`;
          kickoffs.set(chatId, body.kickoffPrompt ?? '');
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              chatId,
              shareLink: `https://applink.feishu.cn/client/chat/open?openChatId=${chatId}`,
              kickoffMessageId: body.kickoffPrompt ? `om_k_${chatSeq}` : null,
            }),
          );
          return;
        }
        if (req.method === 'GET' && /^\/api\/groups\/oc_[^/]+\/messages$/.test(req.url ?? '')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, messages: [] }));
          return;
        }
        const postMsg = /^\/api\/groups\/(oc_[^/]+)\/messages$/.exec(req.url ?? '');
        if (req.method === 'POST' && postMsg) {
          kickoffs.set(postMsg[1]!, String(body.content ?? ''));
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, chatId: postMsg[1], messageId: `om_k_${chatSeq}`, requestId: body.requestId, replayed: false }));
          return;
        }
        const readMsg = /^\/api\/groups\/(oc_[^/]+)\/messages\/(om_[^/]+)$/.exec(req.url ?? '');
        if (req.method === 'GET' && readMsg) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, messageId: readMsg[2], chatId: readMsg[1], deleted: false, text: kickoffs.get(readMsg[1]!) ?? '' }));
          return;
        }
        if (req.method === 'POST' && req.url?.endsWith('/top-notice')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        res.writeHead(404);
        res.end('{}');
      });
    });

    await Promise.all([
      new Promise<void>(r => feishuServer.listen(0, '127.0.0.1', () => r())),
      new Promise<void>(r => githubServer.listen(0, '127.0.0.1', () => r())),
      new Promise<void>(r => daemonServer.listen(0, '127.0.0.1', () => r())),
    ]);
    const feishuPort = (feishuServer.address() as { port: number }).port;
    const ghPort = (githubServer.address() as { port: number }).port;
    daemonPort = (daemonServer.address() as { port: number }).port;

    await fsp.writeFile(
      join(daemonsDir, 'cli_creator_1.json'),
      JSON.stringify({ larkAppId: 'cli_creator_1', ipcPort: daemonPort, lastHeartbeat: Date.now(), resolvedAllowedUsers: [] }),
      { mode: 0o600 },
    );

    try {
      const stateStore = new StateStore(pluginHome);
      const ghClient = new GitHubClient({
        auth: { mode: 'pat', apiBaseUrl: `http://127.0.0.1:${ghPort}`, pat: 'github_pat_creatorBotTest1234567890', app: { appId: '', installationId: '' } },
        allowInsecureLocalForTests: true,
      });
      const larkClient = new LarkOpenApiClient({
        testOriginOverrides: { feishu: `http://127.0.0.1:${feishuPort}` },
      });
      const bridge = new HostBridge({
        stateStore,
        discovery: { botmuxHome, dataDir },
        larkClient,
        sleep: async () => {},
      });

      const rule = makeRule({
        kickoffBotAppId: undefined,
        memberBotAppIds: [],
        setTopNotice: false,
        authorInvite: {
          enabled: true,
          onNewCommit: true,
          skipShareLinkCommentWhenInGroup: true,
          staticMap: {
            alice: 'on_test_union_alice',
            blockeddev: 'ou_blocked_232024',
          },
          inviter: { mode: 'creator_bot', readbackDelayMs: 0 },
        },
      });

      // 1. union_id invite succeeds via creator_bot -> skips PR comment
      const okRes = await bridge.ensurePrReviewGroup({
        rule,
        pr: makePr({ number: 11, author: 'ALICE' }),
        githubClient: ghClient,
      });
      assert.equal(okRes.record.authorInvite?.status, 'invited');
      assert.equal(okRes.record.authorInvite?.openId, 'on_test_union_alice');
      assert.equal((commentsByPr.get(11) ?? []).length, 0);

      // 2. Bot tenant error 232024 -> falls back to PR share-link comment
      const failRes = await bridge.ensurePrReviewGroup({
        rule,
        pr: makePr({ number: 12, author: 'BlockedDev' }),
        githubClient: ghClient,
      });
      assert.equal(failRes.record.authorInvite?.status, 'failed');
      assert.equal(failRes.record.authorInvite?.code, 232024);
      assert.equal(failRes.record.shareLinkPosted, true);
      assert.equal((commentsByPr.get(12) ?? []).length, 1);
    } finally {
      await Promise.all([
        new Promise<void>(r => feishuServer.close(() => r())),
        new Promise<void>(r => githubServer.close(() => r())),
        new Promise<void>(r => daemonServer.close(() => r())),
      ]);
      await fsp.rm(tmp, { recursive: true, force: true });
    }
  });

  it('backfills author invite on onNewCommit without duplicating PR comments, and respects authorInvite.onNewCommit=false', async () => {
    const tmp = await fsp.mkdtemp(join(tmpdir(), 'botmux-gh-new-commit-invite-'));
    const pluginHome = join(tmp, 'plugin-home');
    const botmuxHome = join(tmp, 'botmux-home');
    const dataDir = join(tmp, 'data');
    const daemonsDir = join(dataDir, 'dashboard-daemons');
    await fsp.mkdir(daemonsDir, { recursive: true, mode: 0o700 });
    await fsp.mkdir(botmuxHome, { recursive: true, mode: 0o700 });

    const dashSecret = 'n'.repeat(43);
    await fsp.writeFile(join(botmuxHome, '.dashboard-secret'), `${dashSecret}\n`, { mode: 0o600 });
    await fsp.writeFile(
      join(botmuxHome, 'bots.json'),
      JSON.stringify([
        { larkAppId: 'cli_creator_1', larkAppSecret: 'sec_creator', brand: 'feishu', name: 'Creator' },
      ]),
      { mode: 0o600 },
    );

    const commentsByPr = new Map<number, Array<{ id: number; body: string }>>();
    let openPrs: PullRequestInfo[] = [
      makePr({ number: 50, author: 'LateComer', headSha: '1'.repeat(40) }),
    ];

    const githubServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', c => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
      req.on('end', () => {
        if (req.method === 'GET' && req.url?.startsWith('/repos/acme/demo-repo/pulls?')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(openPrs.map(makeRawGhPr)));
          return;
        }
        const m = /^\/repos\/acme\/demo-repo\/issues\/(\d+)\/comments/.exec(req.url ?? '');
        if (m && req.method === 'GET') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(commentsByPr.get(Number(m[1])) ?? []));
          return;
        }
        if (m && req.method === 'POST') {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { body: string };
          const list = commentsByPr.get(Number(m[1])) ?? [];
          list.push({ id: list.length + 1, body: body.body });
          commentsByPr.set(Number(m[1]), list);
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ id: list.length, body: body.body }));
          return;
        }
        res.writeHead(404);
        res.end('{}');
      });
    });

    let daemonPort = 0;
    const seenNonces = new Map<string, number>();
    const followUpMessages: string[] = [];
    const daemonServer = http.createServer((req, res) => {
      verifyDaemonIpcHeaders(req.headers, dashSecret, req.method ?? 'GET', req.url ?? '/', daemonPort, seenNonces);
      const chunks: Buffer[] = [];
      req.on('data', c => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
      req.on('end', () => {
        const body = chunks.length > 0 ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
        if (req.method === 'GET' && req.url === '/api/groups') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, chats: [] }));
          return;
        }
        if (req.method === 'POST' && req.url === '/api/groups/create') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              chatId: 'oc_pr_50',
              shareLink: 'https://applink.feishu.cn/client/chat/open?openChatId=oc_pr_50',
              kickoffMessageId: 'om_kick_50',
            }),
          );
          return;
        }
        if (req.method === 'GET' && req.url === '/api/groups/oc_pr_50/messages/om_kick_50') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, messageId: 'om_kick_50', chatId: 'oc_pr_50', deleted: false, text: 'PR: acme/demo-repo#50' }));
          return;
        }
        if (req.method === 'POST' && req.url === '/api/groups/oc_pr_50/top-notice') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        if (req.method === 'POST' && req.url === '/api/groups/oc_pr_50/messages') {
          followUpMessages.push(String(body.content ?? ''));
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, chatId: 'oc_pr_50', messageId: `om_fu_${followUpMessages.length}`, requestId: body.requestId, replayed: false }));
          return;
        }
        res.writeHead(404);
        res.end('{}');
      });
    });

    await Promise.all([
      new Promise<void>(r => githubServer.listen(0, '127.0.0.1', () => r())),
      new Promise<void>(r => daemonServer.listen(0, '127.0.0.1', () => r())),
    ]);
    const ghPort = (githubServer.address() as { port: number }).port;
    daemonPort = (daemonServer.address() as { port: number }).port;

    await fsp.writeFile(
      join(daemonsDir, 'cli_creator_1.json'),
      JSON.stringify({ larkAppId: 'cli_creator_1', ipcPort: daemonPort, lastHeartbeat: Date.now(), resolvedAllowedUsers: [] }),
      { mode: 0o600 },
    );

    // Dynamic Docx roster: starts WITHOUT LateComer, later adds LateComer
    let rosterHasLateComer = false;
    let docxFetchCount = 0;
    const chatMembers = new Map<string, Array<{ member_id: string; name: string }>>();

    const mockLarkCliExec: SubprocessExecFn = async (_bin, args, opts) => {
      const apiIdx = args.indexOf('api');
      const method = args[apiIdx + 1];
      const path = args[apiIdx + 2] ?? '';
      if (method === 'GET' && path === '/open-apis/docx/v1/documents/doc_test_123/blocks') {
        docxFetchCount++;
        const rows: Array<[string, string[]]> = [['GitHub', []]];
        if (rosterHasLateComer) {
          rows.push(['https://github.com/latecomer', ['ou_test_latecomer']]);
        }
        return {
          exitCode: 0,
          stdout: JSON.stringify({ ok: true, data: { items: makeDocxBlocks(rows), has_more: false } }),
          stderr: '',
        };
      }
      const memMatch = /^\/open-apis\/im\/v1\/chats\/(oc_[^/]+)\/members$/.exec(path);
      if (memMatch && method === 'GET') {
        return {
          exitCode: 0,
          stdout: JSON.stringify({ ok: true, data: { items: chatMembers.get(memMatch[1]!) ?? [], has_more: false } }),
          stderr: '',
        };
      }
      if (memMatch && method === 'POST') {
        const payload = JSON.parse(opts.stdin ?? '{}') as { id_list: string[] };
        const list = chatMembers.get(memMatch[1]!) ?? [];
        list.push({ member_id: payload.id_list[0]!, name: 'Late Comer' });
        chatMembers.set(memMatch[1]!, list);
        return {
          exitCode: 0,
          stdout: JSON.stringify({ ok: true, data: { invalid_id_list: [] } }),
          stderr: '',
        };
      }
      return { exitCode: 1, stdout: '', stderr: 'unexpected' };
    };

    try {
      const stateStore = new StateStore(pluginHome);
      await stateStore.update(s => {
        s.repos['acme/demo-repo'] = {
          baselineCapturedAt: '2026-12-01T00:00:00Z',
          knownPrs: {},
        };
      });

      const baseRule = makeRule({
        kickoffBotAppId: undefined,
        memberBotAppIds: [],
        setTopNotice: false,
        onNewCommit: true,
        authorInvite: {
          enabled: true,
          onNewCommit: true,
          skipShareLinkCommentWhenInGroup: true,
          larkDocxTable: { documentId: 'doc_test_123', cacheTtlSec: 300 },
          inviter: { mode: 'lark_cli_user', readbackDelayMs: 0 },
        },
      });
      const cfg: PluginConfig = {
        schemaVersion: 1,
        github: {
          mode: 'pat',
          apiBaseUrl: `http://127.0.0.1:${ghPort}`,
          pat: 'github_pat_newCommitBackfillTest1234567890',
          app: { appId: '', installationId: '' },
        },
        proxy: { url: '' },
        webhook: { enabled: false, path: '/webhooks/github' },
        service: { port: 18940, pollIntervalSec: 60, maxGroupCreatesPerRepoPerHour: 20 },
        repos: [baseRule],
      };

      const watcher = new GitHubWatcher({
        config: cfg,
        stateStore,
        discovery: { botmuxHome, dataDir },
        larkCliExec: mockLarkCliExec,
        sleep: async () => {},
        allowInsecureLocalApiForTests: true,
      });

      // Step 1: PR #50 opened -> LateComer not in roster -> posts 1 custom share-link PR comment
      const s1 = await watcher.sync();
      assert.equal(s1.ok, true);
      assert.equal((commentsByPr.get(50) ?? []).length, 1);
      assert.equal((await stateStore.load()).prGroups['acme/demo-repo#50']?.authorInvite?.status, 'not_in_roster');

      // Step 2: New commit #1 while STILL not in roster -> does NOT post a 2nd PR comment!
      openPrs = [makePr({ number: 50, author: 'LateComer', headSha: '2'.repeat(40) })];
      const s2 = await watcher.sync();
      assert.equal(s2.ok, true);
      assert.equal(followUpMessages.length, 1);
      assert.equal((commentsByPr.get(50) ?? []).length, 1, 'Must NEVER spam duplicate share-link PR comments on new commits');

      // Step 3: LateComer adds themselves to Docx roster -> new commit #2 -> force-refreshes roster & invites author!
      rosterHasLateComer = true;
      openPrs = [makePr({ number: 50, author: 'LateComer', headSha: '3'.repeat(40) })];
      const s3 = await watcher.sync();
      assert.equal(s3.ok, true);
      assert.equal(followUpMessages.length, 2);
      const st3 = await stateStore.load();
      assert.equal(st3.prGroups['acme/demo-repo#50']?.authorInvite?.status, 'invited');
      assert.equal(st3.prGroups['acme/demo-repo#50']?.authorInvite?.openId, 'ou_test_latecomer');
      assert.equal((commentsByPr.get(50) ?? []).length, 1);

      // Step 4: New commit #3 -> already invited, so zero extra Docx fetches!
      const fetchesBeforeCommit3 = docxFetchCount;
      openPrs = [makePr({ number: 50, author: 'LateComer', headSha: '4'.repeat(40) })];
      const s4 = await watcher.sync();
      assert.equal(s4.ok, true);
      assert.equal(followUpMessages.length, 3);
      assert.equal(docxFetchCount, fetchesBeforeCommit3, 'Must skip redundant roster/member calls once author is confirmed in group');

      // Step 5: Verify authorInvite.onNewCommit=false skips backfill even when author is not yet invited
      await stateStore.update(s => {
        s.prGroups['acme/demo-repo#50']!.authorInvite = {
          status: 'not_in_roster',
          login: 'LateComer',
          updatedAt: '2026-12-01T00:00:00Z',
        };
      });
      await watcher.reloadConfig({
        ...cfg,
        repos: [
          {
            ...baseRule,
            authorInvite: {
              ...baseRule.authorInvite!,
              onNewCommit: false,
            },
          },
        ],
      });
      const fetchesBeforeDisabled = docxFetchCount;
      openPrs = [makePr({ number: 50, author: 'LateComer', headSha: '5'.repeat(40) })];
      const s5 = await watcher.sync();
      assert.equal(s5.ok, true);
      assert.equal(followUpMessages.length, 4);
      assert.equal(docxFetchCount, fetchesBeforeDisabled, 'authorInvite.onNewCommit=false must not invoke backfill');

      // Step 6: Adopted pre-existing group receiving onNewCommit backfills author without posting duplicate PR comment!
      await watcher.reloadConfig(cfg);
      await stateStore.update(s => {
        s.repos['acme/demo-repo']!.knownPrs['60'] = {
          headSha: 'a'.repeat(40),
          draft: false,
          state: 'open',
          updatedAt: '2026-12-01T00:00:00Z',
        };
        s.prGroups['acme/demo-repo#60'] = {
          status: 'active',
          repo: 'acme/demo-repo',
          prNumber: 60,
          chatId: 'oc_pr_50',
          groupName: 'demo-repo#60 Adopted',
          creatorLarkAppId: 'cli_creator_1',
          adopted: true,
          kickoffVerified: true,
          topNoticeSet: true,
          shareLinkPosted: true,
          lifecycleGeneration: 1,
          lastHeadSha: 'a'.repeat(40),
          createdAt: '2026-12-01T00:00:00Z',
          updatedAt: '2026-12-01T00:00:00Z',
        };
      });
      chatMembers.delete('oc_pr_50');
      openPrs = [
        makePr({ number: 50, author: 'LateComer', headSha: '5'.repeat(40) }),
        makePr({ number: 60, author: 'LateComer', headSha: 'b'.repeat(40) }),
      ];
      const s6 = await watcher.sync();
      assert.equal(s6.ok, true);
      const st6 = await stateStore.load();
      assert.equal(st6.prGroups['acme/demo-repo#60']?.authorInvite?.status, 'invited');
      assert.equal((commentsByPr.get(60) ?? []).length, 0, 'Adopted group backfill must never post a duplicate PR comment');
    } finally {
      await Promise.all([
        new Promise<void>(r => githubServer.close(() => r())),
        new Promise<void>(r => daemonServer.close(() => r())),
      ]);
      await fsp.rm(tmp, { recursive: true, force: true });
    }
  });

  it('[P1-2] serializes concurrent ensureAuthorInvitedForExistingGroup calls across separate HostBridge instances under the per-PR lock (zero duplicate invites or PR comments)', async () => {
    const tmp = await fsp.mkdtemp(join(tmpdir(), 'botmux-gh-concurrent-backfill-'));
    const pluginHome = join(tmp, 'plugin-home');
    const botmuxHome = join(tmp, 'botmux-home');
    const dataDir = join(tmp, 'data');
    await fsp.mkdir(pluginHome, { recursive: true, mode: 0o700 });
    await fsp.mkdir(botmuxHome, { recursive: true, mode: 0o700 });
    await fsp.mkdir(dataDir, { recursive: true, mode: 0o700 });

    const commentsByPr = new Map<number, Array<{ id: number; body: string }>>();
    let createCommentCalls = 0;

    // Deliberately add async latency on comment GET/POST so two unlocked callers would both race and post 2 comments!
    const githubServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', c => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
      req.on('end', () => {
        const m = /^\/repos\/acme\/demo-repo\/issues\/(\d+)\/comments/.exec(req.url ?? '');
        if (m && req.method === 'GET') {
          setTimeout(() => {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(commentsByPr.get(Number(m[1])) ?? []));
          }, 40);
          return;
        }
        if (m && req.method === 'POST') {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { body: string };
          setTimeout(() => {
            createCommentCalls++;
            const list = commentsByPr.get(Number(m[1])) ?? [];
            const entry = { id: list.length + 1, body: body.body };
            list.push(entry);
            commentsByPr.set(Number(m[1]), list);
            res.writeHead(201, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(entry));
          }, 40);
          return;
        }
        res.writeHead(404);
        res.end('{}');
      });
    });

    await new Promise<void>(r => githubServer.listen(0, '127.0.0.1', () => r()));
    const ghPort = (githubServer.address() as { port: number }).port;

    try {
      const stateStoreA = new StateStore(pluginHome);
      const stateStoreB = new StateStore(pluginHome);
      await stateStoreA.update(s => {
        // PR #71: not_in_roster, shareLinkPosted=false -> fallback comment race test
        s.prGroups['acme/demo-repo#71'] = {
          status: 'active',
          repo: 'acme/demo-repo',
          prNumber: 71,
          chatId: 'oc_race_71',
          groupName: 'demo-repo#71 Race comment',
          creatorLarkAppId: 'cli_creator_1',
          shareLink: 'https://applink.feishu.cn/client/chat/open?openChatId=oc_race_71',
          kickoffMessageId: 'om_71',
          kickoffVerified: true,
          topNoticeSet: true,
          shareLinkPosted: false,
          lifecycleGeneration: 1,
          lastHeadSha: '1'.repeat(40),
          createdAt: '2026-12-01T00:00:00Z',
          updatedAt: '2026-12-01T00:00:00Z',
        };
        // PR #72: in staticMap -> invite race test
        s.prGroups['acme/demo-repo#72'] = {
          status: 'active',
          repo: 'acme/demo-repo',
          prNumber: 72,
          chatId: 'oc_race_72',
          groupName: 'demo-repo#72 Race invite',
          creatorLarkAppId: 'cli_creator_1',
          shareLink: 'https://applink.feishu.cn/client/chat/open?openChatId=oc_race_72',
          kickoffMessageId: 'om_72',
          kickoffVerified: true,
          topNoticeSet: true,
          shareLinkPosted: false,
          lifecycleGeneration: 1,
          lastHeadSha: '1'.repeat(40),
          createdAt: '2026-12-01T00:00:00Z',
          updatedAt: '2026-12-01T00:00:00Z',
        };
      });

      const chatMembers = new Map<string, Array<{ member_id: string; name: string }>>();
      let invitePostCount = 0;
      const slowLarkCliExec: SubprocessExecFn = async (_bin, args, opts) => {
        const apiIdx = args.indexOf('api');
        const method = args[apiIdx + 1];
        const path = args[apiIdx + 2] ?? '';
        const memMatch = /^\/open-apis\/im\/v1\/chats\/(oc_[^/]+)\/members$/.exec(path);
        await new Promise(r => setTimeout(r, 40));
        if (memMatch && method === 'GET') {
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              ok: true,
              data: { items: chatMembers.get(memMatch[1]!) ?? [], has_more: false },
            }),
            stderr: '',
          };
        }
        if (memMatch && method === 'POST') {
          invitePostCount++;
          const payload = JSON.parse(opts.stdin ?? '{}') as { id_list: string[] };
          const list = chatMembers.get(memMatch[1]!) ?? [];
          list.push({ member_id: payload.id_list[0]!, name: 'Alice' });
          chatMembers.set(memMatch[1]!, list);
          return {
            exitCode: 0,
            stdout: JSON.stringify({ ok: true, data: { invalid_id_list: [] } }),
            stderr: '',
          };
        }
        return { exitCode: 1, stdout: '', stderr: 'unexpected' };
      };

      const ghClient = new GitHubClient({
        auth: {
          mode: 'pat',
          apiBaseUrl: `http://127.0.0.1:${ghPort}`,
          pat: 'github_pat_concurrentBackfillTest1234567890',
          app: { appId: '', installationId: '' },
        },
        allowInsecureLocalForTests: true,
      });

      const bridgeA = new HostBridge({
        stateStore: stateStoreA,
        discovery: { botmuxHome, dataDir },
        larkCliExec: slowLarkCliExec,
        sleep: async () => {},
      });
      const bridgeB = new HostBridge({
        stateStore: stateStoreB,
        discovery: { botmuxHome, dataDir },
        larkCliExec: slowLarkCliExec,
        sleep: async () => {},
      });

      const rule = makeRule({
        postShareLinkToPr: true,
        authorInvite: {
          enabled: true,
          onNewCommit: true,
          skipShareLinkCommentWhenInGroup: true,
          staticMap: { inroster: 'ou_test_race_alice' },
          inviter: { mode: 'lark_cli_user', readbackDelayMs: 0 },
        },
      });

      // 1. Two separate HostBridge instances race on PR #71 (not_in_roster + shareLinkPosted=false)
      await Promise.all([
        bridgeA.ensureAuthorInvitedForExistingGroup({
          rule,
          pr: makePr({ number: 71, author: 'outsider' }),
          chatId: 'oc_race_71',
          githubClient: ghClient,
        }),
        bridgeB.ensureAuthorInvitedForExistingGroup({
          rule,
          pr: makePr({ number: 71, author: 'outsider' }),
          chatId: 'oc_race_71',
          githubClient: ghClient,
        }),
      ]);
      assert.equal(
        createCommentCalls,
        1,
        'Per-PR lock must serialize concurrent backfills so strictly ONE share-link PR comment is created',
      );
      assert.equal((commentsByPr.get(71) ?? []).length, 1);

      // 2. Two separate HostBridge instances race on PR #72 (author in staticMap)
      const [resA, resB] = await Promise.all([
        bridgeA.ensureAuthorInvitedForExistingGroup({
          rule,
          pr: makePr({ number: 72, author: 'InRoster' }),
          chatId: 'oc_race_72',
          githubClient: ghClient,
        }),
        bridgeB.ensureAuthorInvitedForExistingGroup({
          rule,
          pr: makePr({ number: 72, author: 'InRoster' }),
          chatId: 'oc_race_72',
          githubClient: ghClient,
        }),
      ]);
      assert.equal(invitePostCount, 1, 'Per-PR lock must prevent duplicate concurrent invite POSTs');
      assert.ok(
        (resA?.status === 'invited' && resB === null) ||
          (resB?.status === 'invited' && resA === null),
        'Second serialized caller must reload state under lock and no-op once first caller persisted invited',
      );
      assert.equal((commentsByPr.get(72) ?? []).length, 0);
    } finally {
      await new Promise<void>(r => githubServer.close(() => r()));
      await fsp.rm(tmp, { recursive: true, force: true });
    }
  });

  it('wires shareLinkCommentTemplate and authorInvite cleanly in built dist/dashboard/index.js & dist/server/settings.js and displays conflict badges', async () => {
    const tmp = await fsp.mkdtemp(join(tmpdir(), 'botmux-gh-dash-author-'));
    const pluginHome = join(tmp, 'plugin-home');
    await fsp.mkdir(pluginHome, { recursive: true, mode: 0o700 });

    const prevPluginHome = process.env.BOTMUX_PLUGIN_HOME;
    delete process.env.BOTMUX_PLUGIN_HOME;

    type VNode = { type: unknown; props: Record<string, unknown>; children: unknown[] };
    const findElements = (node: unknown, pred: (el: VNode) => boolean): VNode[] => {
      const out: VNode[] = [];
      if (!node || typeof node !== 'object') return out;
      if (Array.isArray(node)) {
        for (const item of node) out.push(...findElements(item, pred));
        return out;
      }
      const el = node as { type?: unknown; props?: Record<string, unknown>; children?: unknown[] };
      if (el.type !== undefined) {
        const entry: VNode = { type: el.type, props: el.props ?? {}, children: el.children ?? [] };
        if (pred(entry)) out.push(entry);
        for (const ch of entry.children) out.push(...findElements(ch, pred));
      }
      return out;
    };

    try {
      const settingsMod = await import(
        pathToFileURL(join(rootDir, 'dist', 'server', 'settings.js')).href
      );
      const dashMod = await import(
        pathToFileURL(join(rootDir, 'dist', 'dashboard', 'index.js')).href
      );

      const configPath = join(pluginHome, 'config.json');
      let storedCfg: Record<string, unknown> = {};
      const configApi = {
        path: configPath,
        get: () => storedCfg,
        set: (k: string, v: unknown) => {
          storedCfg[k] = v;
        },
        replace: (v: Record<string, unknown>) => {
          storedCfg = v;
          void fsp.writeFile(configPath, JSON.stringify(v, null, 2), { mode: 0o600 });
        },
      };

      // Seed state with a conflict PR group to verify diagnostics badge rendering
      const stateStore = new StateStore(pluginHome);
      await stateStore.update(s => {
        s.prGroups['acme/example-repo#88'] = {
          status: 'active',
          repo: 'acme/example-repo',
          prNumber: 88,
          chatId: 'oc_conflict_88',
          groupName: 'example-repo#88 Fix bug',
          creatorLarkAppId: 'cli_creator_1',
          kickoffMessageId: 'om_88',
          kickoffVerified: true,
          topNoticeSet: true,
          shareLinkSkippedReason: 'author_conflict',
          authorInvite: {
            status: 'conflict',
            login: 'conflictuser',
            error: 'Duplicate open_id rows',
            updatedAt: '2026-12-01T10:00:00Z',
          },
          lastHeadSha: 'a'.repeat(40),
          createdAt: '2026-12-01T10:00:00Z',
          updatedAt: '2026-12-01T10:00:00Z',
        };
      });

      const states: unknown[] = [];
      const memos: Array<{ deps: unknown[] | undefined; value: unknown }> = [];
      let effectRan = false;
      const pendingEffects: Array<() => void> = [];
      const render = () => {
        let stateIdx = 0;
        let memoIdx = 0;
        const mockReact = {
          createElement: (type: unknown, props: Record<string, unknown> | null, ...children: unknown[]) => ({
            type,
            props: props ?? {},
            children,
          }),
          useState: <T,>(init: T | (() => T)) => {
            const idx = stateIdx++;
            if (idx >= states.length) {
              states[idx] = typeof init === 'function' ? (init as () => T)() : init;
            }
            const setState = (next: T | ((prev: T) => T)) => {
              states[idx] =
                typeof next === 'function' ? (next as (prev: T) => T)(states[idx] as T) : next;
            };
            return [states[idx] as T, setState] as [T, (next: T | ((prev: T) => T)) => void];
          },
          useEffect: (fn: () => void) => {
            if (!effectRan) {
              effectRan = true;
              pendingEffects.push(fn);
            }
          },
          useCallback: <T,>(fn: T) => fn,
          useMemo: <T,>(factory: () => T, deps?: unknown[]) => {
            const idx = memoIdx++;
            const prev = memos[idx];
            const changed =
              !prev ||
              !deps ||
              !prev.deps ||
              deps.length !== prev.deps.length ||
              deps.some((d, i) => !Object.is(d, prev.deps![i]));
            if (changed) memos[idx] = { deps, value: factory() };
            return memos[idx]!.value as T;
          },
        };
        return dashMod.default({
          pluginId: 'github',
          api: {
            react: mockReact,
            getSettings: async () => {
              const base = await settingsMod.getSettings({ config: configApi });
              return {
                ...base,
                botStatus: [
                  { id: 'cli_creator_1', name: 'Creator', brand: 'feishu', online: true, apiOnly: false },
                  { id: 'cli_reviewer_2', name: 'Reviewer', brand: 'feishu', online: true, apiOnly: false },
                ],
              };
            },
            saveSettings: async (v: Record<string, unknown>) => {
              if (v.action === 'testAuth') {
                return { ok: true, authMode: 'gh_cli', resolvedMethod: 'gh_cli', identity: '@tester' };
              }
              return settingsMod.saveSettings({ config: configApi }, v);
            },
            listBots: async () => [
              { id: 'cli_creator_1', name: 'Creator', plugins: ['github'] },
              { id: 'cli_reviewer_2', name: 'Reviewer', plugins: ['github'] },
            ],
          },
        });
      };

      render();
      while (pendingEffects.length > 0) pendingEffects.shift()!();
      await waitFor(() =>
        findElements(render(), el => el.props['data-author-invite-status'] === 'conflict').length === 1,
      );

      // Verify conflict badge rendered inside PR Groups diagnostics table
      let tree = render();
      const conflictBadge = findElements(
        tree,
        el => el.props['data-author-invite-status'] === 'conflict',
      )[0]!;
      assert.ok(JSON.stringify(conflictBadge).includes('名单冲突'));

      // Open Add Rule -> expand rule-advanced -> fill shareLinkCommentTemplate & authorInvite
      (findElements(tree, el => el.props['data-action'] === 'add-rule')[0]!.props.onClick as () => void)();
      tree = render();
      (findElements(tree, el => el.props['data-field'] === 'repo')[0]!.props.onChange as (e: { target: { value: string } }) => void)({
        target: { value: 'acme/example-repo' },
      });
      tree = render();
      (findElements(tree, el => el.props['data-toggle'] === 'rule-advanced')[0]!.props.onClick as () => void)();
      tree = render();

      // Custom shareLinkCommentTemplate textarea visible by default because postShareLinkToPr defaults to true
      (findElements(tree, el => el.props['data-field'] === 'share-link-comment-template')[0]!.props.onChange as (e: { target: { value: string } }) => void)({
        target: { value: 'Hi @{{author}}, join {{shareLink}}\nRoster: https://docs.example.com/contributors' },
      });
      tree = render();

      // Enable authorInvite -> try saving WITHOUT roster source -> expect friendly validation error!
      (findElements(tree, el => el.props['data-field'] === 'author-invite-enabled')[0]!.props.onChange as (e: { target: { checked: boolean } }) => void)({
        target: { checked: true },
      });
      tree = render();
      assert.equal(findElements(tree, el => el.props['data-section'] === 'author-invite-options').length, 1);

      (findElements(tree, el => el.props['data-action'] === 'save-rule')[0]!.props.onClick as () => void)();
      tree = render();
      const errBanner = findElements(tree, el => el.props['data-notice'] === 'err')[0]!;
      assert.ok(JSON.stringify(errBanner).includes('至少配置一种名单源'));

      // Fill Docx table + all 5 advanced fields + staticMap + lossless JSON resolverCommand.args -> save succeeds and persists cleanly!
      (findElements(tree, el => el.props['data-field'] === 'author-invite-inviter-readback-delay')[0]!.props.onChange as (e: { target: { value: string } }) => void)({
        target: { value: '800' },
      });
      tree = render();
      (findElements(tree, el => el.props['data-field'] === 'author-invite-inviter-profile')[0]!.props.onChange as (e: { target: { value: string } }) => void)({
        target: { value: 'inv_profile' },
      });
      tree = render();
      (findElements(tree, el => el.props['data-field'] === 'author-invite-inviter-bin')[0]!.props.onChange as (e: { target: { value: string } }) => void)({
        target: { value: '/usr/local/bin/lark-cli' },
      });
      tree = render();
      (findElements(tree, el => el.props['data-field'] === 'author-invite-docx-id')[0]!.props.onChange as (e: { target: { value: string } }) => void)({
        target: { value: 'doc_test_123' },
      });
      tree = render();
      (findElements(tree, el => el.props['data-field'] === 'author-invite-docx-profile')[0]!.props.onChange as (e: { target: { value: string } }) => void)({
        target: { value: 'docx_profile' },
      });
      tree = render();
      (findElements(tree, el => el.props['data-field'] === 'author-invite-docx-bin')[0]!.props.onChange as (e: { target: { value: string } }) => void)({
        target: { value: '/opt/bin/lark-cli' },
      });
      tree = render();
      (findElements(tree, el => el.props['data-field'] === 'author-invite-static-map')[0]!.props.onChange as (e: { target: { value: string } }) => void)({
        target: { value: 'Alice=ou_test_1\nbob=on_test_2' },
      });
      tree = render();
      (findElements(tree, el => el.props['data-field'] === 'author-invite-resolver-cmd')[0]!.props.onChange as (e: { target: { value: string } }) => void)({
        target: { value: '/usr/local/bin/resolve-author' },
      });
      tree = render();
      (findElements(tree, el => el.props['data-field'] === 'author-invite-resolver-timeout')[0]!.props.onChange as (e: { target: { value: string } }) => void)({
        target: { value: '12000' },
      });
      tree = render();
      (findElements(tree, el => el.props['data-field'] === 'author-invite-resolver-args')[0]!.props.onChange as (e: { target: { value: string } }) => void)({
        target: { value: JSON.stringify(['--sep', '  ', '', 'a\nb']) },
      });
      tree = render();
      (findElements(tree, el => el.props['data-action'] === 'save-rule')[0]!.props.onClick as () => void)();
      await waitFor(
        () =>
          Array.isArray((storedCfg as { repos?: unknown[] }).repos) &&
          (storedCfg as { repos: unknown[] }).repos.length === 1,
      );

      const savedRule = (storedCfg as { repos: Array<Record<string, unknown>> }).repos[0]!;
      assert.equal(
        savedRule.shareLinkCommentTemplate,
        'Hi @{{author}}, join {{shareLink}}\nRoster: https://docs.example.com/contributors',
      );
      assert.deepEqual(savedRule.authorInvite, {
        enabled: true,
        onNewCommit: true,
        skipShareLinkCommentWhenInGroup: true,
        staticMap: { alice: 'ou_test_1', bob: 'on_test_2' },
        larkDocxTable: {
          documentId: 'doc_test_123',
          profile: 'docx_profile',
          larkCliBin: '/opt/bin/lark-cli',
        },
        resolverCommand: {
          command: '/usr/local/bin/resolve-author',
          args: ['--sep', '  ', '', 'a\nb'],
          timeoutMs: 12_000,
        },
        inviter: {
          mode: 'lark_cli_user',
          profile: 'inv_profile',
          larkCliBin: '/usr/local/bin/lark-cli',
          readbackDelayMs: 800,
        },
      });
    } finally {
      if (prevPluginHome !== undefined) process.env.BOTMUX_PLUGIN_HOME = prevPluginHome;
      await fsp.rm(tmp, { recursive: true, force: true });
    }
  });
});
