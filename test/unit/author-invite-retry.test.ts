import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import type { AuthorInviteConfig, PullRequestInfo, RepoRule } from '../../src/types.ts';
import {
  AuthorInviteService,
  DOCX_ROSTER_MAX_STALE_MS,
  isTransientAuthorInviteError,
  type SubprocessExecFn,
} from '../../src/host/author-invite.ts';
import type { LarkOpenApiClient } from '../../src/host/lark.ts';

function makePr(author = 'AliceDev'): PullRequestInfo {
  return {
    repo: 'acme/example-repo',
    number: 128,
    title: 'Synthetic retry fixture',
    body: '',
    state: 'open',
    draft: false,
    merged: false,
    htmlUrl: 'https://github.com/acme/example-repo/pull/128',
    author,
    baseBranch: 'main',
    headBranch: 'feature/retry-fixture',
    headSha: 'a'.repeat(40),
    headRepoFullName: 'acme/example-repo',
    labels: [],
    isFork: false,
    maintainerCanModify: true,
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:00Z',
  };
}

function makeRule(config: AuthorInviteConfig): RepoRule {
  return {
    id: 'acme/example-repo',
    repo: 'acme/example-repo',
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
    postShareLinkToPr: false,
    onNewCommit: false,
    onPrClosed: false,
    authorInvite: config,
  };
}

function makeDocxBlocks(
  login = 'AliceDev',
  openId = 'ou_test_alice',
  conflictLogin?: string,
): unknown[] {
  const rows = [
    { key: 'primary', login, mentions: [openId] },
    ...(conflictLogin
      ? [{ key: 'conflict', login: conflictLogin, mentions: ['ou_test_c1', 'ou_test_c2'] }]
      : []),
  ];
  return [
    {
      block_id: 'table_test',
      table: {
        cells: rows.flatMap(row => [`cell_${row.key}_login`, `cell_${row.key}_owner`]),
        property: {
          column_size: 2,
          merge_info: rows.flatMap(() => [
            { row_span: 1, col_span: 1 },
            { row_span: 1, col_span: 1 },
          ]),
        },
      },
    },
    ...rows.flatMap(row => [
      { block_id: `cell_${row.key}_login`, children: [`paragraph_${row.key}_login`] },
      {
        block_id: `paragraph_${row.key}_login`,
        text: { elements: [{ text_run: { content: `@${row.login}` } }] },
      },
      { block_id: `cell_${row.key}_owner`, children: [`paragraph_${row.key}_owner`] },
      {
        block_id: `paragraph_${row.key}_owner`,
        text: {
          elements: row.mentions.map(memberId => ({ mention_user: { user_id: memberId } })),
        },
      },
    ]),
  ];
}

function rosterSuccess(login?: string, openId?: string, conflictLogin?: string) {
  return {
    exitCode: 0,
    stdout: JSON.stringify({
      ok: true,
      data: { items: makeDocxBlocks(login, openId, conflictLogin), has_more: false },
    }),
    stderr: '',
  };
}

function eofFailure() {
  return {
    exitCode: 1,
    stdout: '',
    stderr: [
      JSON.stringify({
        ok: false,
        error: {
          type: 'network',
          subtype: 'unexpected_eof',
          code: 'NETWORK_EOF',
          message: 'request failed: unexpected EOF while reading response',
        },
        _notice: {
          update: `synthetic update notice ${'noise-'.repeat(40)}`,
        },
      }),
      JSON.stringify({ _notice: { update: 'standalone synthetic update notice' } }),
    ].join('\n'),
  };
}

const docxConfig: AuthorInviteConfig = {
  enabled: true,
  larkDocxTable: { documentId: 'doc_test_retry', cacheTtlSec: 300 },
  inviter: { mode: 'lark_cli_user', readbackDelayMs: 0 },
};

describe('lark-cli stderr errors and bounded transient retries', () => {
  it('parses realistic stderr EOF envelopes, ignores update notices, and retries until success', async () => {
    let calls = 0;
    const sleeps: number[] = [];
    const exec: SubprocessExecFn = async () => {
      calls++;
      return calls <= 2 ? eofFailure() : rosterSuccess();
    };
    const svc = new AuthorInviteService({ larkCliExec: exec, sleep: async ms => { sleeps.push(ms); } });

    const result = await svc.resolveAuthor(docxConfig, makePr(), 'oc_test_retry');
    assert.equal(result.status, 'found');
    assert.equal(calls, 3);
    assert.deepEqual(sleeps, [500, 1500]);
  });

  it('preserves the structured stderr error code/message after exhausting three attempts', async () => {
    let calls = 0;
    const sleeps: number[] = [];
    const svc = new AuthorInviteService({
      larkCliExec: async () => {
        calls++;
        return eofFailure();
      },
      sleep: async ms => { sleeps.push(ms); },
    });

    const result = await svc.resolveAuthor(docxConfig, makePr(), 'oc_test_retry');
    assert.equal(result.status, 'error');
    if (result.status === 'error') {
      assert.equal(result.code, 'NETWORK_EOF');
      assert.match(result.message, /unexpected EOF while reading response/);
      assert.match(result.message, /network\/unexpected_eof/);
      assert.doesNotMatch(result.message, /synthetic update notice/);
    }
    assert.equal(calls, 3);
    assert.deepEqual(sleeps, [500, 1500]);
  });

  it('retries a raw stderr HTTP 503 envelope and never retries permanent HTTP 400', async () => {
    let transientCalls = 0;
    const transientSleeps: number[] = [];
    const transientSvc = new AuthorInviteService({
      larkCliExec: async () => {
        transientCalls++;
        if (transientCalls === 1) {
          return {
            exitCode: 1,
            stdout: '',
            stderr: JSON.stringify({ code: 503, msg: 'HTTP 503 service unavailable' }),
          };
        }
        return rosterSuccess();
      },
      sleep: async ms => { transientSleeps.push(ms); },
    });
    assert.equal(
      (await transientSvc.resolveAuthor(docxConfig, makePr(), 'oc_test_retry')).status,
      'found',
    );
    assert.equal(transientCalls, 2);
    assert.deepEqual(transientSleeps, [500]);

    let permanentCalls = 0;
    const permanentSvc = new AuthorInviteService({
      larkCliExec: async () => {
        permanentCalls++;
        return {
          exitCode: 1,
          stdout: '',
          stderr: JSON.stringify({
            ok: false,
            error: { type: 'invalid_request', code: 400, message: 'HTTP 503 service unavailable' },
          }),
        };
      },
      sleep: async () => { throw new Error('permanent error must not sleep'); },
    });
    const permanent = await permanentSvc.resolveAuthor(docxConfig, makePr(), 'oc_test_retry');
    assert.equal(permanent.status, 'error');
    if (permanent.status === 'error') assert.equal(permanent.code, '400');
    assert.equal(permanentCalls, 1);
  });

  it('classifies network tokens from code alone without weakening numeric 4xx precedence', () => {
    for (const code of [
      'ECONNRESET',
      'ETIMEDOUT',
      'ECONNREFUSED',
      'EAI_AGAIN',
      'NETWORK_EOF',
      'unexpected-eof',
    ]) {
      assert.equal(
        isTransientAuthorInviteError({ code, message: 'request failed' }),
        true,
        `${code} must be retryable even without a descriptive network message`,
      );
    }
    assert.equal(
      isTransientAuthorInviteError({ code: 400, message: 'HTTP 503 service unavailable' }),
      false,
      'a permanent numeric code must win over transient-looking message text',
    );
  });

  it('retains lark_user_unavailable semantics for stderr JSON without retrying', async () => {
    let calls = 0;
    const svc = new AuthorInviteService({
      larkCliExec: async () => {
        calls++;
        return {
          exitCode: 1,
          stdout: '',
          stderr: JSON.stringify({
            ok: false,
            error: {
              type: 'auth',
              code: 'USER_AUTH_UNAVAILABLE',
              message: 'requesting user identity: no user token; login required',
            },
            _notice: { update: 'synthetic update notice' },
          }),
        };
      },
      sleep: async () => { throw new Error('authentication failure must not sleep'); },
    });

    const result = await svc.resolveAuthor(docxConfig, makePr(), 'oc_test_retry');
    assert.equal(result.status, 'error');
    if (result.status === 'error') {
      assert.equal(result.code, 'lark_user_unavailable');
      assert.match(result.message, /no user token/);
    }
    assert.equal(calls, 1);
  });
});

describe('Docx roster stale-on-error cache boundaries', () => {
  it('uses stale cache after TTL on transient EOF, preserves fetchedAt, and rejects data older than 24h', async () => {
    let now = 1_000_000_000;
    let calls = 0;
    let mode: 'success' | 'eof' = 'success';
    let openId = 'ou_test_alice';
    const svc = new AuthorInviteService({
      now: () => now,
      larkCliExec: async () => {
        calls++;
        return mode === 'eof' ? eofFailure() : rosterSuccess('AliceDev', openId);
      },
      sleep: async () => {},
    });

    assert.equal((await svc.resolveAuthor(docxConfig, makePr(), 'oc_test_retry')).status, 'found');
    assert.equal(calls, 1);

    now += 300_001;
    mode = 'eof';
    const stale = await svc.resolveAuthor(docxConfig, makePr(), 'oc_test_retry');
    assert.equal(stale.status, 'found');
    if (stale.status === 'found') assert.equal(stale.memberId, 'ou_test_alice');
    assert.equal(calls, 4, 'stale fallback happens only after bounded retries are exhausted');

    // A stale fallback must not refresh fetchedAtMs; the immediately following call retries I/O.
    mode = 'success';
    openId = 'ou_test_alice_refreshed';
    const refreshed = await svc.resolveAuthor(docxConfig, makePr(), 'oc_test_retry');
    assert.equal(refreshed.status, 'found');
    if (refreshed.status === 'found') assert.equal(refreshed.memberId, openId);
    assert.equal(calls, 5);

    now += DOCX_ROSTER_MAX_STALE_MS + 1;
    mode = 'eof';
    const tooOld = await svc.resolveAuthor(docxConfig, makePr(), 'oc_test_retry');
    assert.equal(tooOld.status, 'error');
    if (tooOld.status === 'error') assert.equal(tooOld.code, 'NETWORK_EOF');
  });

  it('never hides permanent failures behind stale cache', async () => {
    let now = 2_000_000_000;
    let calls = 0;
    const svc = new AuthorInviteService({
      now: () => now,
      larkCliExec: async () => {
        calls++;
        if (calls === 1) return rosterSuccess();
        return {
          exitCode: 1,
          stdout: '',
          stderr: JSON.stringify({
            ok: false,
            error: { type: 'permission', code: 403, message: 'permission denied' },
          }),
        };
      },
      sleep: async () => { throw new Error('permanent failure must not retry'); },
    });
    assert.equal((await svc.resolveAuthor(docxConfig, makePr(), 'oc_test_retry')).status, 'found');
    now += 300_001;
    const result = await svc.resolveAuthor(docxConfig, makePr(), 'oc_test_retry');
    assert.equal(result.status, 'error');
    if (result.status === 'error') assert.equal(result.code, '403');
    assert.equal(calls, 2);
  });

  it('does not turn an ordinary transient refresh into cached conflict or not_in_roster', async () => {
    let now = 2_500_000_000;
    let calls = 0;
    let mode: 'success' | 'eof' = 'success';
    const svc = new AuthorInviteService({
      now: () => now,
      larkCliExec: async () => {
        calls++;
        return mode === 'eof'
          ? eofFailure()
          : rosterSuccess('AliceDev', 'ou_test_alice', 'ConflictUser');
      },
      sleep: async () => {},
    });
    assert.equal((await svc.resolveAuthor(docxConfig, makePr(), 'oc_test_retry')).status, 'found');
    assert.equal(
      (await svc.resolveAuthor(docxConfig, makePr('ConflictUser'), 'oc_test_retry')).status,
      'conflict',
      'the seed cache must actually contain a conflict entry for this probe',
    );
    now += 300_001;
    mode = 'eof';

    const absent = await svc.resolveAuthor(docxConfig, makePr('NotCachedUser'), 'oc_test_retry');
    assert.equal(absent.status, 'error');
    if (absent.status === 'error') assert.equal(absent.code, 'NETWORK_EOF');

    const conflict = await svc.resolveAuthor(docxConfig, makePr('ConflictUser'), 'oc_test_retry');
    assert.equal(conflict.status, 'error', 'cached conflict must not hide a transient refresh error');
    if (conflict.status === 'error') assert.equal(conflict.code, 'NETWORK_EOF');

    const valid = await svc.resolveAuthor(docxConfig, makePr(), 'oc_test_retry');
    assert.equal(valid.status, 'found', 'a valid target entry may still use the same stale cache');
    assert.equal(calls, 10);
  });

  it('forceRefresh falls back only for an author already present in cache and never invents not_in_roster', async () => {
    let now = 3_000_000_000;
    let calls = 0;
    let mode: 'success' | 'eof' = 'success';
    const svc = new AuthorInviteService({
      now: () => now,
      larkCliExec: async () => {
        calls++;
        return mode === 'eof' ? eofFailure() : rosterSuccess();
      },
      sleep: async () => {},
    });
    assert.equal((await svc.resolveAuthor(docxConfig, makePr(), 'oc_test_retry')).status, 'found');
    now += 300_001;
    mode = 'eof';

    const absent = await svc.resolveAuthor(
      docxConfig,
      makePr('NotCachedUser'),
      'oc_test_retry',
      { forceRefresh: true },
    );
    assert.equal(absent.status, 'error', 'transient refresh failure must not become not_in_roster');
    if (absent.status === 'error') assert.equal(absent.code, 'NETWORK_EOF');

    const present = await svc.resolveAuthor(docxConfig, makePr(), 'oc_test_retry', {
      forceRefresh: true,
    });
    assert.equal(present.status, 'found');
    assert.equal(calls, 7);
  });
});

describe('single-author POST retry readback safety', () => {
  async function runInvite(applyFirstPostBeforeEof: boolean) {
    const members = new Set<string>();
    const sleeps: number[] = [];
    const postBodies: unknown[] = [];
    let postCalls = 0;
    const exec: SubprocessExecFn = async (_bin, args, opts) => {
      const apiIndex = args.indexOf('api');
      const method = args[apiIndex + 1];
      const path = args[apiIndex + 2];
      if (method === 'GET' && path === '/open-apis/im/v1/chats/oc_test_retry/members') {
        return {
          exitCode: 0,
          stdout: JSON.stringify({
            ok: true,
            data: {
              items: [...members].map(memberId => ({ member_id: memberId, name: 'Synthetic User' })),
              has_more: false,
            },
          }),
          stderr: '',
        };
      }
      if (method === 'POST' && path === '/open-apis/im/v1/chats/oc_test_retry/members') {
        postCalls++;
        postBodies.push(JSON.parse(opts.stdin ?? '{}'));
        if (postCalls === 1) {
          if (applyFirstPostBeforeEof) members.add('ou_test_alice');
          return eofFailure();
        }
        members.add('ou_test_alice');
        return {
          exitCode: 0,
          stdout: JSON.stringify({ ok: true, data: { invalid_id_list: [] } }),
          stderr: '',
        };
      }
      throw new Error(`Unexpected synthetic request: ${method} ${path}`);
    };
    const svc = new AuthorInviteService({ larkCliExec: exec, sleep: async ms => { sleeps.push(ms); } });
    const outcome = await svc.inviteAuthorToGroup({
      rule: makeRule({
        enabled: true,
        staticMap: { alicedev: 'ou_test_alice' },
        inviter: { mode: 'lark_cli_user', readbackDelayMs: 0 },
      }),
      pr: makePr(),
      chatId: 'oc_test_retry',
      larkClient: {} as LarkOpenApiClient,
    });
    assert.equal(outcome.status, 'invited');
    assert.equal(members.size, 1);
    for (const rawBody of postBodies) {
      assert.deepEqual(rawBody, { id_list: ['ou_test_alice'] });
    }
    return { postCalls, sleeps };
  }

  it('does not repeat an applied POST after response EOF when readback finds the author', async () => {
    const result = await runInvite(true);
    assert.equal(result.postCalls, 1);
    assert.deepEqual(result.sleeps, []);
  });

  it('retries an unconfirmed POST only after a fresh readback proves the author absent', async () => {
    const result = await runInvite(false);
    assert.equal(result.postCalls, 2);
    assert.deepEqual(result.sleeps, [500]);
  });
});
