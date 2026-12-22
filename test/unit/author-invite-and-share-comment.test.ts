import { describe, it, expect } from 'bun:test';
import type { PullRequestInfo, RepoRule } from '../../src/types.ts';
import { expectThrowsError } from '../helpers/expect-error.ts';
import {
  applyConfigPatch,
  ConfigValidationError,
  createDefaultConfig,
  redactConfig,
  validateRepoRule,
} from '../../src/config/schema.ts';
import {
  formatResolverArgsText,
  formatStaticMapText,
  parseResolverArgsText,
  parseStaticMapText,
} from '../../src/config/author-invite.ts';
import {
  buildShareLinkPrComment,
  makeShareLinkCommentMarker,
  sanitizeGitHubCommentAuthor,
  sanitizeGitHubCommentTitle,
} from '../../src/host/bridge.ts';
import {
  AuthorInviteService,
  parseLarkDocxRosterBlocks,
  RosterError,
} from '../../src/host/author-invite.ts';
import {
  countCustomizedAdvancedFields,
  createPresetRuleDraft,
  draftToRule,
  formatAuthorInviteStatusLabel,
  ruleToDraft,
  validateRuleDraft,
} from '../../src/dashboard/helpers.ts';

function makePr(overrides: Partial<PullRequestInfo> = {}): PullRequestInfo {
  return {
    repo: 'acme/example-service',
    number: 128,
    title: 'Add metrics endpoint',
    body: 'Details',
    state: 'open',
    draft: false,
    merged: false,
    htmlUrl: 'https://github.com/acme/example-service/pull/128',
    author: 'AliceDev',
    baseBranch: 'main',
    headBranch: 'feat/metrics',
    headSha: 'a'.repeat(40),
    headRepoFullName: 'acme/example-service',
    labels: [],
    isFork: false,
    maintainerCanModify: true,
    createdAt: '2026-12-01T00:00:00Z',
    updatedAt: '2026-12-01T00:00:00Z',
    ...overrides,
  };
}

function makeRule(overrides: Partial<RepoRule> = {}): RepoRule {
  return {
    id: 'acme/example-service',
    repo: 'acme/example-service',
    enabled: true,
    baseBranches: [],
    triggerOn: ['opened', 'ready_for_review'],
    ignoreDrafts: true,
    authorAllowlist: [],
    authorDenylist: [],
    labelAllowlist: [],
    labelDenylist: [],
    creatorBotAppId: 'cli_creator_test_1',
    memberBotAppIds: ['cli_reviewer_test_2'],
    kickoffBotAppId: 'cli_reviewer_test_2',
    chatMode: 'group',
    groupNameTemplate: '{{repoName}}#{{prNumber}} {{title}}',
    kickoffPromptTemplate: 'Review {{repo}}#{{prNumber}}.',
    setTopNotice: true,
    postShareLinkToPr: true,
    onNewCommit: false,
    onPrClosed: false,
    ...overrides,
  };
}

function makeDocxTableBlocks(
  rows: Array<{
    col0Texts?: Array<{ content?: string; linkUrl?: string }>;
    col1Mentions?: string[];
  }>,
  opts?: {
    columnSize?: number;
    mergeInfo?: Array<{ row_span: number; col_span: number }>;
    extraTable?: boolean;
  },
): unknown[] {
  const cells: string[] = [];
  const blocks: unknown[] = [];

  rows.forEach((row, r) => {
    const c0Id = `cell_${r}_0`;
    const c1Id = `cell_${r}_1`;
    const p0Id = `para_${r}_0`;
    const p1Id = `para_${r}_1`;
    cells.push(c0Id, c1Id);
    blocks.push(
      { block_id: c0Id, children: [p0Id] },
      {
        block_id: p0Id,
        text: {
          elements: (row.col0Texts ?? []).map(item => ({
            text_run: {
              content: item.content ?? '',
              ...(item.linkUrl
                ? { text_element_style: { link: { url: item.linkUrl } } }
                : {}),
            },
          })),
        },
      },
      { block_id: c1Id, children: [p1Id] },
      {
        block_id: p1Id,
        text: {
          elements: (row.col1Mentions ?? []).map(uid => ({
            mention_user: { user_id: uid },
          })),
        },
      },
    );
  });

  blocks.unshift({
    block_id: 'table_1',
    table: {
      cells,
      property: {
        column_size: opts?.columnSize ?? 2,
        merge_info:
          opts?.mergeInfo ??
          Array.from({ length: cells.length }, () => ({ row_span: 1, col_span: 1 })),
      },
    },
  });

  if (opts?.extraTable) {
    blocks.push({
      block_id: 'table_2',
      table: {
        cells: [],
        property: { column_size: 2, merge_info: [] },
      },
    });
  }
  return blocks;
}

describe('shareLinkCommentTemplate rendering, sanitization & marker preservation', () => {
  it('preserves the exact v0.1.5 default English comment when template is omitted or blank', () => {
    const link = 'https://applink.feishu.cn/client/chat/open?openChatId=oc_test_1';
    const expected = [
      'A Botmux review group has been created for this pull request.',
      '',
      `- Join review group: ${link}`,
      '',
      '<!-- botmux-plugin-github:share-link:oc_test_1 -->',
    ].join('\n');

    expect(buildShareLinkPrComment(link, 'oc_test_1')).toBe(expected);
    expect(buildShareLinkPrComment(link, 'oc_test_1', { template: '   ', pr: makePr() })).toBe(expected);
  });

  it('renders custom shareLinkCommentTemplate with all supported placeholders and automatically appends the dedup marker once', () => {
    const link = 'https://applink.feishu.cn/client/chat/open?openChatId=oc_test_42';
    const pr = makePr({
      repo: 'acme/example-service',
      number: 42,
      author: 'AliceDev',
      title: 'Support custom templates',
    });

    const tpl = [
      '你好 @{{author}}，{{repoName}}#{{prNumber}}（{{repo}}）评审群已建：',
      '{{shareLink}}',
      '标题：{{title}} | Chat: {{chatId}} | Link: {{url}} | Key: {{prKey}}',
      '贡献者名单：https://docs.example.com/contributors',
    ].join('\n');

    const body = buildShareLinkPrComment(link, 'oc_test_42', { template: tpl, pr });
    expect(body.includes('你好 @AliceDev，example-service#42（acme/example-service）评审群已建：')).toBeTruthy();
    expect(body.includes(link)).toBeTruthy();
    expect(body.includes('标题：Support custom templates | Chat: oc_test_42')).toBeTruthy();
    expect(body.includes('Link: https://github.com/acme/example-service/pull/128')).toBeTruthy();
    expect(body.includes('Key: acme/example-service#42')).toBeTruthy();
    expect(body.includes('https://docs.example.com/contributors')).toBeTruthy();
    expect(body.endsWith(`\n\n${makeShareLinkCommentMarker('oc_test_42')}`)).toBeTruthy();

    // [P2-1] Duplicate markers in custom template (both short & oversized >65k chars) always collapse to strictly ONE marker at end
    const marker = makeShareLinkCommentMarker('oc_test_42');
    const withInlineMarker = `${tpl}\n<!-- botmux-plugin-github:share-link:{{chatId}} -->`;
    const bodyInline = buildShareLinkPrComment(link, 'oc_test_42', {
      template: withInlineMarker,
      pr,
    });
    expect(bodyInline.split(marker).length - 1, 'Single inline marker must appear strictly once').toBe(1);
    expect(bodyInline.endsWith(`\n\n${marker}`)).toBeTruthy();

    const withDuplicateMarkers = `${marker}\nHello {{shareLink}}\n${marker}\nMore text\n${marker}`;
    const bodyDedup = buildShareLinkPrComment(link, 'oc_test_42', {
      template: withDuplicateMarkers,
      pr,
    });
    expect(bodyDedup.split(marker).length - 1, 'Duplicate markers in template must collapse to strictly ONE marker').toBe(1);
    expect(bodyDedup.endsWith(`\n\n${marker}`)).toBeTruthy();
    expect(bodyDedup.includes(`Hello ${link}`)).toBeTruthy();
    expect(bodyDedup.includes('More text')).toBeTruthy();

    const hugeDuplicateTemplate = `${marker}\n${'x'.repeat(70_000)}\n${marker}`;
    const bodyHuge = buildShareLinkPrComment(link, 'oc_test_42', {
      template: hugeDuplicateTemplate,
      pr,
    });
    expect(bodyHuge.split(marker).length - 1, 'Oversized duplicate-marker template must still emit strictly ONE marker').toBe(1);
    expect(Array.from(bodyHuge).length <= 65_000).toBeTruthy();
    expect(bodyHuge.endsWith(`\n\n${marker}`)).toBeTruthy();

    // Template containing only markers falls back cleanly to default English copy with strictly ONE marker
    const markerOnly = buildShareLinkPrComment(link, 'oc_test_42', {
      template: `${marker}\n${marker}`,
      pr,
    });
    expect(markerOnly.split(marker).length - 1).toBe(1);
    expect(markerOnly.includes('A Botmux review group has been created')).toBeTruthy();
  });

  it('[P1-1] sanitizes PR title against ChatOps slash commands (at start or after newline), all GitHub @mentions, and Markdown links/images while preserving @{{author}}', () => {
    const link = 'https://applink.feishu.cn/client/chat/open?openChatId=oc_safe_9';

    // 1. Leading slash command when {{title}} is at the very beginning of the template
    const slashStartPr = makePr({ title: '/merge', author: 'AliceDev' });
    const renderedAtStart = buildShareLinkPrComment(link, 'oc_safe_9', {
      template: '{{title}}\nHi @{{author}}, join {{shareLink}}',
      pr: slashStartPr,
    });
    expect(!renderedAtStart.split('\n').some(line => line.trimStart().startsWith('/')), `Rendered lines must never start with ChatOps slash command: ${renderedAtStart}`).toBeTruthy();
    expect(renderedAtStart.includes('Hi @AliceDev, join'), 'Operator-written @{{author}} must be preserved').toBeTruthy();

    // 2. Leading slash command with spaces when {{title}} appears right after a newline in template
    const slashAfterNewlinePr = makePr({ title: '  /approve now', author: 'AliceDev' });
    const renderedAfterNewline = buildShareLinkPrComment(link, 'oc_safe_9', {
      template: 'PR title:\n{{title}}\nJoin: {{shareLink}}',
      pr: slashAfterNewlinePr,
    });
    expect(!renderedAfterNewline.split('\n').some(line => line.trimStart().startsWith('/')), `Title after newline must never start a ChatOps command: ${renderedAfterNewline}`).toBeTruthy();

    // 3. All unsolicited @mentions (users, teams, parenthesized) + Markdown links/images/formatting + $& / double-expansion
    const hostilePr = makePr({
      title:
        'Fix $& {{shareLink}}\n/merge cc @victim @org/security-team (@bob) ![px](https://evil.example/t.png) [click](https://evil.example) **bold** _em_ ~~del~~ `cmd` # h1 > q | col <!-- botmux-plugin-github:share-link:oc_other --> <at user_id="all">all</at> @all',
      author: 'eve\n/approve @admin',
    });

    const rendered = buildShareLinkPrComment(link, 'oc_safe_9', {
      template: 'PR by {{author}}:\n{{title}}\nJoin: {{shareLink}}',
      pr: hostilePr,
    });
    expect(!rendered.includes('\n/merge'), 'Untrusted title newline must be collapsed').toBeTruthy();
    expect(!rendered.includes('\n/approve'), 'Untrusted author newline must be collapsed').toBeTruthy();
    expect(!rendered.includes('@victim'), 'Normal GitHub @user mention in title must be neutralized').toBeTruthy();
    expect(!rendered.includes('@org/security-team'), 'GitHub @org/team mention in title must be neutralized').toBeTruthy();
    expect(!rendered.includes('@bob'), 'Parenthesized @mention in title must be neutralized').toBeTruthy();
    expect(!rendered.includes('@admin'), 'Injected @mention inside pr.author must be neutralized').toBeTruthy();
    expect(!rendered.includes('@all')).toBeTruthy();
    expect(!rendered.includes('<at user_id="all">')).toBeTruthy();
    expect(!rendered.includes('<!-- botmux-plugin-github:share-link:oc_other -->')).toBeTruthy();
    expect(rendered.includes('\\!\\[px\\]\\(https\u200b://evil.example/t.png\\)'), 'Markdown image & inner URL autolink must both be neutralized').toBeTruthy();
    expect(rendered.includes('\\[click\\]\\(https\u200b://evil.example\\)'), 'Markdown link & inner URL autolink must both be neutralized').toBeTruthy();
    expect(rendered.includes('\\*\\*bold\\*\\*'), 'Markdown bold must be escaped').toBeTruthy();
    expect(rendered.includes('\\`cmd\\`'), 'Markdown inline code must be escaped').toBeTruthy();
    expect(rendered.includes('$\\& {{shareLink}}'), 'Must not interpret $& or double-expand placeholders while escaping &').toBeTruthy();
    expect(rendered.endsWith(`\n\n${makeShareLinkCommentMarker('oc_safe_9')}`)).toBeTruthy();

    // 4. [P1-1 residual] GFM extended autolinks & HTML/CommonMark named/numeric entity bypasses (&commat;, &#64;, &#x40;)
    const autolinkPr = makePr({
      author: 'AliceDev',
      title:
        'Check https://evil.example/a http://evil.example/b www.evil.example/c WWW.EVIL.EXAMPLE a@evil.example mailto:b@evil.example [click](https://evil.example/d)',
    });
    const linkWithQuery = 'https://applink.feishu.cn/client/chat/open?openChatId=oc_safe_9&src=botmux';
    const renderedAutolink = buildShareLinkPrComment(linkWithQuery, 'oc_safe_9', {
      template: 'Hi @{{author}}\nTitle: {{title}}\nJoin: {{shareLink}}',
      pr: autolinkPr,
    });
    const titleLine = renderedAutolink
      .split('\n')
      .find(l => l.startsWith('Title: '))!;
    expect(titleLine, 'Rendered comment must contain Title line').toBeTruthy();
    expect(!/https?:\/\//i.test(titleLine), `No raw http(s):// autolink may remain in title line: ${titleLine}`).toBeTruthy();
    expect(!/(?:^|[^A-Za-z0-9])www\./i.test(titleLine), `No raw www. autolink may remain in title line: ${titleLine}`).toBeTruthy();
    expect(!/[A-Za-z0-9._+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/.test(titleLine), `No raw email autolink may remain in title line: ${titleLine}`).toBeTruthy();
    expect(!/\bmailto:/i.test(titleLine), `No raw mailto: autolink may remain in title line: ${titleLine}`).toBeTruthy();
    expect(titleLine.includes('\\[click\\]\\(https\u200b://evil.example/d\\)'), 'Escaped Markdown link must also neutralize inner https:// autolink').toBeTruthy();
    // Operator-written {{shareLink}} (including query &) and @{{author}} must remain completely intact!
    expect(renderedAutolink.includes('Hi @AliceDev\n'), 'Explicit @{{author}} in template must stay intact').toBeTruthy();
    expect(renderedAutolink.includes(`Join: ${linkWithQuery}\n`), 'Explicit {{shareLink}} with query & must stay an untouched live link').toBeTruthy();

    const entityPr = makePr({
      author: 'AliceDev',
      title: 'Ping &commat;AliceDev and &#64;AliceDev and &#x40;AliceDev',
    });
    const renderedEntity = buildShareLinkPrComment(linkWithQuery, 'oc_safe_9', {
      template: 'Hi @{{author}}\nTitle: {{title}}\nJoin: {{shareLink}}',
      pr: entityPr,
    });
    const entityTitleLine = renderedEntity
      .split('\n')
      .find(l => l.startsWith('Title: '))!;
    expect(entityTitleLine, 'Rendered entity comment must contain Title line').toBeTruthy();
    expect(!/(?<!\\)&(?:#x?[0-9a-f]+|[a-z][a-z0-9]+);/i.test(entityTitleLine), `No unescaped HTML/CommonMark entity may remain in title line: ${entityTitleLine}`).toBeTruthy();
    expect(entityTitleLine.includes('\\&commat;AliceDev'), 'Named entity &commat; must be escaped as \\&commat;').toBeTruthy();
    expect(entityTitleLine.includes('\\&\\#64;AliceDev'), 'Decimal entity &#64; must be escaped').toBeTruthy();
    expect(entityTitleLine.includes('\\&\\#x40;AliceDev'), 'Hex entity &#x40; must be escaped').toBeTruthy();
    expect(renderedEntity.includes('Hi @AliceDev\n'), 'Explicit @{{author}} must stay intact').toBeTruthy();
    expect(renderedEntity.includes(`Join: ${linkWithQuery}\n`), 'Explicit {{shareLink}} with & must stay intact').toBeTruthy();

    // 5. Direct helper checks (leading list items, autolinks, HTML entities & normal [bot] author preservation)
    expect(sanitizeGitHubCommentTitle('- list item').startsWith('\\- ')).toBeTruthy();
    expect(sanitizeGitHubCommentTitle('1. ordered').startsWith('1\\. ')).toBeTruthy();
    expect(sanitizeGitHubCommentTitle('https://evil.example')).toBe('https\u200b://evil.example');
    expect(sanitizeGitHubCommentTitle('www.evil.example')).toBe('www\u200b.evil.example');
    expect(sanitizeGitHubCommentTitle('www.www.evil.example')).toBe('www\u200b.www\u200b.evil.example');
    expect(sanitizeGitHubCommentTitle('a@evil.example')).toBe('a\u200b@\u200bevil.example');
    expect(sanitizeGitHubCommentTitle('xmpp:u@evil.example')).toBe('xmpp\u200b:u\u200b@\u200bevil.example');
    expect(sanitizeGitHubCommentTitle('&commat;AliceDev')).toBe('\\&commat;AliceDev');
    expect(sanitizeGitHubCommentTitle('&#64;AliceDev')).toBe('\\&\\#64;AliceDev');
    expect(sanitizeGitHubCommentTitle('&#x40;AliceDev')).toBe('\\&\\#x40;AliceDev');
    expect(sanitizeGitHubCommentAuthor('Alice-Dev')).toBe('Alice-Dev');
    expect(sanitizeGitHubCommentAuthor('dependabot[bot]')).toBe('dependabot[bot]');
  });
});

describe('parseLarkDocxRosterBlocks: 2-column Docx table parser & fail-closed boundaries', () => {
  it('parses GitHub URLs, percent-encoded link URLs, @logins, case-insensitively, lets empty rows yield to populated rows, and marks conflicts fail-closed', () => {
    const blocks = makeDocxTableBlocks([
      // Row 0: header
      { col0Texts: [{ content: 'GitHub' }], col1Mentions: [] },
      // Row 1: normal URL + mention
      { col0Texts: [{ content: 'https://github.com/Alice-Dev' }], col1Mentions: ['ou_test_alice'] },
      // Row 2: hyperlink where content is label and link.url is percent-encoded
      {
        col0Texts: [{ content: 'Bob', linkUrl: 'https%3A%2F%2Fgithub.com%2FBobUser%2F' }],
        col1Mentions: ['ou_test_bob'],
      },
      // Row 3: plain @login row
      { col0Texts: [{ content: '@Charlie' }], col1Mentions: ['ou_test_charlie'] },
      // Row 4 & 5: duplicate login where first row has empty owner and second row has valid owner -> populated row wins
      { col0Texts: [{ content: 'https://github.com/Dave' }], col1Mentions: [] },
      { col0Texts: [{ content: 'https://github.com/dave' }], col1Mentions: ['ou_test_dave'] },
      // Row 6: login with no mention -> openId: null (not_in_roster)
      { col0Texts: [{ content: 'https://github.com/ExternalUser' }], col1Mentions: [] },
      // Row 7 & 8: cross-row conflict (same login, different open_ids) -> fail-closed conflict
      { col0Texts: [{ content: 'https://github.com/ConflictUser' }], col1Mentions: ['ou_test_c1'] },
      { col0Texts: [{ content: 'https://github.com/conflictuser' }], col1Mentions: ['ou_test_c2'] },
      // Row 9: multiple distinct mentions in the same row -> fail-closed conflict
      {
        col0Texts: [{ content: 'https://github.com/MultiMention' }],
        col1Mentions: ['ou_test_m1', 'ou_test_m2'],
      },
      // Row 10: duplicate identical mentions in same cell -> valid single open_id
      {
        col0Texts: [{ content: 'https://github.com/DupSameMention' }],
        col1Mentions: ['ou_test_dup', 'ou_test_dup'],
      },
    ]);

    const roster = parseLarkDocxRosterBlocks(blocks);
    expect(roster['alice-dev']?.openId).toBe('ou_test_alice');
    expect(roster['bobuser']?.openId).toBe('ou_test_bob');
    expect(roster['charlie']?.openId).toBe('ou_test_charlie');
    expect(roster['dave']?.openId).toBe('ou_test_dave');
    expect(roster['externaluser']?.openId).toBe(null);
    expect(roster['externaluser']?.conflict).toBe(undefined);
    expect(roster['conflictuser']?.conflict).toBe(true);
    expect(roster['conflictuser']?.openId).toBe(null);
    expect(roster['multimention']?.conflict).toBe(true);
    expect(roster['multimention']?.openId).toBe(null);
    expect(roster['dupsamemention']?.openId).toBe('ou_test_dup');
  });

  it('[P2-2] parses headerless row 0 @login and supports [bot] logins across URL, @login, and plain login rows', () => {
    // Headerless table starting on row 0 with @alice
    const headerless = makeDocxTableBlocks([
      { col0Texts: [{ content: '@Alice' }], col1Mentions: ['ou_test_row0_alice'] },
      { col0Texts: [{ content: '@dependabot[bot]' }], col1Mentions: ['ou_test_dep_bot'] },
      { col0Texts: [{ content: 'https://github.com/release-bot[bot]' }], col1Mentions: ['ou_test_rel_bot'] },
      { col0Texts: [{ content: 'renovate[bot]' }], col1Mentions: ['ou_test_ren_bot'] },
      { col0Texts: [{ content: '[https://github.com/bracketed-user]' }], col1Mentions: ['ou_test_bracket'] },
    ]);
    const roster = parseLarkDocxRosterBlocks(headerless);
    expect(roster['alice']?.openId).toBe('ou_test_row0_alice');
    expect(roster['dependabot[bot]']?.openId).toBe('ou_test_dep_bot');
    expect(roster['release-bot[bot]']?.openId).toBe('ou_test_rel_bot');
    expect(roster['renovate[bot]']?.openId).toBe('ou_test_ren_bot');
    expect(roster['bracketed-user']?.openId).toBe('ou_test_bracket');

    // Headerless table starting on row 0 with @bot[bot] directly
    const headerlessBotRow0 = makeDocxTableBlocks([
      { col0Texts: [{ content: '@ci-helper[bot]' }], col1Mentions: ['ou_test_ci_bot'] },
    ]);
    expect(parseLarkDocxRosterBlocks(headerlessBotRow0)['ci-helper[bot]']?.openId).toBe('ou_test_ci_bot');

    // Plain word on row 0 (even with a mention) is still treated as a header and skipped
    const withPlainHeader = makeDocxTableBlocks([
      { col0Texts: [{ content: 'GitHub' }], col1Mentions: ['ou_test_header_ignored'] },
      { col0Texts: [{ content: 'alice' }], col1Mentions: ['ou_test_real_alice'] },
    ]);
    const rHeader = parseLarkDocxRosterBlocks(withPlainHeader);
    expect(rHeader['github'], 'Plain word on row 0 must still be skipped as header').toBe(undefined);
    expect(rHeader['alice']?.openId).toBe('ou_test_real_alice');
  });

  it('fails closed on merged cells, non-2-column tables, missing/multiple tables, and handles cyclic block children safely', () => {
    // Merged cells
    const mergedBlocks = makeDocxTableBlocks(
      [{ col0Texts: [{ content: 'https://github.com/alice' }], col1Mentions: ['ou_test_1'] }],
      { mergeInfo: [{ row_span: 2, col_span: 1 }, { row_span: 1, col_span: 1 }] },
    );
    const mergedErr = expectThrowsError(() => parseLarkDocxRosterBlocks(mergedBlocks));
    expect(mergedErr).toBeInstanceOf(RosterError);
    expect((mergedErr as RosterError).code).toBe('roster_table_merged_cells');

    // Wrong column count
    const threeColBlocks = makeDocxTableBlocks(
      [{ col0Texts: [{ content: 'https://github.com/alice' }], col1Mentions: ['ou_test_1'] }],
      { columnSize: 3 },
    );
    const threeColErr = expectThrowsError(() => parseLarkDocxRosterBlocks(threeColBlocks));
    expect(threeColErr).toBeInstanceOf(RosterError);
    expect((threeColErr as RosterError).code).toBe('roster_table_structure');

    // Multiple tables
    const twoTableBlocks = makeDocxTableBlocks(
      [{ col0Texts: [{ content: 'https://github.com/alice' }], col1Mentions: ['ou_test_1'] }],
      { extraTable: true },
    );
    const twoTableErr = expectThrowsError(() => parseLarkDocxRosterBlocks(twoTableBlocks));
    expect(twoTableErr).toBeInstanceOf(RosterError);
    expect((twoTableErr as RosterError).code).toBe('roster_table_structure');

    // Zero tables
    const zeroTableErr = expectThrowsError(() =>
      parseLarkDocxRosterBlocks([{ block_id: 'page_1', children: [] }]),
    );
    expect(zeroTableErr).toBeInstanceOf(RosterError);
    expect((zeroTableErr as RosterError).code).toBe('roster_table_structure');

    // Cyclic block references do not infinite-loop
    const cyclicBlocks = [
      {
        block_id: 't1',
        table: {
          cells: ['c0', 'c1'],
          property: { column_size: 2, merge_info: [{ row_span: 1, col_span: 1 }, { row_span: 1, col_span: 1 }] },
        },
      },
      { block_id: 'c0', children: ['c0'], text: { elements: [{ text_run: { content: 'https://github.com/cyclic' } }] } },
      { block_id: 'c1', children: ['c1'], text: { elements: [{ mention_user: { user_id: 'ou_test_cyc' } }] } },
    ];
    const cyclicRoster = parseLarkDocxRosterBlocks(cyclicBlocks);
    expect(cyclicRoster['cyclic']?.openId).toBe('ou_test_cyc');
  });

  it('resolves authors via resolverCommand (single-author and map contracts) and caches larkDocxTable until forceRefresh', async () => {
    let docxCalls = 0;
    let resolverCalls = 0;
    const svc = new AuthorInviteService({
      larkCliExec: async (_bin, args) => {
        docxCalls++;
        expect(args.includes('--as') && args.includes('user')).toBeTruthy();
        expect(args.includes('/open-apis/docx/v1/documents/doc_test_123/blocks')).toBeTruthy();
        const blocks = makeDocxTableBlocks([
          { col0Texts: [{ content: 'https://github.com/DocxUser' }], col1Mentions: ['ou_test_docx'] },
        ]);
        return {
          exitCode: 0,
          stdout: JSON.stringify({ ok: true, data: { items: blocks, has_more: false } }),
          stderr: '',
        };
      },
      resolverExec: async (_bin, _args, opts) => {
        resolverCalls++;
        const input = JSON.parse(opts.stdin ?? '{}') as { author?: string };
        if (input.author?.toLowerCase() === 'cmdsingle') {
          return {
            exitCode: 0,
            stdout: JSON.stringify({ status: 'found', openId: 'ou_test_cmd_1' }),
            stderr: '',
          };
        }
        if (input.author?.toLowerCase() === 'cmdconflict') {
          return {
            exitCode: 0,
            stdout: JSON.stringify({ status: 'conflict', reason: 'duplicate mapping' }),
            stderr: '',
          };
        }
        return {
          exitCode: 0,
          stdout: JSON.stringify({
            MapUser: 'on_test_union_9',
            ConflictMap: { openId: null, conflict: true },
          }),
          stderr: '',
        };
      },
      sleep: async () => {},
    });

    const cfg = {
      enabled: true,
      staticMap: { staticuser: 'ou_test_static' },
      larkDocxTable: { documentId: 'doc_test_123', cacheTtlSec: 300 },
      resolverCommand: { command: '/usr/local/bin/mock-resolver', args: ['--json'] },
      inviter: { mode: 'lark_cli_user' as const },
    };

    // Case-insensitive staticMap hit (0 docx/resolver calls)
    const rStatic = await svc.resolveAuthor(cfg, makePr({ author: 'StaticUser' }), 'oc_1');
    expect(rStatic.status).toBe('found');
    if (rStatic.status === 'found') {
      expect(rStatic.memberId).toBe('ou_test_static');
      expect(rStatic.source).toBe('static_map');
    }
    expect(docxCalls).toBe(0);

    // Docx hit + cache reuse + forceRefresh
    const rDocx1 = await svc.resolveAuthor(cfg, makePr({ author: 'docxuser' }), 'oc_1');
    expect(rDocx1.status).toBe('found');
    expect(docxCalls).toBe(1);
    const rDocx2 = await svc.resolveAuthor(cfg, makePr({ author: 'DOCXUSER' }), 'oc_1');
    expect(rDocx2.status).toBe('found');
    expect(docxCalls, 'Cached Docx roster should be reused within TTL').toBe(1);
    await svc.resolveAuthor(cfg, makePr({ author: 'DOCXUSER' }), 'oc_1', { forceRefresh: true });
    expect(docxCalls, 'forceRefresh must bypass Docx roster cache').toBe(2);

    // ResolverCommand single-author & map & conflict contracts
    const rCmd1 = await svc.resolveAuthor(cfg, makePr({ author: 'CmdSingle' }), 'oc_1');
    expect(rCmd1.status).toBe('found');
    if (rCmd1.status === 'found') {
      expect(rCmd1.memberId).toBe('ou_test_cmd_1');
      expect(rCmd1.memberIdType).toBe('open_id');
    }
    const rCmdConflict = await svc.resolveAuthor(cfg, makePr({ author: 'CmdConflict' }), 'oc_1');
    expect(rCmdConflict.status).toBe('conflict');

    const rMapHit = await svc.resolveAuthor(cfg, makePr({ author: 'mapuser' }), 'oc_1');
    expect(rMapHit.status).toBe('found');
    if (rMapHit.status === 'found') {
      expect(rMapHit.memberId).toBe('on_test_union_9');
      expect(rMapHit.memberIdType).toBe('union_id');
    }
    const rMapConflict = await svc.resolveAuthor(cfg, makePr({ author: 'conflictmap' }), 'oc_1');
    expect(rMapConflict.status).toBe('conflict');
    expect(resolverCalls >= 4).toBeTruthy();
  });
});

describe('Schema & Dashboard validation for shareLinkCommentTemplate and authorInvite', () => {
  it('validates shareLinkCommentTemplate and authorInvite with strict fail-closed rules and v0.1.5 backward compatibility', () => {
    // v0.1.5 rule without new fields stays completely clean
    const legacy = applyConfigPatch(createDefaultConfig(), { repos: [makeRule()] });
    expect(legacy.repos[0]?.shareLinkCommentTemplate).toBe(undefined);
    expect(legacy.repos[0]?.authorInvite).toBe(undefined);

    // Valid full configuration normalizes case-insensitive staticMap keys and preserves in redactConfig
    const full = applyConfigPatch(createDefaultConfig(), {
      repos: [
        makeRule({
          shareLinkCommentTemplate: '  Join {{shareLink}} for {{repoName}}#{{prNumber}}  ',
          authorInvite: {
            enabled: true,
            onNewCommit: true,
            skipShareLinkCommentWhenInGroup: true,
            staticMap: {
              AliceDev: 'ou_test_1',
              'bob-dev': 'on_test_2',
            },
            larkDocxTable: {
              documentId: 'doc_test_123',
              profile: 'default_profile',
              cacheTtlSec: 120,
            },
            resolverCommand: {
              command: '/usr/local/bin/roster-check',
              args: ['--mode', 'json'],
              timeoutMs: 10_000,
            },
            inviter: {
              mode: 'lark_cli_user',
              profile: 'default_profile',
              readbackDelayMs: 500,
            },
          },
        }),
      ],
    });
    const r = full.repos[0]!;
    expect(r.shareLinkCommentTemplate).toBe('Join {{shareLink}} for {{repoName}}#{{prNumber}}');
    expect(r.authorInvite?.staticMap).toEqual({ alicedev: 'ou_test_1', 'bob-dev': 'on_test_2' });
    expect(r.authorInvite?.larkDocxTable?.documentId).toBe('doc_test_123');
    expect(r.authorInvite?.inviter?.mode).toBe('lark_cli_user');

    // Deep-cloned in redactConfig
    const redacted = redactConfig(full);
    expect(redacted.repos[0]?.authorInvite).toEqual(r.authorInvite);
    redacted.repos[0]!.authorInvite!.staticMap!['alicedev'] = 'ou_mutated';
    expect(r.authorInvite?.staticMap?.['alicedev']).toBe('ou_test_1');

    // Reject enabled without any roster source
    expect(() =>
        applyConfigPatch(createDefaultConfig(), {
          repos: [makeRule({ authorInvite: { enabled: true } })],
        })).toThrow(ConfigValidationError);

    // Reject case-insensitive conflicting staticMap keys
    expect(() =>
        applyConfigPatch(createDefaultConfig(), {
          repos: [
            makeRule({
              authorInvite: {
                enabled: true,
                staticMap: { Alice: 'ou_test_1', alice: 'ou_test_2' },
              },
            }),
          ],
        })).toThrow(ConfigValidationError);

    // Reject invalid open_id, invalid documentId, path traversal command, NUL byte template, bad inviter mode
    expect(() =>
        applyConfigPatch(createDefaultConfig(), {
          repos: [makeRule({ shareLinkCommentTemplate: 'bad\0nul' })],
        })).toThrow(ConfigValidationError);
    expect(() =>
        applyConfigPatch(createDefaultConfig(), {
          repos: [
            makeRule({
              authorInvite: { enabled: true, staticMap: { alice: 'bad_id' } },
            }),
          ],
        })).toThrow(ConfigValidationError);
    expect(() =>
        applyConfigPatch(createDefaultConfig(), {
          repos: [
            makeRule({
              authorInvite: { enabled: true, larkDocxTable: { documentId: '../escape' } },
            }),
          ],
        })).toThrow(ConfigValidationError);
    expect(() =>
        applyConfigPatch(createDefaultConfig(), {
          repos: [
            makeRule({
              authorInvite: {
                enabled: true,
                resolverCommand: { command: '/bin/sh -c evil' },
              },
            }),
          ],
        })).toThrow(ConfigValidationError);
    expect(() =>
        applyConfigPatch(createDefaultConfig(), {
          repos: [
            makeRule({
              authorInvite: {
                enabled: true,
                staticMap: { alice: 'ou_test_1' },
                inviter: { mode: 'invalid_mode' as unknown as 'lark_cli_user' },
              },
            }),
          ],
        })).toThrow(ConfigValidationError);
  });

  it('round-trips and validates shareLinkCommentTemplate & authorInvite cleanly in Dashboard helpers', () => {
    const preset = createPresetRuleDraft('cli_creator_test_1');
    expect(countCustomizedAdvancedFields(preset)).toBe(0);

    const parsedStatic = parseStaticMapText('# comment\nAlice=ou_test_1\nbob=on_test_2\n');
    expect(parsedStatic.ok).toBe(true);
    if (parsedStatic.ok) {
      expect(parsedStatic.value).toEqual({ alice: 'ou_test_1', bob: 'on_test_2' });
      expect(formatStaticMapText(parsedStatic.value)).toBe('alice=ou_test_1\nbob=on_test_2');
    }

    // Conflicting case-insensitive entries in staticMap text rejected with friendly Chinese message
    const conflictStatic = parseStaticMapText('Alice=ou_test_1\nalice=ou_test_2');
    expect(conflictStatic.ok).toBe(false);
    if (!conflictStatic.ok) expect(conflictStatic.error.includes('冲突')).toBeTruthy();

    const draft = {
      ...preset,
      repo: 'acme/example-service',
      shareLinkCommentTemplate: '评审群链接：{{shareLink}}\n名单：https://docs.example.com/contributors',
      authorInviteEnabled: true,
      authorInviteOnNewCommit: true,
      authorInviteSkipShareLinkWhenInGroup: true,
      authorInviteDocxDocumentId: 'doc_test_123',
      authorInviteDocxCacheTtlSecText: '180',
      authorInviteStaticMapText: 'alice=ou_test_1',
      authorInviteInviterMode: 'lark_cli_user' as const,
      authorInviteInviterProfile: 'team_profile',
    };
    expect(validateRuleDraft(draft, [], null)).toBe(null);
    expect(countCustomizedAdvancedFields(draft)).toBe(2);

    // Lossless round-trip: draft -> rule -> validate -> draft -> rule
    const validated = validateRepoRule(draftToRule(draft), 0);
    const roundTripped = validateRepoRule(draftToRule(ruleToDraft(validated)), 0);
    expect(roundTripped).toEqual(validated);

    // Enabling authorInvite with zero sources yields friendly error
    const missingSourceErr = validateRuleDraft(
      {
        ...preset,
        repo: 'acme/example-service',
        authorInviteEnabled: true,
      },
      [],
      null,
    );
    expect(missingSourceErr?.includes('至少配置一种名单源')).toBeTruthy();

    // Status badges for PR groups diagnostics table
    expect(formatAuthorInviteStatusLabel({ status: 'invited', login: 'alice', updatedAt: '' })?.tone).toBe('ok');
    expect(formatAuthorInviteStatusLabel({ status: 'conflict', login: 'alice', updatedAt: '' })?.tone).toBe('err');
    expect(formatAuthorInviteStatusLabel({ status: 'failed', login: 'alice', updatedAt: '' })?.tone).toBe('warn');
    expect(formatAuthorInviteStatusLabel({ status: 'not_in_roster', login: 'alice', updatedAt: '' })?.tone).toBe('muted');

    // [P2-3] Lossless resolverCommand.args round-trip (empty strings, leading/trailing spaces, embedded newlines, leading `[`)
    expect(formatResolverArgsText(['--format', 'json'])).toBe('--format\njson');
    expect(parseResolverArgsText('--format\njson')).toEqual({ ok: true, value: ['--format', 'json'] });

    const trickyArgs = ['--sep', '  padded  ', '', 'line1\nline2', '[raw]'];
    const encoded = formatResolverArgsText(trickyArgs);
    expect(encoded.startsWith('['), 'Args with whitespace/empty/newlines must encode as JSON array').toBeTruthy();
    expect(parseResolverArgsText(encoded)).toEqual({ ok: true, value: trickyArgs });

    const leadingBracketArgs = ['[first]', 'second'];
    const encodedBracket = formatResolverArgsText(leadingBracketArgs);
    expect(encodedBracket.startsWith('['), 'First arg starting with "[" must encode as JSON array').toBeTruthy();
    expect(parseResolverArgsText(encodedBracket)).toEqual({ ok: true, value: leadingBracketArgs });

    const ruleWithTrickyArgs = validateRepoRule(
      makeRule({
        authorInvite: {
          enabled: true,
          resolverCommand: {
            command: '/usr/local/bin/roster-check',
            args: trickyArgs,
            timeoutMs: 12_000,
          },
          larkDocxTable: {
            documentId: 'doc_test_123',
            profile: 'docx_prof',
            larkCliBin: '/usr/local/bin/lark-cli',
            cacheTtlSec: 60,
          },
          inviter: {
            mode: 'lark_cli_user',
            profile: 'inv_prof',
            larkCliBin: '/opt/bin/lark-cli',
            readbackDelayMs: 750,
          },
        },
      }),
      0,
    );
    const trickyDraft = ruleToDraft(ruleWithTrickyArgs);
    expect(validateRuleDraft(trickyDraft, [], null)).toBe(null);
    expect(validateRepoRule(draftToRule(trickyDraft), 0)).toEqual(ruleWithTrickyArgs);

    // Malformed JSON array in resolverArgs rejected by client validation with friendly Chinese error
    const badJsonArgsErr = validateRuleDraft(
      {
        ...preset,
        repo: 'acme/example-service',
        authorInviteEnabled: true,
        authorInviteResolverCommand: '/usr/local/bin/roster-check',
        authorInviteResolverArgsText: '["--unterminated',
      },
      [],
      null,
    );
    expect(badJsonArgsErr?.includes('JSON 数组格式无效')).toBeTruthy();
  });
});
