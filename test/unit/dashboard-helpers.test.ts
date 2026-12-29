import { describe, it, expect } from 'bun:test';
import {
  PRESET_GROUP_NAME_TEMPLATE,
  PRESET_KICKOFF_PROMPT_TEMPLATE,
  buildBotOptions,
  buildGlobalAdvancedSummary,
  changeCreatorBot,
  computeLatestSyncTime,
  countCustomizedAdvancedFields,
  createPresetRuleDraft,
  draftToRule,
  formatCompactTime,
  formatGhAutoDetectedText,
  getAuthConfigSignature,
  pickDefaultCreatorBotId,
  resolveBotDisplayName,
  resolveEffectiveAuthState,
  ruleToDraft,
  shouldAutoDetectGhAuth,
  splitLines,
  toggleReviewerBot,
  validatePrSpecInput,
  validateRepoInput,
  validateRuleDraft,
} from '../../src/dashboard/helpers.ts';
import { createDefaultConfig, redactConfig, validateRepoRule } from '../../src/config/schema.ts';

describe('Dashboard helpers: Bot selection, 2-step preset rule generation & customization tracking', () => {
  it('formats Bot options with friendly Chinese names, prioritizes online bots, filters apiOnly, and disambiguates duplicate names', () => {
    const options = buildBotOptions(
      [
        { id: 'cli_offline_1', name: '助手', plugins: ['github'] },
        { id: 'cli_online_a1b2c3', name: '大管家', plugins: ['github'] },
        { id: 'cli_dup_999999', name: '助手', plugins: ['github'] },
        { id: 'cli_api_only', name: '只读机器人', plugins: [] },
      ],
      [
        { id: 'cli_offline_1', name: '助手', brand: 'feishu', online: false, apiOnly: false },
        { id: 'cli_online_a1b2c3', name: '大管家', brand: 'feishu', online: true, apiOnly: false },
        { id: 'cli_dup_999999', name: '助手', brand: 'lark', online: true, apiOnly: false },
        { id: 'cli_api_only', name: '只读机器人', brand: 'feishu', online: true, apiOnly: true },
      ],
    );

    expect(options.length).toBe(3);
    expect(options[0]!.id).toBe('cli_online_a1b2c3');
    expect(options[0]!.label).toBe('大管家（飞书 · 在线）');
    expect(!options[0]!.label.includes('cli_'), 'Unique Bot label should show name instead of raw cli_ ID').toBeTruthy();
    expect(options[1]!.label).toBe('助手（…999999）（Lark · 在线）');
    expect(options[2]!.label).toBe('助手（…line_1）（飞书 · 离线）');
    expect(pickDefaultCreatorBotId(options)).toBe('cli_online_a1b2c3');
    expect(resolveBotDisplayName('cli_online_a1b2c3', options)).toBe('大管家');
    expect(resolveBotDisplayName('cli_unknown', options)).toBe('cli_unknown');
  });

  it('produces a schema-valid RepoRule from the 2-step preset with sensible defaults and synced reviewer/kickoff bots', () => {
    let draft = createPresetRuleDraft('cli_creator_1');
    expect(countCustomizedAdvancedFields(draft)).toBe(0);
    expect(draft.groupNameTemplate).toBe(PRESET_GROUP_NAME_TEMPLATE);
    expect(draft.kickoffPromptTemplate).toBe(PRESET_KICKOFF_PROMPT_TEMPLATE);
    expect(draft.setTopNotice).toBe(true);
    expect(draft.postShareLinkToPr).toBe(true);
    expect(draft.ignoreDrafts).toBe(true);
    expect(draft.chatMode).toBe('group');

    draft = { ...draft, repo: 'deepcoldy/botmux' };
    draft = toggleReviewerBot(draft, 'cli_review_a', true);
    expect(draft.memberBotAppIds).toEqual(['cli_review_a']);
    expect(draft.kickoffBotAppId, 'First checked reviewer bot must auto-become kickoffBotAppId').toBe('cli_review_a');

    draft = toggleReviewerBot(draft, 'cli_review_b', true);
    expect(draft.memberBotAppIds).toEqual(['cli_review_a', 'cli_review_b']);
    expect(draft.kickoffBotAppId, 'Checking second reviewer bot keeps first as kickoff').toBe('cli_review_a');

    // Unchecking the current kickoff bot automatically shifts kickoff to remaining reviewer bot
    draft = toggleReviewerBot(draft, 'cli_review_a', false);
    expect(draft.memberBotAppIds).toEqual(['cli_review_b']);
    expect(draft.kickoffBotAppId).toBe('cli_review_b');

    // Switching creatorBotAppId to cli_review_b strips it from members & kickoff
    const collided = changeCreatorBot(draft, 'cli_review_b');
    expect(collided.creatorBotAppId).toBe('cli_review_b');
    expect(collided.memberBotAppIds).toEqual([]);
    expect(collided.kickoffBotAppId).toBe('');

    expect(validateRuleDraft(draft, [], null)).toBe(null);
    const rule = draftToRule(draft);
    const validated = validateRepoRule(rule, 0);
    expect(validated.repo).toBe('deepcoldy/botmux');
    expect(validated.creatorBotAppId).toBe('cli_creator_1');
    expect(validated.memberBotAppIds).toEqual(['cli_review_b']);
    expect(validated.kickoffBotAppId).toBe('cli_review_b');
    expect(validated.groupNameTemplate).toBe('{{repoName}}#{{prNumber}} {{title}}');
    expect(validated.triggerOn).toEqual(['opened', 'ready_for_review']);
    expect(validated.ignoreDrafts).toBe(true);
    expect(validated.setTopNotice).toBe(true);
    expect(validated.postShareLinkToPr).toBe(true);
    expect(validated.onNewCommit).toBe(false);
    expect(validated.onPrClosed).toBe(false);
    expect(validated.baseBranches).toEqual([]);
  });

  it('accurately counts customized advanced fields and faithfully round-trips existing rules', () => {
    const existingRule = validateRepoRule(
      {
        repo: 'acme/service',
        enabled: true,
        creatorBotAppId: 'cli_creator',
        memberBotAppIds: ['cli_rev1'],
        kickoffBotAppId: 'cli_rev1',
        baseBranches: ['main', 'release'],
        authorDenylist: ['dependabot[bot]'],
        bindWorkingDir: '/srv/acme/service',
        groupNameTemplate: PRESET_GROUP_NAME_TEMPLATE,
        setTopNotice: true,
        postShareLinkToPr: true,
        onNewCommit: true,
        pollIntervalSec: 30,
      },
      0,
    );

    const draft = ruleToDraft(existingRule);
    expect(countCustomizedAdvancedFields(draft), 'baseBranches, authorDenylist, bindWorkingDir, onNewCommit, pollIntervalSec = 5 customized fields').toBe(5);
    const roundTripped = validateRepoRule(draftToRule(draft), 0);
    expect(roundTripped).toEqual(existingRule);
  });

  it('round-trips and validates automatic PR-group dismiss settings', () => {
    const preset = createPresetRuleDraft('cli_creator');
    expect(preset.autoDismissOnClose).toBe(false);
    expect(preset.keepChatOnDismiss).toBe(false);
    expect(preset.dismissDelayMinutesText).toBe('0');
    expect(preset.cleanupWorktreesOnDismiss).toBe('none');

    const customized = {
      ...preset,
      repo: 'acme/auto-dismiss',
      autoDismissOnClose: true,
      keepChatOnDismiss: true,
      dismissDelayMinutesText: '5',
      cleanupWorktreesOnDismiss: 'clean-only' as const,
    };
    expect(validateRuleDraft(customized, [], null)).toBe(null);
    const rule = validateRepoRule(draftToRule(customized), 0);
    expect(rule.autoDismissOnClose).toBe(true);
    expect(rule.keepChatOnDismiss).toBe(true);
    expect(rule.dismissDelayMinutes).toBe(5);
    expect(rule.cleanupWorktreesOnDismiss).toBe('clean-only');
    expect(validateRepoRule(draftToRule(ruleToDraft(rule)), 0)).toEqual(rule);
    expect(countCustomizedAdvancedFields(customized)).toBe(4);
    expect(validateRuleDraft({ ...customized, dismissDelayMinutesText: '1.5' }, [], null)).toBeTruthy();
    expect(validateRuleDraft({ ...customized, dismissDelayMinutesText: '1441' }, [], null)).toBeTruthy();
  });

  it('validates repo slugs, duplicate rules, PR specs, auth states, and global advanced summary', () => {
    expect(validateRepoInput('deepcoldy/botmux').ok).toBe(true);
    expect(validateRepoInput('invalid-repo').ok).toBe(false);
    expect(validateRepoInput('../evil').ok).toBe(false);

    expect(validatePrSpecInput('owner/repo#123').ok).toBe(true);
    expect(validatePrSpecInput('owner/repo#12junk').ok).toBe(false);
    expect(validatePrSpecInput('owner/repo#0').ok).toBe(false);

    const defaultRedacted = redactConfig(createDefaultConfig());
    expect(shouldAutoDetectGhAuth(defaultRedacted)).toBe(true);
    expect(resolveEffectiveAuthState(defaultRedacted)).toBe('gh_cli');
    expect(formatGhAutoDetectedText('@shenhan')).toBe('已自动识别本机 GitHub 账号 @shenhan（来自 gh），免配置可直接使用');
    expect(formatGhAutoDetectedText('shenhan')).toBe('已自动识别本机 GitHub 账号 @shenhan（来自 gh），免配置可直接使用');

    expect(buildGlobalAdvancedSummary({
        pollIntervalSec: 60,
        webhookEnabled: false,
        proxyUrl: '',
        port: 18940,
        maxGroupCreatesPerRepoPerHour: 20,
      })).toBe('轮询 60s · Webhook 未开启 · 无代理');
    expect(buildGlobalAdvancedSummary({
        pollIntervalSec: 30,
        webhookEnabled: true,
        proxyUrl: 'http://proxy.internal:8080',
        port: 19000,
        maxGroupCreatesPerRepoPerHour: 50,
      })).toBe('轮询 30s · Webhook 已开启 · 已配置代理 · 端口 19000 · 限流 50/h');

    expect(computeLatestSyncTime({
        'a/b': { lastPollAt: '2026-11-28T10:00:00Z', knownPrs: {} },
        'c/d': { lastPollAt: '2026-11-28T12:30:00Z', knownPrs: {} },
      })).toBe('2026-11-28T12:30:00Z');
  });

  it('[P2-1 & P2-2] losslessly round-trips creatorBotAppId inside memberBotAppIds and comma-containing branch/label names', () => {
    const existingRule = validateRepoRule(
      {
        repo: 'acme/comma-repo',
        enabled: true,
        creatorBotAppId: 'cli_creator_1',
        memberBotAppIds: ['cli_creator_1', 'cli_reviewer_a'],
        kickoffBotAppId: 'cli_reviewer_a',
        baseBranches: ['release,2026', 'main'],
        authorAllowlist: ['alice', 'bob'],
        authorDenylist: ['dependabot[bot]'],
        labelAllowlist: ['priority,high', 'area: ui, ux'],
        labelDenylist: ['wip,do-not-merge'],
        groupNameTemplate: 'pr {{prNumber}} {{title}}',
        setTopNotice: true,
        postShareLinkToPr: true,
      },
      0,
    );

    const draft = ruleToDraft(existingRule);
    expect(draft.baseBranchesText).toBe('release,2026\nmain');
    expect(draft.labelAllowlistText).toBe('priority,high\narea: ui, ux');
    expect(draft.labelDenylistText).toBe('wip,do-not-merge');
    expect(splitLines(draft.baseBranchesText)).toEqual(['release,2026', 'main']);

    // Unmodified round-trip must preserve creatorBotAppId in memberBotAppIds and every comma-containing entry
    const roundTripped = validateRepoRule(draftToRule(draft), 0);
    expect(roundTripped).toEqual(existingRule);

    // No-op changeCreatorBot with same creator preserves existing members
    expect(changeCreatorBot(draft, 'cli_creator_1').memberBotAppIds).toEqual([
      'cli_creator_1',
      'cli_reviewer_a',
    ]);

    // Unchecking cli_reviewer_a keeps cli_creator_1 in memberBotAppIds and NEVER assigns creator as kickoff
    const afterUncheck = toggleReviewerBot(draft, 'cli_reviewer_a', false);
    expect(afterUncheck.memberBotAppIds).toEqual(['cli_creator_1']);
    expect(afterUncheck.kickoffBotAppId).toBe('');

    // Auth signature distinguishes auth config changes cleanly
    const baseCfg = redactConfig(createDefaultConfig());
    const patCfg = { ...baseCfg, github: { ...baseCfg.github, mode: 'pat' as const, hasPat: true } };
    expect(getAuthConfigSignature(baseCfg)).not.toBe(getAuthConfigSignature(patCfg));
  });

  it('tracks customized badge counts, validates, and round-trips mentionKickoffOnNewCommit, newCommitPromptTemplate, and existingGroupPrefixTemplate', () => {
    const preset = createPresetRuleDraft('cli_creator_1');
    expect(countCustomizedAdvancedFields(preset)).toBe(0);
    expect(preset.mentionKickoffOnNewCommit).toBe(false);
    expect(preset.newCommitPromptTemplate).toBe('');
    expect(preset.existingGroupPrefixTemplate).toBe('');
    expect(preset.metadataMode).toBe('none');

    const customized = {
      ...preset,
      repo: 'acme/enhanced',
      metadataMode: 'compact' as const,
      onNewCommit: true,
      mentionKickoffOnNewCommit: true,
      newCommitPromptTemplate: 'Re-review {{repo}}#{{prNumber}} @ {{shortHeadSha}}',
      ignoreCommitAuthorsText: ' review-bot, bot@example.invalid\nReview Bot\nreview-bot ',
      existingGroupPrefixTemplate: 'pr {{prNumber}}',
    };
    expect(countCustomizedAdvancedFields(customized), 'metadataMode + onNewCommit + ignoreCommitAuthors + mentionKickoffOnNewCommit + newCommitPromptTemplate + existingGroupPrefixTemplate = 6').toBe(6);
    expect(validateRuleDraft(customized, [], null)).toBe(null);

    // Invalid existingGroupPrefixTemplate blocked on client validation too
    const invalidPrefixDraft = {
      ...customized,
      existingGroupPrefixTemplate: '{{prNumber}}',
    };
    expect(validateRuleDraft(invalidPrefixDraft, [], null)?.includes('既有群名前缀模板无效')).toBeTruthy();

    // Round-trip through draftToRule -> validateRepoRule -> ruleToDraft -> draftToRule
    const rule = validateRepoRule(draftToRule(customized), 0);
    expect(rule.metadataMode).toBe('compact');
    expect(rule.mentionKickoffOnNewCommit).toBe(true);
    expect(rule.newCommitPromptTemplate).toBe('Re-review {{repo}}#{{prNumber}} @ {{shortHeadSha}}');
    expect(rule.ignoreCommitAuthors).toEqual(['review-bot', 'bot@example.invalid', 'Review Bot']);
    expect(rule.existingGroupPrefixTemplate).toBe('pr {{prNumber}}');
    expect(validateRepoRule(draftToRule(ruleToDraft(rule)), 0)).toEqual(rule);

    // v0.1.0 legacy rule without new fields still counts identically and round-trips cleanly
    const legacyRule = validateRepoRule(
      {
        repo: 'acme/legacy-v010',
        enabled: true,
        creatorBotAppId: 'cli_creator_1',
        groupNameTemplate: PRESET_GROUP_NAME_TEMPLATE,
        setTopNotice: true,
        postShareLinkToPr: true,
      },
      0,
    );
    expect(countCustomizedAdvancedFields(ruleToDraft(legacyRule))).toBe(0);
    expect(validateRepoRule(draftToRule(ruleToDraft(legacyRule)), 0)).toEqual(legacyRule);

    // Compact table timestamp formatter
    expect(formatCompactTime(null)).toBe('—');
    expect(formatCompactTime('not-a-date')).toBe('not-a-date');
    expect(formatCompactTime('2026-12-02T06:37:12.942Z')).toMatch(/^\d{2}-\d{2} \d{2}:\d{2}$/);
  });
});

describe('Dashboard postHooks lossless editing', () => {
  it('round-trips every hook field, preserves hostile static args, and counts each configured hook', () => {
    const existing = validateRepoRule(
      {
        repo: 'acme/hooks-ui',
        enabled: true,
        creatorBotAppId: 'cli_creator',
        groupNameTemplate: PRESET_GROUP_NAME_TEMPLATE,
        setTopNotice: true,
        postShareLinkToPr: true,
        postHooks: [
          {
            id: 'external-ledger',
            enabled: false,
            events: ['pr_updated', 'pr_closed'],
            command: '/opt/pr-hooks/ledger',
            args: ['', ' leading ', 'multi\nline', '$(id); echo pwned'],
            timeoutMs: 45_000,
            cwd: '/var/lib/pr-hooks',
          },
          {
            events: ['group_created'],
            command: 'node',
            args: [],
          },
        ],
      },
      0,
    );
    const draft = ruleToDraft(existing);
    expect(draft.postHooks.length).toBe(2);
    expect(countCustomizedAdvancedFields(draft)).toBe(2);
    expect(validateRuleDraft(draft, [], null)).toBe(null);
    expect(validateRepoRule(draftToRule(draft), 0)).toEqual(existing);

    const editedOtherField = {
      ...draft,
      baseBranchesText: 'main',
    };
    const roundTripped = validateRepoRule(draftToRule(editedOtherField), 0);
    expect(roundTripped.postHooks).toEqual(existing.postHooks);
    expect(countCustomizedAdvancedFields(editedOtherField)).toBe(3);
  });

  it('rejects invalid hook drafts before save and keeps the preset empty by default', () => {
    const preset = createPresetRuleDraft('cli_creator');
    expect(preset.postHooks).toEqual([]);
    const base = {
      ...preset,
      repo: 'acme/hooks-ui-validation',
      postHooks: [
        {
          id: '',
          enabled: true,
          events: ['group_created' as const],
          command: '/opt/pr-hooks/run',
          argsText: '',
          timeoutMsText: '',
          cwd: '',
        },
      ],
    };
    expect(validateRuleDraft(base, [], null)).toBe(null);
    expect(validateRuleDraft({ ...base, postHooks: [{ ...base.postHooks[0]!, command: 'sh -c id' }] }, [], null)).toBeTruthy();
    expect(validateRuleDraft({ ...base, postHooks: [{ ...base.postHooks[0]!, events: [] }] }, [], null)).toBeTruthy();
    expect(validateRuleDraft({ ...base, postHooks: [{ ...base.postHooks[0]!, timeoutMsText: '999' }] }, [], null)).toBeTruthy();
    expect(validateRuleDraft({ ...base, postHooks: [{ ...base.postHooks[0]!, cwd: '/tmp/../escape' }] }, [], null)).toBeTruthy();
    expect(validateRuleDraft({ ...base, postHooks: [{ ...base.postHooks[0]!, argsText: '["unterminated"' }] }, [], null)).toBeTruthy();
  });
});
