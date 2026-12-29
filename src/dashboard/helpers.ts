import type {
  AuthorInviteConfig,
  AuthorInviteInviterMode,
  ChatMode,
  PostHookConfig,
  PostHookEvent,
  PrAuthorInviteState,
  PrMetadataMode,
  RedactedPluginConfig,
  RepoRule,
  RepoRuntimeState,
  TriggerKind,
  WorktreeCleanupMode,
} from '../types.ts';
import {
  DEFAULT_KICKOFF_PROMPT_TEMPLATE,
  DEFAULT_CLEANUP_WORKTREES_ON_DISMISS,
  DEFAULT_DISMISS_DELAY_MINUTES,
  DEFAULT_MAX_GROUP_CREATES_PER_HOUR,
  DEFAULT_PR_METADATA_MODE,
  DEFAULT_SERVICE_PORT,
  MAX_DISMISS_DELAY_MINUTES,
  MAX_POST_HOOKS_PER_REPO,
  MIN_POLL_INTERVAL_SEC,
} from '../types.ts';
import { validateExistingGroupPrefixTemplate } from '../config/prefix.ts';
import {
  DOCX_DOCUMENT_ID_RE,
  LARK_CLI_PROFILE_RE,
  formatResolverArgsText,
  formatStaticMapText,
  parseResolverArgsText,
  parseStaticMapText,
  validateExecutableRef,
  validateShareLinkCommentTemplate,
} from '../config/author-invite.ts';

export const PRESET_RULE_NAME = 'PR 自动拉群评审';
export const PRESET_GROUP_NAME_TEMPLATE = '{{repoName}}#{{prNumber}} {{title}}';
export const PRESET_KICKOFF_PROMPT_TEMPLATE = DEFAULT_KICKOFF_PROMPT_TEMPLATE;

export const REPO_SLUG_RE =
  /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,99})\/[A-Za-z0-9](?:[A-Za-z0-9._-]{0,99})$/;

export interface BotListItem {
  id: string;
  name: string;
  plugins: string[];
}

export interface BotStatusItem {
  id: string;
  name: string;
  brand: string;
  online: boolean;
  apiOnly: boolean;
}

export interface NormalizedBotOption {
  id: string;
  name: string;
  label: string;
  brand?: string;
  online?: boolean;
  apiOnly: boolean;
}

export interface PostHookDraft {
  id: string;
  enabled: boolean;
  events: PostHookEvent[];
  command: string;
  argsText: string;
  timeoutMsText: string;
  cwd: string;
}

export interface RuleDraft {
  id: string;
  repo: string;
  enabled: boolean;
  baseBranchesText: string;
  triggerOpened: boolean;
  triggerReady: boolean;
  ignoreDrafts: boolean;
  authorAllowlistText: string;
  authorDenylistText: string;
  labelAllowlistText: string;
  labelDenylistText: string;
  creatorBotAppId: string;
  memberBotAppIds: string[];
  kickoffBotAppId: string;
  chatMode: ChatMode;
  groupNameTemplate: string;
  existingGroupPrefixTemplate: string;
  kickoffPromptTemplate: string;
  metadataMode: PrMetadataMode;
  bindWorkingDir: string;
  setTopNotice: boolean;
  postShareLinkToPr: boolean;
  shareLinkCommentTemplate: string;
  authorInviteEnabled: boolean;
  authorInviteOnNewCommit: boolean;
  authorInviteSkipShareLinkWhenInGroup: boolean;
  authorInviteStaticMapText: string;
  authorInviteDocxDocumentId: string;
  authorInviteDocxProfile: string;
  authorInviteDocxLarkCliBin: string;
  authorInviteDocxCacheTtlSecText: string;
  authorInviteResolverCommand: string;
  authorInviteResolverArgsText: string;
  authorInviteResolverTimeoutMsText: string;
  authorInviteInviterMode: AuthorInviteInviterMode;
  authorInviteInviterProfile: string;
  authorInviteInviterLarkCliBin: string;
  authorInviteInviterReadbackDelayMsText: string;
  onNewCommit: boolean;
  ignoreCommitAuthorsText: string;
  mentionKickoffOnNewCommit: boolean;
  newCommitPromptTemplate: string;
  onPrClosed: boolean;
  autoDismissOnClose: boolean;
  keepChatOnDismiss: boolean;
  dismissDelayMinutesText: string;
  cleanupWorktreesOnDismiss: WorktreeCleanupMode;
  postHooks: PostHookDraft[];
  pollIntervalSecText: string;
}

export function splitCsv(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of text.split(/[\n,]/)) {
    const trimmed = part.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

/**
 * Splits newline-delimited list fields (branches, authors, labels) without
 * splitting on commas, preserving valid GitHub names such as "release,2026"
 * or "priority,high" across lossless round-trips.
 */
export function splitLines(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

function formatBrandLabel(brand?: string): string {
  if (!brand) return '';
  const lower = brand.toLowerCase();
  if (lower === 'feishu') return '飞书';
  if (lower === 'lark') return 'Lark';
  return brand;
}

/**
 * Merges host listBots() with backend botStatus metadata into human-friendly
 * Chinese labels (displaying Bot names instead of raw cli_... IDs).
 * Online non-apiOnly bots are ordered first so default selection picks an active bot.
 */
export function buildBotOptions(
  bots: BotListItem[],
  botStatus?: BotStatusItem[],
): NormalizedBotOption[] {
  const statusById = new Map((botStatus ?? []).map(b => [b.id, b]));
  const rawList: Array<{
    id: string;
    name: string;
    brand?: string;
    online?: boolean;
    apiOnly: boolean;
  }> = [];
  const seen = new Set<string>();

  for (const b of bots) {
    if (!b?.id || seen.has(b.id)) continue;
    seen.add(b.id);
    const st = statusById.get(b.id);
    const displayName = (b.name || st?.name || '').trim() || b.id;
    rawList.push({
      id: b.id,
      name: displayName,
      brand: st?.brand,
      online: st?.online,
      apiOnly: st?.apiOnly === true,
    });
  }

  for (const st of botStatus ?? []) {
    if (!st?.id || seen.has(st.id)) continue;
    seen.add(st.id);
    const displayName = (st.name || '').trim() || st.id;
    rawList.push({
      id: st.id,
      name: displayName,
      brand: st.brand,
      online: st.online,
      apiOnly: st.apiOnly === true,
    });
  }

  const usable = rawList.filter(b => !b.apiOnly);

  // Count duplicate display names so we disambiguate only when needed
  const nameCounts = new Map<string, number>();
  for (const item of usable) {
    nameCounts.set(item.name, (nameCounts.get(item.name) ?? 0) + 1);
  }

  const formatted: NormalizedBotOption[] = usable.map(item => {
    const dup = (nameCounts.get(item.name) ?? 0) > 1;
    const baseName = dup ? `${item.name}（…${item.id.slice(-6)}）` : item.name;
    const tags: string[] = [];
    const brandLabel = formatBrandLabel(item.brand);
    if (brandLabel) tags.push(brandLabel);
    if (typeof item.online === 'boolean') {
      tags.push(item.online ? '在线' : '离线');
    }
    const label = tags.length > 0 ? `${baseName}（${tags.join(' · ')}）` : baseName;
    return {
      id: item.id,
      name: item.name,
      label,
      brand: item.brand,
      online: item.online,
      apiOnly: item.apiOnly,
    };
  });

  // Prioritize online bots ahead of offline bots while keeping relative order stable
  formatted.sort((a, b) => {
    const rank = (x: NormalizedBotOption) => (x.online === true ? 0 : x.online === undefined ? 1 : 2);
    return rank(a) - rank(b);
  });

  return formatted;
}

export function pickDefaultCreatorBotId(options: NormalizedBotOption[]): string {
  return options[0]?.id ?? '';
}

export function resolveBotDisplayName(
  botId: string | undefined,
  options: NormalizedBotOption[],
): string {
  if (!botId) return '未设置';
  const match = options.find(b => b.id === botId);
  return match ? match.name : botId;
}

/**
 * Creates a new rule draft pre-filled with the "PR 自动拉群评审" preset defaults.
 */
export function createPresetRuleDraft(defaultCreatorBotId = ''): RuleDraft {
  return {
    id: '',
    repo: '',
    enabled: true,
    baseBranchesText: '',
    triggerOpened: true,
    triggerReady: true,
    ignoreDrafts: true,
    authorAllowlistText: '',
    authorDenylistText: '',
    labelAllowlistText: '',
    labelDenylistText: '',
    creatorBotAppId: defaultCreatorBotId,
    memberBotAppIds: [],
    kickoffBotAppId: '',
    chatMode: 'group',
    groupNameTemplate: PRESET_GROUP_NAME_TEMPLATE,
    existingGroupPrefixTemplate: '',
    kickoffPromptTemplate: PRESET_KICKOFF_PROMPT_TEMPLATE,
    metadataMode: DEFAULT_PR_METADATA_MODE,
    bindWorkingDir: '',
    setTopNotice: true,
    postShareLinkToPr: true,
    shareLinkCommentTemplate: '',
    authorInviteEnabled: false,
    authorInviteOnNewCommit: true,
    authorInviteSkipShareLinkWhenInGroup: true,
    authorInviteStaticMapText: '',
    authorInviteDocxDocumentId: '',
    authorInviteDocxProfile: '',
    authorInviteDocxLarkCliBin: '',
    authorInviteDocxCacheTtlSecText: '',
    authorInviteResolverCommand: '',
    authorInviteResolverArgsText: '',
    authorInviteResolverTimeoutMsText: '',
    authorInviteInviterMode: 'lark_cli_user',
    authorInviteInviterProfile: '',
    authorInviteInviterLarkCliBin: '',
    authorInviteInviterReadbackDelayMsText: '',
    onNewCommit: false,
    ignoreCommitAuthorsText: '',
    mentionKickoffOnNewCommit: false,
    newCommitPromptTemplate: '',
    onPrClosed: false,
    autoDismissOnClose: false,
    keepChatOnDismiss: false,
    dismissDelayMinutesText: String(DEFAULT_DISMISS_DELAY_MINUTES),
    cleanupWorktreesOnDismiss: DEFAULT_CLEANUP_WORKTREES_ON_DISMISS,
    postHooks: [],
    pollIntervalSecText: '',
  };
}

export function ruleToDraft(rule: RepoRule): RuleDraft {
  return {
    id: rule.id,
    repo: rule.repo,
    enabled: rule.enabled,
    baseBranchesText: rule.baseBranches.join('\n'),
    triggerOpened: rule.triggerOn.includes('opened'),
    triggerReady: rule.triggerOn.includes('ready_for_review'),
    ignoreDrafts: rule.ignoreDrafts,
    authorAllowlistText: rule.authorAllowlist.join('\n'),
    authorDenylistText: rule.authorDenylist.join('\n'),
    labelAllowlistText: rule.labelAllowlist.join('\n'),
    labelDenylistText: rule.labelDenylist.join('\n'),
    creatorBotAppId: rule.creatorBotAppId,
    memberBotAppIds: [...rule.memberBotAppIds],
    kickoffBotAppId: rule.kickoffBotAppId ?? '',
    chatMode: rule.chatMode,
    groupNameTemplate: rule.groupNameTemplate,
    existingGroupPrefixTemplate: rule.existingGroupPrefixTemplate ?? '',
    kickoffPromptTemplate: rule.kickoffPromptTemplate,
    metadataMode: rule.metadataMode ?? DEFAULT_PR_METADATA_MODE,
    bindWorkingDir: rule.bindWorkingDir ?? '',
    setTopNotice: rule.setTopNotice,
    postShareLinkToPr: rule.postShareLinkToPr,
    shareLinkCommentTemplate: rule.shareLinkCommentTemplate ?? '',
    authorInviteEnabled: rule.authorInvite?.enabled === true,
    authorInviteOnNewCommit: rule.authorInvite?.onNewCommit !== false,
    authorInviteSkipShareLinkWhenInGroup:
      rule.authorInvite?.skipShareLinkCommentWhenInGroup !== false,
    authorInviteStaticMapText: formatStaticMapText(rule.authorInvite?.staticMap),
    authorInviteDocxDocumentId: rule.authorInvite?.larkDocxTable?.documentId ?? '',
    authorInviteDocxProfile: rule.authorInvite?.larkDocxTable?.profile ?? '',
    authorInviteDocxLarkCliBin: rule.authorInvite?.larkDocxTable?.larkCliBin ?? '',
    authorInviteDocxCacheTtlSecText:
      rule.authorInvite?.larkDocxTable?.cacheTtlSec !== undefined
        ? String(rule.authorInvite.larkDocxTable.cacheTtlSec)
        : '',
    authorInviteResolverCommand: rule.authorInvite?.resolverCommand?.command ?? '',
    authorInviteResolverArgsText: formatResolverArgsText(
      rule.authorInvite?.resolverCommand?.args,
    ),
    authorInviteResolverTimeoutMsText:
      rule.authorInvite?.resolverCommand?.timeoutMs !== undefined
        ? String(rule.authorInvite.resolverCommand.timeoutMs)
        : '',
    authorInviteInviterMode: rule.authorInvite?.inviter?.mode ?? 'lark_cli_user',
    authorInviteInviterProfile: rule.authorInvite?.inviter?.profile ?? '',
    authorInviteInviterLarkCliBin: rule.authorInvite?.inviter?.larkCliBin ?? '',
    authorInviteInviterReadbackDelayMsText:
      rule.authorInvite?.inviter?.readbackDelayMs !== undefined
        ? String(rule.authorInvite.inviter.readbackDelayMs)
        : '',
    onNewCommit: rule.onNewCommit,
    ignoreCommitAuthorsText: (rule.ignoreCommitAuthors ?? []).join('\n'),
    mentionKickoffOnNewCommit: rule.mentionKickoffOnNewCommit === true,
    newCommitPromptTemplate: rule.newCommitPromptTemplate ?? '',
    onPrClosed: rule.onPrClosed,
    autoDismissOnClose: rule.autoDismissOnClose === true,
    keepChatOnDismiss: rule.keepChatOnDismiss === true,
    dismissDelayMinutesText: String(rule.dismissDelayMinutes ?? DEFAULT_DISMISS_DELAY_MINUTES),
    cleanupWorktreesOnDismiss:
      rule.cleanupWorktreesOnDismiss ?? DEFAULT_CLEANUP_WORKTREES_ON_DISMISS,
    postHooks: (rule.postHooks ?? []).map(hook => ({
      id: hook.id ?? '',
      enabled: hook.enabled !== false,
      events: [...hook.events],
      command: hook.command,
      argsText: hook.args?.length === 0 ? '[]' : formatResolverArgsText(hook.args),
      timeoutMsText: hook.timeoutMs !== undefined ? String(hook.timeoutMs) : '',
      cwd: hook.cwd ?? '',
    })),
    pollIntervalSecText: rule.pollIntervalSec !== undefined ? String(rule.pollIntervalSec) : '',
  };
}

export function draftToRule(draft: RuleDraft): RepoRule {
  const triggers: TriggerKind[] = [];
  if (draft.triggerOpened) triggers.push('opened');
  if (draft.triggerReady) triggers.push('ready_for_review');
  if (triggers.length === 0) triggers.push('opened');

  const trimmedPoll = draft.pollIntervalSecText.trim();
  const parsedPoll = trimmedPoll ? Number(trimmedPoll) : undefined;
  const trimmedDismissDelay = draft.dismissDelayMinutesText.trim();
  const parsedDismissDelay = trimmedDismissDelay
    ? Number(trimmedDismissDelay)
    : DEFAULT_DISMISS_DELAY_MINUTES;
  const creator = draft.creatorBotAppId.trim();
  // Preserve existing valid memberBotAppIds losslessly (schema allows creatorBotAppId in memberBotAppIds)
  const members = Array.from(
    new Set(draft.memberBotAppIds.map(id => id.trim()).filter(Boolean)),
  );
  const kickoff = draft.kickoffBotAppId.trim();
  const existingPrefix = draft.existingGroupPrefixTemplate.trim();
  const newCommitTpl = draft.newCommitPromptTemplate.trim();
  const shareLinkTpl = draft.shareLinkCommentTemplate.trim();

  const staticParsed = parseStaticMapText(draft.authorInviteStaticMapText);
  const staticMap = staticParsed.ok ? staticParsed.value : undefined;
  const docxId = draft.authorInviteDocxDocumentId.trim();
  const docxProfile = draft.authorInviteDocxProfile.trim();
  const docxBin = draft.authorInviteDocxLarkCliBin.trim();
  const docxCacheRaw = draft.authorInviteDocxCacheTtlSecText.trim();
  const docxCacheTtlSec =
    docxCacheRaw && /^\d+$/.test(docxCacheRaw) ? Number(docxCacheRaw) : undefined;
  const resolverCmd = draft.authorInviteResolverCommand.trim();
  const resolverArgsParsed = parseResolverArgsText(draft.authorInviteResolverArgsText);
  const resolverArgs = resolverArgsParsed.ok ? resolverArgsParsed.value : undefined;
  const resolverTimeoutRaw = draft.authorInviteResolverTimeoutMsText.trim();
  const resolverTimeoutMs =
    resolverTimeoutRaw && /^\d+$/.test(resolverTimeoutRaw)
      ? Number(resolverTimeoutRaw)
      : undefined;
  const inviterProfile = draft.authorInviteInviterProfile.trim();
  const inviterBin = draft.authorInviteInviterLarkCliBin.trim();
  const inviterDelayRaw = draft.authorInviteInviterReadbackDelayMsText.trim();
  const inviterReadbackDelayMs =
    inviterDelayRaw && /^\d+$/.test(inviterDelayRaw) ? Number(inviterDelayRaw) : undefined;

  const hasAuthorInviteContent =
    draft.authorInviteEnabled ||
    Boolean(staticMap) ||
    Boolean(docxId) ||
    Boolean(resolverCmd) ||
    draft.authorInviteInviterMode !== 'lark_cli_user' ||
    Boolean(inviterProfile) ||
    Boolean(inviterBin) ||
    inviterReadbackDelayMs !== undefined ||
    draft.authorInviteOnNewCommit === false ||
    draft.authorInviteSkipShareLinkWhenInGroup === false;

  const authorInvite: AuthorInviteConfig | undefined = hasAuthorInviteContent
    ? {
        enabled: draft.authorInviteEnabled,
        onNewCommit: draft.authorInviteOnNewCommit,
        skipShareLinkCommentWhenInGroup: draft.authorInviteSkipShareLinkWhenInGroup,
        ...(staticMap ? { staticMap } : {}),
        ...(docxId
          ? {
              larkDocxTable: {
                documentId: docxId,
                ...(docxProfile ? { profile: docxProfile } : {}),
                ...(docxBin ? { larkCliBin: docxBin } : {}),
                ...(docxCacheTtlSec !== undefined ? { cacheTtlSec: docxCacheTtlSec } : {}),
              },
            }
          : {}),
        ...(resolverCmd
          ? {
              resolverCommand: {
                command: resolverCmd,
                ...(resolverArgs && resolverArgs.length > 0 ? { args: resolverArgs } : {}),
                ...(resolverTimeoutMs !== undefined ? { timeoutMs: resolverTimeoutMs } : {}),
              },
            }
          : {}),
        inviter: {
          mode: draft.authorInviteInviterMode,
          ...(inviterProfile ? { profile: inviterProfile } : {}),
          ...(inviterBin ? { larkCliBin: inviterBin } : {}),
          ...(inviterReadbackDelayMs !== undefined
            ? { readbackDelayMs: inviterReadbackDelayMs }
            : {}),
        },
      }
    : undefined;

  const postHooks: PostHookConfig[] = draft.postHooks.map(hook => {
    const parsedArgs =
      hook.argsText.trim() === '[]'
        ? { ok: true as const, value: [] as string[] }
        : parseResolverArgsText(hook.argsText);
    const args = parsedArgs.ok ? parsedArgs.value : undefined;
    const timeoutText = hook.timeoutMsText.trim();
    return {
      ...(hook.id.trim() ? { id: hook.id.trim() } : {}),
      enabled: hook.enabled,
      events: [...new Set(hook.events)],
      command: hook.command.trim(),
      ...(args ? { args } : {}),
      ...(timeoutText && /^\d+$/.test(timeoutText) ? { timeoutMs: Number(timeoutText) } : {}),
      ...(hook.cwd.trim() ? { cwd: hook.cwd.trim() } : {}),
    };
  });

  return {
    id: draft.id || draft.repo.trim().toLowerCase(),
    repo: draft.repo.trim(),
    enabled: draft.enabled,
    baseBranches: splitLines(draft.baseBranchesText),
    triggerOn: triggers,
    ignoreDrafts: draft.ignoreDrafts,
    authorAllowlist: splitLines(draft.authorAllowlistText),
    authorDenylist: splitLines(draft.authorDenylistText),
    labelAllowlist: splitLines(draft.labelAllowlistText),
    labelDenylist: splitLines(draft.labelDenylistText),
    creatorBotAppId: creator,
    memberBotAppIds: members,
    ...(kickoff ? { kickoffBotAppId: kickoff } : {}),
    chatMode: draft.chatMode,
    groupNameTemplate: draft.groupNameTemplate.trim() || PRESET_GROUP_NAME_TEMPLATE,
    ...(existingPrefix ? { existingGroupPrefixTemplate: existingPrefix } : {}),
    kickoffPromptTemplate: draft.kickoffPromptTemplate.trim() || PRESET_KICKOFF_PROMPT_TEMPLATE,
    ...(draft.metadataMode && draft.metadataMode !== DEFAULT_PR_METADATA_MODE
      ? { metadataMode: draft.metadataMode }
      : {}),
    ...(draft.bindWorkingDir.trim() ? { bindWorkingDir: draft.bindWorkingDir.trim() } : {}),
    setTopNotice: draft.setTopNotice,
    postShareLinkToPr: draft.postShareLinkToPr,
    ...(shareLinkTpl ? { shareLinkCommentTemplate: shareLinkTpl } : {}),
    ...(authorInvite ? { authorInvite } : {}),
    onNewCommit: draft.onNewCommit,
    ignoreCommitAuthors: splitCsv(draft.ignoreCommitAuthorsText),
    ...(draft.mentionKickoffOnNewCommit ? { mentionKickoffOnNewCommit: true } : {}),
    ...(newCommitTpl ? { newCommitPromptTemplate: newCommitTpl } : {}),
    onPrClosed: draft.onPrClosed,
    autoDismissOnClose: draft.autoDismissOnClose,
    keepChatOnDismiss: draft.keepChatOnDismiss === true,
    dismissDelayMinutes: parsedDismissDelay,
    cleanupWorktreesOnDismiss: draft.cleanupWorktreesOnDismiss,
    postHooks,
    ...(parsedPoll !== undefined && Number.isInteger(parsedPoll)
      ? { pollIntervalSec: parsedPoll }
      : {}),
  };
}

/**
 * Updates creatorBotAppId and prevents creator/reviewer/kickoff collisions
 * when interactively switching to a different creator bot.
 */
export function changeCreatorBot(draft: RuleDraft, nextCreatorId: string): RuleDraft {
  if (nextCreatorId === draft.creatorBotAppId) return draft;
  const nextMembers = draft.memberBotAppIds.filter(id => id !== nextCreatorId);
  const nextKickoff =
    draft.kickoffBotAppId === nextCreatorId
      ? (nextMembers.find(id => id !== nextCreatorId) ?? '')
      : draft.kickoffBotAppId;
  return {
    ...draft,
    creatorBotAppId: nextCreatorId,
    memberBotAppIds: nextMembers,
    kickoffBotAppId: nextKickoff,
  };
}

/**
 * Toggles a reviewer bot checkbox and keeps kickoffBotAppId synced:
 * - Checking the first non-creator reviewer bot automatically selects it as kickoffBotAppId.
 * - Unchecking the currently selected kickoffBotAppId falls back to the next remaining non-creator reviewer bot.
 */
export function toggleReviewerBot(draft: RuleDraft, botId: string, checked: boolean): RuleDraft {
  if (!botId || botId === draft.creatorBotAppId) return draft;
  if (checked) {
    const nextMembers = draft.memberBotAppIds.includes(botId)
      ? draft.memberBotAppIds
      : [...draft.memberBotAppIds, botId];
    const nextKickoff =
      draft.kickoffBotAppId || nextMembers.find(id => id !== draft.creatorBotAppId) || '';
    return {
      ...draft,
      memberBotAppIds: nextMembers,
      kickoffBotAppId: nextKickoff,
    };
  }
  const nextMembers = draft.memberBotAppIds.filter(id => id !== botId);
  const nextKickoff =
    draft.kickoffBotAppId === botId
      ? (nextMembers.find(id => id !== draft.creatorBotAppId) ?? '')
      : draft.kickoffBotAppId;
  return {
    ...draft,
    memberBotAppIds: nextMembers,
    kickoffBotAppId: nextKickoff,
  };
}

/**
 * Counts how many fields inside "高级过滤与模板设置" differ from the
 * "PR 自动拉群评审" preset defaults, so existing custom rules show a clear badge.
 */
export function countCustomizedAdvancedFields(draft: RuleDraft): number {
  let count = 0;
  if (splitLines(draft.baseBranchesText).length > 0) count++;
  if (!(draft.triggerOpened && draft.triggerReady)) count++;
  if (draft.ignoreDrafts !== true) count++;
  if (splitLines(draft.authorAllowlistText).length > 0) count++;
  if (splitLines(draft.authorDenylistText).length > 0) count++;
  if (splitLines(draft.labelAllowlistText).length > 0) count++;
  if (splitLines(draft.labelDenylistText).length > 0) count++;
  if (draft.chatMode !== 'group') count++;
  const groupTpl = draft.groupNameTemplate.trim();
  if (groupTpl && groupTpl !== PRESET_GROUP_NAME_TEMPLATE) count++;
  if (draft.existingGroupPrefixTemplate.trim().length > 0) count++;
  const kickoffTpl = draft.kickoffPromptTemplate.trim();
  if (kickoffTpl && kickoffTpl !== PRESET_KICKOFF_PROMPT_TEMPLATE) count++;
  if (draft.metadataMode !== DEFAULT_PR_METADATA_MODE) count++;
  if (draft.bindWorkingDir.trim().length > 0) count++;
  if (draft.setTopNotice !== true) count++;
  if (draft.postShareLinkToPr !== true) count++;
  if (draft.shareLinkCommentTemplate.trim().length > 0) count++;
  if (
    draft.authorInviteEnabled ||
    draft.authorInviteOnNewCommit !== true ||
    draft.authorInviteSkipShareLinkWhenInGroup !== true ||
    draft.authorInviteStaticMapText.trim().length > 0 ||
    draft.authorInviteDocxDocumentId.trim().length > 0 ||
    draft.authorInviteResolverCommand.trim().length > 0 ||
    draft.authorInviteInviterMode !== 'lark_cli_user' ||
    draft.authorInviteInviterProfile.trim().length > 0 ||
    draft.authorInviteInviterLarkCliBin.trim().length > 0 ||
    draft.authorInviteInviterReadbackDelayMsText.trim().length > 0
  ) {
    count++;
  }
  if (draft.onNewCommit !== false) count++;
  if (splitCsv(draft.ignoreCommitAuthorsText).length > 0) count++;
  if (draft.mentionKickoffOnNewCommit === true) count++;
  if (draft.newCommitPromptTemplate.trim().length > 0) count++;
  if (draft.onPrClosed !== false) count++;
  if (draft.autoDismissOnClose !== false) count++;
  if (draft.keepChatOnDismiss === true) count++;
  if (draft.dismissDelayMinutesText.trim() !== String(DEFAULT_DISMISS_DELAY_MINUTES)) count++;
  if (draft.cleanupWorktreesOnDismiss !== DEFAULT_CLEANUP_WORKTREES_ON_DISMISS) count++;
  count += draft.postHooks.length;
  if (draft.pollIntervalSecText.trim().length > 0) count++;
  return count;
}

export function validateRepoInput(
  raw: string,
): { ok: true; repo: string } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: '请输入仓库名（格式：owner/repo，例如 deepcoldy/botmux）' };
  }
  if (!REPO_SLUG_RE.test(trimmed)) {
    return { ok: false, error: '仓库名格式不正确，应为 owner/repo（例如 deepcoldy/botmux）' };
  }
  const [owner, repo] = trimmed.split('/');
  if (owner === '.' || owner === '..' || repo === '.' || repo === '..') {
    return { ok: false, error: '仓库名不能包含 . 或 .. 路径段' };
  }
  return { ok: true, repo: trimmed };
}

export function validateRuleDraft(
  draft: RuleDraft,
  existingRules: RepoRule[],
  editingIndex: number | null,
): string | null {
  const repoCheck = validateRepoInput(draft.repo);
  if (!repoCheck.ok) return repoCheck.error;

  const lowerRepo = repoCheck.repo.toLowerCase();
  const duplicateIdx = existingRules.findIndex(
    (r, i) => i !== editingIndex && r.repo.trim().toLowerCase() === lowerRepo,
  );
  if (duplicateIdx >= 0) {
    return `仓库 ${repoCheck.repo} 已存在监控规则，请直接编辑现有规则`;
  }

  const creator = draft.creatorBotAppId.trim();
  if (draft.enabled && !creator) {
    return '请选择建群 Bot';
  }
  if (draft.kickoffBotAppId.trim() && draft.kickoffBotAppId.trim() === creator) {
    return '首审触发 Bot 不能与建群 Bot 相同';
  }
  if (!draft.triggerOpened && !draft.triggerReady) {
    return '请至少保留一种触发时机（新开 PR 或 Draft 转为就绪）';
  }

  const bindDir = draft.bindWorkingDir.trim();
  if (bindDir && (!bindDir.startsWith('/') || bindDir.includes('\0'))) {
    return '绑定工作目录必须是绝对路径（以 / 开头）';
  }

  const existingPrefix = draft.existingGroupPrefixTemplate.trim();
  if (existingPrefix) {
    const prefixCheck = validateExistingGroupPrefixTemplate(existingPrefix);
    if (!prefixCheck.ok) {
      return `既有群名前缀模板无效：${prefixCheck.error}`;
    }
  }
  if (draft.newCommitPromptTemplate.includes('\0')) {
    return '新提交提醒模板不能包含 NUL 字符';
  }

  const shareLinkTplCheck = validateShareLinkCommentTemplate(
    draft.shareLinkCommentTemplate,
    '加群链接 PR 评论模板',
  );
  if (!shareLinkTplCheck.ok) {
    return shareLinkTplCheck.error;
  }

  const staticMapCheck = parseStaticMapText(draft.authorInviteStaticMapText);
  if (!staticMapCheck.ok) {
    return staticMapCheck.error;
  }

  const docxId = draft.authorInviteDocxDocumentId.trim();
  if (docxId && !DOCX_DOCUMENT_ID_RE.test(docxId)) {
    return 'Docx 文档 ID 格式无效（需为 4–128 位字母、数字、下划线或连字符，例如 doc_test_123）';
  }
  const docxProfile = draft.authorInviteDocxProfile.trim();
  if (docxProfile && !LARK_CLI_PROFILE_RE.test(docxProfile)) {
    return 'Docx 读取 Profile 名称格式无效';
  }
  const docxBin = draft.authorInviteDocxLarkCliBin.trim();
  if (docxBin) {
    const check = validateExecutableRef(docxBin, 'Docx lark-cli 路径');
    if (!check.ok) return check.error;
  }
  const docxCacheText = draft.authorInviteDocxCacheTtlSecText.trim();
  if (docxCacheText) {
    if (!/^\d+$/.test(docxCacheText) || Number(docxCacheText) > 86_400) {
      return 'Docx 名单缓存秒数必须为 0–86400 之间的整数';
    }
  }
  if (!docxId && (docxProfile || docxBin || docxCacheText)) {
    return '填写 Docx 高级参数前，请先填写 Docx 文档 ID';
  }

  const resolverCmd = draft.authorInviteResolverCommand.trim();
  if (resolverCmd) {
    const check = validateExecutableRef(resolverCmd, '外部名单解析命令');
    if (!check.ok) return check.error;
  }
  const resolverArgsCheck = parseResolverArgsText(draft.authorInviteResolverArgsText);
  if (!resolverArgsCheck.ok) {
    return resolverArgsCheck.error;
  }
  const resolverTimeoutText = draft.authorInviteResolverTimeoutMsText.trim();
  if (resolverTimeoutText) {
    if (
      !/^\d+$/.test(resolverTimeoutText) ||
      Number(resolverTimeoutText) < 1_000 ||
      Number(resolverTimeoutText) > 60_000
    ) {
      return '外部名单解析命令超时必须为 1000–60000 之间的整数（毫秒）';
    }
  }
  if (
    !resolverCmd &&
    (draft.authorInviteResolverArgsText.trim().length > 0 || resolverTimeoutText.length > 0)
  ) {
    return '填写外部解析命令参数或超时前，请先填写可执行文件路径/命令名';
  }

  const inviterProfile = draft.authorInviteInviterProfile.trim();
  if (inviterProfile && !LARK_CLI_PROFILE_RE.test(inviterProfile)) {
    return '拉人 lark-cli Profile 名称格式无效';
  }
  const inviterBin = draft.authorInviteInviterLarkCliBin.trim();
  if (inviterBin) {
    const check = validateExecutableRef(inviterBin, '拉人 lark-cli 路径');
    if (!check.ok) return check.error;
  }
  const inviterDelayText = draft.authorInviteInviterReadbackDelayMsText.trim();
  if (inviterDelayText) {
    if (!/^\d+$/.test(inviterDelayText) || Number(inviterDelayText) > 10_000) {
      return '拉人回读等待时间必须为 0–10000 之间的整数（毫秒）';
    }
  }

  if (draft.authorInviteEnabled && !staticMapCheck.value && !docxId && !resolverCmd) {
    return '启用「按名单自动拉 PR 作者入群」后，请至少配置一种名单源（Docx 表格文档 ID、静态映射表或外部解析命令）';
  }

  if (draft.postHooks.length > MAX_POST_HOOKS_PER_REPO) {
    return `每条仓库规则最多配置 ${MAX_POST_HOOKS_PER_REPO} 个 postHooks`;
  }
  for (let i = 0; i < draft.postHooks.length; i++) {
    const hook = draft.postHooks[i]!;
    const label = `Post hook #${i + 1}`;
    const id = hook.id.trim();
    if (id && (id.length > 128 || /[\x00-\x1f\x7f]/.test(id))) {
      return `${label} ID 不能超过 128 字符或包含控制字符`;
    }
    if (
      hook.events.length === 0 ||
      hook.events.some(
        event => event !== 'group_created' && event !== 'pr_updated' && event !== 'pr_closed',
      )
    ) {
      return `${label} 至少选择一个有效生命周期事件`;
    }
    const commandCheck = validateExecutableRef(hook.command, `${label} 可执行文件`);
    if (!commandCheck.ok) return commandCheck.error;
    const argsCheck = parseResolverArgsText(hook.argsText);
    if (!argsCheck.ok) {
      return `${label}：${argsCheck.error.replaceAll('外部名单解析命令参数', '静态参数')}`;
    }
    const timeoutText = hook.timeoutMsText.trim();
    if (
      timeoutText &&
      (!/^\d+$/.test(timeoutText) || Number(timeoutText) < 1_000 || Number(timeoutText) > 60_000)
    ) {
      return `${label} 超时必须为 1000–60000 之间的整数（毫秒）`;
    }
    const cwd = hook.cwd.trim();
    if (
      cwd &&
      (!cwd.startsWith('/') || cwd.includes('\0') || cwd.split('/').some(segment => segment === '..'))
    ) {
      return `${label} 工作目录必须是无 NUL 和 .. 路径段的绝对路径`;
    }
  }

  const dismissDelayText = draft.dismissDelayMinutesText.trim();
  if (
    dismissDelayText &&
    (!/^\d+$/.test(dismissDelayText) ||
      Number(dismissDelayText) < 0 ||
      Number(dismissDelayText) > MAX_DISMISS_DELAY_MINUTES)
  ) {
    return `自动收尾延迟必须为 0–${MAX_DISMISS_DELAY_MINUTES} 之间的整数分钟`;
  }
  if (
    draft.cleanupWorktreesOnDismiss !== 'none' &&
    draft.cleanupWorktreesOnDismiss !== 'clean-only'
  ) {
    return 'worktree 清理策略仅支持 none 或 clean-only';
  }

  const pollText = draft.pollIntervalSecText.trim();
  if (pollText) {
    if (!/^\d+$/.test(pollText)) {
      return `自定义轮询间隔必须为 ${MIN_POLL_INTERVAL_SEC}–86400 之间的整数`;
    }
    const n = Number(pollText);
    if (!Number.isInteger(n) || n < MIN_POLL_INTERVAL_SEC || n > 86_400) {
      return `自定义轮询间隔必须为 ${MIN_POLL_INTERVAL_SEC}–86400 之间的整数`;
    }
  }

  return null;
}

export function validatePrSpecInput(
  raw: string,
): { ok: true; repo: string; prNumber: number } | { ok: false; error: string } {
  const spec = raw.trim();
  const idx = spec.lastIndexOf('#');
  if (idx <= 0) {
    return { ok: false, error: '请输入 owner/repo#123 格式的 PR 标识' };
  }
  const repo = spec.slice(0, idx).trim();
  const numRaw = spec.slice(idx + 1).trim();
  const repoCheck = validateRepoInput(repo);
  if (!repoCheck.ok) {
    return { ok: false, error: '仓库名格式不正确，应为 owner/repo#123' };
  }
  if (!/^\d+$/.test(numRaw)) {
    return { ok: false, error: 'PR 编号必须是正整数（格式：owner/repo#123）' };
  }
  const prNumber = Number(numRaw);
  if (!Number.isSafeInteger(prNumber) || prNumber < 1) {
    return { ok: false, error: 'PR 编号必须是正整数（格式：owner/repo#123）' };
  }
  return { ok: true, repo: repoCheck.repo, prNumber };
}

export function hasFullGitHubAppConfig(cfg?: RedactedPluginConfig): boolean {
  return Boolean(
    cfg?.github.app.appId && cfg?.github.app.installationId && cfg?.github.app.hasPrivateKey,
  );
}

/**
 * Produces a deterministic signature of the active persisted GitHub auth config
 * so stale in-flight auth probes can be discarded if config changed mid-request.
 */
export function getAuthConfigSignature(cfg?: RedactedPluginConfig): string {
  if (!cfg) return '';
  return [
    cfg.github.mode,
    cfg.github.apiBaseUrl,
    cfg.github.ghHostname ?? '',
    cfg.github.hasPat ? '1' : '0',
    cfg.github.app.appId,
    cfg.github.app.installationId,
    cfg.github.app.hasPrivateKey ? '1' : '0',
  ].join('|');
}

export function shouldAutoDetectGhAuth(cfg?: RedactedPluginConfig): boolean {
  if (!cfg) return false;
  if (cfg.github.mode === 'gh_cli') return true;
  if (cfg.github.mode === 'auto' && !cfg.github.hasPat && !hasFullGitHubAppConfig(cfg)) {
    return true;
  }
  return false;
}

export type EffectiveAuthState =
  | 'gh_cli'
  | 'pat'
  | 'github_app'
  | 'incomplete_pat'
  | 'incomplete_app';

export function resolveEffectiveAuthState(cfg?: RedactedPluginConfig): EffectiveAuthState {
  if (!cfg) return 'gh_cli';
  const fullApp = hasFullGitHubAppConfig(cfg);
  if (cfg.github.mode === 'pat') {
    return cfg.github.hasPat ? 'pat' : 'incomplete_pat';
  }
  if (cfg.github.mode === 'github_app') {
    return fullApp ? 'github_app' : 'incomplete_app';
  }
  if (cfg.github.mode === 'gh_cli') {
    return 'gh_cli';
  }
  // mode === 'auto': precedence is GitHub App -> PAT -> gh_cli
  if (fullApp) return 'github_app';
  if (cfg.github.hasPat) return 'pat';
  return 'gh_cli';
}

export function formatGhAutoDetectedText(identity?: string): string {
  const trimmed = (identity ?? '').trim();
  if (trimmed && trimmed.toLowerCase() !== 'authenticated') {
    const handle = trimmed.startsWith('@') ? trimmed : `@${trimmed}`;
    return `已自动识别本机 GitHub 账号 ${handle}（来自 gh），免配置可直接使用`;
  }
  return '已自动识别本机 GitHub 账号（来自 gh），免配置可直接使用';
}

export function buildGlobalAdvancedSummary(opts: {
  pollIntervalSec: number;
  webhookEnabled: boolean;
  proxyUrl: string;
  port?: number;
  maxGroupCreatesPerRepoPerHour?: number;
}): string {
  const parts: string[] = [
    `轮询 ${opts.pollIntervalSec}s`,
    opts.webhookEnabled ? 'Webhook 已开启' : 'Webhook 未开启',
    opts.proxyUrl.trim() ? '已配置代理' : '无代理',
  ];
  if (opts.port !== undefined && opts.port !== DEFAULT_SERVICE_PORT) {
    parts.push(`端口 ${opts.port}`);
  }
  if (
    opts.maxGroupCreatesPerRepoPerHour !== undefined &&
    opts.maxGroupCreatesPerRepoPerHour !== DEFAULT_MAX_GROUP_CREATES_PER_HOUR
  ) {
    parts.push(`限流 ${opts.maxGroupCreatesPerRepoPerHour}/h`);
  }
  return parts.join(' · ');
}

export function computeLatestSyncTime(
  repos?: Record<string, RepoRuntimeState>,
): string | null {
  if (!repos) return null;
  let latestMs = -1;
  let latestIso: string | null = null;
  for (const state of Object.values(repos)) {
    if (!state?.lastPollAt) continue;
    const ms = Date.parse(state.lastPollAt);
    if (!Number.isNaN(ms) && ms > latestMs) {
      latestMs = ms;
      latestIso = state.lastPollAt;
    }
  }
  return latestIso;
}

export function formatDisplayTime(iso: string | null | undefined): string {
  if (!iso) return '尚未同步';
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  try {
    return new Date(ms).toLocaleString();
  } catch {
    return iso;
  }
}

export function formatCompactTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function formatAuthorInviteStatusLabel(
  invite?: PrAuthorInviteState,
): { text: string; tone: 'ok' | 'warn' | 'err' | 'muted' } | null {
  if (!invite) return null;
  if (invite.status === 'already') return { text: '作者已在群', tone: 'ok' };
  if (invite.status === 'invited') return { text: '已拉作者', tone: 'ok' };
  if (invite.status === 'conflict') return { text: '名单冲突', tone: 'err' };
  if (invite.status === 'not_in_roster') return { text: '未在名单', tone: 'muted' };
  return { text: '拉人失败', tone: 'warn' };
}
