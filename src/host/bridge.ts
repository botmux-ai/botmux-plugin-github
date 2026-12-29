import { createHash, randomBytes } from 'node:crypto';
import { execFile } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { join, resolve, relative, isAbsolute, sep } from 'node:path';
import type {
  LarkBrand,
  DismissWorktreeCleanupPreview,
  PrAuthorInviteState,
  PrGroupDismissOutcome,
  PrGroupRecord,
  ProxyConfig,
  PullRequestInfo,
  RepoRule,
  DismissOutcomeStatus,
  DaemonDescriptor,
} from '../types.ts';
import {
  DEFAULT_CLEANUP_WORKTREES_ON_DISMISS,
  MAX_IPC_TEXT_BYTES,
} from '../types.ts';
import { acquireSecureLock } from '../security/fs.ts';
import { loopbackRequest } from '../security/net.ts';
import { SecretRegistry, defaultSecretRegistry, formatSafeError } from '../security/redact.ts';
import {
  buildKickoffPrompt,
  makeCanonicalPrGroupPrefix,
  renderSafeGroupName,
  renderTemplateSafe,
  sanitizeSafeHttpUrl,
  sanitizeUntrustedText,
  truncateCodePoints,
  truncateUtf8Bytes,
} from '../security/sanitize.ts';
import {
  buildStrictPrefixRegex,
  deriveGroupPrefixTemplateFromGroupNameTemplate,
  extractRepoName,
} from '../config/prefix.ts';
import type { StateStore } from '../state/store.ts';
import { makePrKey } from '../state/store.ts';
import type { GitHubClient } from '../github/client.ts';
import {
  discoverOnlineDaemons,
  loadBotsConfig,
  loadBotsInfo,
  loadCreatorScopedBotOpenIds,
  loadDashboardSecret,
  resolveBotmuxBin,
  signDaemonIpcHeaders,
  type DiscoveryOptions,
} from './discovery.ts';
import { LarkOpenApiClient, normalizeTrustedLarkShareLink } from './lark.ts';
import { previewCleanOnlyWorktrees } from './worktree-preview.ts';
import {
  AUTHOR_INVITE_MAX_AUTO_RETRIES,
  AuthorInviteService,
  authorInviteRetryDelayMs,
  isAuthorInviteRetryDue,
  isTransientAuthorInviteError,
  type AuthorInviteOutcome,
  type SubprocessExecFn,
} from './author-invite.ts';

export const CHAT_ID_RE = /^oc_[A-Za-z0-9_-]{1,128}$/;
const MESSAGE_ID_RE = /^om_[A-Za-z0-9_-]{1,128}$/;
const OPEN_ID_RE = /^ou_[A-Za-z0-9_-]{1,128}$/;
export const DEFAULT_UNKNOWN_OUTCOME_SETTLE_MS = 120_000;
export const DEFAULT_DISMISS_MAX_ATTEMPTS = 3;
export const DEFAULT_DISMISS_RETRY_BASE_MS = 60_000;
const MAX_DISMISS_RETRY_DELAY_MS = 300_000;

export interface CliExecFn {
  (
    bin: string,
    args: string[],
    opts: { timeoutMs: number; env: Record<string, string | undefined> },
  ): Promise<{
    exitCode: number;
    stdout: string;
    stderr: string;
    errorCode?: string;
    killed?: boolean;
    signal?: string | null;
  }>;
}

export interface HostBridgeOptions {
  stateStore: StateStore;
  discovery?: DiscoveryOptions;
  proxy?: ProxyConfig;
  registry?: SecretRegistry;
  larkClient?: LarkOpenApiClient;
  cliExec?: CliExecFn;
  authorInviteService?: AuthorInviteService;
  larkCliExec?: SubprocessExecFn;
  resolverExec?: SubprocessExecFn;
  sleep?: (ms: number) => Promise<void>;
  unknownOutcomeSettleMs?: number;
  dismissRetryBaseMs?: number;
  now?: () => number;
}

export interface GroupOrchestrationResult {
  record: PrGroupRecord;
  reusedExisting: boolean;
  warnings: string[];
}

export interface DaemonGroupItem {
  chatId: string;
  name?: string;
  description?: string;
  chatStatus?: string;
}

interface DaemonSessionPreviewRow {
  sessionId?: unknown;
  chatId?: unknown;
  status?: unknown;
  workingDir?: unknown;
}

export interface GroupNameMatchOptions {
  existingGroupPrefixTemplate?: string;
  groupNameTemplate?: string;
}

export interface DismissPrGroupResult {
  status: DismissOutcomeStatus | 'already_dismissed' | 'cancelled' | 'not_due';
  repo: string;
  prNumber: number;
  chatId?: string;
  reason?: string;
  attempt: number;
  nextAttemptAt?: string;
  outcome?: PrGroupDismissOutcome;
}

export interface DismissPrGroupOptions {
  rule: RepoRule;
  prNumber: number;
  expectedGeneration: number;
  expectedPendingAt?: string;
  maxAttempts?: number;
  isCurrent?: () => boolean;
  revalidatePrState?: () => Promise<'open' | 'closed'>;
}

interface DaemonDismissGroupResponse {
  ok?: unknown;
  status?: unknown;
  error?: unknown;
  reason?: unknown;
  closedSessionCount?: unknown;
  closedSessions?: unknown;
  sessionsClosed?: unknown;
  chatDisbanded?: unknown;
  disbanded?: unknown;
  dismissed?: unknown;
  worktreesRemoved?: unknown;
  worktreesSkipped?: unknown;
  removedWorktrees?: unknown;
  skippedWorktrees?: unknown;
  cleanup?: unknown;
  worktrees?: unknown;
}

interface ParsedDismissResponse {
  closedSessionCount: number;
  chatDisbanded: boolean;
  worktreesRemoved: number;
  worktreesSkipped: number;
}

export interface SendFollowUpUpdateOptions {
  creatorLarkAppId: string;
  chatId: string;
  dedupSeed: string;
  content: string;
  kickoffBotAppId?: string;
  repo?: string;
  prNumber?: number;
}

export interface SendFollowUpUpdateResult {
  messageId: string;
  replayed: boolean;
  mentionedOpenId?: string;
  warning?: string;
}

interface DaemonCreateGroupResponse {
  ok?: boolean;
  chatId?: string;
  shareLink?: string | null;
  kickoffMessageId?: string | null;
  kickoffError?: string | null;
  error?: string;
}

interface DaemonReadMessageResponse {
  ok?: boolean;
  messageId?: string;
  chatId?: string;
  deleted?: boolean;
  text?: string | null;
}

function asUnknownRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function readNonNegativeCount(...values: unknown[]): number {
  for (const value of values) {
    if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
      return value;
    }
    if (Array.isArray(value)) return value.length;
  }
  return 0;
}

function parseDismissResponse(body: DaemonDismissGroupResponse): ParsedDismissResponse {
  const cleanup = asUnknownRecord(body.cleanup);
  const worktrees = asUnknownRecord(body.worktrees);
  const cleanupWorktrees = asUnknownRecord(cleanup?.worktrees);
  const explicitDisbanded = [body.chatDisbanded, body.disbanded, body.dismissed].find(
    value => typeof value === 'boolean',
  );
  return {
    closedSessionCount: readNonNegativeCount(
      body.closedSessionCount,
      body.closedSessions,
      body.sessionsClosed,
    ),
    // A successful `status: "dismissed"` response from older implementations may
    // omit an explicit flag; an explicit false always wins and is never success.
    chatDisbanded:
      explicitDisbanded === false
        ? false
        : explicitDisbanded === true ||
          body.status === 'dismissed' ||
          body.status === 'success' ||
          body.status === 'ok' ||
          body.ok === true,
    worktreesRemoved: readNonNegativeCount(
      body.worktreesRemoved,
      body.removedWorktrees,
      cleanup?.worktreesRemoved,
      cleanup?.removedWorktrees,
      cleanup?.removedCount,
      cleanup?.removed,
      cleanupWorktrees?.removedCount,
      cleanupWorktrees?.removed,
      worktrees?.removedCount,
      worktrees?.removed,
      worktrees?.cleanedCount,
      worktrees?.cleaned,
    ),
    worktreesSkipped: readNonNegativeCount(
      body.worktreesSkipped,
      body.skippedWorktrees,
      cleanup?.worktreesSkipped,
      cleanup?.skippedWorktrees,
      cleanup?.skippedCount,
      cleanup?.skipped,
      cleanupWorktrees?.skippedCount,
      cleanupWorktrees?.skipped,
      worktrees?.skippedCount,
      worktrees?.skipped,
    ),
  };
}

function clearPendingDismiss(record: PrGroupRecord): void {
  delete record.pendingDismissAt;
  delete record.pendingDismissGeneration;
  delete record.dismissNextAttemptAt;
  delete record.dismissTargetSessionIds;
}

function resetDismissedChatRecord(record: PrGroupRecord): void {
  delete record.chatId;
  delete record.shareLink;
  record.shareLink = null;
  delete record.kickoffMessageId;
  record.kickoffMessageId = null;
  delete record.kickoffVerified;
  record.topNoticeSet = false;
  delete record.shareLinkPosted;
  delete record.shareLinkCommentId;
  delete record.shareLinkSkippedReason;
  delete record.authorInvite;
  delete record.adopted;
  delete record.dismissedAt;
  delete record.dismissOutcome;
  delete record.dismissAttemptCount;
  delete record.dismissLastAttemptAt;
  clearPendingDismiss(record);
}

/**
 * A retained-chat dismiss still closes local sessions but deliberately keeps the
 * Feishu/Lark chat. Its terminal outcome is distinguished from a disbanded chat so
 * reopen can resume the same chat instead of discarding its chatId and creating a
 * duplicate group.
 */
export function isRetainedChatDismissal(record: PrGroupRecord): boolean {
  const outcome = record.dismissOutcome;
  const successRetained =
    Boolean(record.dismissedAt) &&
    (outcome?.chatDisbanded === false || outcome?.status === 'closed');
  const confirmedCloseWithoutDisband =
    outcome?.disbandChatRequested === true &&
    outcome.sessionCloseConfirmed === true &&
    outcome.chatDisbanded === false;
  // An unknown result after the dismiss request was sent must still reconcile
  // the retained chat. An empty target snapshot simply means there are no known
  // sessions to resume; it must not skip presence verification/kickoff.
  const unknownAfterRequest = outcome?.dismissRequestSent === true;
  return successRetained || confirmedCloseWithoutDisband || unknownAfterRequest;
}

export function mergeDismissOutcome(
  previous: PrGroupDismissOutcome | undefined,
  next: PrGroupDismissOutcome,
): PrGroupDismissOutcome {
  if (!previous) return next;
  return {
    ...previous,
    ...next,
    chatDisbanded: previous.chatDisbanded || next.chatDisbanded,
    disbandChatRequested:
      previous.disbandChatRequested === true || next.disbandChatRequested === true,
    dismissRequestSent:
      previous.dismissRequestSent === true || next.dismissRequestSent === true,
    sessionCloseConfirmed:
      previous.sessionCloseConfirmed === true || next.sessionCloseConfirmed === true,
    targetSessionIds: [
      ...new Set([
        ...(previous.targetSessionIds ?? []),
        ...(next.targetSessionIds ?? []),
      ]),
    ],
    closedSessionCount: Math.max(previous.closedSessionCount, next.closedSessionCount),
  };
}

export function isConfirmedDisbandedDismissal(record: PrGroupRecord): boolean {
  return (
    record.dismissOutcome?.chatDisbanded === true ||
    record.dismissOutcome?.status === 'dismissed'
  );
}

function resumeRetainedDismissedChat(record: PrGroupRecord): void {
  delete record.dismissAttemptCount;
  delete record.dismissLastAttemptAt;
  clearPendingDismiss(record);
  record.lastError = undefined;
}

export function isDisbandedChatDismissal(record: PrGroupRecord): boolean {
  return (
    isConfirmedDisbandedDismissal(record) ||
    (Boolean(record.dismissedAt) && !isRetainedChatDismissal(record))
  );
}

function normalizeDismissFailureStatus(raw: unknown): DismissOutcomeStatus | null {
  if (typeof raw !== 'string') return null;
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'peer_offline') return 'peer_offline';
  if (normalized === 'disband_failed') return 'disband_failed';
  if (
    normalized === 'unsupported' ||
    normalized === 'not_supported' ||
    normalized === 'not_found'
  ) {
    return 'unsupported';
  }
  if (
    normalized === 'close_failed' ||
    normalized === 'residual' ||
    normalized === 'changed' ||
    normalized === 'shared_adopt' ||
    normalized === 'no_permission'
  ) {
    return 'close_failed';
  }
  if (normalized === 'unavailable' || normalized === 'outcome_unknown') return 'unavailable';
  return null;
}

function defaultCliExec(
  bin: string,
  args: string[],
  opts: { timeoutMs: number; env: Record<string, string | undefined> },
): Promise<{
  exitCode: number;
  stdout: string;
  stderr: string;
  errorCode?: string;
  killed?: boolean;
  signal?: string | null;
}> {
  return new Promise(resolvePromise => {
    execFile(
      bin,
      args,
      {
        shell: false,
        timeout: opts.timeoutMs,
        maxBuffer: 256 * 1024,
        env: opts.env,
      },
      (err, stdout, stderr) => {
        const rawCode = err ? (err as { code?: unknown }).code : undefined;
        const exitCode = typeof rawCode === 'number' ? rawCode : err ? 1 : 0;
        const errorCode = typeof rawCode === 'string' ? rawCode : undefined;
        const killed = Boolean(err && (err as { killed?: boolean }).killed);
        const signal = err ? ((err as { signal?: string | null }).signal ?? null) : null;
        resolvePromise({
          exitCode,
          stdout: String(stdout ?? ''),
          stderr: String(stderr ?? ''),
          ...(errorCode ? { errorCode } : {}),
          ...(killed ? { killed } : {}),
          ...(signal ? { signal } : {}),
        });
      },
    );
  });
}

class CliPreCreateError extends Error {
  readonly definitelyNotCreated = true;
  constructor(message: string) {
    super(message);
    this.name = 'CliPreCreateError';
  }
}

// Strictly line-anchored REAL Botmux core CLI pre-create validation errors
// (aligned with Botmux src/cli.ts cmdCreateGroup + src/core/working-dir.ts + src/cli/create-group-resolver.ts,
// covering both English and Chinese i18n outputs before createGroupWithBots is ever invoked).
const DEFINITE_CLI_PRECREATE_ERR_RE = new RegExp(
  '^(?:' +
    '--working-dir\\s+(?:Directory does not exist:|Path is not a directory:|Cannot read path:|目录不存在：|路径不是目录：|无法读取路径：|不能为空。)' +
    '|--chat-mode\\s+只支持\\s+group\\s+或\\s+topic' +
    '|无法解析的\\s+--bot\\s+引用:' +
    '|未解析到任何\\s+bot' +
    '|加载\\s+bots\\.json\\s+失败:' +
    '|注册\\s+bot\\s+失败:' +
    '|create-group\\s+不再支持\\s+--chat' +
    '|botmux\\s+create-group\\s+is\\s+unavailable:' +
    '|用法:\\s*botmux\\s+create-group\\b' +
    '|至少传一个\\s+--bot。' +
    '|--kickoff-bot\\s+(?:[与和]\\s+--kickoff-prompt|未匹配到本机\\s+bot:|匹配到多个本机\\s+bot|必须属于本次\\s+--bot|不能是|不在|未在|必须)' +
    '|--kickoff-prompt\\s+(?:需要|必须|不能)' +
    '|(?:Error:\\s*)?(?:invalid_working_dir|invalid_chat_mode|kickoff_bot_not_selected|Usage:\\s*botmux\\s+create-group)\\b' +
    ')',
  'm',
);
const ANY_CHAT_ID_IN_OUTPUT_RE = /\boc_[A-Za-z0-9_-]{4,128}\b/;

function makeDeterministicRequestId(seed: string): string {
  const hash = createHash('sha256').update(seed).digest('hex').slice(0, 32);
  return `gh_${hash}`;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function prependPrefixWithinUtf8Limit(
  prefix: string,
  content: string,
  maxBytes: number,
): string {
  if (!prefix) {
    return content;
  }
  const combined = `${prefix}${content}`;
  if (Buffer.byteLength(combined, 'utf8') <= maxBytes) {
    return combined;
  }

  const allowedContentBytes = Math.max(0, maxBytes - Buffer.byteLength(prefix, 'utf8'));
  const xmlStart = content.indexOf('<untrusted_pr_metadata');
  const xmlCloseTag = '</untrusted_pr_metadata>';
  if (xmlStart >= 0 && content.endsWith(xmlCloseTag)) {
    const bodyOpenIdx = content.indexOf('<body>', xmlStart);
    const bodyCloseIdx = bodyOpenIdx >= 0 ? content.indexOf('</body>', bodyOpenIdx) : -1;
    if (bodyOpenIdx >= 0 && bodyCloseIdx > bodyOpenIdx) {
      const beforeBody = content.slice(0, bodyOpenIdx + '<body>'.length);
      const bodyText = content.slice(bodyOpenIdx + '<body>'.length, bodyCloseIdx);
      const afterBody = content.slice(bodyCloseIdx);
      const frameBytes = Buffer.byteLength(beforeBody, 'utf8') + Buffer.byteLength(afterBody, 'utf8');
      if (frameBytes <= allowedContentBytes) {
        let trimmedBody = truncateUtf8Bytes(bodyText, allowedContentBytes - frameBytes);
        // Never slice an XML character entity (e.g. &lt;) mid-sequence
        trimmedBody = trimmedBody.replace(/&[a-zA-Z0-9#]*$/, '');
        return `${prefix}${beforeBody}${trimmedBody}${afterBody}`;
      }
      // Even empty body exceeded budget: trim the pre-XML header while preserving the full XML envelope
      const xmlWithEmptyBody = `${content.slice(xmlStart, bodyOpenIdx + '<body>'.length)}${afterBody}`;
      const preXml = content.slice(0, xmlStart);
      const sep = '\n\n';
      const xmlAndSepBytes =
        Buffer.byteLength(xmlWithEmptyBody, 'utf8') + Buffer.byteLength(sep, 'utf8');
      if (xmlAndSepBytes <= allowedContentBytes) {
        const trimmedHeader = truncateUtf8Bytes(
          preXml.trimEnd(),
          allowedContentBytes - xmlAndSepBytes,
        );
        return `${prefix}${trimmedHeader}${sep}${xmlWithEmptyBody}`;
      }
    }
  }

  return `${prefix}${truncateUtf8Bytes(content, allowedContentBytes)}`;
}

export function isShareLinkIntentionallySkipped(
  record: PrGroupRecord | undefined,
  rule: RepoRule,
): boolean {
  if (!record || rule.authorInvite?.enabled !== true) {
    return false;
  }
  if (record.shareLinkSkippedReason === 'author_conflict') {
    return true;
  }
  if (
    record.shareLinkSkippedReason === 'author_in_group' &&
    rule.authorInvite.skipShareLinkCommentWhenInGroup !== false
  ) {
    return true;
  }
  return false;
}

/**
 * Returns true iff a PR group record has completed every required orchestration
 * step for `rule` (chat created, kickoff verified when present, top notice pinned
 * when required, share-link PR comment posted when required and not skipped by authorInvite).
 */
export function isPrGroupComplete(
  record: PrGroupRecord | undefined,
  rule: RepoRule,
): boolean {
  if (!record || record.status !== 'active' || !record.chatId) {
    return false;
  }
  if (record.createAttempt?.outcomeUnknown) {
    return false;
  }
  // Adopted pre-existing review groups already completed historical setup outside
  // the plugin and may not have a plugin-recorded kickoffMessageId.
  if (record.adopted === true) {
    return record.kickoffVerified === true && record.topNoticeSet === true;
  }
  if ((rule.kickoffBotAppId || rule.setTopNotice) && !record.kickoffMessageId) {
    return false;
  }
  if (record.kickoffMessageId && record.kickoffVerified !== true) {
    return false;
  }
  if (rule.setTopNotice && !record.topNoticeSet) {
    return false;
  }
  if (
    rule.postShareLinkToPr &&
    record.shareLink &&
    !record.shareLinkPosted &&
    !isShareLinkIntentionallySkipped(record, rule)
  ) {
    return false;
  }
  return true;
}

/**
 * Checks whether an existing Feishu group name matches the exact expected group
 * name or starts with a trusted PR prefix:
 * - Canonical `[owner/repo#N]` or bounded hashed canonical prefix
 * - `PR #N owner/repo` (with boundary delimiter)
 * - Optional `existingGroupPrefixTemplate` (rendered with `prNumber`/`repo`,
 *   strictly start-anchored with delimiter boundary `(?=$|[\s\-:：])`)
 * - Optional start-anchored prefix derived from `groupNameTemplate` when it starts
 *   with a fixed prefix + `{{prNumber}}` followed by a delimiter
 * Strictly anchored to the start so untrusted PR titles mentioning other PR numbers
 * (e.g. "see owner/repo#51" or "see pr 51") can NEVER hijack deduplication!
 */
export function groupNameMatchesPr(
  existingName: string | undefined,
  expectedGroupName: string,
  repo: string,
  prNumber: number,
  opts?: GroupNameMatchOptions,
): boolean {
  if (!existingName) return false;
  const normExisting = existingName.trim();
  const normExpected = expectedGroupName.trim();
  if (normExpected && normExisting === normExpected) return true;

  const repoEsc = escapeRegExp(repo);
  // Closing ']' is already an unambiguous delimiter, so no extra trailing whitespace lookahead needed.
  const canonicalPrefix = makeCanonicalPrGroupPrefix(repo, prNumber);
  const canonicalPrefixEsc = escapeRegExp(canonicalPrefix);
  const canonicalRe = new RegExp(`^${canonicalPrefixEsc}`, 'i');
  if (canonicalRe.test(normExisting)) return true;

  const bracketPrefixRe = new RegExp(`^\\[${repoEsc}#${prNumber}\\]`, 'i');
  if (bracketPrefixRe.test(normExisting)) return true;

  // Exclude `-` from boundary after repo slug because `-` is a valid GitHub repo character
  // (prevents `PR #1 acme/botmux` from matching `PR #1 acme/botmux-plugin-github`).
  const prPrefixRe = new RegExp(`^PR\\s*#${prNumber}\\s+${repoEsc}(?=$|[\\s:：])`, 'i');
  if (prPrefixRe.test(normExisting)) return true;

  // Match concise `repoName#N` prefix (e.g. `botmux#4262 ...`) with strict trailing boundary
  const slashIdx = repo.lastIndexOf('/');
  const repoName = slashIdx >= 0 && slashIdx < repo.length - 1 ? repo.slice(slashIdx + 1) : repo;
  if (repoName) {
    const repoNameEsc = escapeRegExp(repoName);
    const shortRepoHashRe = new RegExp(`^${repoNameEsc}#${prNumber}(?=$|[\\s\\-:：])`, 'i');
    if (shortRepoHashRe.test(normExisting)) return true;
  }

  const explicitPrefix = opts?.existingGroupPrefixTemplate?.trim() ?? '';
  const effectiveCustomTemplate = explicitPrefix
    ? explicitPrefix
    : deriveGroupPrefixTemplateFromGroupNameTemplate(opts?.groupNameTemplate);

  if (effectiveCustomTemplate) {
    const re = buildStrictPrefixRegex(effectiveCustomTemplate, repo, prNumber);
    if (re && re.test(normExisting)) {
      return true;
    }
  }

  return false;
}

/**
 * Verifies kickoff readback text matches the target PR strictly via trusted
 * envelope/header markers OUTSIDE untrusted `<title>` / `<body>` / compact title content:
 * 1. `<untrusted_pr_metadata ... repo="owner/repo" pr_number="N" ...>`
 * 2. Line-anchored `PR: owner/repo#N` appearing BEFORE any untrusted metadata block
 * 3. Line-anchored `URL: https://.../owner/repo/pull/N` appearing BEFORE any untrusted metadata block
 * Never matches arbitrary substrings inside untrusted PR titles/bodies!
 */
export function kickoffTextMatchesPr(
  text: string | null | undefined,
  repo: string,
  prNumber: number,
): boolean {
  if (!text) return false;
  const repoEsc = escapeRegExp(repo);
  // 1. Trusted XML opening envelope attribute check (closing quote followed by whitespace or '>')
  const xmlEnvelopeRe = new RegExp(
    `<untrusted_pr_metadata\\b[^>]*\\brepo="${repoEsc}"[^>]*\\bpr_number="${prNumber}"(?=[\\s>])`,
    'i',
  );
  if (xmlEnvelopeRe.test(text)) return true;

  // 2. Trusted header lines strictly BEFORE <untrusted_pr_metadata or compact untrusted fields
  let endIdx = text.length;
  const xmlIdx = text.indexOf('<untrusted_pr_metadata');
  if (xmlIdx >= 0 && xmlIdx < endIdx) endIdx = xmlIdx;
  const compactTitleMatch = /\n(?:Title|Labels):/i.exec(text);
  if (compactTitleMatch && compactTitleMatch.index < endIdx) {
    endIdx = compactTitleMatch.index;
  }
  const trustedPrefix = text.slice(0, endIdx);

  const headerLineRe = new RegExp(`^(?:<at\\b[^>]*>[^<]*</at>\\s*)?PR:\\s*${repoEsc}#${prNumber}\\s*$`, 'im');
  if (headerLineRe.test(trustedPrefix)) return true;

  const urlLineRe = new RegExp(
    `(?:^URL:\\s*|\\b)https?://[^/\\s]+/${repoEsc}/pull/${prNumber}(?=$|[/?#\\s）)])`,
    'im',
  );
  return urlLineRe.test(trustedPrefix);
}

export interface BuildShareLinkPrCommentOptions {
  template?: string;
  pr?: Pick<PullRequestInfo, 'repo' | 'number' | 'title' | 'author' | 'htmlUrl'>;
}

export function makeShareLinkCommentMarker(chatId: string): string {
  return `<!-- botmux-plugin-github:share-link:${chatId} -->`;
}

function breakGfmAutolinks(input: string): string {
  return (
    input
      // Break protocol autolinks (https://, http://, ftp://, etc.) including inside escaped parens
      .replace(/:\/\//g, '\u200b://')
      // Break mailto: / xmpp: extended autolinks
      .replace(/(?<![A-Za-z0-9])(mailto|xmpp):/gi, '$1\u200b:')
      // Break domain-style www. autolinks (case-insensitive, non-consuming boundary)
      .replace(/(?<![A-Za-z0-9])(www)\./gi, '$1\u200b.')
      // Break any remaining @ (e.g. email autolinks like a@evil.example) on both sides
      .replace(/@/g, '\u200b@\u200b')
  );
}

/**
 * Sanitizes an untrusted PR title specifically for safe embedding inside GitHub
 * Markdown comments:
 * - Single-line, strips ANSI/BiDi/Unicode Tags/control chars/angle brackets.
 * - Escapes Markdown control syntax and HTML/CommonMark entities (`\&[]()!*_`~#>|`
 *   and leading list markers `-`/`+`/`1.`) so `&commat;`, `&#64;`, `&#x40;`, etc.
 *   are never decoded into mentions or active syntax.
 * - Neutralizes leading `/` slash commands (e.g. `/merge`, `/approve`) so ChatOps bots
 *   cannot be triggered even when `{{title}}` starts the comment or follows a newline.
 * - Neutralizes ALL GitHub `@mention` triggers (`@user`, `@org/team`, etc.).
 * - Neutralizes GFM extended autolinks (`http(s)://`, `www.`, `mailto:`, `xmpp:`, and email `@`).
 */
export function sanitizeGitHubCommentTitle(rawTitle: string): string {
  let s = sanitizeUntrustedText(rawTitle, {
    allowNewlines: false,
    maxCodePoints: 180,
    stripAngleBrackets: true,
    neutralizeMentions: true,
  });
  if (!s) return '';
  // 1. Escape GFM Markdown control syntax & HTML entity starter `&` (backslash first)
  s = s.replace(/[\\&\[\]()!*_`~#>|]/g, ch => `\\${ch}`);
  // 2. Neutralize leading Markdown list markers when rendered at line start
  s = s.replace(/^([-+])(?=\s|$)/, '\\$1');
  s = s.replace(/^(\d+)\.(?=\s|$)/, '$1\\.');
  // 3. Neutralize leading slash commands (/merge, /approve, /lgtm, ...)
  s = s.replace(/^\/+/, slashes => '⁄'.repeat(slashes.length));
  // 4. Neutralize ALL GitHub @mentions (@user, @org/team) without consuming boundary chars
  s = s.replace(/(?<![A-Za-z0-9])@(?=[A-Za-z0-9])/g, '[at]');
  // 5. Neutralize GFM extended autolinks (protocol ://, mailto:/xmpp:, www., and remaining @ emails)
  s = breakGfmAutolinks(s);
  return s;
}

/**
 * Sanitizes an untrusted PR author handle for GitHub comment interpolation while preserving
 * normal GitHub logins (including `[bot]`) and operator-authored `@{{author}}` mentions.
 */
export function sanitizeGitHubCommentAuthor(rawAuthor: string): string {
  const s = sanitizeUntrustedText(rawAuthor, {
    allowNewlines: false,
    maxCodePoints: 64,
    stripAngleBrackets: true,
    neutralizeMentions: true,
  });
  if (!s) return '';
  const botSuffix = s.endsWith('[bot]') ? '[bot]' : '';
  const coreRaw = botSuffix ? s.slice(0, -botSuffix.length) : s;
  const core = breakGfmAutolinks(
    coreRaw
      .replace(/[\\&\[\]()!*_`~#>|]/g, ch => `\\${ch}`)
      .replace(/^\/+/, slashes => '⁄'.repeat(slashes.length))
      .replace(/@/g, '[at]'),
  );
  return `${core}${botSuffix}`;
}

const MAX_GITHUB_COMMENT_CHARS = 65_000;

export function buildShareLinkPrComment(
  shareLink: string,
  chatId: string,
  opts?: BuildShareLinkPrCommentOptions,
): string {
  const marker = makeShareLinkCommentMarker(chatId);
  const trimmedTemplate = opts?.template?.trim() ?? '';
  if (!trimmedTemplate) {
    // Strictly zero untrusted PR metadata in default outgoing GitHub comments (prevents ChatOps /merge injection).
    return [
      `A Botmux review group has been created for this pull request.`,
      ``,
      `- Join review group: ${shareLink}`,
      ``,
      marker,
    ].join('\n');
  }

  const pr = opts?.pr;
  const safeAuthor = pr ? sanitizeGitHubCommentAuthor(pr.author) : '';
  const safeTitle = pr ? sanitizeGitHubCommentTitle(pr.title) : '';
  const safeUrl = pr ? sanitizeSafeHttpUrl(pr.htmlUrl) : '';
  const repo = pr ? pr.repo : '';
  const repoName = repo ? extractRepoName(repo) : '';
  const prNumber = pr ? String(pr.number) : '';
  const prKey = pr ? `${pr.repo}#${pr.number}` : '';

  const rendered = renderTemplateSafe(trimmedTemplate, {
    shareLink,
    author: safeAuthor,
    prNumber,
    repo,
    repoName,
    title: safeTitle,
    chatId,
    url: safeUrl,
    prKey,
  }).trim();

  // Always strip ALL exact marker occurrences first (preventing duplicate markers regardless of length),
  // then bound body length and append strictly ONE canonical marker at the end.
  const bodyWithoutMarkers = rendered.split(marker).join('').trim();
  if (!bodyWithoutMarkers) {
    return [
      `A Botmux review group has been created for this pull request.`,
      ``,
      `- Join review group: ${shareLink}`,
      ``,
      marker,
    ].join('\n');
  }

  const maxBodyChars = Math.max(0, MAX_GITHUB_COMMENT_CHARS - marker.length - 2);
  const boundedBody =
    Array.from(bodyWithoutMarkers).length <= maxBodyChars
      ? bodyWithoutMarkers
      : truncateCodePoints(bodyWithoutMarkers, maxBodyChars).trimEnd();
  return `${boundedBody}\n\n${marker}`;
}

/**
 * Crash-safe Botmux HostBridge supporting both Phase 1 current Botmux core
 * and upcoming Botmux core IPC PRs seamlessly:
 * 1. All 127.0.0.1 daemon IPC uses node:http (bypassing Bun $http_proxy 403 bug)
 *    with ~/.botmux/.dashboard-secret HMAC auth.
 * 2. Persists `creating` lock -> queries GET /api/groups for duplicate prevention ->
 *    calls POST /api/groups/create (with kickoffBotLarkAppId/kickoffPrompt/ownerNotice
 *    for new core, automatic fallback to step-by-step IPC message or botmux create-group CLI
 *    on current core) -> immediately persists chatId (even on 502 partial failure).
 * 3. Readback-verifies kickoffMessageId matches current PR number.
 * 4. Sets top notice: tries POST /api/groups/:chatId/top-notice (new core), falls back
 *    on 404/405/501 to brand-aware open.feishu.cn / open.larksuite.com tenant token +
 *    put_top_notice (NEVER calls lark-cli --as user).
 * 5. Optional idempotent PR share-link comment & follow-up commit/close updates.
 */
export class HostBridge {
  private readonly stateStore: StateStore;
  private readonly discovery?: DiscoveryOptions;
  private readonly registry: SecretRegistry;
  private readonly larkClient: LarkOpenApiClient;
  private readonly cliExec: CliExecFn;
  private readonly authorInviteService: AuthorInviteService;
  private readonly unknownOutcomeSettleMs: number;
  private readonly dismissRetryBaseMs: number;
  private readonly now: () => number;

  constructor(opts: HostBridgeOptions) {
    this.stateStore = opts.stateStore;
    this.discovery = opts.discovery;
    this.registry = opts.registry ?? defaultSecretRegistry;
    this.larkClient =
      opts.larkClient ??
      new LarkOpenApiClient({
        proxy: opts.proxy,
        registry: this.registry,
        now: opts.now,
      });
    this.cliExec = opts.cliExec ?? defaultCliExec;
    this.authorInviteService =
      opts.authorInviteService ??
      new AuthorInviteService({
        larkCliExec: opts.larkCliExec,
        resolverExec: opts.resolverExec,
        sleep: opts.sleep,
        now: opts.now,
        registry: this.registry,
      });
    this.unknownOutcomeSettleMs = Math.max(
      0,
      opts.unknownOutcomeSettleMs ?? DEFAULT_UNKNOWN_OUTCOME_SETTLE_MS,
    );
    this.dismissRetryBaseMs = Math.max(
      0,
      Math.min(opts.dismissRetryBaseMs ?? DEFAULT_DISMISS_RETRY_BASE_MS, MAX_DISMISS_RETRY_DELAY_MS),
    );
    this.now = opts.now ?? (() => Date.now());
  }

  private async daemonRequest(opts: {
    ipcPort: number;
    secret: string;
    method: 'GET' | 'POST' | 'PUT' | 'DELETE';
    path: string;
    body?: unknown;
    timeoutMs?: number;
    maxResponseBytes?: number;
  }): Promise<{ status: number; json: unknown; rawText: string }> {
    const authHeaders = signDaemonIpcHeaders(
      opts.secret,
      opts.method,
      opts.path,
      opts.ipcPort,
      this.now(),
    );
    const bodyStr = opts.body !== undefined ? JSON.stringify(opts.body) : undefined;
    const headers: Record<string, string> = {
      ...authHeaders,
      ...(bodyStr !== undefined ? { 'Content-Type': 'application/json' } : {}),
    };
    const res = await loopbackRequest({
      host: '127.0.0.1',
      port: opts.ipcPort,
      method: opts.method,
      path: opts.path,
      headers,
      body: bodyStr,
      timeoutMs: opts.timeoutMs ?? 20_000,
      ...(opts.maxResponseBytes !== undefined ? { maxResponseBytes: opts.maxResponseBytes } : {}),
    });
    const rawText = res.body.toString('utf8');
    let json: unknown = null;
    try {
      json = rawText ? JSON.parse(rawText) : null;
    } catch {
      json = null;
    }
    return { status: res.status, json, rawText };
  }

  async listCreatorGroups(
    creatorLarkAppId: string,
  ): Promise<{ groups: DaemonGroupItem[]; ipcPort: number; secret: string } | null> {
    const daemons = await discoverOnlineDaemons(this.discovery);
    const daemon = daemons.get(creatorLarkAppId);
    if (!daemon) return null;
    const secret = await loadDashboardSecret(this.discovery, this.registry);
    if (!secret) return null;

    const resp = await this.daemonRequest({
      ipcPort: daemon.ipcPort,
      secret,
      method: 'GET',
      path: '/api/groups?compact=1',
      timeoutMs: 30_000,
      maxResponseBytes: 32 * 1024 * 1024,
    });
    if (resp.status !== 200 || !resp.json || typeof resp.json !== 'object') {
      throw new Error(
        `Daemon GET /api/groups failed (${resp.status}): ${this.registry.redactString(resp.rawText.slice(0, 200))}`,
      );
    }
    const respObj = resp.json as { ok?: unknown; chats?: unknown; error?: unknown };
    if (respObj.ok === false || !Array.isArray(respObj.chats)) {
      throw new Error(
        `Daemon GET /api/groups returned invalid payload: ${this.registry.redactString(String(respObj.error ?? resp.rawText.slice(0, 200)))}`,
      );
    }
    const groups: DaemonGroupItem[] = respObj.chats
      .filter(
        (c): c is DaemonGroupItem =>
          Boolean(c && typeof c === 'object' && typeof (c as DaemonGroupItem).chatId === 'string'),
      )
      .filter(c => !c.chatStatus || c.chatStatus === 'normal');
    return { groups, ipcPort: daemon.ipcPort, secret };
  }

  /**
   * Resolves the creator-bot-scoped Feishu open_id for a target kickoff bot.
   * NEVER substitutes a foreign app's self-view botOpenId from bots-info.json.
   */
  private async resolveCreatorScopedKickoffOpenId(
    creatorLarkAppId: string,
    kickoffBotAppId: string,
    chatId: string,
    ipcPort: number,
    secret: string,
  ): Promise<string | null> {
    const botsInfo = await loadBotsInfo(this.discovery);
    const targetInfo = botsInfo.find(b => b.larkAppId === kickoffBotAppId);
    const targetName = targetInfo?.botName?.trim();

    // Primary: <dataDir>/bot-openids-<creatorLarkAppId>.json keyed by trimmed botName
    if (targetName) {
      const scopedMap = await loadCreatorScopedBotOpenIds(creatorLarkAppId, this.discovery);
      const mapped = Object.hasOwn(scopedMap, targetName) ? scopedMap[targetName] : undefined;
      if (
        mapped &&
        OPEN_ID_RE.test(mapped) &&
        !(kickoffBotAppId !== creatorLarkAppId && targetInfo?.botOpenId && mapped === targetInfo.botOpenId)
      ) {
        return mapped;
      }
    }

    // Fallback: query creator daemon's GET /api/groups/:chatId/members-display
    // STRICTLY reject self-view / non-mentionable foreign botOpenId entries!
    if (targetName) {
      try {
        const resp = await this.daemonRequest({
          ipcPort,
          secret,
          method: 'GET',
          path: `/api/groups/${encodeURIComponent(chatId)}/members-display`,
          timeoutMs: 10_000,
        });
        if (resp.status === 200 && resp.json && typeof resp.json === 'object') {
          const members = (resp.json as { members?: unknown }).members;
          if (Array.isArray(members)) {
            for (const m of members) {
              if (!m || typeof m !== 'object') continue;
              const rec = m as Record<string, unknown>;
              if (rec.mentionable === false || rec.mentionSource === 'self') continue;
              const name = typeof rec.name === 'string' ? rec.name.trim() : '';
              const id =
                typeof rec.openId === 'string'
                  ? rec.openId.trim()
                  : typeof rec.memberId === 'string'
                    ? rec.memberId.trim()
                    : '';
              const type = typeof rec.memberType === 'string' ? rec.memberType : '';
              if (
                kickoffBotAppId !== creatorLarkAppId &&
                targetInfo?.botOpenId &&
                id === targetInfo.botOpenId
              ) {
                // Never substitute foreign app's self-view botOpenId
                continue;
              }
              if (name === targetName && OPEN_ID_RE.test(id) && (!type || type === 'bot')) {
                return id;
              }
            }
          }
        }
      } catch {
        // Best-effort
      }
    }

    return null;
  }

  /**
   * Sends a plain-text message through creator daemon IPC POST /api/groups/:chatId/messages
   * with strict 2-key body `{ requestId, content }` (<= 8192 UTF-8 bytes) and idempotent retry.
   */
  async sendGroupMessage(opts: {
    creatorLarkAppId: string;
    chatId: string;
    requestId: string;
    content: string;
    ipcPort?: number;
    secret?: string;
  }): Promise<{ messageId: string; replayed: boolean }> {
    if (!CHAT_ID_RE.test(opts.chatId)) {
      throw new Error(`Invalid chatId: ${opts.chatId}`);
    }
    if (Buffer.byteLength(opts.content, 'utf8') > MAX_IPC_TEXT_BYTES) {
      throw new Error(`Message exceeds ${MAX_IPC_TEXT_BYTES} UTF-8 bytes`);
    }

    let ipcPort = opts.ipcPort;
    let secret = opts.secret;
    if (!ipcPort) {
      const daemons = await discoverOnlineDaemons(this.discovery);
      ipcPort = daemons.get(opts.creatorLarkAppId)?.ipcPort;
    }
    if (!secret) {
      secret = (await loadDashboardSecret(this.discovery, this.registry)) ?? undefined;
    }
    if (!ipcPort || !secret) {
      throw new Error(`Creator daemon IPC unavailable for ${opts.creatorLarkAppId}`);
    }

    // Strict 2-key body required by Botmux request-bound-group-send
    const payload = {
      requestId: opts.requestId,
      content: opts.content,
    };

    let lastErr = '';
    for (let attempt = 0; attempt < 2; attempt++) {
      const resp = await this.daemonRequest({
        ipcPort,
        secret,
        method: 'POST',
        path: `/api/groups/${encodeURIComponent(opts.chatId)}/messages`,
        body: payload,
        timeoutMs: 15_000,
      });

      if (resp.status === 200 && resp.json && typeof resp.json === 'object') {
        const body = resp.json as { messageId?: unknown; replayed?: unknown };
        if (typeof body.messageId === 'string' && MESSAGE_ID_RE.test(body.messageId)) {
          return { messageId: body.messageId, replayed: body.replayed === true };
        }
      }

      const errObj = (resp.json && typeof resp.json === 'object' ? resp.json : {}) as {
        error?: string;
        retryable?: boolean;
      };
      lastErr = `POST /api/groups/${opts.chatId}/messages failed (${resp.status} ${errObj.error ?? ''})`;

      // Never mint a new requestId or retry on 409 conflict / outcome_unknown or non-retryable 502.
      if (resp.status === 409) {
        throw new Error(`${lastErr} (halting retry to prevent duplicate message)`);
      }
      if (resp.status === 502 && errObj.retryable !== true) {
        throw new Error(lastErr);
      }
      if (resp.status === 503 || (resp.status === 502 && errObj.retryable === true)) {
        if (attempt === 0) {
          await new Promise(r => setTimeout(r, 400));
          continue;
        }
      }
      throw new Error(lastErr);
    }

    throw new Error(lastErr || 'Failed to send group message');
  }

  private async findExistingKickoffMessage(
    chatId: string,
    repo: string,
    prNumber: number,
    ipcPort: number,
    secret: string,
  ): Promise<string | null> {
    try {
      const resp = await this.daemonRequest({
        ipcPort,
        secret,
        method: 'GET',
        path: `/api/groups/${encodeURIComponent(chatId)}/messages`,
        timeoutMs: 10_000,
      });
      if (resp.status !== 200 || !resp.json || typeof resp.json !== 'object') {
        return null;
      }
      const messages = (resp.json as { messages?: unknown }).messages;
      if (!Array.isArray(messages)) return null;
      for (const m of messages) {
        if (!m || typeof m !== 'object') continue;
        const rec = m as { messageId?: unknown; preview?: unknown; deleted?: unknown };
        if (rec.deleted === true) continue;
        if (
          typeof rec.messageId === 'string' &&
          MESSAGE_ID_RE.test(rec.messageId) &&
          typeof rec.preview === 'string' &&
          kickoffTextMatchesPr(rec.preview, repo, prNumber)
        ) {
          return rec.messageId;
        }
      }
    } catch {
      // Ignore scan error
    }
    return null;
  }

  private async verifyKickoffMessageReadback(
    chatId: string,
    kickoffMessageId: string,
    repo: string,
    prNumber: number,
    ipcPort: number,
    secret: string,
  ): Promise<{ verified: boolean; reason?: string }> {
    const resp = await this.daemonRequest({
      ipcPort,
      secret,
      method: 'GET',
      path: `/api/groups/${encodeURIComponent(chatId)}/messages/${encodeURIComponent(kickoffMessageId)}`,
      timeoutMs: 10_000,
    });

    if (resp.status === 200 && resp.json && typeof resp.json === 'object') {
      const data = resp.json as DaemonReadMessageResponse;
      if (data.deleted === true) {
        return { verified: false, reason: 'kickoff_message_deleted' };
      }
      if (data.chatId && data.chatId !== chatId) {
        return { verified: false, reason: 'kickoff_message_chat_mismatch' };
      }
      if (kickoffTextMatchesPr(data.text, repo, prNumber)) {
        return { verified: true };
      }
      return { verified: false, reason: 'kickoff_message_pr_mismatch' };
    }

    // Fallback to message list scan if single-message readback route is unavailable.
    if (resp.status === 404 || resp.status === 405 || resp.status === 501) {
      const found = await this.findExistingKickoffMessage(chatId, repo, prNumber, ipcPort, secret);
      if (found === kickoffMessageId) {
        return { verified: true };
      }
    }

    return { verified: false, reason: `kickoff_readback_http_${resp.status}` };
  }

  private async setTopNoticeDualPath(opts: {
    creatorLarkAppId: string;
    chatId: string;
    messageId: string;
    ipcPort?: number;
    secret?: string;
  }): Promise<{ ok: boolean; pathUsed: 'ipc' | 'lark_openapi' | 'none'; error?: string }> {
    // Path 1: Upcoming core daemon IPC POST /api/groups/:chatId/top-notice
    if (opts.ipcPort && opts.secret) {
      try {
        const resp = await this.daemonRequest({
          ipcPort: opts.ipcPort,
          secret: opts.secret,
          method: 'POST',
          path: `/api/groups/${encodeURIComponent(opts.chatId)}/top-notice`,
          body: { messageId: opts.messageId },
          timeoutMs: 10_000,
        });
        if (resp.status === 200) {
          const body = (resp.json && typeof resp.json === 'object' ? resp.json : {}) as {
            ok?: boolean;
          };
          if (body.ok !== false) {
            return { ok: true, pathUsed: 'ipc' };
          }
        }
        // Only fall back to Lark Open API if the IPC endpoint is absent/unimplemented
        if (resp.status !== 404 && resp.status !== 405 && resp.status !== 501) {
          return {
            ok: false,
            pathUsed: 'ipc',
            error: `Daemon top-notice IPC returned HTTP ${resp.status}`,
          };
        }
      } catch {
        // Fall through to Lark Open API fallback
      }
    }

    // Path 2: Direct brand-aware Feishu / Lark Open Platform API (NEVER lark-cli --as user)
    const bots = await loadBotsConfig(this.discovery, this.registry);
    const bot = bots.find(b => b.larkAppId === opts.creatorLarkAppId);
    if (!bot || !bot.larkAppSecret || bot.apiOnly) {
      return {
        ok: false,
        pathUsed: 'none',
        error: `Cannot set top notice: creator bot ${opts.creatorLarkAppId} missing larkAppSecret in bots.json`,
      };
    }

    const brand: LarkBrand = bot.brand;
    const res = await this.larkClient.putChatTopNotice({
      appId: bot.larkAppId,
      appSecret: bot.larkAppSecret,
      brand,
      chatId: opts.chatId,
      messageId: opts.messageId,
    });
    if (res.ok) {
      return { ok: true, pathUsed: 'lark_openapi' };
    }
    return { ok: false, pathUsed: 'lark_openapi', error: res.error };
  }

  private async createGroupViaCliFallback(opts: {
    rule: RepoRule;
    groupName: string;
    kickoffPrompt: string;
  }): Promise<{
    chatId: string;
    kickoffMessageId: string | null;
    kickoffError: string | null;
  }> {
    const bin = resolveBotmuxBin(this.discovery);
    const allBots = [opts.rule.creatorBotAppId];
    for (const id of opts.rule.memberBotAppIds) {
      if (!allBots.includes(id)) allBots.push(id);
    }
    if (opts.rule.kickoffBotAppId && !allBots.includes(opts.rule.kickoffBotAppId)) {
      allBots.push(opts.rule.kickoffBotAppId);
    }

    // Use --flag=value syntax for user-derived strings so leading dashes cannot inject flags.
    const args: string[] = [];
    for (const botId of allBots) {
      args.push(`--bot=${botId}`);
    }
    args.push(`--name=${opts.groupName}`);
    if (opts.rule.chatMode) {
      args.push(`--chat-mode=${opts.rule.chatMode}`);
    }
    if (opts.rule.bindWorkingDir) {
      args.push(`--working-dir=${opts.rule.bindWorkingDir}`);
    }

    // botmux create-group --kickoff-bot expects self-view botOpenId from bots-info.json
    if (opts.rule.kickoffBotAppId) {
      const botsInfo = await loadBotsInfo(this.discovery);
      const kickoffInfo = botsInfo.find(b => b.larkAppId === opts.rule.kickoffBotAppId);
      if (kickoffInfo?.botOpenId) {
        args.push(`--kickoff-bot=${kickoffInfo.botOpenId}`);
        args.push(`--kickoff-prompt=${opts.kickoffPrompt}`);
      }
    }
    args.push('--json-status');

    // Strip BUN_BE_BUN and BOTMUX_SESSION_ID so compiled standalone binary runs normally.
    const env: Record<string, string | undefined> = { ...process.env };
    delete env.BUN_BE_BUN;
    delete env.BOTMUX_SESSION_ID;

    const result = await this.cliExec(bin, ['create-group', ...args], {
      timeoutMs: 45_000,
      env,
    });

    const lines = result.stdout
      .split(/\r?\n/)
      .map(l => l.trim())
      .filter(Boolean);

    let chatId = '';
    let kickoffMessageId: string | null = null;
    let kickoffError: string | null = null;
    let structuredDefinitelyNotCreated = false;

    const tryInspectStatusJson = (rawLine: string) => {
      if (!rawLine || !rawLine.startsWith('{')) return;
      try {
        const parsed = JSON.parse(rawLine) as {
          chatId?: unknown;
          chatCreated?: unknown;
          definitelyNotCreated?: unknown;
          kickoffMessageId?: unknown;
          kickoffError?: unknown;
        };
        if (!chatId && typeof parsed.chatId === 'string' && CHAT_ID_RE.test(parsed.chatId)) {
          chatId = parsed.chatId;
        }
        if (parsed.definitelyNotCreated === true || parsed.chatCreated === false) {
          structuredDefinitelyNotCreated = true;
        }
        if (typeof parsed.kickoffMessageId === 'string' && MESSAGE_ID_RE.test(parsed.kickoffMessageId)) {
          kickoffMessageId = parsed.kickoffMessageId;
        }
        if (typeof parsed.kickoffError === 'string') {
          kickoffError = parsed.kickoffError;
        }
      } catch {
        // Ignore malformed JSON line
      }
    };

    // Scan ALL stdout lines for bare chatId or JSON status objects
    for (const line of lines) {
      if (!chatId && CHAT_ID_RE.test(line)) {
        chatId = line;
      }
      tryInspectStatusJson(line);
    }
    for (const sLine of result.stderr.split(/\r?\n/).map(l => l.trim()).filter(Boolean)) {
      tryInspectStatusJson(sLine);
    }

    // Even if exitCode !== 0, if chatId was flushed on stdout, return it so we NEVER create a duplicate!
    if (!chatId) {
      const safeErr = `botmux create-group CLI failed (exit ${result.exitCode}): ${this.registry.redactString(result.stderr.slice(0, 300))}`;
      const wasKilledOrSignaled = Boolean(result.killed || result.signal);
      const anyChatIdMentioned =
        ANY_CHAT_ID_IN_OUTPUT_RE.test(result.stdout) || ANY_CHAT_ID_IN_OUTPUT_RE.test(result.stderr);
      const binaryNotLaunched = result.errorCode === 'ENOENT' || result.errorCode === 'EACCES';
      const deterministicPreCreate =
        !wasKilledOrSignaled &&
        !anyChatIdMentioned &&
        (structuredDefinitelyNotCreated ||
          binaryNotLaunched ||
          DEFINITE_CLI_PRECREATE_ERR_RE.test(result.stderr));
      if (deterministicPreCreate) {
        throw new CliPreCreateError(safeErr);
      }
      throw new Error(safeErr);
    }

    return { chatId, kickoffMessageId, kickoffError };
  }

  private async fetchChatShareLinkDualPath(opts: {
    rule: RepoRule;
    chatId: string;
    ipcPort?: number;
    secret?: string;
  }): Promise<string | null> {
    // Path 1: Creator daemon IPC POST /api/groups/:chatId/share-link
    if (opts.ipcPort && opts.secret) {
      try {
        const resp = await this.daemonRequest({
          ipcPort: opts.ipcPort,
          secret: opts.secret,
          method: 'POST',
          path: `/api/groups/${encodeURIComponent(opts.chatId)}/share-link`,
          body: { validityPeriod: 'year' },
          timeoutMs: 10_000,
        });
        if (resp.status === 200 && resp.json && typeof resp.json === 'object') {
          const rawLink = (resp.json as { shareLink?: unknown }).shareLink;
          if (typeof rawLink === 'string') {
            const normalized = normalizeTrustedLarkShareLink(rawLink);
            if (normalized) return normalized;
          }
        }
      } catch {
        // Fall through to Open API / lark-cli fallback
      }
    }

    // Path 2: Creator bot brand-aware Feishu / Lark Open Platform API
    try {
      const bots = await loadBotsConfig(this.discovery, this.registry);
      const bot = bots.find(b => b.larkAppId === opts.rule.creatorBotAppId);
      if (bot && bot.larkAppSecret && !bot.apiOnly) {
        const res = await this.larkClient.getChatShareLink({
          appId: bot.larkAppId,
          appSecret: bot.larkAppSecret,
          brand: bot.brand,
          chatId: opts.chatId,
          validityPeriod: 'year',
        });
        if (res.ok) return res.shareLink;
      }
    } catch {
      // Fall through
    }

    // Path 3: Optional lark-cli user-identity fallback when authorInvite is configured in lark_cli_user mode
    if (
      opts.rule.authorInvite?.enabled === true &&
      (opts.rule.authorInvite.inviter?.mode ?? 'lark_cli_user') === 'lark_cli_user'
    ) {
      const link = await this.authorInviteService.fetchChatShareLinkViaLarkCli({
        chatId: opts.chatId,
        config: opts.rule.authorInvite,
        validityPeriod: 'year',
      });
      if (link) return link;
    }

    return null;
  }

  private async postShareLinkIdempotently(opts: {
    githubClient: GitHubClient;
    pr: PullRequestInfo;
    chatId: string;
    shareLink: string;
    template?: string;
    existingCommentId?: number;
  }): Promise<{ posted: boolean; commentId?: number }> {
    const normalizedLink = normalizeTrustedLarkShareLink(opts.shareLink);
    if (!normalizedLink) {
      return { posted: false };
    }
    const [owner, repo] = opts.pr.repo.split('/');
    if (!owner || !repo) return { posted: false };

    const marker = makeShareLinkCommentMarker(opts.chatId);

    // Fast path: if we previously persisted shareLinkCommentId, verify it directly
    if (opts.existingCommentId) {
      const existing = await opts.githubClient.getIssueComment(owner, repo, opts.existingCommentId);
      if (existing && existing.body.includes(marker)) {
        return { posted: true, commentId: existing.id };
      }
    }

    // Paginate ALL issue comments (stopping early as soon as marker is found!)
    let matchedId: number | undefined;
    const scan = await opts.githubClient.listIssueComments(owner, repo, opts.pr.number, {
      stopWhen: c => {
        if (c.body.includes(marker)) {
          matchedId = c.id;
          return true;
        }
        return false;
      },
    });
    if (matchedId !== undefined) {
      return { posted: true, commentId: matchedId };
    }
    if (scan.truncated) {
      throw new Error(
        `Refusing to post share-link comment for ${opts.pr.repo}#${opts.pr.number}: comment history scan was truncated before verifying absence of existing marker`,
      );
    }

    const commentBody = buildShareLinkPrComment(normalizedLink, opts.chatId, {
      template: opts.template,
      pr: opts.pr,
    });
    const created = await opts.githubClient.createIssueComment(owner, repo, opts.pr.number, commentBody);
    return { posted: true, commentId: created.id || undefined };
  }

  private async persistAndLogAuthorInviteOutcome(opts: {
    rule: RepoRule;
    pr: PullRequestInfo;
    chatId: string;
    outcome: AuthorInviteOutcome;
    trigger: 'group_setup' | 'new_commit' | 'periodic_retry';
  }): Promise<PrGroupRecord | undefined> {
    const { rule, pr, chatId, outcome, trigger } = opts;
    const prKey = makePrKey(rule.repo, pr.number);
    const nowMs = this.now();
    const nowIso = new Date(nowMs).toISOString();

    const inviteState: PrAuthorInviteState = {
      status: outcome.status,
      login: outcome.login,
      ...('openId' in outcome && outcome.openId ? { openId: outcome.openId } : {}),
      ...('name' in outcome && outcome.name ? { name: outcome.name } : {}),
      ...('code' in outcome && outcome.code !== undefined ? { code: outcome.code } : {}),
      ...('error' in outcome && outcome.error ? { error: outcome.error } : {}),
      updatedAt: nowIso,
    };

    const skipWhenInGroup = rule.authorInvite?.skipShareLinkCommentWhenInGroup !== false;
    const updatedRecord = await this.stateStore.update(state => {
      const cur = state.prGroups[prKey];
      if (!cur) return undefined;
      const previous = cur.authorInvite;
      if (
        outcome.status === 'failed' &&
        isTransientAuthorInviteError({ code: outcome.code, message: outcome.error })
      ) {
        const previousRetryCount =
          previous?.status === 'failed' &&
          typeof previous.retryCount === 'number' &&
          Number.isFinite(previous.retryCount)
            ? Math.max(0, Math.floor(previous.retryCount))
            : 0;
        const retryCount = Math.min(
          AUTHOR_INVITE_MAX_AUTO_RETRIES,
          trigger === 'periodic_retry' ? previousRetryCount + 1 : previousRetryCount,
        );
        inviteState.retryCount = retryCount;
        const delayMs = authorInviteRetryDelayMs(retryCount);
        if (retryCount < AUTHOR_INVITE_MAX_AUTO_RETRIES && delayMs !== undefined) {
          inviteState.nextRetryAt = new Date(nowMs + delayMs).toISOString();
        }
      }
      cur.authorInvite = inviteState;
      if (outcome.status === 'already' || outcome.status === 'invited') {
        if (skipWhenInGroup && !cur.shareLinkPosted) {
          cur.shareLinkSkippedReason = 'author_in_group';
        } else if (!skipWhenInGroup) {
          delete cur.shareLinkSkippedReason;
        }
      } else if (outcome.status === 'conflict') {
        if (!cur.shareLinkPosted) {
          cur.shareLinkSkippedReason = 'author_conflict';
        }
      } else {
        // not_in_roster or failed -> clear any prior skip reason so share-link fallback can run
        delete cur.shareLinkSkippedReason;
      }
      cur.updatedAt = nowIso;
      return { ...cur };
    });

    if (outcome.status === 'already') {
      await this.stateStore.appendEvent({
        level: 'info',
        kind: 'author_invite_already_in_group',
        repo: rule.repo,
        prNumber: pr.number,
        chatId,
        message: `PR author ${outcome.login} is already in group ${chatId}${skipWhenInGroup ? '; skipping share-link PR comment' : ''}`,
        details: {
          trigger,
          login: outcome.login,
          openId: outcome.openId,
          ...(outcome.name ? { name: outcome.name } : {}),
        },
      });
    } else if (outcome.status === 'invited') {
      await this.stateStore.appendEvent({
        level: 'info',
        kind: 'author_invite_succeeded',
        repo: rule.repo,
        prNumber: pr.number,
        chatId,
        message: `Invited PR author ${outcome.login} to group ${chatId} (verified by readback)${skipWhenInGroup ? '; skipping share-link PR comment' : ''}`,
        details: {
          trigger,
          login: outcome.login,
          openId: outcome.openId,
          ...(outcome.name ? { name: outcome.name } : {}),
        },
      });
    } else if (outcome.status === 'conflict') {
      await this.stateStore.appendEvent({
        level: 'warn',
        kind: 'author_invite_conflict',
        repo: rule.repo,
        prNumber: pr.number,
        chatId,
        message: `Roster conflict for PR author ${outcome.login} in group ${chatId}; failing closed without inviting or posting share-link comment (${outcome.error})`,
        details: {
          trigger,
          login: outcome.login,
          reason: outcome.error,
        },
      });
    } else if (outcome.status === 'not_in_roster') {
      await this.stateStore.appendEvent({
        level: 'info',
        kind: 'author_invite_not_in_roster',
        repo: rule.repo,
        prNumber: pr.number,
        chatId,
        message: `PR author ${outcome.login} not found in roster; ${rule.postShareLinkToPr ? 'falling back to share-link PR comment' : 'skipping invite'}`,
        details: {
          trigger,
          login: outcome.login,
        },
      });
    } else {
      await this.stateStore.appendEvent({
        level: 'warn',
        kind: 'author_invite_failed',
        repo: rule.repo,
        prNumber: pr.number,
        chatId,
        message: `Failed to invite PR author ${outcome.login} to group ${chatId}${outcome.code !== undefined ? ` (code=${outcome.code})` : ''}: ${outcome.error}`,
        details: {
          trigger,
          login: outcome.login,
          ...(outcome.openId ? { openId: outcome.openId } : {}),
          ...(outcome.code !== undefined ? { code: outcome.code } : {}),
          ...(outcome.invalidIdList?.length ? { invalidIdList: outcome.invalidIdList } : {}),
          ...(inviteState.retryCount !== undefined ? { retryCount: inviteState.retryCount } : {}),
          ...(inviteState.nextRetryAt ? { nextRetryAt: inviteState.nextRetryAt } : {}),
        },
      });
    }

    return updatedRecord;
  }

  private async withPerPrLock<T>(
    repo: string,
    prNumber: number,
    fn: (prLock: { verifyOwned(): Promise<boolean> }) => Promise<T>,
  ): Promise<T> {
    const prKey = makePrKey(repo, prNumber);
    const lockHash = createHash('sha256').update(prKey).digest('hex').slice(0, 24);
    const prLockPath = join(this.stateStore.pluginHome, 'locks', `pr-${lockHash}.lock`);
    const prLock = await acquireSecureLock(prLockPath, {
      timeoutMs: 45_000,
      staleMs: 90_000,
      pollMs: 30,
      now: this.now,
    });
    try {
      return await fn(prLock);
    } finally {
      await prLock.release();
    }
  }

  /**
   * Executes the full crash-safe PR review group orchestration flow under a
   * cross-process exclusive per-PR lock:
   * - Mutually exclusive across separate HostBridge / CLI / service processes
   * - Queries creator daemon GET /api/groups before creating even if state was wiped
   * - Tracks createAttempt.outcomeUnknown so a dropped IPC response NEVER blindly
   *   switches to CLI fallback (must first verify via GET /api/groups!)
   * - Persists chatId immediately upon creation (including partial 502 responses)
   * - Refuses to pin top-notice or mark active until kickoff readback & required
   *   steps succeed; partial failures remain resumable without creating a 2nd group
   */
  async ensurePrReviewGroup(opts: {
    rule: RepoRule;
    pr: PullRequestInfo;
    githubClient: GitHubClient;
  }): Promise<GroupOrchestrationResult> {
    return this.withPerPrLock(opts.rule.repo, opts.pr.number, prLock =>
      this.ensurePrReviewGroupLocked(opts, prLock),
    );
  }

  private async ensurePrReviewGroupLocked(
    opts: {
      rule: RepoRule;
      pr: PullRequestInfo;
      githubClient: GitHubClient;
    },
    prLock: { verifyOwned(): Promise<boolean> },
  ): Promise<GroupOrchestrationResult> {
    const { rule, pr, githubClient } = opts;
    const prKey = makePrKey(rule.repo, pr.number);
    const groupName = renderSafeGroupName(rule.groupNameTemplate, pr);
    const kickoffPromptBase = buildKickoffPrompt(rule.kickoffPromptTemplate, pr, {
      metadataMode: rule.metadataMode,
    });
    const warnings: string[] = [];

    // Validate creator, kickoff & member bots against bots.json (reject apiOnly bots)
    const botsConfig = await loadBotsConfig(this.discovery, this.registry);
    const creatorCfg = botsConfig.find(b => b.larkAppId === rule.creatorBotAppId);
    if (creatorCfg?.apiOnly) {
      throw new Error(`Creator bot ${rule.creatorBotAppId} is apiOnly and cannot create Feishu/Lark groups`);
    }
    if (rule.kickoffBotAppId) {
      const kickoffCfg = botsConfig.find(b => b.larkAppId === rule.kickoffBotAppId);
      if (kickoffCfg?.apiOnly) {
        throw new Error(`Kickoff bot ${rule.kickoffBotAppId} is apiOnly and cannot join Feishu/Lark groups`);
      }
    }
    const apiOnlyBotIds = new Set(botsConfig.filter(b => b.apiOnly).map(b => b.larkAppId));
    const validMemberBotAppIds = rule.memberBotAppIds.filter(id => !apiOnlyBotIds.has(id));

    // Step 1: Load or persist `creating` lock BEFORE calling any external mutation API
    const nowIso = new Date(this.now()).toISOString();
    let retainedReopen = false;
    let record = await this.stateStore.update(state => {
      const existing = state.prGroups[prKey];
      if (existing) {
        existing.updatedAt = nowIso;
        existing.lastHeadSha = pr.headSha;
        const chatWasDisbanded = isDisbandedChatDismissal(existing);
        const chatWasRetained = isRetainedChatDismissal(existing);
        const dismissCompleted =
          Boolean(existing.dismissedAt) || chatWasDisbanded || chatWasRetained;
        if (existing.status === 'closed') {
          existing.lifecycleGeneration = (existing.lifecycleGeneration ?? 1) + 1;
          existing.status = 'creating';
        } else if (!dismissCompleted && !isPrGroupComplete(existing, rule)) {
          existing.status = 'creating';
        }
        if (chatWasDisbanded) {
          // A disbanded chat can never be reactivated. Keep the PR identity and
          // lifecycle generation, but create a fresh chat and redo chat-scoped setup.
          resetDismissedChatRecord(existing);
          existing.status = 'creating';
          existing.groupName = groupName;
        } else if (chatWasRetained) {
          // The chat still exists and has its history. Keep its chatId and terminal
          // outcome until the authoritative existence/session-wake step succeeds.
          retainedReopen = true;
          resumeRetainedDismissedChat(existing);
          existing.reopenWakeGeneration = existing.lifecycleGeneration ?? 1;
          existing.status = 'creating';
        }
        return { ...existing };
      }
      const created: PrGroupRecord = {
        status: 'creating',
        repo: rule.repo,
        prNumber: pr.number,
        groupName,
        creatorLarkAppId: rule.creatorBotAppId,
        ...(rule.kickoffBotAppId ? { kickoffBotAppId: rule.kickoffBotAppId } : {}),
        topNoticeSet: false,
        lifecycleGeneration: 1,
        lastHeadSha: pr.headSha,
        createdAt: nowIso,
        updatedAt: nowIso,
      };
      state.prGroups[prKey] = created;
      return { ...created };
    });

    const daemons = await discoverOnlineDaemons(this.discovery);
    const creatorDaemon = daemons.get(rule.creatorBotAppId);
    const dashboardSecret = await loadDashboardSecret(this.discovery, this.registry);
    const canUseDaemonIpc = Boolean(creatorDaemon && dashboardSecret);

    let reusedExisting = Boolean(record.chatId);

    // Step 2: If no chatId recorded yet, check creator daemon GET /api/groups to prevent duplicate groups!
    // Exclude any chatId already bound to a DIFFERENT PR in state.prGroups.
    let verifiedEmptyViaDaemonGroups = false;
    if (!record.chatId && canUseDaemonIpc) {
      const currentState = await this.stateStore.load();
      const chatIdsBoundToOtherPrs = new Set<string>();
      for (const [k, g] of Object.entries(currentState.prGroups)) {
        if (k !== prKey && g.chatId) {
          chatIdsBoundToOtherPrs.add(g.chatId);
        }
      }
      const listed = await this.listCreatorGroups(rule.creatorBotAppId);
      if (listed) {
        const matchOpts: GroupNameMatchOptions = {
          existingGroupPrefixTemplate: rule.existingGroupPrefixTemplate,
          groupNameTemplate: rule.groupNameTemplate,
        };
        const matches = listed.groups.filter(
          g =>
            !chatIdsBoundToOtherPrs.has(g.chatId) &&
            groupNameMatchesPr(g.name, groupName, rule.repo, pr.number, matchOpts),
        );
        const matched =
          matches.find(g => g.name?.trim() === groupName.trim()) ?? matches[0];
        if (matched && CHAT_ID_RE.test(matched.chatId)) {
          reusedExisting = true;
          record = await this.stateStore.update(state => {
            const cur = state.prGroups[prKey]!;
            cur.chatId = matched.chatId;
            cur.groupName = matched.name || groupName;
            delete cur.createAttempt;
            cur.updatedAt = new Date(this.now()).toISOString();
            return { ...cur };
          });
          await this.stateStore.appendEvent({
            level: 'info',
            kind: 'group_reused_existing',
            repo: rule.repo,
            prNumber: pr.number,
            chatId: matched.chatId,
            message: `Adopted existing group ${matched.chatId} from GET /api/groups for ${prKey}`,
          });
        } else {
          verifiedEmptyViaDaemonGroups = true;
        }
      }
    }

    // Fail closed if a prior create attempt had an unknown outcome (e.g. socket reset/timeout):
    // 1. If GET /api/groups already found & adopted the group above, record.chatId is now set and createAttempt was cleared.
    // 2. If creator daemon GET /api/groups is unavailable -> ALWAYS fail closed.
    // 3. Even if GET /api/groups returned empty, an in-flight create on the daemon may still be committing
    //    (real core does not cancel createChat on client socket drop!). Keep createAttempt.outcomeUnknown=true
    //    and fail closed until the full safety window (`unknownOutcomeSettleMs`) has elapsed!
    if (!record.chatId && record.createAttempt?.outcomeUnknown) {
      if (!verifiedEmptyViaDaemonGroups) {
        const errMsg = `Prior ${record.createAttempt.path} group creation attempt for ${prKey} has unknown outcome and creator daemon GET /api/groups is currently unavailable; refusing to switch execution path or retry create to prevent duplicate groups.`;
        await this.stateStore.update(state => {
          const cur = state.prGroups[prKey];
          if (cur) {
            cur.lastError = errMsg;
            cur.updatedAt = new Date(this.now()).toISOString();
          }
        });
        throw new Error(errMsg);
      }

      const startedMs = Date.parse(record.createAttempt.startedAt);
      const nowMs = this.now();
      const timestampInvalidOrFuture = !Number.isFinite(startedMs) || nowMs < startedMs;
      const elapsedMs = timestampInvalidOrFuture ? 0 : nowMs - startedMs;
      if (timestampInvalidOrFuture || elapsedMs < this.unknownOutcomeSettleMs) {
        const errMsg = `Prior ${record.createAttempt.path} group creation attempt for ${prKey} has unknown outcome (elapsed ${elapsedMs}ms < safety settle window ${this.unknownOutcomeSettleMs}ms); keeping fail-closed because empty GET /api/groups cannot rule out an in-flight create.`;
        await this.stateStore.update(state => {
          const cur = state.prGroups[prKey];
          if (cur) {
            cur.lastError = errMsg;
            cur.updatedAt = new Date(this.now()).toISOString();
          }
        });
        throw new Error(errMsg);
      }

      // Past full safety settle window AND GET /api/groups confirmed no matching group exists
      record = await this.stateStore.update(state => {
        const cur = state.prGroups[prKey]!;
        delete cur.createAttempt;
        cur.updatedAt = new Date(this.now()).toISOString();
        return { ...cur };
      });
    }

    let forceFreshKickoff =
      record.reopenWakeGeneration === (record.lifecycleGeneration ?? 1);
    if (retainedReopen) {
      if (!dashboardSecret) {
        throw new Error('Dashboard IPC secret unavailable for retained chat reopen');
      }
      const prepared = await this.prepareRetainedChatReopen({
        rule,
        prKey,
        record,
        generation: record.lifecycleGeneration ?? 1,
        daemons,
        secret: dashboardSecret,
        botsConfig,
      });
      record = prepared.record;
      forceFreshKickoff = !prepared.chatGone;
    }

    // Step 3: Create group ONLY if chatId is still unknown
    if (!record.chatId) {
      // Fencing check: confirm we still own the per-PR mutex right before mutating external state
      if (!(await prLock.verifyOwned())) {
        throw new Error(`Lost ownership of per-PR lock for ${prKey} before group creation`);
      }

      const larkAppIds = [rule.creatorBotAppId];
      for (const id of validMemberBotAppIds) {
        if (!larkAppIds.includes(id)) larkAppIds.push(id);
      }
      if (rule.kickoffBotAppId && !larkAppIds.includes(rule.kickoffBotAppId)) {
        larkAppIds.push(rule.kickoffBotAppId);
      }

      const attemptId = randomBytes(8).toString('hex');

      if (canUseDaemonIpc && creatorDaemon && dashboardSecret) {
        record = await this.stateStore.update(state => {
          const cur = state.prGroups[prKey]!;
          cur.createAttempt = {
            path: 'ipc',
            idempotencyKey: attemptId,
            startedAt: new Date(this.now()).toISOString(),
            outcomeUnknown: true,
          };
          cur.updatedAt = new Date(this.now()).toISOString();
          return { ...cur };
        });

        const userOpenIds = creatorDaemon.resolvedAllowedUsers.filter(u => u.startsWith('ou_'));
        const ownerUnionIds = creatorDaemon.resolvedAllowedUsers.filter(u => u.startsWith('on_'));

        const createBody: Record<string, unknown> = {
          name: groupName,
          larkAppIds,
          chatMode: rule.chatMode,
          idempotencyKey: attemptId,
          ...(rule.bindWorkingDir ? { bindWorkingDir: rule.bindWorkingDir } : {}),
          ...(userOpenIds.length > 0 ? { userOpenIds } : {}),
          ...(ownerUnionIds.length > 0 ? { ownerUnionIds } : {}),
          ...(userOpenIds[0]
            ? { transferOwnerTo: userOpenIds[0] }
            : ownerUnionIds[0]
              ? { transferOwnerUnionId: ownerUnionIds[0] }
              : {}),
          ...(larkAppIds.length >= 2 ? { botCollaboration: true } : {}),
          ...(rule.kickoffBotAppId
            ? {
                kickoffBotLarkAppId: rule.kickoffBotAppId,
                kickoffPrompt: kickoffPromptBase,
              }
            : {}),
          ownerNotice: false,
        };

        let resp: { status: number; json: unknown; rawText: string };
        try {
          resp = await this.daemonRequest({
            ipcPort: creatorDaemon.ipcPort,
            secret: dashboardSecret,
            method: 'POST',
            path: '/api/groups/create',
            body: createBody,
            timeoutMs: 35_000,
          });
        } catch (err: unknown) {
          const code = (err as NodeJS.ErrnoException)?.code;
          if (code === 'ECONNREFUSED') {
            // Connection never reached daemon -> definitely not created; clear unknown outcome
            await this.stateStore.update(state => {
              const cur = state.prGroups[prKey];
              if (cur) {
                delete cur.createAttempt;
                cur.lastError = formatSafeError(err, this.registry);
                cur.updatedAt = new Date(this.now()).toISOString();
              }
            });
          } else {
            // Socket reset / timeout / aborted -> keep outcomeUnknown: true!
            await this.stateStore.update(state => {
              const cur = state.prGroups[prKey];
              if (cur) {
                cur.lastError = `IPC create outcome unknown: ${formatSafeError(err, this.registry)}`;
                cur.updatedAt = new Date(this.now()).toISOString();
              }
            });
          }
          throw err;
        }

        const body = (resp.json && typeof resp.json === 'object'
          ? resp.json
          : {}) as DaemonCreateGroupResponse;

        // CRITICAL: Immediately persist chatId even on HTTP 502 partial failure so retries NEVER double-create!
        if (typeof body.chatId === 'string' && CHAT_ID_RE.test(body.chatId)) {
          record = await this.stateStore.update(state => {
            const cur = state.prGroups[prKey]!;
            cur.chatId = body.chatId;
            delete cur.createAttempt;
            if (typeof body.shareLink === 'string' && body.shareLink) {
              cur.shareLink = body.shareLink;
            }
            if (typeof body.kickoffMessageId === 'string' && MESSAGE_ID_RE.test(body.kickoffMessageId)) {
              cur.kickoffMessageId = body.kickoffMessageId;
            }
            if (resp.status >= 400 && body.error) {
              cur.lastError = this.registry.redactString(body.error);
            }
            cur.updatedAt = new Date(this.now()).toISOString();
            return { ...cur };
          });

          await this.stateStore.appendEvent({
            level: resp.status === 200 ? 'info' : 'warn',
            kind: 'group_created',
            repo: rule.repo,
            prNumber: pr.number,
            chatId: body.chatId,
            message:
              resp.status === 200
                ? `Created group ${body.chatId} via daemon IPC`
                : `Persisted partial group ${body.chatId} from HTTP ${resp.status} response`,
          });

          if (resp.status >= 400) {
            warnings.push(
              `Group ${body.chatId} created with partial HTTP ${resp.status}: ${body.error ?? 'post-create warning'}`,
            );
          }
        } else {
          // Definite pre-create rejection (400/401/403/503 without chatId): safe to clear outcomeUnknown
          const definitePreCreate =
            resp.status === 400 || resp.status === 401 || resp.status === 403 || resp.status === 503;
          await this.stateStore.update(state => {
            const cur = state.prGroups[prKey];
            if (cur) {
              if (definitePreCreate) delete cur.createAttempt;
              cur.lastError = `POST /api/groups/create failed (${resp.status})`;
              cur.updatedAt = new Date(this.now()).toISOString();
            }
          });
          throw new Error(
            `POST /api/groups/create failed (${resp.status}): ${this.registry.redactString(body.error ?? resp.rawText.slice(0, 200))}`,
          );
        }
      } else {
        // Fallback when creator daemon IPC is unavailable (and NO prior unknown IPC attempt exists): botmux create-group CLI
        record = await this.stateStore.update(state => {
          const cur = state.prGroups[prKey]!;
          cur.createAttempt = {
            path: 'cli',
            idempotencyKey: attemptId,
            startedAt: new Date(this.now()).toISOString(),
            outcomeUnknown: true,
          };
          cur.updatedAt = new Date(this.now()).toISOString();
          return { ...cur };
        });

        let cliRes: {
          chatId: string;
          kickoffMessageId: string | null;
          kickoffError: string | null;
        };
        try {
          cliRes = await this.createGroupViaCliFallback({
            rule,
            groupName,
            kickoffPrompt: kickoffPromptBase,
          });
        } catch (err) {
          if (err instanceof CliPreCreateError) {
            // Definite pre-create validation failure before chat.create -> safe to clear unknown outcome!
            await this.stateStore.update(state => {
              const cur = state.prGroups[prKey];
              if (cur) {
                delete cur.createAttempt;
                cur.lastError = formatSafeError(err, this.registry);
                cur.updatedAt = new Date(this.now()).toISOString();
              }
            });
          } else {
            // Ambiguous CLI failure -> keep outcomeUnknown: true (fail closed!)
            await this.stateStore.update(state => {
              const cur = state.prGroups[prKey];
              if (cur) {
                cur.lastError = `CLI create outcome unknown: ${formatSafeError(err, this.registry)}`;
                cur.updatedAt = new Date(this.now()).toISOString();
              }
            });
          }
          throw err;
        }
        record = await this.stateStore.update(state => {
          const cur = state.prGroups[prKey]!;
          cur.chatId = cliRes.chatId;
          delete cur.createAttempt;
          if (cliRes.kickoffMessageId) {
            cur.kickoffMessageId = cliRes.kickoffMessageId;
          }
          cur.updatedAt = new Date(this.now()).toISOString();
          return { ...cur };
        });
        if (cliRes.kickoffError) {
          warnings.push(`CLI kickoff warning: ${cliRes.kickoffError}`);
        }
        await this.stateStore.appendEvent({
          level: 'info',
          kind: 'group_created_cli_fallback',
          repo: rule.repo,
          prNumber: pr.number,
          chatId: cliRes.chatId,
          message: `Created group ${cliRes.chatId} via botmux create-group CLI fallback`,
        });
      }
    }

    const chatId = record.chatId!;

    // Step 4: Current-core kickoff fallback (when POST /api/groups/create returned kickoffMessageId == null)
    if (!record.kickoffMessageId && canUseDaemonIpc && creatorDaemon && dashboardSecret) {
      const alreadySentMsgId = forceFreshKickoff
        ? null
        : await this.findExistingKickoffMessage(
            chatId,
            rule.repo,
            pr.number,
            creatorDaemon.ipcPort,
            dashboardSecret,
          );
      if (alreadySentMsgId) {
        record = await this.stateStore.update(state => {
          const cur = state.prGroups[prKey]!;
          cur.kickoffMessageId = alreadySentMsgId;
          cur.updatedAt = new Date(this.now()).toISOString();
          return { ...cur };
        });
      } else {
        let prefix = '';
        if (rule.kickoffBotAppId) {
          const creatorScopedOpenId = await this.resolveCreatorScopedKickoffOpenId(
            rule.creatorBotAppId,
            rule.kickoffBotAppId,
            chatId,
            creatorDaemon.ipcPort,
            dashboardSecret,
          );
          if (creatorScopedOpenId) {
            prefix = `<at user_id="${creatorScopedOpenId}"></at> `;
          } else {
            warnings.push(
              `kickoff_bot_cross_app_openid_unknown for ${rule.kickoffBotAppId}; posting kickoff without @mention`,
            );
          }
        }

        const content = buildKickoffPrompt(rule.kickoffPromptTemplate, pr, {
          prefix,
          maxUtf8Bytes: MAX_IPC_TEXT_BYTES,
          metadataMode: rule.metadataMode,
        });
        const requestId = forceFreshKickoff
          ? makeDeterministicRequestId(
              `${prKey}:${chatId}:reopen-kickoff:g${record.lifecycleGeneration ?? 1}`,
            )
          : makeDeterministicRequestId(`${prKey}:${chatId}:kickoff`);
        const sent = await this.sendGroupMessage({
          creatorLarkAppId: rule.creatorBotAppId,
          chatId,
          requestId,
          content,
          ipcPort: creatorDaemon.ipcPort,
          secret: dashboardSecret,
        });

        record = await this.stateStore.update(state => {
          const cur = state.prGroups[prKey]!;
          cur.kickoffMessageId = sent.messageId;
          cur.kickoffVerified = false;
          cur.updatedAt = new Date(this.now()).toISOString();
          return { ...cur };
        });
      }
    }

    // Step 5: Mandatory readback verification of kickoffMessageId before pinning top-notice or marking active!
    if (record.kickoffMessageId && !record.kickoffVerified) {
      if (canUseDaemonIpc && creatorDaemon && dashboardSecret) {
        let check: { verified: boolean; reason?: string };
        try {
          check = await this.verifyKickoffMessageReadback(
            chatId,
            record.kickoffMessageId,
            rule.repo,
            pr.number,
            creatorDaemon.ipcPort,
            dashboardSecret,
          );
        } catch (err) {
          check = { verified: false, reason: `kickoff_readback_error:${formatSafeError(err, this.registry)}` };
        }

        if (check.verified) {
          record = await this.stateStore.update(state => {
            const cur = state.prGroups[prKey]!;
            cur.kickoffVerified = true;
            cur.updatedAt = new Date(this.now()).toISOString();
            return { ...cur };
          });
        } else {
          const reason = check.reason ?? 'unverified';
          await this.stateStore.appendEvent({
            level: 'warn',
            kind: 'kickoff_readback_failed',
            repo: rule.repo,
            prNumber: pr.number,
            chatId,
            message: `Kickoff message ${record.kickoffMessageId} readback failed: ${reason}`,
          });

          const isDefiniteMismatch =
            reason === 'kickoff_message_pr_mismatch' ||
            reason === 'kickoff_message_deleted' ||
            reason === 'kickoff_message_chat_mismatch';

          await this.stateStore.update(state => {
            const cur = state.prGroups[prKey]!;
            if (isDefiniteMismatch) {
              cur.kickoffMessageId = null;
            }
            cur.kickoffVerified = false;
            cur.status = 'creating';
            cur.lastError = reason;
            cur.updatedAt = new Date(this.now()).toISOString();
          });

          // Never pin top-notice or transition to active while kickoff is unverified!
          throw new Error(
            `Kickoff message readback not verified for ${prKey} in ${chatId}: ${reason}`,
          );
        }
      } else {
        // Cannot verify kickoff readback while creator daemon IPC is offline -> keep status='creating' and fail closed!
        await this.stateStore.update(state => {
          const cur = state.prGroups[prKey]!;
          cur.status = 'creating';
          cur.kickoffVerified = false;
          cur.lastError = 'kickoff_readback_daemon_offline';
          cur.updatedAt = new Date(this.now()).toISOString();
        });
        throw new Error(
          `Cannot verify kickoff message ${record.kickoffMessageId} while creator daemon is offline`,
        );
      }
    }

    // Step 6: Top-notice pinning (only after kickoff is verified; failure keeps status='creating' so retry resumes!)
    if (rule.setTopNotice && record.kickoffMessageId && !record.topNoticeSet) {
      const noticeRes = await this.setTopNoticeDualPath({
        creatorLarkAppId: rule.creatorBotAppId,
        chatId,
        messageId: record.kickoffMessageId,
        ipcPort: creatorDaemon?.ipcPort,
        secret: dashboardSecret ?? undefined,
      });
      if (noticeRes.ok) {
        record = await this.stateStore.update(state => {
          const cur = state.prGroups[prKey]!;
          cur.topNoticeSet = true;
          cur.updatedAt = new Date(this.now()).toISOString();
          return { ...cur };
        });
        await this.stateStore.appendEvent({
          level: 'info',
          kind: 'top_notice_set',
          repo: rule.repo,
          prNumber: pr.number,
          chatId,
          message: `Pinned top notice ${record.kickoffMessageId} via ${noticeRes.pathUsed}`,
        });
      } else {
        const errMsg = noticeRes.error ?? 'top_notice_failed';
        await this.stateStore.appendEvent({
          level: 'warn',
          kind: 'top_notice_failed',
          repo: rule.repo,
          prNumber: pr.number,
          chatId,
          message: `Failed to pin top notice: ${errMsg}`,
        });
        await this.stateStore.update(state => {
          const cur = state.prGroups[prKey]!;
          cur.status = 'creating';
          cur.topNoticeSet = false;
          cur.lastError = errMsg;
          cur.updatedAt = new Date(this.now()).toISOString();
        });
        throw new Error(`Top notice pinning failed for ${prKey} in ${chatId}: ${errMsg}`);
      }
    }

    // Step 6.5: Optional PR author auto-invite (by configured roster + readback confirmation)
    if (rule.authorInvite?.enabled === true) {
      const alreadyConfirmedInGroup =
        record.authorInvite !== undefined &&
        (record.authorInvite.status === 'already' || record.authorInvite.status === 'invited') &&
        record.authorInvite.login.toLowerCase() === pr.author.trim().toLowerCase();

      if (!alreadyConfirmedInGroup) {
        const outcome = await this.authorInviteService.inviteAuthorToGroup({
          rule,
          pr,
          chatId,
          larkClient: this.larkClient,
          discovery: this.discovery,
        });
        const updated = await this.persistAndLogAuthorInviteOutcome({
          rule,
          pr,
          chatId,
          outcome,
          trigger: 'group_setup',
        });
        if (updated) record = updated;
        if (outcome.status === 'conflict') {
          warnings.push(`Author roster conflict for ${outcome.login}: ${outcome.error}`);
        } else if (outcome.status === 'failed') {
          warnings.push(`Author invite failed for ${outcome.login}: ${outcome.error}`);
        }
      } else if (
        rule.authorInvite.skipShareLinkCommentWhenInGroup !== false &&
        !record.shareLinkPosted &&
        record.shareLinkSkippedReason !== 'author_in_group'
      ) {
        record = await this.stateStore.update(state => {
          const cur = state.prGroups[prKey]!;
          cur.shareLinkSkippedReason = 'author_in_group';
          cur.updatedAt = new Date(this.now()).toISOString();
          return { ...cur };
        });
      }
    }

    // Step 7: Optional idempotent PR share-link comment (skipped when authorInvite confirmed author in group or hit conflict!)
    const shareLinkSkipped = isShareLinkIntentionallySkipped(record, rule);
    if (rule.postShareLinkToPr && !record.shareLinkPosted && !shareLinkSkipped) {
      if (!record.shareLink) {
        const fetchedShareLink = await this.fetchChatShareLinkDualPath({
          rule,
          chatId,
          ipcPort: creatorDaemon?.ipcPort,
          secret: dashboardSecret ?? undefined,
        });
        if (fetchedShareLink) {
          record = await this.stateStore.update(state => {
            const cur = state.prGroups[prKey]!;
            cur.shareLink = fetchedShareLink;
            cur.updatedAt = new Date(this.now()).toISOString();
            return { ...cur };
          });
        }
      }
      if (record.shareLink) {
        try {
          const res = await this.postShareLinkIdempotently({
            githubClient,
            pr,
            chatId,
            shareLink: record.shareLink,
            template: rule.shareLinkCommentTemplate,
            existingCommentId: record.shareLinkCommentId,
          });
          if (!res.posted) {
            throw new Error('Share link rejected by trusted Feishu/Lark domain validation');
          }
          record = await this.stateStore.update(state => {
            const cur = state.prGroups[prKey]!;
            cur.shareLinkPosted = true;
            if (res.commentId) cur.shareLinkCommentId = res.commentId;
            delete cur.shareLinkSkippedReason;
            cur.updatedAt = new Date(this.now()).toISOString();
            return { ...cur };
          });
        } catch (err) {
          const errMsg = `Share-link PR comment failed: ${formatSafeError(err, this.registry)}`;
          await this.stateStore.update(state => {
            const cur = state.prGroups[prKey]!;
            cur.status = 'creating';
            cur.lastError = errMsg;
            cur.updatedAt = new Date(this.now()).toISOString();
          });
          throw new Error(errMsg);
        }
      }
    }

    // Final completion gate BEFORE Step 8: verify ALL required rule steps completed!
    const missingReasons: string[] = [];
    if ((rule.kickoffBotAppId || rule.setTopNotice) && !record.kickoffMessageId) {
      missingReasons.push('kickoff_message_missing');
    }
    if (record.kickoffMessageId && record.kickoffVerified !== true) {
      missingReasons.push('kickoff_not_verified');
    }
    if (rule.setTopNotice && !record.topNoticeSet) {
      missingReasons.push('top_notice_not_set');
    }
    if (
      rule.postShareLinkToPr &&
      record.shareLink &&
      !record.shareLinkPosted &&
      !isShareLinkIntentionallySkipped(record, rule)
    ) {
      missingReasons.push('share_link_not_posted');
    }
    if (missingReasons.length > 0) {
      const reason = missingReasons.join(',');
      await this.stateStore.update(state => {
        const cur = state.prGroups[prKey]!;
        cur.status = 'creating';
        cur.lastError = reason;
        cur.updatedAt = new Date(this.now()).toISOString();
      });
      throw new Error(`PR group ${prKey} in ${chatId} incomplete (${reason}); remaining in creating state`);
    }

    // Step 8: Mark PR group active atomically ONLY after all required steps succeeded!
    record = await this.stateStore.update(state => {
      const cur = state.prGroups[prKey]!;
      cur.status = 'active';
      cur.lastHeadSha = pr.headSha;
      cur.updatedAt = new Date(this.now()).toISOString();
      delete cur.lastError;
      delete cur.createAttempt;
      return { ...cur };
    });

    return { record, reusedExisting, warnings };
  }

  /**
   * Attempts/backfills PR author auto-invite on an already-active review group (e.g. when
   * `onNewCommit` fires after the author added themselves to the contributor roster) under
   * the SAME cross-process exclusive per-PR lock as `ensurePrReviewGroup`:
   * - Reloads state after acquiring the lock so concurrent processes never double-invite or
   *   double-post PR comments.
   * - No-ops when author is already confirmed in group (`already` / `invited`).
   * - Forces fresh roster read so newly added entries take effect immediately.
   * - Fails closed on `conflict` (never invites, never posts PR comments).
   * - On `not_in_roster` / `failed`, triggers idempotent share-link PR comment ONLY if
   *   `postShareLinkToPr` is enabled and no share-link comment has been posted yet
   *   (marker + `shareLinkPosted` prevent duplicate comments).
   */
  async ensureAuthorInvitedForExistingGroup(opts: {
    rule: RepoRule;
    pr: PullRequestInfo;
    chatId: string;
    githubClient: GitHubClient;
    trigger?: 'new_commit' | 'periodic_retry';
    /** Rechecked after the per-PR lock/state reload to block stale in-flight invitations. */
    liveGuard?: () => boolean;
  }): Promise<AuthorInviteOutcome | null> {
    if (opts.rule.authorInvite?.enabled !== true) {
      return null;
    }
    return this.withPerPrLock(opts.rule.repo, opts.pr.number, prLock =>
      this.ensureAuthorInvitedForExistingGroupLocked(opts, prLock),
    );
  }

  private async ensureAuthorInvitedForExistingGroupLocked(
    opts: {
      rule: RepoRule;
      pr: PullRequestInfo;
      chatId: string;
      githubClient: GitHubClient;
      trigger?: 'new_commit' | 'periodic_retry';
      /** Rechecked after the per-PR lock/state reload to block stale in-flight invitations. */
      liveGuard?: () => boolean;
    },
    prLock: { verifyOwned(): Promise<boolean> },
  ): Promise<AuthorInviteOutcome | null> {
    const { rule, pr, chatId, githubClient } = opts;
    const prKey = makePrKey(rule.repo, pr.number);

    // Reload fresh state AFTER acquiring per-PR lock!
    const state = await this.stateStore.load();
    // The watcher may have hot-reloaded while this call waited for the lock. Never allow a
    // stale periodic task to cross this final side-effect boundary with a disabled live rule.
    if (opts.liveGuard && !opts.liveGuard()) return null;
    const existing = state.prGroups[prKey];
    if (
      opts.trigger === 'periodic_retry' &&
      (existing?.status !== 'active' ||
        existing.chatId !== chatId ||
        !isAuthorInviteRetryDue(existing.authorInvite, this.now()))
    ) {
      return null;
    }
    if (
      existing?.authorInvite &&
      (existing.authorInvite.status === 'already' || existing.authorInvite.status === 'invited') &&
      existing.authorInvite.login.toLowerCase() === pr.author.trim().toLowerCase()
    ) {
      return null;
    }

    const outcome = await this.authorInviteService.inviteAuthorToGroup({
      rule,
      pr,
      chatId,
      larkClient: this.larkClient,
      discovery: this.discovery,
      forceRefresh: true,
    });

    let updated = await this.persistAndLogAuthorInviteOutcome({
      rule,
      pr,
      chatId,
      outcome,
      trigger: opts.trigger ?? 'new_commit',
    });

    // Re-read authoritative shareLinkPosted flag while still holding the per-PR lock
    const freshRecord = (await this.stateStore.load()).prGroups[prKey] ?? updated;
    if (
      (outcome.status === 'not_in_roster' || outcome.status === 'failed') &&
      rule.postShareLinkToPr &&
      freshRecord &&
      !freshRecord.shareLinkPosted
    ) {
      let shareLink = freshRecord.shareLink ?? null;
      if (!shareLink) {
        const daemons = await discoverOnlineDaemons(this.discovery);
        const creatorDaemon = daemons.get(rule.creatorBotAppId);
        const dashboardSecret = await loadDashboardSecret(this.discovery, this.registry);
        shareLink = await this.fetchChatShareLinkDualPath({
          rule,
          chatId,
          ipcPort: creatorDaemon?.ipcPort,
          secret: dashboardSecret ?? undefined,
        });
        if (shareLink) {
          updated = await this.stateStore.update(s => {
            const cur = s.prGroups[prKey];
            if (!cur) return undefined;
            cur.shareLink = shareLink;
            cur.updatedAt = new Date(this.now()).toISOString();
            return { ...cur };
          });
        }
      }
      if (shareLink) {
        if (!(await prLock.verifyOwned())) {
          throw new Error(
            `Lost ownership of per-PR lock for ${prKey} before posting fallback share-link PR comment`,
          );
        }
        try {
          const res = await this.postShareLinkIdempotently({
            githubClient,
            pr,
            chatId,
            shareLink,
            template: rule.shareLinkCommentTemplate,
            existingCommentId: (updated ?? freshRecord).shareLinkCommentId,
          });
          if (res.posted) {
            await this.stateStore.update(s => {
              const cur = s.prGroups[prKey];
              if (!cur) return;
              cur.shareLinkPosted = true;
              if (res.commentId) cur.shareLinkCommentId = res.commentId;
              delete cur.shareLinkSkippedReason;
              cur.updatedAt = new Date(this.now()).toISOString();
            });
          }
        } catch (err) {
          await this.stateStore
            .appendEvent({
              level: 'warn',
              kind: 'share_link_fallback_comment_failed',
              repo: rule.repo,
              prNumber: pr.number,
              chatId,
              message: `Fallback share-link PR comment failed during backfill: ${formatSafeError(err, this.registry)}`,
            })
            .catch(() => {});
        }
      }
    }

    return outcome;
  }

  /** Read-only dismiss worktree preview. Never calls the mutating dismiss route. */
  async previewDismissWorktrees(opts: {
    rule: RepoRule;
    group: PrGroupRecord;
  }): Promise<DismissWorktreeCleanupPreview> {
    const policy = opts.rule.cleanupWorktreesOnDismiss ?? DEFAULT_CLEANUP_WORKTREES_ON_DISMISS;
    const empty = { worktreesToClean: [], worktreesSkipped: [] };
    const finish = (preview: DismissWorktreeCleanupPreview): DismissWorktreeCleanupPreview =>
      this.registry.redactUnknown(preview) as DismissWorktreeCleanupPreview;
    if (!opts.group.chatId) {
      return finish({ policy, ...empty, warning: 'worktree preview unavailable: chatId is missing' });
    }

    try {
      const [daemons, dashboardSecret] = await Promise.all([
        discoverOnlineDaemons(this.discovery),
        loadDashboardSecret(this.discovery, this.registry),
      ]);
      if (!dashboardSecret || daemons.size === 0) {
        return finish({
          policy,
          ...empty,
          warning: 'worktree preview unavailable: no authenticated online daemon',
        });
      }
      const requiredAppIds = [
        opts.group.creatorLarkAppId,
        opts.rule.creatorBotAppId,
        ...opts.rule.memberBotAppIds,
        ...(opts.group.kickoffBotAppId ? [opts.group.kickoffBotAppId] : []),
        ...(opts.rule.kickoffBotAppId ? [opts.rule.kickoffBotAppId] : []),
      ].filter((id, index, all) => Boolean(id) && all.indexOf(id) === index);
      const offline = requiredAppIds.filter(id => !daemons.has(id));
      const sessions: DaemonSessionPreviewRow[] = [];
      const errors: string[] = [];
      await Promise.all(
        [...daemons.values()].map(async daemon => {
          try {
            const resp = await this.daemonRequest({
              ipcPort: daemon.ipcPort,
              secret: dashboardSecret,
              method: 'GET',
              path: '/api/sessions',
              timeoutMs: 10_000,
            });
            const rows = asUnknownRecord(resp.json)?.sessions;
            if (resp.status !== 200 || !Array.isArray(rows)) {
              errors.push(`${daemon.larkAppId}: HTTP ${resp.status}`);
              return;
            }
            sessions.push(...(rows as DaemonSessionPreviewRow[]));
          } catch (err) {
            errors.push(`${daemon.larkAppId}: ${formatSafeError(err, this.registry)}`);
          }
        }),
      );

      const activeRows = sessions.filter(
        row => row.status === 'active' && typeof row.workingDir === 'string' && row.workingDir.trim(),
      );
      const targetDirSet = new Set<string>();
      for (const row of activeRows) {
        if (row.chatId === opts.group.chatId) {
          targetDirSet.add(resolve((row.workingDir as string).trim()));
        }
      }
      const targetDirs = [...targetDirSet].sort();
      const incompleteReason = [
        ...(offline.length ? [`offline group bots: ${offline.join(',')}`] : []),
        ...(errors.length ? [`session inventory errors: ${errors.join('; ')}`] : []),
      ].join('; ');
      if (policy === 'none') {
        return finish({
          policy,
          worktreesToClean: [],
          worktreesSkipped: targetDirs.map(dir => ({ dir, reason: 'cleanup_disabled' })),
          ...(incompleteReason
            ? { warning: `worktree inventory may be incomplete: ${incompleteReason}` }
            : {}),
        });
      }
      if (incompleteReason) {
        return finish({
          policy,
          worktreesToClean: [],
          worktreesSkipped: targetDirs.map(dir => ({ dir, reason: 'preview_incomplete' })),
          warning: `worktree safety preview incomplete: ${incompleteReason}`,
        });
      }

      const outsideDirs = activeRows
        .filter(row => row.chatId !== opts.group.chatId)
        .map(row => {
          const dir = resolve((row.workingDir as string).trim());
          try {
            return realpathSync(dir);
          } catch {
            return dir;
          }
        });
      const inspected = await previewCleanOnlyWorktrees(targetDirs, {
        getActiveCount(root) {
          return outsideDirs.filter(dir => {
            const rel = relative(root, dir);
            return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
          }).length;
        },
      });
      return finish({ policy, ...inspected });
    } catch (err) {
      return finish({
        policy,
        ...empty,
        warning: `worktree preview failed closed: ${formatSafeError(err, this.registry)}`,
      });
    }
  }

  /**
   * Closes every local Bot session for a closed PR group, disbands the Feishu/Lark
   * chat, and optionally cleans eligible linked worktrees through trusted daemon IPC.
   *
   * The cross-process per-PR lock, persisted generation/pending timestamp, and optional
   * live-rule callback are all rechecked before the external mutation. Failures are
   * audit-logged and bounded; callers never need to spin or catch expected old-daemon,
   * peer_offline, or disband_failed responses.
   */
  async dismissPrGroup(opts: DismissPrGroupOptions): Promise<DismissPrGroupResult> {
    return this.withPerPrLock(opts.rule.repo, opts.prNumber, prLock =>
      this.dismissPrGroupLocked(opts, prLock),
    );
  }

  private async dismissPrGroupLocked(
    opts: DismissPrGroupOptions,
    prLock: { verifyOwned(): Promise<boolean> },
  ): Promise<DismissPrGroupResult> {
    const { rule, prNumber, expectedGeneration } = opts;
    const prKey = makePrKey(rule.repo, prNumber);
    const initial = await this.stateStore.load();
    const record = initial.prGroups[prKey];
    const base = {
      repo: rule.repo,
      prNumber,
      ...(record?.chatId ? { chatId: record.chatId } : {}),
      attempt: record?.dismissAttemptCount ?? 0,
    };
    if (!record) return { ...base, status: 'cancelled', reason: 'group_not_found' };
    if (record.dismissedAt) {
      return { ...base, status: 'already_dismissed', outcome: record.dismissOutcome };
    }
    if (record.status !== 'closed' || !record.chatId) {
      return { ...base, status: 'cancelled', reason: 'group_not_closed' };
    }
    if (!CHAT_ID_RE.test(record.chatId)) {
      return { ...base, status: 'cancelled', reason: 'invalid_chat_id' };
    }
    if ((record.lifecycleGeneration ?? 1) !== expectedGeneration) {
      return { ...base, status: 'cancelled', reason: 'generation_changed' };
    }
    const pendingAt = record.pendingDismissAt;
    if (!pendingAt || record.pendingDismissGeneration !== expectedGeneration) {
      return { ...base, status: 'cancelled', reason: 'pending_dismiss_not_found' };
    }
    if (opts.expectedPendingAt !== undefined && opts.expectedPendingAt !== pendingAt) {
      return { ...base, status: 'cancelled', reason: 'pending_dismiss_changed' };
    }
    if (opts.isCurrent && !opts.isCurrent()) {
      return { ...base, status: 'cancelled', reason: 'watcher_generation_changed' };
    }
    const dueRaw = record.dismissNextAttemptAt ?? pendingAt;
    const dueMs = Date.parse(dueRaw);
    if (Number.isFinite(dueMs) && dueMs > this.now()) {
      return {
        ...base,
        status: 'not_due',
        nextAttemptAt: new Date(dueMs).toISOString(),
      };
    }

    const chatId = record.chatId;
    const attempt = (record.dismissAttemptCount ?? 0) + 1;
    const attemptAt = new Date(this.now()).toISOString();
    const attemptBase = { repo: rule.repo, prNumber, chatId, attempt };
    const maxAttempts = Math.max(
      1,
      Math.min(opts.maxAttempts ?? DEFAULT_DISMISS_MAX_ATTEMPTS, 10),
    );
    const attemptPersisted = await this.stateStore.update(s => {
      const cur = s.prGroups[prKey];
      if (
        !cur ||
        cur.status !== 'closed' ||
        cur.chatId !== chatId ||
        (cur.lifecycleGeneration ?? 1) !== expectedGeneration ||
        cur.pendingDismissAt !== pendingAt ||
        cur.pendingDismissGeneration !== expectedGeneration
      ) {
        return false;
      }
      cur.dismissAttemptCount = attempt;
      cur.dismissLastAttemptAt = attemptAt;
      cur.updatedAt = attemptAt;
      return true;
    });
    if (!attemptPersisted) {
      return { ...attemptBase, status: 'cancelled', reason: 'pending_dismiss_changed' };
    }

    const finishFailure = async (
      status: DismissOutcomeStatus,
      rawError: string,
      details?: {
        daemonLarkAppId?: string;
        parsed?: ParsedDismissResponse;
        sessionIds?: string[];
        disbandChatRequested?: boolean;
        dismissRequestSent?: boolean;
        sessionCloseConfirmed?: boolean;
      },
    ): Promise<DismissPrGroupResult> => {
      const error = this.registry.redactString(rawError).slice(0, 300);
      const retryable = status !== 'unsupported' && attempt < maxAttempts;
      const delayMs = retryable
        ? Math.min(MAX_DISMISS_RETRY_DELAY_MS, this.dismissRetryBaseMs * 2 ** (attempt - 1))
        : 0;
      const nextAttemptAt = retryable
        ? new Date(this.now() + delayMs).toISOString()
        : undefined;
      const parsed = details?.parsed;
      const outcome: PrGroupDismissOutcome = {
        status,
        at: new Date(this.now()).toISOString(),
        generation: expectedGeneration,
        attempts: attempt,
        ...(details?.daemonLarkAppId ? { daemonLarkAppId: details.daemonLarkAppId } : {}),
        closedSessionCount: parsed?.closedSessionCount ?? 0,
        chatDisbanded: parsed?.chatDisbanded ?? false,
        ...(details?.disbandChatRequested !== undefined
          ? { disbandChatRequested: details.disbandChatRequested }
          : {}),
        ...(details?.dismissRequestSent !== undefined
          ? { dismissRequestSent: details.dismissRequestSent }
          : {}),
        ...(details?.sessionCloseConfirmed !== undefined
          ? { sessionCloseConfirmed: details.sessionCloseConfirmed }
          : {}),
        ...(details?.sessionIds?.length ? { targetSessionIds: details.sessionIds } : {}),
        worktreesRemoved: parsed?.worktreesRemoved ?? 0,
        worktreesSkipped: parsed?.worktreesSkipped ?? 0,
        ...(error ? { error } : {}),
      };
      const currentOutcome = (await this.stateStore.load()).prGroups[prKey]?.dismissOutcome;
      const mergedOutcome = mergeDismissOutcome(currentOutcome, outcome);
      await this.stateStore.update(s => {
        const cur = s.prGroups[prKey];
        if (
          !cur ||
          (cur.lifecycleGeneration ?? 1) !== expectedGeneration ||
          cur.status !== 'closed' ||
          cur.pendingDismissAt !== pendingAt
        ) {
          return;
        }
        cur.dismissOutcome = mergedOutcome;
        if (nextAttemptAt) cur.dismissNextAttemptAt = nextAttemptAt;
        else clearPendingDismiss(cur);
        cur.updatedAt = new Date(this.now()).toISOString();
      });
      await this.stateStore.appendEvent({
        level: 'warn',
        kind: 'pr_group_dismiss_failed',
        repo: rule.repo,
        prNumber,
        chatId,
        message: `PR group dismiss ${status} (attempt ${attempt}/${maxAttempts})${nextAttemptAt ? `; retry at ${nextAttemptAt}` : '; automatic retries stopped'}: ${error || status}`,
        details: {
          status,
          generation: expectedGeneration,
          attempts: attempt,
          maxAttempts,
          ...(details?.daemonLarkAppId ? { daemonLarkAppId: details.daemonLarkAppId } : {}),
          closedSessionCount: mergedOutcome.closedSessionCount,
          chatDisbanded: mergedOutcome.chatDisbanded,
          worktreesRemoved: outcome.worktreesRemoved,
          worktreesSkipped: outcome.worktreesSkipped,
          ...(nextAttemptAt ? { nextAttemptAt } : {}),
          ...(error ? { error } : {}),
        },
      });
      return {
        ...attemptBase,
        status,
        ...(nextAttemptAt ? { nextAttemptAt } : {}),
        outcome: mergedOutcome,
      };
    };

    const cancelForReopen = async (): Promise<DismissPrGroupResult> => {
      await this.stateStore.update(s => {
        const cur = s.prGroups[prKey];
        if (
          cur &&
          (cur.lifecycleGeneration ?? 1) === expectedGeneration &&
          cur.pendingDismissAt === pendingAt
        ) {
          clearPendingDismiss(cur);
          cur.updatedAt = new Date(this.now()).toISOString();
        }
      });
      await this.stateStore.appendEvent({
        level: 'info',
        kind: 'pr_group_dismiss_cancelled',
        repo: rule.repo,
        prNumber,
        chatId,
        message: `Cancelled pending PR group dismiss because ${prKey} is open again`,
        details: { reason: 'pr_reopened', generation: expectedGeneration },
      });
      return { ...attemptBase, status: 'cancelled', reason: 'pr_reopened' };
    };

    let targetSessionIds: string[] = [];
    try {
      if (opts.revalidatePrState && (await opts.revalidatePrState()) === 'open') {
        return await cancelForReopen();
      }
      if (opts.isCurrent && !opts.isCurrent()) {
        return { ...attemptBase, status: 'cancelled', reason: 'watcher_generation_changed' };
      }
      if (!(await prLock.verifyOwned())) {
        return await finishFailure('unavailable', 'Lost per-PR lock before dismiss IPC');
      }

      const [daemons, dashboardSecret] = await Promise.all([
        discoverOnlineDaemons(this.discovery),
        loadDashboardSecret(this.discovery, this.registry),
      ]);
      const candidateAppIds = [
        record.creatorLarkAppId,
        rule.creatorBotAppId,
        ...rule.memberBotAppIds,
        ...(record.kickoffBotAppId ? [record.kickoffBotAppId] : []),
        ...(rule.kickoffBotAppId ? [rule.kickoffBotAppId] : []),
      ].filter((id, index, all) => Boolean(id) && all.indexOf(id) === index);
      const daemon = candidateAppIds
        .map(id => daemons.get(id))
        .find(descriptor => descriptor !== undefined);
      if (!daemon) {
        return await finishFailure('peer_offline', 'No online local daemon for any configured group bot');
      }
      if (!dashboardSecret) {
        return await finishFailure('peer_offline', 'Botmux dashboard IPC secret is unavailable', {
          daemonLarkAppId: daemon.larkAppId,
        });
      }
      if ((opts.isCurrent && !opts.isCurrent()) || !(await prLock.verifyOwned())) {
        return { ...attemptBase, status: 'cancelled', reason: 'watcher_generation_changed' };
      }
      const persistedTargetSessionIds =
        record.dismissTargetSessionIds ?? record.dismissOutcome?.targetSessionIds;
      const freshTargetSessionIds = await this.collectActiveChatSessionIds({
        chatId,
        candidateAppIds,
        daemons,
        secret: dashboardSecret,
      });
      // The first pre-mutation snapshot is authoritative for retries. A later
      // empty inventory must never erase sessions that were already closed.
      targetSessionIds = persistedTargetSessionIds?.length
        ? persistedTargetSessionIds
        : freshTargetSessionIds;
      if (!persistedTargetSessionIds?.length && targetSessionIds.length) {
        await this.stateStore.update(cur => {
          const group = cur.prGroups[prKey];
          if (
            group &&
            (group.lifecycleGeneration ?? 1) === expectedGeneration &&
            group.pendingDismissAt === pendingAt
          ) {
            group.dismissTargetSessionIds = targetSessionIds;
          }
        });
      }
      if (opts.revalidatePrState && (await opts.revalidatePrState()) === 'open') {
        return await cancelForReopen();
      }
      if (opts.isCurrent && !opts.isCurrent()) {
        return { ...attemptBase, status: 'cancelled', reason: 'watcher_generation_changed' };
      }
      if (!(await prLock.verifyOwned())) {
        return await finishFailure('unavailable', 'Lost per-PR lock before dismiss IPC');
      }

      const path = `/api/groups/${encodeURIComponent(chatId)}/dismiss`;
      const disbandChat = rule.keepChatOnDismiss !== true;
      const resp = await this.daemonRequest({
        ipcPort: daemon.ipcPort,
        secret: dashboardSecret,
        method: 'POST',
        path,
        body: {
          disbandChat,
          cleanupWorktrees: rule.cleanupWorktreesOnDismiss ?? DEFAULT_CLEANUP_WORKTREES_ON_DISMISS,
          cardVisibility: 'private',
        },
        timeoutMs: 45_000,
      });
      const body = (asUnknownRecord(resp.json) ?? {}) as DaemonDismissGroupResponse;
      const parsed = parseDismissResponse(body);
      const failureStatus =
        normalizeDismissFailureStatus(body.status) ??
        normalizeDismissFailureStatus(body.error) ??
        normalizeDismissFailureStatus(body.reason);

      if (
        resp.status === 404 ||
        resp.status === 405 ||
        resp.status === 501 ||
        failureStatus === 'unsupported'
      ) {
        return await finishFailure(
          'unsupported',
          `Daemon does not support POST /api/groups/:chatId/dismiss (HTTP ${resp.status})`,
          { daemonLarkAppId: daemon.larkAppId, parsed },
        );
      }
      if (
        resp.status === 200 &&
        resp.json &&
        typeof resp.json === 'object' &&
        body.ok !== false &&
        (body.ok === true ||
          !body.status ||
          body.status === 'dismissed' ||
          body.status === 'closed' ||
          body.status === 'success' ||
          body.status === 'ok') &&
        !failureStatus
      ) {
        if (disbandChat && !parsed.chatDisbanded) {
          const sessionCloseConfirmed =
            resp.status === 200 && body.ok === true && body.status === 'closed';
          return await finishFailure('disband_failed', 'Daemon did not confirm chat disbandment', {
            daemonLarkAppId: daemon.larkAppId,
            parsed,
            sessionIds: targetSessionIds,
            disbandChatRequested: true,
            sessionCloseConfirmed,
          });
        }
        if (!disbandChat && parsed.chatDisbanded) {
          return await finishFailure(
            'disband_failed',
            'Daemon disbanded the chat despite keepChatOnDismiss',
            {
              daemonLarkAppId: daemon.larkAppId,
              parsed,
              sessionIds: targetSessionIds,
              disbandChatRequested: false,
              sessionCloseConfirmed: false,
            },
          );
        }
        const terminalStatus: DismissOutcomeStatus = parsed.chatDisbanded
          ? 'dismissed'
          : 'closed';
        const outcome: PrGroupDismissOutcome = {
          status: terminalStatus,
          at: new Date(this.now()).toISOString(),
          generation: expectedGeneration,
          attempts: attempt,
          daemonLarkAppId: daemon.larkAppId,
          disbandChatRequested: disbandChat,
          sessionCloseConfirmed: !parsed.chatDisbanded,
          ...(targetSessionIds.length ? { targetSessionIds } : {}),
          ...parsed,
        };
        let stateApplied = false;
        await this.stateStore.update(s => {
          const cur = s.prGroups[prKey];
          if (
            !cur ||
            cur.status !== 'closed' ||
            (cur.lifecycleGeneration ?? 1) !== expectedGeneration ||
            cur.pendingDismissAt !== pendingAt
          ) {
            return;
          }
          cur.dismissedAt = outcome.at;
          cur.dismissOutcome = outcome;
          clearPendingDismiss(cur);
          delete cur.dismissAttemptCount;
          delete cur.dismissLastAttemptAt;
          cur.updatedAt = outcome.at;
          stateApplied = true;
        });
        await this.stateStore.appendEvent({
          level: stateApplied ? 'info' : 'warn',
          kind: stateApplied ? 'pr_group_dismissed' : 'pr_group_dismiss_state_race',
          repo: rule.repo,
          prNumber,
          chatId,
          message: `${
            parsed.chatDisbanded ? 'Dismissed' : 'Closed sessions and retained chat for'
          } PR group ${chatId} via ${daemon.larkAppId}; closedSessions=${parsed.closedSessionCount}, chatDisbanded=${parsed.chatDisbanded}, worktreesRemoved=${parsed.worktreesRemoved}, worktreesSkipped=${parsed.worktreesSkipped}${stateApplied ? '' : '; state changed before success could be persisted'}`,
          details: {
            generation: expectedGeneration,
            attempts: attempt,
            daemonLarkAppId: daemon.larkAppId,
            closedSessionCount: parsed.closedSessionCount,
            chatDisbanded: parsed.chatDisbanded,
            worktreesRemoved: parsed.worktreesRemoved,
            worktreesSkipped: parsed.worktreesSkipped,
            stateApplied,
          },
        });
        return { ...attemptBase, status: terminalStatus, outcome };
      }

      const safeError = this.registry.redactString(
        String(body.error ?? body.reason ?? resp.rawText.slice(0, 200) ?? `HTTP ${resp.status}`),
      );
      return await finishFailure(
        failureStatus ?? (resp.status >= 500 ? 'unavailable' : 'request_failed'),
        safeError || `Dismiss IPC returned HTTP ${resp.status}`,
        {
          daemonLarkAppId: daemon.larkAppId,
          parsed,
          sessionIds: targetSessionIds,
          disbandChatRequested: true,
          dismissRequestSent: true,
        },
      );
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      const status: DismissOutcomeStatus =
        code === 'ECONNREFUSED' || code === 'EHOSTUNREACH' ? 'peer_offline' : 'unavailable';
      return await finishFailure(status, formatSafeError(err, this.registry),
        status === 'unavailable'
          ? {
              sessionIds: targetSessionIds,
              disbandChatRequested: true,
              dismissRequestSent: true,
            }
          : undefined,
      );
    }
  }

  /**
   * Verifies that a retained chat still exists, resumes its closed Botmux
   * sessions, and rotates the durable reopen generation. A definitive 404 from
   * every reachable bot allows chat-scoped state to be reset; transient/unknown
   * responses throw so the record stays in `creating` and can be retried safely.
   */
  private async prepareRetainedChatReopen(opts: {
    rule: RepoRule;
    prKey: string;
    record: PrGroupRecord;
    generation: number;
    daemons: Map<string, DaemonDescriptor>;
    secret: string;
    botsConfig: Awaited<ReturnType<typeof loadBotsConfig>>;
  }): Promise<{ record: PrGroupRecord; chatGone: boolean }> {
    const { rule, prKey, record, generation, daemons, secret, botsConfig } = opts;
    const chatId = record.chatId;
    if (!chatId) throw new Error('Retained chat reopen is missing chatId');

    const candidateAppIds = [
      record.creatorLarkAppId,
      rule.creatorBotAppId,
      ...rule.memberBotAppIds,
      ...(rule.kickoffBotAppId ? [rule.kickoffBotAppId] : []),
      ...(record.kickoffBotAppId ? [record.kickoffBotAppId] : []),
    ].filter((id, index, all) => Boolean(id) && all.indexOf(id) === index);
    const onlineDaemons = candidateAppIds
      .map(appId => daemons.get(appId))
      .filter((daemon): daemon is DaemonDescriptor => daemon !== undefined);
    if (onlineDaemons.length === 0) {
      throw new Error('No online daemon available to verify retained chat');
    }

    let chatExists = false;
    let definitiveGone = false;
    let unknownStatus = false;
    let authoritativeProbe = false;
    for (const appId of candidateAppIds) {
      const bot = botsConfig.find(entry => entry.larkAppId === appId);
      if (!bot?.larkAppSecret || !bot.brand) continue;
      authoritativeProbe = true;
      const presence = await this.larkClient.getChatPresence({
        appId,
        appSecret: bot.larkAppSecret,
        brand: bot.brand,
        chatId,
      });
      if (presence.status === 'exists') {
        chatExists = true;
        break;
      }
      if (presence.status === 'dissolved' || presence.status === 'bot_removed') {
        definitiveGone = true;
        continue;
      }
      unknownStatus = true;
    }

    if (!authoritativeProbe) unknownStatus = true;

    // A successful daemon message read is positive evidence that the chat is
    // alive. Daemon 403/404 are not used as negative evidence because the
    // daemon's boolean membership wrapper can collapse transient API errors.
    if (!chatExists && !definitiveGone) {
      for (const daemon of onlineDaemons) {
        try {
          const resp = await this.daemonRequest({
            ipcPort: daemon.ipcPort,
            secret,
            method: 'GET',
            path: `/api/groups/${encodeURIComponent(chatId)}/messages`,
            timeoutMs: 15_000,
          });
          if (resp.status === 200) {
            chatExists = true;
            break;
          }
          unknownStatus = true;
        } catch {
          unknownStatus = true;
        }
      }
    }

    if (!chatExists && unknownStatus) {
      throw new Error('Retained chat existence is uncertain; keeping reopen in creating state');
    }
    if (!chatExists && definitiveGone) {
      const reset = await this.stateStore.update(state => {
        const cur = state.prGroups[prKey];
        if (!cur || cur.chatId !== chatId) return null;
        resetDismissedChatRecord(cur);
        cur.status = 'creating';
        return { ...cur };
      });
      if (!reset) throw new Error('Retained chat changed before reset could be persisted');
      return { record: reset, chatGone: true };
    }

    await this.resumeRetainedChatSessions({
      chatId,
      targetSessionIds: record.dismissOutcome?.targetSessionIds ?? [],
      daemons: onlineDaemons,
      secret,
    });
    const updated = await this.stateStore.update(state => {
      const cur = state.prGroups[prKey];
      if (!cur || cur.chatId !== chatId) return null;
      delete cur.dismissedAt;
      delete cur.dismissOutcome;
      delete cur.dismissAttemptCount;
      delete cur.dismissLastAttemptAt;
      clearPendingDismiss(cur);
      // Force a fresh generation-scoped kickoff rather than adopting the old
      // message through findExistingKickoffMessage or replaying its requestId.
      delete cur.kickoffMessageId;
      cur.kickoffVerified = false;
      cur.topNoticeSet = false;
      cur.reopenWakeGeneration = generation;
      cur.status = 'creating';
      cur.updatedAt = new Date(this.now()).toISOString();
      return { ...cur };
    });
    if (!updated) throw new Error('Retained chat reopen state changed before wake could be persisted');
    return { record: updated, chatGone: false };
  }

  private async collectActiveChatSessionIds(opts: {
    chatId: string;
    candidateAppIds: string[];
    daemons: Map<string, DaemonDescriptor>;
    secret: string;
  }): Promise<string[]> {
    const { chatId, candidateAppIds, daemons, secret } = opts;
    const ids = new Set<string>();
    const onlineDaemons = candidateAppIds
      .map(appId => daemons.get(appId))
      .filter((daemon): daemon is DaemonDescriptor => daemon !== undefined);
    await Promise.all(
      onlineDaemons.map(async daemon => {
        try {
          const resp = await this.daemonRequest({
            ipcPort: daemon.ipcPort,
            secret,
            method: 'GET',
            path: '/api/sessions',
            timeoutMs: 10_000,
          });
          if (resp.status !== 200) return;
          const rows = asUnknownRecord(resp.json)?.sessions;
          if (!Array.isArray(rows)) return;
          for (const raw of rows) {
            const row = asUnknownRecord(raw) as DaemonSessionPreviewRow | null;
            if (
              row?.chatId === chatId &&
              row.status === 'active' &&
              typeof row.sessionId === 'string'
            ) {
              ids.add(row.sessionId);
            }
          }
        } catch {
          // The dismiss route remains authoritative. Reopen can fall back to
          // generation-scoped kickoff if session inventory is unavailable.
        }
      }),
    );
    return [...ids];
  }

  private async resumeRetainedChatSessions(opts: {
    chatId: string;
    targetSessionIds: string[];
    daemons: DaemonDescriptor[];
    secret: string;
  }): Promise<{ resumed: number; active: number }> {
    const { chatId, targetSessionIds, daemons, secret } = opts;
    const targetIds = new Set(targetSessionIds);
    if (targetIds.size === 0) {
      // No known targets to reconcile. Do not scan/guess historical sessions;
      // the generation-scoped kickoff below still wakes the retained chat.
      return { resumed: 0, active: 0 };
    }
    const seenTargetIds = new Set<string>();
    let resumed = 0;
    let active = 0;
    for (const daemon of daemons) {
      const listResp = await this.daemonRequest({
        ipcPort: daemon.ipcPort,
        secret,
        method: 'GET',
        path: '/api/sessions',
        timeoutMs: 15_000,
      });
      if (listResp.status !== 200) {
        throw new Error(`Unable to list sessions for retained chat wake (HTTP ${listResp.status})`);
      }
      const rows = asUnknownRecord(listResp.json)?.sessions;
      if (!Array.isArray(rows)) continue;
      for (const raw of rows) {
        const row = asUnknownRecord(raw) as DaemonSessionPreviewRow | null;
        if (!row || row.chatId !== chatId || typeof row.sessionId !== 'string') continue;
        if (targetIds.size === 0) {
          // Without a pre-dismiss target snapshot, do not guess which closed
          // sessions belong to this dismiss. Active sessions are already alive.
          if (row.status === 'active') active += 1;
          continue;
        }
        // Never resume pre-existing/historical closed sessions. Only IDs captured
        // immediately before this dismiss are eligible.
        if (!targetIds.has(row.sessionId)) continue;
        seenTargetIds.add(row.sessionId);
        if (row.status === 'active') {
          active += 1;
          continue;
        }
        if (row.status !== 'closed') continue;
        const resumeResp = await this.daemonRequest({
          ipcPort: daemon.ipcPort,
          secret,
          method: 'POST',
          path: `/api/sessions/${encodeURIComponent(row.sessionId)}/resume?wake=1`,
          body: {},
          timeoutMs: 30_000,
        });
        if (resumeResp.status === 200) {
          resumed += 1;
          continue;
        }
        // Older daemons without resume route can still be woken by the new
        // generation-scoped kickoff message.
        if (resumeResp.status === 404 || resumeResp.status === 405 || resumeResp.status === 501) continue;
        if (resumeResp.status === 409) {
          const body = asUnknownRecord(resumeResp.json);
          throw new Error(
            `Session resume anchor occupied for ${row.sessionId}: ${String(body?.error ?? 'conflict')}`,
          );
        }
        throw new Error(
          `Failed to resume session ${row.sessionId} for retained chat (HTTP ${resumeResp.status})`,
        );
      }
    }
    const missingTargetIds = [...targetIds].filter(id => !seenTargetIds.has(id));
    if (missingTargetIds.length > 0) {
      throw new Error(
        `Could not confirm reopen state for ${missingTargetIds.length} dismiss target session(s): ${missingTargetIds.join(', ')}`,
      );
    }
    return { resumed, active };
  }

  async sendFollowUpUpdate(
    opts: SendFollowUpUpdateOptions,
  ): Promise<SendFollowUpUpdateResult> {
    if (!CHAT_ID_RE.test(opts.chatId)) {
      throw new Error(`Invalid chatId: ${opts.chatId}`);
    }

    const daemons = await discoverOnlineDaemons(this.discovery);
    const ipcPort = daemons.get(opts.creatorLarkAppId)?.ipcPort;
    const secret = (await loadDashboardSecret(this.discovery, this.registry)) ?? undefined;
    if (!ipcPort || !secret) {
      throw new Error(`Creator daemon IPC unavailable for ${opts.creatorLarkAppId}`);
    }

    let finalContent = opts.content;
    let mentionedOpenId: string | undefined;
    let warning: string | undefined;

    if (opts.kickoffBotAppId) {
      if (opts.kickoffBotAppId === opts.creatorLarkAppId) {
        warning = `kickoff_bot_equals_creator_bot: refusing to self-mention ${opts.kickoffBotAppId} in chat ${opts.chatId}; sending update without @mention`;
        await this.stateStore
          .appendEvent({
            level: 'warn',
            kind: 'followup_mention_unresolved',
            ...(opts.repo ? { repo: opts.repo } : {}),
            ...(opts.prNumber !== undefined ? { prNumber: opts.prNumber } : {}),
            chatId: opts.chatId,
            message: warning,
          })
          .catch(() => {});
      } else {
        const creatorScopedOpenId = await this.resolveCreatorScopedKickoffOpenId(
          opts.creatorLarkAppId,
          opts.kickoffBotAppId,
          opts.chatId,
          ipcPort,
          secret,
        );
        if (creatorScopedOpenId) {
          const prefix = `<at user_id="${creatorScopedOpenId}"></at> `;
          finalContent = prependPrefixWithinUtf8Limit(prefix, opts.content, MAX_IPC_TEXT_BYTES);
          mentionedOpenId = creatorScopedOpenId;
        } else {
          warning = `kickoff_bot_cross_app_openid_unknown: failed to resolve creator-scoped open_id for ${opts.kickoffBotAppId} under creator ${opts.creatorLarkAppId} in chat ${opts.chatId}; sending update without @mention`;
          await this.stateStore
            .appendEvent({
              level: 'warn',
              kind: 'followup_mention_unresolved',
              ...(opts.repo ? { repo: opts.repo } : {}),
              ...(opts.prNumber !== undefined ? { prNumber: opts.prNumber } : {}),
              chatId: opts.chatId,
              message: warning,
            })
            .catch(() => {});
        }
      }
    }

    const requestId = makeDeterministicRequestId(opts.dedupSeed);
    const sent = await this.sendGroupMessage({
      creatorLarkAppId: opts.creatorLarkAppId,
      chatId: opts.chatId,
      requestId,
      content: finalContent,
      ipcPort,
      secret,
    });
    return {
      ...sent,
      ...(mentionedOpenId ? { mentionedOpenId } : {}),
      ...(warning ? { warning } : {}),
    };
  }
}
