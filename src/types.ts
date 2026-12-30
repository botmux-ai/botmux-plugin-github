export type GitHubAuthMode = 'auto' | 'pat' | 'github_app' | 'gh_cli';
export type ChatMode = 'group' | 'topic';
export type TriggerKind = 'opened' | 'ready_for_review';
export type EventKind = 'opened' | 'ready_for_review' | 'new_commit' | 'pr_closed' | 'manual_open';
export type PrGroupStatus = 'creating' | 'active' | 'closed';
export type ServiceMode = 'dormant' | 'active' | 'paused';
export type LarkBrand = 'feishu' | 'lark';
export type PrMetadataMode = 'none' | 'compact' | 'xml';
export type WorktreeCleanupMode = 'none' | 'clean-only';
export type DismissOutcomeStatus =
  | 'dismissed'
  | 'closed'
  | 'unsupported'
  | 'peer_offline'
  | 'disband_failed'
  | 'close_failed'
  | 'unavailable'
  | 'request_failed';
export type AuthorInviteInviterMode = 'lark_cli_user' | 'creator_bot';
export type AuthorInviteStatus =
  | 'already'
  | 'invited'
  | 'not_in_roster'
  | 'conflict'
  | 'failed';

export type PostHookEvent = 'group_created' | 'pr_updated' | 'pr_closed';

export interface PostHookConfig {
  id?: string;
  enabled?: boolean;
  events: PostHookEvent[];
  command: string;
  args?: string[];
  timeoutMs?: number;
  cwd?: string;
}

export interface AuthorInviteLarkDocxTableConfig {
  documentId: string;
  profile?: string;
  larkCliBin?: string;
  cacheTtlSec?: number;
}

export interface AuthorInviteResolverCommandConfig {
  command: string;
  args?: string[];
  timeoutMs?: number;
}

export interface AuthorInviteInviterConfig {
  mode: AuthorInviteInviterMode;
  profile?: string;
  larkCliBin?: string;
  readbackDelayMs?: number;
}

export interface AuthorInviteConfig {
  enabled: boolean;
  onNewCommit?: boolean;
  skipShareLinkCommentWhenInGroup?: boolean;
  staticMap?: Record<string, string>;
  larkDocxTable?: AuthorInviteLarkDocxTableConfig;
  resolverCommand?: AuthorInviteResolverCommandConfig;
  inviter?: AuthorInviteInviterConfig;
}

export interface PrAuthorInviteState {
  status: AuthorInviteStatus;
  login: string;
  openId?: string;
  name?: string;
  code?: string | number;
  error?: string;
  /** Number of automatic polling retries already attempted (not the initial group-setup attempt). */
  retryCount?: number;
  /** ISO timestamp before which the poller must not retry this invitation. */
  nextRetryAt?: string;
  updatedAt: string;
}

export interface GitHubAppConfig {
  appId: string;
  installationId: string;
  privateKeyPem?: string;
}

export interface GitHubAuthConfig {
  mode: GitHubAuthMode;
  apiBaseUrl: string;
  pat?: string;
  app: GitHubAppConfig;
  ghHostname?: string;
}

export interface ProxyConfig {
  url: string;
  username?: string;
  password?: string;
}

export interface WebhookConfig {
  enabled: boolean;
  secret?: string;
  path?: string;
}

export interface ServiceConfig {
  port: number;
  pollIntervalSec: number;
  maxGroupCreatesPerRepoPerHour: number;
}

export interface RepoRule {
  id: string;
  repo: string; // canonical "owner/repo"
  enabled: boolean;
  baseBranches: string[];
  triggerOn: TriggerKind[];
  ignoreDrafts: boolean;
  authorAllowlist: string[];
  authorDenylist: string[];
  labelAllowlist: string[];
  labelDenylist: string[];
  creatorBotAppId: string;
  memberBotAppIds: string[];
  kickoffBotAppId?: string;
  chatMode: ChatMode;
  groupNameTemplate: string;
  existingGroupPrefixTemplate?: string;
  kickoffPromptTemplate: string;
  metadataMode?: PrMetadataMode;
  bindWorkingDir?: string;
  setTopNotice: boolean;
  postShareLinkToPr: boolean;
  shareLinkCommentTemplate?: string;
  authorInvite?: AuthorInviteConfig;
  onNewCommit: boolean;
  ignoreCommitAuthors?: string[];
  mentionKickoffOnNewCommit?: boolean;
  newCommitPromptTemplate?: string;
  onPrClosed: boolean;
  autoDismissOnClose?: boolean;
  keepChatOnDismiss?: boolean;
  dismissDelayMinutes?: number;
  cleanupWorktreesOnDismiss?: WorktreeCleanupMode;
  postHooks?: PostHookConfig[];
  pollIntervalSec?: number;
}

export interface PluginConfig {
  schemaVersion: 1;
  github: GitHubAuthConfig;
  proxy: ProxyConfig;
  webhook: WebhookConfig;
  service: ServiceConfig;
  repos: RepoRule[];
}

export interface RedactedPluginConfig {
  schemaVersion: 1;
  github: {
    mode: GitHubAuthMode;
    apiBaseUrl: string;
    hasPat: boolean;
    ghHostname?: string;
    app: {
      appId: string;
      installationId: string;
      hasPrivateKey: boolean;
    };
  };
  proxy: {
    url: string;
    username?: string;
    hasPassword: boolean;
  };
  webhook: {
    enabled: boolean;
    hasSecret: boolean;
    path: string;
  };
  service: ServiceConfig;
  repos: RepoRule[];
}

export interface SecretPatch {
  action: 'keep' | 'set' | 'clear';
  value?: string;
}

export interface PluginConfigPatch {
  github?: {
    mode?: GitHubAuthMode;
    apiBaseUrl?: string;
    pat?: string | SecretPatch;
    clearPat?: boolean;
    ghHostname?: string;
    app?: {
      appId?: string;
      installationId?: string;
      privateKeyPem?: string | SecretPatch;
      clearPrivateKey?: boolean;
    };
  };
  proxy?: {
    url?: string;
    username?: string;
    password?: string | SecretPatch;
    clearPassword?: boolean;
  };
  webhook?: {
    enabled?: boolean;
    secret?: string | SecretPatch;
    clearSecret?: boolean;
    path?: string;
  };
  service?: Partial<ServiceConfig>;
  repos?: Partial<RepoRule>[];
}

/**
 * Minimal PR state captured when a PR was skipped by a creation rule. Used to
 * prove that a later rule change genuinely relaxed the skip condition for the
 * SAME PR state, rather than the PR lifecycle changing (e.g. draft -> ready)
 * under an unrelated config hash change.
 */
export interface FilterSkipPrSnapshot {
  draft: boolean;
  author: string;
  baseBranch: string;
  labels: string[];
}

export interface FilterSkipInfo {
  /** Lifecycle trigger under which the rule rejected the PR. */
  trigger: TriggerKind;
  /** evaluateRepoRule reason for the rejection. */
  reason: string;
  /** PR state at skip time. */
  pr: FilterSkipPrSnapshot;
  /** Hash of creation-relevant rule fields at skip time. */
  matcherHash: string;
}

export interface KnownPrCursor {
  headSha: string;
  draft: boolean;
  state: 'open' | 'closed';
  updatedAt: string;
  /**
   * Set when the PR was discovered after the initial baseline but currently
   * fails the repository filter rules (e.g. authorDenylist, ignoreDrafts).
   * Unlike baseline cursors (which never carry this marker), a later genuine
   * relaxation of the rule may re-evaluate and create a group for it.
   */
  filteredOut?: true;
  /** Details required for trigger-preserving, relaxation-proof re-evaluation. */
  filterSkip?: FilterSkipInfo;
}

export interface RepoRuntimeState {
  etag?: string;
  etagKey?: string;
  lastPageCount?: number;
  lastTruncated?: boolean;
  filterHash?: string;
  baselineCapturedAt?: string;
  lastPollAt?: string;
  lastPollStatus?: 'ok' | 'not_modified' | 'error' | 'rate_limited' | 'baseline';
  lastError?: string;
  knownPrs: Record<string, KnownPrCursor>;
  recentCreations?: number[];
}

export interface GroupCreateAttempt {
  path: 'ipc' | 'cli';
  idempotencyKey: string;
  startedAt: string;
  outcomeUnknown: boolean;
}

export interface PrGroupDismissOutcome {
  status: DismissOutcomeStatus;
  at: string;
  generation: number;
  attempts: number;
  daemonLarkAppId?: string;
  closedSessionCount: number;
  chatDisbanded: boolean;
  disbandChatRequested?: boolean;
  dismissRequestSent?: boolean;
  sessionCloseConfirmed?: boolean;
  targetSessionIds?: string[];
  worktreesRemoved: number;
  worktreesSkipped: number;
  error?: string;
}

export interface PrGroupRecord {
  status: PrGroupStatus;
  repo: string;
  prNumber: number;
  chatId?: string;
  groupName: string;
  creatorLarkAppId: string;
  kickoffBotAppId?: string;
  shareLink?: string | null;
  kickoffMessageId?: string | null;
  kickoffVerified?: boolean;
  topNoticeSet: boolean;
  shareLinkPosted?: boolean;
  shareLinkCommentId?: number;
  shareLinkSkippedReason?: 'author_in_group' | 'author_conflict';
  authorInvite?: PrAuthorInviteState;
  adopted?: boolean;
  lifecycleGeneration?: number;
  pendingDismissAt?: string;
  pendingDismissGeneration?: number;
  dismissAttemptCount?: number;
  dismissLastAttemptAt?: string;
  dismissNextAttemptAt?: string;
  dismissedAt?: string;
  dismissOutcome?: PrGroupDismissOutcome;
  dismissTargetSessionIds?: string[];
  reopenWakeGeneration?: number;
  createAttempt?: GroupCreateAttempt;
  lastHeadSha: string;
  createdAt: string;
  updatedAt: string;
  lastError?: string;
}

export interface ResourceRateLimit {
  limit: number;
  remaining: number;
  resetAt: string;
  low: boolean;
}

export interface RateLimitState {
  core?: ResourceRateLimit;
  search?: ResourceRateLimit;
  pausedUntil?: string;
  pauseStepMs?: number;
  backoffUntil?: string;
  lastUpdatedAt?: string;
}

export interface PluginState {
  schemaVersion: 1;
  repos: Record<string, RepoRuntimeState>;
  prGroups: Record<string, PrGroupRecord>;
  processedEvents: Record<string, string>;
  processedDeliveries: Record<string, string>;
  rateLimits: RateLimitState;
  service: {
    mode: ServiceMode;
    boundPort?: number;
    pid?: number;
    startedAt?: string;
    lastHeartbeatAt?: string;
    activeRepoCount: number;
    lastReloadAt?: string;
  };
}

export interface EventLogEntry {
  ts: string;
  level: 'info' | 'warn' | 'error';
  kind: string;
  repo?: string;
  prNumber?: number;
  chatId?: string;
  message: string;
  details?: Record<string, unknown>;
}

export interface PullRequestInfo {
  repo: string; // canonical owner/repo
  number: number;
  title: string;
  body: string;
  state: 'open' | 'closed';
  draft: boolean;
  merged: boolean;
  htmlUrl: string;
  author: string;
  baseBranch: string;
  headBranch: string;
  headSha: string;
  headRepoFullName: string | null;
  labels: string[];
  isFork: boolean;
  maintainerCanModify: boolean | null;
  createdAt: string;
  updatedAt: string;
}

export interface AuthTestResult {
  ok: boolean;
  authMode: GitHubAuthMode;
  resolvedMethod?: 'pat' | 'github_app' | 'gh_cli';
  apiBaseUrl: string;
  identity?: string;
  scopes?: string[];
  rateLimit?: ResourceRateLimit;
  repoAccess?: {
    repo: string;
    ok: boolean;
    error?: string;
  };
  error?: string;
}

export interface SyncActionPreview {
  repo: string;
  prNumber?: number;
  action:
    | 'baseline_captured'
    | 'create_group'
    | 'resume_group'
    | 'notify_new_commit'
    | 'retry_author_invite'
    | 'notify_pr_closed'
    | 'schedule_dismiss'
    | 'dismiss_pr_group'
    | 'skip_not_modified'
    | 'skip_filtered'
    | 'skip_dedup'
    | 'skip_rate_limited'
    | 'error';
  reason?: string;
  chatId?: string;
  groupName?: string;
}

export interface SyncResult {
  ok: boolean;
  dryRun: boolean;
  mode: ServiceMode;
  actions: SyncActionPreview[];
  errors: string[];
}

export interface OpenPrResult {
  ok: boolean;
  dryRun: boolean;
  repo: string;
  prNumber: number;
  action: 'created' | 'resumed' | 'already_active' | 'would_create' | 'would_resume' | 'error';
  chatId?: string;
  shareLink?: string | null;
  kickoffMessageId?: string | null;
  kickoffVerified?: boolean;
  topNoticeSet?: boolean;
  shareLinkPosted?: boolean;
  authorInvite?: PrAuthorInviteState;
  groupName?: string;
  kickoffPreview?: string;
  error?: string;
}

export interface AdoptGroupResult {
  ok: boolean;
  dryRun: boolean;
  repo: string;
  prNumber: number;
  chatId: string;
  action: 'adopted' | 'would_adopt' | 'already_adopted' | 'conflict' | 'error';
  groupName?: string;
  headSha?: string;
  prState?: 'open' | 'closed';
  draft?: boolean;
  existingChatId?: string;
  reason?: string;
  error?: string;
}

export interface AdoptGroupsItem {
  repo: string;
  prNumber: number;
  action: 'adopted' | 'would_adopt' | 'skipped' | 'conflict' | 'error';
  chatId?: string;
  groupName?: string;
  headSha?: string;
  reason?: string;
  candidateChatIds?: string[];
  conflictPrKeys?: string[];
}

export interface AdoptGroupsResult {
  ok: boolean;
  dryRun: boolean;
  items: AdoptGroupsItem[];
  summary: {
    scannedRepos: number;
    scannedOpenPrs: number;
    adopted: number;
    wouldAdopt: number;
    skipped: number;
    conflicts: number;
    errors: number;
  };
  warnings: string[];
  errors: string[];
}

export type DismissWorktreePreviewSkipReason =
  | 'cleanup_disabled'
  | 'preview_incomplete'
  | 'not_found'
  | 'not_a_worktree'
  | 'main_worktree'
  | 'identity_changed'
  | 'busy'
  | 'dirty'
  | 'unpushed'
  | 'unpushed_unknown'
  | 'dirty_and_unpushed'
  | 'failed';

export interface DismissWorktreeCleanupPreview {
  policy: WorktreeCleanupMode;
  worktreesToClean: string[];
  worktreesSkipped: Array<{
    dir: string;
    reason: DismissWorktreePreviewSkipReason;
    activeCount?: number;
    error?: string;
  }>;
  warning?: string;
}

export interface DismissClosedItem {
  repo: string;
  prNumber: number;
  chatId?: string;
  action: 'would_dismiss' | 'dismissed' | 'skipped' | 'failed';
  reason?: string;
  keepChat?: boolean;
  dismissOutcome?: PrGroupDismissOutcome;
  worktreePreview?: DismissWorktreeCleanupPreview;
}

export interface DismissClosedResult {
  ok: boolean;
  dryRun: boolean;
  items: DismissClosedItem[];
  summary: {
    scanned: number;
    wouldDismiss: number;
    dismissed: number;
    skipped: number;
    failed: number;
  };
  errors: string[];
}

export interface BotConfigEntry {
  larkAppId: string;
  larkAppSecret?: string;
  brand: LarkBrand;
  cliId?: string;
  name?: string;
  displayName?: string;
  apiOnly?: boolean;
  allowedUsers?: string[];
}

export interface DaemonDescriptor {
  larkAppId: string;
  ipcPort: number;
  botName?: string;
  cliId?: string;
  pid?: number;
  lastHeartbeat: number;
  resolvedAllowedUsers: string[];
}

export interface BotsInfoEntry {
  larkAppId: string;
  botOpenId: string;
  botName: string;
  cliId?: string;
}

export const DEFAULT_SERVICE_PORT = 18940;
export const DEFAULT_POLL_INTERVAL_SEC = 60;
export const MIN_POLL_INTERVAL_SEC = 15;
export const DEFAULT_MAX_GROUP_CREATES_PER_HOUR = 20;
export const DEFAULT_GITHUB_API_BASE_URL = 'https://api.github.com';
export const DEFAULT_WEBHOOK_PATH = '/webhooks/github';
export const DEFAULT_GROUP_NAME_TEMPLATE = 'PR #{{prNumber}} {{repo}} - {{title}}';
export const DEFAULT_KICKOFF_PROMPT_TEMPLATE =
  'Review {{repo}}#{{prNumber}} via GitHub CLI/API or git diff.';
export const DEFAULT_PR_METADATA_MODE: PrMetadataMode = 'none';
export const MAX_WEBHOOK_BODY_BYTES = 1_048_576; // 1 MiB
export const MIN_WEBHOOK_SECRET_BYTES = 32;
export const MAX_IPC_TEXT_BYTES = 8_192;
export const MAX_SHARE_LINK_COMMENT_TEMPLATE_CHARS = 16_384;
export const DEFAULT_AUTHOR_INVITE_CACHE_TTL_SEC = 300;
export const DEFAULT_AUTHOR_INVITE_READBACK_DELAY_MS = 1_500;
export const DEFAULT_AUTHOR_INVITE_RESOLVER_TIMEOUT_MS = 15_000;
export const DEFAULT_POST_HOOK_TIMEOUT_MS = 30_000;
export const DEFAULT_DISMISS_DELAY_MINUTES = 0;
export const MAX_DISMISS_DELAY_MINUTES = 1_440;
export const DEFAULT_CLEANUP_WORKTREES_ON_DISMISS: WorktreeCleanupMode = 'none';
export const MAX_POST_HOOKS_PER_REPO = 16;
export const MAX_POST_HOOK_ARGS = 32;
export const PLUGIN_ID = 'github';
