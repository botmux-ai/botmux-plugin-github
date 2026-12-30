import type {
  AdoptGroupResult,
  AdoptGroupsItem,
  AdoptGroupsResult,
  AuthTestResult,
  DismissClosedItem,
  DismissClosedResult,
  EventKind,
  FilterSkipInfo,
  OpenPrResult,
  PluginConfig,
  PullRequestInfo,
  PostHookEvent,
  PrGroupRecord,
  RateLimitState,
  RepoRule,
  ServiceMode,
  SyncActionPreview,
  SyncResult,
  TriggerKind,
} from '../types.ts';
import { MAX_IPC_TEXT_BYTES } from '../types.ts';
import {
  DEFAULT_CLEANUP_WORKTREES_ON_DISMISS,
  DEFAULT_DISMISS_DELAY_MINUTES,
} from '../types.ts';
import {
  computeRuleFilterHash,
  computeRuleMatcherHash,
  normalizeRepoKey,
  registerConfigSecrets,
  validateRepoSlug,
} from '../config/schema.ts';
import { StateStore, makeEventDedupKey, makePrKey } from '../state/store.ts';
import {
  GitHubApiError,
  GitHubClient,
  GitHubRateLimitPausedError,
  type GitHubCommitIdentity,
} from '../github/client.ts';
import type { GhCliRunner } from '../github/auth.ts';
import {
  CHAT_ID_RE,
  DEFAULT_DISMISS_MAX_ATTEMPTS,
  DEFAULT_DISMISS_RETRY_BASE_MS,
  HostBridge,
  groupNameMatchesPr,
  isDisbandedChatDismissal,
  isPrGroupComplete,
  isRetainedChatDismissal,
  mergeDismissOutcome,
  type CliExecFn,
  type DaemonGroupItem,
  type DismissPrGroupResult,
  type GroupNameMatchOptions,
} from '../host/bridge.ts';
import type { DiscoveryOptions } from '../host/discovery.ts';
import type { LarkOpenApiClient } from '../host/lark.ts';
import {
  isAuthorInviteRetryDue,
  type AuthorInviteService,
  type SubprocessExecFn,
} from '../host/author-invite.ts';
import { SecretRegistry, defaultSecretRegistry, formatSafeError } from '../security/redact.ts';
import { buildKickoffPrompt, renderSafeGroupName } from '../security/sanitize.ts';
import { buildNewCommitMessage, buildPrClosedMessage, evaluateRepoRule } from './rules.ts';
import { PerPrSerialQueue } from './queue.ts';
import { PostHookRunner } from './post-hook-runner.ts';
import { DeliveryDedupCache } from './webhook.ts';

/**
 * Fair FIFO ordering for PR group-creation quota: oldest PR first.
 * GitHub's listing is sorted by update time descending, so without this sort
 * continuously-updated/newer PRs consume the hourly creation quota while older
 * open PRs are permanently starved. created_at has second precision, so the
 * PR number is a deterministic tie-breaker.
 */
export function comparePrCreationOrder(a: PullRequestInfo, b: PullRequestInfo): number {
  const aCreated = a.createdAt || '';
  const bCreated = b.createdAt || '';
  if (aCreated < bCreated) return -1;
  if (aCreated > bCreated) return 1;
  return a.number - b.number;
}

function isTriggerDisabledReason(reason?: string): boolean {
  return (
    reason === 'trigger_opened_not_enabled' ||
    reason === 'trigger_ready_for_review_not_enabled'
  );
}

/**
 * Selects the creation trigger applicable when polling discovers a PR after
 * baseline. `opened` preserves the historical behavior. When only
 * `ready_for_review` is enabled, an already-ready (non-draft) PR is evaluated
 * under that trigger instead of being permanently skipped for a disabled
 * `opened` trigger. A still-draft PR waits for its draft->ready transition.
 */
function selectDiscoveryTrigger(
  rule: RepoRule,
  pr: PullRequestInfo,
): TriggerKind | undefined {
  if (rule.triggerOn.includes('opened')) return 'opened';
  if (!pr.draft && rule.triggerOn.includes('ready_for_review')) {
    return 'ready_for_review';
  }
  return undefined;
}

/**
 * Builds the persisted skip marker for a real rule-filter rejection. Trigger
 * disabled / rule disabled outcomes are intentionally not marked as
 * re-enqueueable filter skips.
 */
function buildFilterSkipInfo(
  rule: RepoRule,
  pr: PullRequestInfo,
  trigger: TriggerKind,
  reason: string | undefined,
): FilterSkipInfo | undefined {
  if (!reason || isTriggerDisabledReason(reason) || reason === 'rule_disabled') {
    return undefined;
  }
  return {
    trigger,
    reason,
    pr: {
      draft: pr.draft,
      author: pr.author,
      baseBranch: pr.baseBranch,
      labels: [...pr.labels],
    },
    matcherHash: computeRuleMatcherHash(rule),
  };
}

export interface GitHubWatcherOptions {
  config: PluginConfig;
  stateStore: StateStore;
  discovery?: DiscoveryOptions;
  registry?: SecretRegistry;
  ghRunner?: GhCliRunner;
  larkClient?: LarkOpenApiClient;
  cliExec?: CliExecFn;
  authorInviteService?: AuthorInviteService;
  larkCliExec?: SubprocessExecFn;
  resolverExec?: SubprocessExecFn;
  postHookRunner?: PostHookRunner;
  sleep?: (ms: number) => Promise<void>;
  allowInsecureLocalApiForTests?: boolean;
  maxPendingPerKey?: number;
  maxGlobalPending?: number;
  maxInFlightDeliveries?: number;
  inFlightDeliveryTimeoutMs?: number;
  taskTimeoutMs?: number;
  dismissRetryBaseMs?: number;
  now?: () => number;
}

export type WebhookEnqueueVerdict =
  | { accepted: true }
  | { accepted: false; status: 429 | 503; reason: string };

interface GenerationGuard {
  gen?: number;
  repoKey?: string;
  repoEpoch?: number;
  signal?: AbortSignal;
}

class GenerationAbortedError extends Error {
  readonly code = 'GENERATION_ABORTED';
  constructor() {
    super('Watcher generation aborted');
    this.name = 'AbortError';
  }
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && (err.name === 'AbortError' || (err as { code?: string }).code === 'GENERATION_ABORTED');
}

function isGitHubRateLimitError(err: unknown): boolean {
  return (
    err instanceof GitHubRateLimitPausedError ||
    (err instanceof GitHubApiError && err.rateLimited)
  );
}

interface IgnoredCommitAuthorMatch {
  ruleItem: string;
  field: string;
}

function matchIgnoredCommitAuthor(
  rule: RepoRule,
  identity: GitHubCommitIdentity,
): IgnoredCommitAuthorMatch | undefined {
  const ignored = new Map<string, string>();
  for (const configured of rule.ignoreCommitAuthors ?? []) {
    const trimmed = configured.trim();
    if (!trimmed) continue;
    const normalized = trimmed.toLowerCase();
    if (!ignored.has(normalized)) ignored.set(normalized, trimmed);
  }
  if (ignored.size === 0) return undefined;

  const candidates: Array<{ field: string; value: string | undefined }> = [
    { field: 'author.login', value: identity.authorLogin },
    { field: 'committer.login', value: identity.committerLogin },
    { field: 'commit.author.name', value: identity.authorName },
    { field: 'commit.author.email', value: identity.authorEmail },
    { field: 'commit.committer.name', value: identity.committerName },
    { field: 'commit.committer.email', value: identity.committerEmail },
  ];
  for (const candidate of candidates) {
    const value = candidate.value?.trim();
    if (!value) continue;
    const ruleItem = ignored.get(value.toLowerCase());
    if (ruleItem) {
      return { ruleItem, field: candidate.field };
    }
  }
  return undefined;
}

export function clearPendingDismissFields(group: PrGroupRecord): void {
  delete group.pendingDismissAt;
  delete group.pendingDismissGeneration;
  delete group.dismissNextAttemptAt;
  delete group.dismissTargetSessionIds;
}

function resetAuthorInviteRetryForReopen(group: PrGroupRecord): void {
  if (group.authorInvite?.status !== 'failed') return;
  // Reopen starts a new PR lifecycle, so an exhausted retry budget must not leak into it.
  group.authorInvite.retryCount = 0;
  delete group.authorInvite.nextRetryAt;
}

export class GitHubWatcher {
  private config: PluginConfig;
  private readonly stateStore: StateStore;
  private readonly discovery?: DiscoveryOptions;
  private readonly registry: SecretRegistry;
  private readonly ghRunner?: GhCliRunner;
  private readonly larkClient?: LarkOpenApiClient;
  private readonly cliExec?: CliExecFn;
  private readonly authorInviteService?: AuthorInviteService;
  private readonly larkCliExec?: SubprocessExecFn;
  private readonly resolverExec?: SubprocessExecFn;
  private readonly sleep?: (ms: number) => Promise<void>;
  private readonly dismissRetryBaseMs?: number;
  private readonly allowInsecureLocalApiForTests: boolean;
  private readonly now: () => number;

  private githubClient: GitHubClient | null = null;
  private hostBridge: HostBridge | null = null;
  private readonly queue: PerPrSerialQueue;
  private postHookRunner: PostHookRunner;
  readonly deliveryDedup: DeliveryDedupCache;

  private pollTimers = new Map<string, ReturnType<typeof setInterval>>();
  private dismissTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private pollInFlight = new Map<string, Promise<SyncActionPreview[]>>();
  private readonly repoEpochs = new Map<string, number>();
  private generation = 0;
  private generationAbort = new AbortController();
  private started = false;
  private startedAtIso: string;

  constructor(opts: GitHubWatcherOptions) {
    this.config = opts.config;
    for (const r of this.config.repos) {
      if (r.enabled) {
        this.repoEpochs.set(normalizeRepoKey(r.repo), 1);
      }
    }
    this.stateStore = opts.stateStore;
    this.discovery = opts.discovery;
    this.registry = opts.registry ?? defaultSecretRegistry;
    this.ghRunner = opts.ghRunner;
    this.larkClient = opts.larkClient;
    this.cliExec = opts.cliExec;
    this.authorInviteService = opts.authorInviteService;
    this.larkCliExec = opts.larkCliExec;
    this.resolverExec = opts.resolverExec;
    this.sleep = opts.sleep;
    this.dismissRetryBaseMs = opts.dismissRetryBaseMs;
    this.allowInsecureLocalApiForTests = opts.allowInsecureLocalApiForTests === true;
    this.now = opts.now ?? (() => Date.now());
    this.startedAtIso = new Date(this.now()).toISOString();

    this.deliveryDedup = new DeliveryDedupCache({
      maxInFlight: opts.maxInFlightDeliveries,
      inFlightTimeoutMs: opts.inFlightDeliveryTimeoutMs,
      now: this.now,
    });
    this.queue = new PerPrSerialQueue({
      maxConcurrency: 4,
      maxPendingPerKey: opts.maxPendingPerKey ?? 32,
      maxGlobalPending: opts.maxGlobalPending ?? 256,
      taskTimeoutMs: opts.taskTimeoutMs ?? 120_000,
      onError: (key, err) => {
        if (isAbortError(err)) return;
        void this.stateStore
          .appendEvent({
            level: 'error',
            kind: 'pr_queue_error',
            message: `Error processing ${key}: ${formatSafeError(err, this.registry)}`,
          })
          .catch(() => {});
      },
    });
    this.postHookRunner =
      opts.postHookRunner ??
      new PostHookRunner({ stateStore: this.stateStore, registry: this.registry });
  }

  getConfig(): PluginConfig {
    return this.config;
  }

  getEnabledRules(): RepoRule[] {
    return this.config.repos.filter(r => r.enabled);
  }

  getAllowedRepoKeys(): Set<string> {
    return new Set(this.getEnabledRules().map(r => normalizeRepoKey(r.repo)));
  }

  getMode(): ServiceMode {
    if (this.getEnabledRules().length === 0) {
      return 'dormant';
    }
    if (this.githubClient?.rateLimits.isGloballyPaused()) {
      return 'paused';
    }
    return 'active';
  }

  getQueueStats(): { active: number; queued: number; pending: number } {
    return this.queue.stats();
  }

  getPostHookRunner(): PostHookRunner {
    return this.postHookRunner;
  }

  private hasEnabledPostHook(rule: RepoRule, event: PostHookEvent): boolean {
    return Boolean(
      rule.postHooks?.some(hook => hook.enabled !== false && hook.events.includes(event)),
    );
  }

  /**
   * HARD INVARIANT: never await this method or the runner from PerPrSerialQueue,
   * polling, webhook admission, kickoff, follow-up notification, or close paths.
   */
  private schedulePostHooks(opts: {
    rule: RepoRule;
    event: PostHookEvent;
    pr: PullRequestInfo;
    chatId: string;
    previousHeadSha?: string;
    guard?: GenerationGuard;
  }): void {
    try {
      if (opts.guard && !this.isGuardActive(opts.guard)) return;
      this.postHookRunner.schedule(opts);
    } catch (err) {
      // Last-resort boundary around injected/custom runners and payload getters.
      // Audit failures remain isolated and never surface into review execution.
      const safeErr = formatSafeError(err, this.registry);
      void this.stateStore
        .appendEvent({
          level: 'warn',
          kind: 'post_hook_failed',
          repo: opts.rule.repo,
          prNumber: opts.pr.number,
          chatId: opts.chatId,
          message: `Failed to schedule postHooks for ${opts.event}: ${safeErr}`,
          details: {
            hookId: 'scheduler',
            event: opts.event,
            stage: 'schedule',
            durationMs: 0,
            exitCode: null,
            signal: null,
            error: safeErr,
          },
        })
        .catch(() => {});
    }
  }

  private bumpGeneration(): void {
    this.generation++;
    const oldAbort = this.generationAbort;
    this.generationAbort = new AbortController();
    oldAbort.abort();
  }

  private getRepoEpoch(repoKey: string): number {
    let ep = this.repoEpochs.get(repoKey);
    if (ep === undefined) {
      ep = 1;
      this.repoEpochs.set(repoKey, ep);
    }
    return ep;
  }

  private bumpRepoEpoch(repoKey: string): void {
    this.repoEpochs.set(repoKey, (this.repoEpochs.get(repoKey) ?? 0) + 1);
  }

  private isGuardActive(guard?: GenerationGuard): boolean {
    if (!guard) return true;
    if (guard.signal?.aborted) return false;
    if (guard.gen !== undefined) {
      if (guard.gen !== this.generation || this.generationAbort.signal.aborted) {
        return false;
      }
    }
    if (guard.repoKey !== undefined) {
      if (this.getEnabledRules().length === 0) return false;
      const liveRule = this.findRuleByRepo(guard.repoKey);
      if (!liveRule || !liveRule.enabled) return false;
      if (guard.repoEpoch !== undefined && this.repoEpochs.get(guard.repoKey) !== guard.repoEpoch) {
        return false;
      }
    }
    return true;
  }

  private isGenerationCurrent(gen: number, signal?: AbortSignal): boolean {
    return this.isGuardActive({ gen, signal });
  }

  private assertGenerationCurrent(guard?: GenerationGuard): void {
    if (guard && !this.isGuardActive(guard)) {
      throw new GenerationAbortedError();
    }
  }

  private buildClientsForConfig(
    cfg: PluginConfig,
    initialRateLimits?: RateLimitState,
  ): { github: GitHubClient; bridge: HostBridge } {
    registerConfigSecrets(cfg, this.registry);
    const github = new GitHubClient({
      auth: cfg.github,
      proxy: cfg.proxy,
      initialRateLimits,
      registry: this.registry,
      ghRunner: this.ghRunner,
      allowInsecureLocalForTests: this.allowInsecureLocalApiForTests,
      now: this.now,
    });
    const bridge = new HostBridge({
      stateStore: this.stateStore,
      discovery: this.discovery,
      proxy: cfg.proxy,
      registry: this.registry,
      larkClient: this.larkClient,
      cliExec: this.cliExec,
      authorInviteService: this.authorInviteService,
      larkCliExec: this.larkCliExec,
      resolverExec: this.resolverExec,
      sleep: this.sleep,
      dismissRetryBaseMs: this.dismissRetryBaseMs,
      now: this.now,
    });
    return { github, bridge };
  }

  private ensureClients(initialRateLimits?: RateLimitState): {
    github: GitHubClient;
    bridge: HostBridge;
  } {
    registerConfigSecrets(this.config, this.registry);
    if (!this.githubClient || !this.hostBridge) {
      const built = this.buildClientsForConfig(this.config, initialRateLimits);
      if (!this.githubClient) this.githubClient = built.github;
      if (!this.hostBridge) this.hostBridge = built.bridge;
    }
    return { github: this.githubClient, bridge: this.hostBridge };
  }

  /**
   * Starts the watcher:
   * - If ZERO enabled repo rules exist, strictly stays in DORMANT mode:
   *   ZERO GitHub API requests, ZERO Feishu/daemon calls, ZERO poll timers!
   */
  async start(): Promise<void> {
    this.started = true;
    this.queue.resetForRestart();
    if (this.postHookRunner.isStopping()) {
      this.postHookRunner = new PostHookRunner({
        stateStore: this.stateStore,
        registry: this.registry,
      });
    }
    this.bumpGeneration();
    registerConfigSecrets(this.config, this.registry);

    const state = await this.stateStore.load();
    this.deliveryDedup.hydrate(state.processedDeliveries);

    const enabled = this.getEnabledRules();
    await this.stateStore.update(s => {
      s.service = {
        ...s.service,
        mode: enabled.length === 0 ? 'dormant' : 'active',
        startedAt: this.startedAtIso,
        lastHeartbeatAt: new Date(this.now()).toISOString(),
        activeRepoCount: enabled.length,
      };
    });

    if (enabled.length === 0) {
      this.clearTimers();
      await this.reconcileDismissTasks();
      return;
    }

    this.ensureClients(state.rateLimits);
    this.armPollTimers();
    await this.reconcileDismissTasks();
  }

  /**
   * Hot-reloads config transactionally:
   * - Pre-builds and validates candidate clients BEFORE touching state.json,
   *   active timers, or generation so invalid configs never corrupt running state.
   * - On commit, bumps generation & aborts old AbortController so in-flight polls
   *   or webhook handlers immediately halt when switching active -> dormant.
   */
  async reloadConfig(nextConfig: PluginConfig): Promise<ServiceMode> {
    const prevConfig = this.config;
    const prevGithub = this.githubClient;
    const prevBridge = this.hostBridge;

    const nextEnabled = nextConfig.repos.filter(r => r.enabled);
    const nextMode: ServiceMode = nextEnabled.length === 0 ? 'dormant' : 'active';

    const state = await this.stateStore.load();
    const prevServiceSnapshot = { ...state.service };
    const prevRepoEpochs = new Map(this.repoEpochs);

    // 1. Validate & build candidate clients BEFORE mutating state.json or timers
    let candidateGithub: GitHubClient | null = null;
    let candidateBridge: HostBridge | null = null;
    if (nextEnabled.length > 0) {
      const built = this.buildClientsForConfig(nextConfig, state.rateLimits);
      candidateGithub = built.github;
      candidateBridge = built.bridge;
    } else {
      registerConfigSecrets(nextConfig, this.registry);
    }

    // 2. Persist state.json service mode; rollback cleanly if commit/arming fails
    let stateUpdated = false;
    try {
      await this.stateStore.update(s => {
        s.service = {
          ...s.service,
          mode: nextMode,
          activeRepoCount: nextEnabled.length,
          lastReloadAt: new Date(this.now()).toISOString(),
          lastHeartbeatAt: new Date(this.now()).toISOString(),
        };
      });
      stateUpdated = true;

      this.clearTimers();
      this.bumpGeneration();

      // Update per-repo lifecycle epochs:
      // - Keep epoch unchanged for repos staying enabled across active -> active reload
      // - Increment epoch on disable/removal AND on re-enable so pre-disable queued webhooks NEVER run after disable -> re-enable!
      const prevEnabledKeys = new Set(prevConfig.repos.filter(r => r.enabled).map(r => normalizeRepoKey(r.repo)));
      const nextEnabledKeys = new Set(nextEnabled.map(r => normalizeRepoKey(r.repo)));
      for (const oldKey of prevEnabledKeys) {
        if (!nextEnabledKeys.has(oldKey)) {
          this.bumpRepoEpoch(oldKey);
        }
      }
      for (const newKey of nextEnabledKeys) {
        if (!prevEnabledKeys.has(newKey)) {
          this.bumpRepoEpoch(newKey);
        }
      }

      this.config = nextConfig;
      this.githubClient = candidateGithub;
      this.hostBridge = candidateBridge;

      // Reconfiguration owns a fresh isolated executor. Pending old hooks are
      // cancelled and every old active child is explicitly terminated/tracked.
      const oldPostHookRunner = this.postHookRunner;
      this.postHookRunner = new PostHookRunner({
        stateStore: this.stateStore,
        registry: this.registry,
      });
      await oldPostHookRunner.shutdown(1_000);

      await this.reconcileDismissTasks();
      if (this.started && nextEnabled.length > 0) {
        this.armPollTimers();
      }
      return nextMode;
    } catch (err) {
      this.clearTimers();
      this.repoEpochs.clear();
      for (const [k, v] of prevRepoEpochs) this.repoEpochs.set(k, v);
      this.config = prevConfig;
      this.githubClient = prevGithub;
      this.hostBridge = prevBridge;
      if (stateUpdated) {
        await this.stateStore
          .update(s => {
            s.service = prevServiceSnapshot;
          })
          .catch(() => {});
      }
      if (this.started && prevConfig.repos.some(r => r.enabled)) {
        this.armPollTimers();
      }
      throw err;
    }
  }

  async stop(
    drainTimeoutMs = 7_000,
    opts?: { persistRateLimits?: boolean },
  ): Promise<void> {
    this.started = false;
    this.clearTimers();
    this.bumpGeneration();
    for (const r of this.getEnabledRules()) {
      this.bumpRepoEpoch(normalizeRepoKey(r.repo));
    }
    const postHookShutdown = this.postHookRunner.shutdown(1_000);
    await this.queue.drain(drainTimeoutMs);
    await postHookShutdown;
    if (this.githubClient && opts?.persistRateLimits !== false) {
      await this.persistRateLimits();
    }
  }

  private clearPollTimers(): void {
    for (const timer of this.pollTimers.values()) {
      clearInterval(timer);
    }
    this.pollTimers.clear();
  }

  private clearDismissTimers(): void {
    for (const timer of this.dismissTimers.values()) {
      clearTimeout(timer);
    }
    this.dismissTimers.clear();
  }

  private clearTimers(): void {
    this.clearPollTimers();
    this.clearDismissTimers();
  }

  private armPollTimers(): void {
    this.clearPollTimers();
    for (const rule of this.getEnabledRules()) {
      const repoKey = normalizeRepoKey(rule.repo);
      const intervalMs =
        Math.max(15, rule.pollIntervalSec ?? this.config.service.pollIntervalSec) * 1000;

      void this.pollRepo(rule, { dryRun: false, waitForInFlight: false }).catch(err => {
        if (isAbortError(err)) return;
        void this.stateStore
          .appendEvent({
            level: 'error',
            kind: 'poll_error',
            repo: rule.repo,
            message: `Initial poll failed: ${formatSafeError(err, this.registry)}`,
          })
          .catch(() => {});
      });

      const timer = setInterval(() => {
        void this.pollRepo(rule, { dryRun: false, waitForInFlight: false }).catch(err => {
          if (isAbortError(err)) return;
          void this.stateStore
            .appendEvent({
              level: 'error',
              kind: 'poll_error',
              repo: rule.repo,
              message: `Scheduled poll failed: ${formatSafeError(err, this.registry)}`,
            })
            .catch(() => {});
        });
      }, intervalMs);
      timer.unref?.();
      this.pollTimers.set(repoKey, timer);
    }
  }

  private async persistRateLimits(expectedGen?: number): Promise<void> {
    if (!this.githubClient) return;
    if (expectedGen !== undefined && !this.isGenerationCurrent(expectedGen)) return;
    const snap = this.githubClient.rateLimits.snapshot();
    await this.stateStore.update(s => {
      if (expectedGen !== undefined && !this.isGenerationCurrent(expectedGen)) return;
      s.rateLimits = snap;
      // Compute live mode INSIDE the lock so an old active poll can never overwrite dormant state!
      s.service.mode = this.getMode();
      s.service.lastHeartbeatAt = new Date(this.now()).toISOString();
    });
  }

  private findRuleByRepo(repo: string): RepoRule | undefined {
    const target = normalizeRepoKey(repo);
    return this.config.repos.find(r => normalizeRepoKey(r.repo) === target);
  }

  private async invalidateRepoEtag(repoKey: string): Promise<void> {
    this.githubClient?.clearEtagCache();
    await this.stateStore
      .update(s => {
        const r = s.repos[repoKey];
        if (r) {
          delete r.etag;
          delete r.etagKey;
        }
      })
      .catch(() => {});
  }

  /**
   * Synchronously admits or rejects a verified GitHub pull_request webhook event.
   * When the per-PR or global queue is full or draining, aborts deliveryDedup and
   * returns `{ accepted: false, status: 429 | 503 }` synchronously so HTTP never
   * sends a fake 202 Accepted!
   */
  enqueueWebhookPrEvent(opts: {
    deliveryId: string;
    action: string;
    pr: PullRequestInfo;
  }): WebhookEnqueueVerdict {
    const rule = this.findRuleByRepo(opts.pr.repo);
    if (!rule || !rule.enabled || this.queue.isStopping()) {
      this.deliveryDedup.abort(opts.deliveryId);
      return {
        accepted: false,
        status: 503,
        reason: 'service_stopping_or_rule_disabled',
      };
    }

    const repoKey = normalizeRepoKey(rule.repo);
    const repoEpoch = this.getRepoEpoch(repoKey);
    const prKey = makePrKey(rule.repo, opts.pr.number);
    // Tie queued webhooks to the repo's lifecycle epoch (NOT pollGeneration):
    // - active -> active reloads keep repoEpoch unchanged so 202-accepted webhooks execute cleanly
    // - disable/removal -> re-enable increments repoEpoch so pre-disable webhooks abort cleanly!
    const enq = this.queue.tryEnqueue(prKey, async taskSignal => {
      const guard: GenerationGuard = { repoKey, repoEpoch, signal: taskSignal };
      this.assertGenerationCurrent(guard);
      const liveRule = this.findRuleByRepo(repoKey);
      if (!liveRule || !liveRule.enabled) {
        throw new GenerationAbortedError();
      }
      await this.processWebhookPrEvent(liveRule, opts.action, opts.pr, guard);
      this.assertGenerationCurrent(guard);
      this.deliveryDedup.commit(opts.deliveryId);
      await this.stateStore.recordDelivery(opts.deliveryId);
    });

    if (!enq.accepted) {
      this.deliveryDedup.abort(opts.deliveryId);
      if (enq.reason === 'draining') {
        return { accepted: false, status: 503, reason: 'service_draining' };
      }
      return {
        accepted: false,
        status: 429,
        reason: enq.reason === 'global_full' ? 'global_queue_full' : 'pr_queue_full',
      };
    }

    enq.promise.catch(err => {
      this.deliveryDedup.abort(opts.deliveryId);
      // Do NOT mutate state.json or emit spurious errors if aborted or if repo lifecycle epoch changed!
      if (isAbortError(err) || !this.isGuardActive({ repoKey, repoEpoch })) {
        return;
      }
      void this.invalidateRepoEtag(repoKey);
      void this.stateStore
        .appendEvent({
          level: 'error',
          kind: 'webhook_process_error',
          repo: rule.repo,
          prNumber: opts.pr.number,
          message: `Failed processing webhook ${opts.action}: ${formatSafeError(err, this.registry)}`,
        })
        .catch(() => {});
    });

    return { accepted: true };
  }

  /**
   * Processes a webhook PR event WITHOUT committing `knownPrs` prematurely and
   * re-verifying generation/AbortSignal after every async step:
   * - Never commits `knownPrs` before group creation / action succeeds.
   * - On `synchronize`, refuses to commit `knownPrs` (and clears repo ETag) whenever
   *   a pending lifecycle transition could be masked (unknown PR, draft->ready,
   *   closed->open, or non-active group).
   * - Invalidates repo ETag on group create/reactivate so a subsequent close returning
   *   open PRs to the previous list can never be masked by a 304 Not Modified!
   */
  private async processWebhookPrEvent(
    rule: RepoRule,
    action: string,
    pr: PullRequestInfo,
    guard: GenerationGuard,
  ): Promise<void> {
    this.assertGenerationCurrent(guard);

    const repoKey = normalizeRepoKey(rule.repo);
    const prKey = makePrKey(rule.repo, pr.number);
    const state = await this.stateStore.load();
    this.assertGenerationCurrent(guard);

    const repoState = state.repos[repoKey];
    const prevCursor = repoState?.knownPrs[String(pr.number)];
    const existingGroup = state.prGroups[prKey];

    const commitKnownCursor = async (
      stateVal: 'open' | 'closed' = pr.state,
      marker:
        | { kind: 'preserve' }
        | { kind: 'clear' }
        | { kind: 'mark'; info: FilterSkipInfo } = { kind: 'preserve' },
    ) => {
      this.assertGenerationCurrent(guard);
      await this.stateStore.update(s => {
        if (!this.isGuardActive(guard)) return;
        const r = s.repos[repoKey] ?? { knownPrs: {} };
        const previous = r.knownPrs[String(pr.number)];
        let filteredOut: true | undefined;
        let filterSkip: FilterSkipInfo | undefined;
        if (marker.kind === 'mark') {
          filteredOut = true;
          filterSkip = marker.info;
        } else if (marker.kind === 'preserve' && previous?.filteredOut === true) {
          filteredOut = true;
          filterSkip = previous.filterSkip;
        }
        r.knownPrs[String(pr.number)] = {
          headSha: pr.headSha,
          draft: pr.draft,
          state: stateVal,
          updatedAt: pr.updatedAt || new Date(this.now()).toISOString(),
          ...(filteredOut ? { filteredOut, filterSkip } : {}),
        };
        s.repos[repoKey] = r;
      });
    };

    if (action === 'reopened') {
      const res = await this.handlePrReopened(rule, pr, false, guard);
      this.assertGenerationCurrent(guard);
      await this.invalidateRepoEtag(repoKey);
      // Do NOT commit knownPrs as open if deferred by hourly creation cap so next poll retries!
      if (res.action === 'skip_rate_limited') {
        return;
      }
      if (res.action === 'skip_filtered') {
        // Reopen evaluates the same trigger selection as polling Case 0. A
        // trigger-disabled result must PRESERVE an existing filterSkip marker
        // rather than clear it (ready-only rules must not lose their marker).
        const reopenTrigger = selectDiscoveryTrigger(rule, pr);
        const info = reopenTrigger
          ? buildFilterSkipInfo(rule, pr, reopenTrigger, res.reason)
          : undefined;
        await commitKnownCursor(
          'open',
          info ? { kind: 'mark', info } : { kind: 'preserve' },
        );
      } else {
        await commitKnownCursor('open', { kind: 'clear' });
      }
      return;
    }

    if (action === 'opened' || action === 'ready_for_review') {
      // An 'opened' webhook is the first discovery path and must use the same
      // trigger selection as polling Case 2; otherwise a ready_for_review-only
      // rule writes a trigger-less cursor that permanently preempts Case 2.
      const triggerKind: TriggerKind | undefined =
        action === 'ready_for_review'
          ? 'ready_for_review'
          : selectDiscoveryTrigger(rule, pr);
      if (!triggerKind) {
        // No enabled trigger applies yet (e.g. a draft under ready-only). Keep
        // any prior marker; the draft->ready transition owns creation.
        await commitKnownCursor('open', { kind: 'preserve' });
        return;
      }
      const match = evaluateRepoRule(rule, pr, triggerKind);
      if (!match.matched) {
        // Record the skip marker (trigger + PR snapshot) so a genuine later rule
        // relaxation re-enqueues this PR; trigger-disabled outcomes are not
        // creation-filter skips and leave any prior marker untouched.
        const info = buildFilterSkipInfo(rule, pr, triggerKind, match.reason);
        await commitKnownCursor(
          'open',
          info ? { kind: 'mark', info } : { kind: 'preserve' },
        );
        return;
      }
      const res = await this.handleGroupTrigger(rule, pr, triggerKind, false, undefined, guard);
      this.assertGenerationCurrent(guard);
      await this.invalidateRepoEtag(repoKey);
      // Do NOT mark knownPrs if deferred by hourly rate cap so subsequent poll retries!
      if (res.action === 'skip_rate_limited') {
        return;
      }
      await commitKnownCursor('open', { kind: 'clear' });
      return;
    }

    if (action === 'synchronize') {
      const masksDiscovery = !prevCursor && !existingGroup;
      const masksDraftToReady = Boolean(prevCursor?.draft && !pr.draft && !existingGroup);
      const masksReopen = Boolean(
        prevCursor?.state === 'closed' && (!existingGroup || existingGroup.status === 'closed'),
      );
      const masksIncompleteGroup = Boolean(existingGroup && existingGroup.status !== 'active');

      if (masksDiscovery || masksDraftToReady || masksReopen || masksIncompleteGroup) {
        await this.invalidateRepoEtag(repoKey);
        return;
      }

      if (
        (rule.onNewCommit || this.hasEnabledPostHook(rule, 'pr_updated')) &&
        existingGroup &&
        existingGroup.status === 'active' &&
        existingGroup.chatId &&
        existingGroup.lastHeadSha !== pr.headSha
      ) {
        await this.handleNewCommit(rule, pr, existingGroup.lastHeadSha, false, guard);
      }
      // Preserve a filter-skip marker for a PR without a group (e.g. denied author
      // pushes a commit); a real existing group clears it.
      await commitKnownCursor(
        'open',
        existingGroup ? { kind: 'clear' } : { kind: 'preserve' },
      );
      return;
    }

    if (action === 'closed') {
      if (existingGroup) {
        if ((rule.onPrClosed || rule.autoDismissOnClose === true) && existingGroup.chatId) {
          await this.handlePrClosed(rule, pr, false, guard);
        } else if (existingGroup.status !== 'closed') {
          await this.markGroupClosedIdempotently(rule.repo, pr.number, pr.headSha, guard);
          if (existingGroup.chatId) {
            this.schedulePostHooks({
              rule,
              event: 'pr_closed',
              pr,
              chatId: existingGroup.chatId,
              previousHeadSha: existingGroup.lastHeadSha,
              guard,
            });
          }
        }
      }
      await commitKnownCursor(
        'closed',
        existingGroup ? { kind: 'clear' } : { kind: 'preserve' },
      );
    }
  }

  private async reconcileDismissTasks(): Promise<void> {
    try {
      const cancelled: Array<{ group: PrGroupRecord; reason: string }> = [];
      const pending: Array<{ group: PrGroupRecord; at: string }> = [];
      await this.stateStore.update(s => {
        for (const group of Object.values(s.prGroups)) {
          if (!group.pendingDismissAt) continue;
          const rule = this.findRuleByRepo(group.repo);
          const reason =
            group.status !== 'closed'
              ? 'group_reopened'
              : !rule
                ? 'rule_removed'
                : !rule.enabled
                  ? 'rule_disabled'
                  : rule.autoDismissOnClose !== true
                    ? 'auto_dismiss_disabled'
                    : '';
          if (reason) {
            cancelled.push({ group: { ...group }, reason });
            clearPendingDismissFields(group);
            group.updatedAt = new Date(this.now()).toISOString();
            continue;
          }
          pending.push({
            group: { ...group },
            at: group.dismissNextAttemptAt ?? group.pendingDismissAt,
          });
        }
      });
      for (const item of cancelled) {
        await this.stateStore.appendEvent({
          level: 'info',
          kind: 'pr_group_dismiss_cancelled',
          repo: item.group.repo,
          prNumber: item.group.prNumber,
          ...(item.group.chatId ? { chatId: item.group.chatId } : {}),
          message: `Cancelled pending PR group dismiss (${item.reason})`,
          details: {
            reason: item.reason,
            generation: item.group.lifecycleGeneration ?? 1,
          },
        });
      }
      for (const item of pending) {
        this.armDismissTimer(makePrKey(item.group.repo, item.group.prNumber), item.at);
      }
    } catch (err) {
      await this.stateStore
        .appendEvent({
          level: 'warn',
          kind: 'dismiss_reconcile_failed',
          message: `Failed to reconcile pending PR group dismiss tasks: ${formatSafeError(err, this.registry)}`,
        })
        .catch(() => {});
    }
  }

  private armDismissTimer(prKey: string, at: string): void {
    const existing = this.dismissTimers.get(prKey);
    if (existing) clearTimeout(existing);
    this.dismissTimers.delete(prKey);
    if (!this.started) return;
    const parsed = Date.parse(at);
    const delayMs = Number.isFinite(parsed) ? Math.max(0, parsed - this.now()) : 0;
    const timer = setTimeout(() => {
      if (this.dismissTimers.get(prKey) === timer) this.dismissTimers.delete(prKey);
      void this.runDismissTimer(prKey);
    }, delayMs);
    timer.unref?.();
    this.dismissTimers.set(prKey, timer);
  }

  private async runDismissTimer(prKey: string): Promise<void> {
    const state = await this.stateStore.load().catch(() => null);
    const group = state?.prGroups[prKey];
    if (!group?.pendingDismissAt) return;
    const rule = this.findRuleByRepo(group.repo);
    if (!rule || !rule.enabled || rule.autoDismissOnClose !== true) {
      await this.reconcileDismissTasks();
      return;
    }
    const repoKey = normalizeRepoKey(rule.repo);
    const repoEpoch = this.getRepoEpoch(repoKey);
    const gen = this.generation;
    try {
      await this.queue.enqueue(prKey, async taskSignal => {
        const guard: GenerationGuard = { gen, repoKey, repoEpoch, signal: taskSignal };
        this.assertGenerationCurrent(guard);
        await this.executeDismissTask(rule, group.prNumber, { guard });
      });
    } catch (err) {
      const code = (err as { code?: unknown })?.code;
      if (!isAbortError(err) && code !== 'QUEUE_DRAINING' && this.started) {
        await this.deferFailedDismissTask(prKey, err);
      }
    } finally {
      await this.refreshDismissTimer(prKey);
    }
  }

  /** Bounds failures that happen BEFORE HostBridge can apply its own retry policy. */
  private async deferFailedDismissTask(prKey: string, err: unknown): Promise<void> {
    const safeErr = formatSafeError(err, this.registry);
    const retryBaseMs = Math.max(
      0,
      Math.min(this.dismissRetryBaseMs ?? DEFAULT_DISMISS_RETRY_BASE_MS, 300_000),
    );
    const deferred = await this.stateStore.update(s => {
      const group = s.prGroups[prKey];
      if (!group?.pendingDismissAt || group.status !== 'closed' || group.dismissedAt) {
        return null;
      }
      const generation = group.lifecycleGeneration ?? 1;
      const attempts = (group.dismissAttemptCount ?? 0) + 1;
      const nextAttemptAt =
        attempts < DEFAULT_DISMISS_MAX_ATTEMPTS
          ? new Date(
              this.now() + Math.min(300_000, retryBaseMs * 2 ** (attempts - 1)),
            ).toISOString()
          : undefined;
      group.dismissAttemptCount = attempts;
      group.dismissLastAttemptAt = new Date(this.now()).toISOString();
      const nextOutcome = {
        status: 'unavailable' as const,
        at: new Date(this.now()).toISOString(),
        generation,
        attempts,
        closedSessionCount: 0,
        chatDisbanded: false,
        worktreesRemoved: 0,
        worktreesSkipped: 0,
        error: safeErr,
      };
      group.dismissOutcome = mergeDismissOutcome(group.dismissOutcome, nextOutcome);
      if (nextAttemptAt) group.dismissNextAttemptAt = nextAttemptAt;
      else clearPendingDismissFields(group);
      group.updatedAt = new Date(this.now()).toISOString();
      return {
        repo: group.repo,
        prNumber: group.prNumber,
        ...(group.chatId ? { chatId: group.chatId } : {}),
        generation,
        attempts,
        ...(nextAttemptAt ? { nextAttemptAt } : {}),
      };
    });
    if (!deferred) return;
    await this.stateStore
      .appendEvent({
        level: 'warn',
        kind: 'pr_group_dismiss_failed',
        repo: deferred.repo,
        prNumber: deferred.prNumber,
        ...(deferred.chatId ? { chatId: deferred.chatId } : {}),
        message: `PR group dismiss infrastructure failure (attempt ${deferred.attempts}/${DEFAULT_DISMISS_MAX_ATTEMPTS})${deferred.nextAttemptAt ? `; retry at ${deferred.nextAttemptAt}` : '; automatic retries stopped'}: ${safeErr}`,
        details: {
          status: 'unavailable',
          stage: 'queue_or_lock',
          generation: deferred.generation,
          attempts: deferred.attempts,
          maxAttempts: DEFAULT_DISMISS_MAX_ATTEMPTS,
          closedSessionCount: 0,
          chatDisbanded: false,
          worktreesRemoved: 0,
          worktreesSkipped: 0,
          ...(deferred.nextAttemptAt ? { nextAttemptAt: deferred.nextAttemptAt } : {}),
          error: safeErr,
        },
      })
      .catch(() => {});
  }

  private async refreshDismissTimer(prKey: string): Promise<void> {
    if (!this.started) return;
    const state = await this.stateStore.load().catch(() => null);
    const group = state?.prGroups[prKey];
    if (!group?.pendingDismissAt || group.status !== 'closed' || group.dismissedAt) {
      const timer = this.dismissTimers.get(prKey);
      if (timer) clearTimeout(timer);
      this.dismissTimers.delete(prKey);
      return;
    }
    const rule = this.findRuleByRepo(group.repo);
    if (!rule || !rule.enabled || rule.autoDismissOnClose !== true) return;
    this.armDismissTimer(prKey, group.dismissNextAttemptAt ?? group.pendingDismissAt);
  }

  private async scheduleDismissForClosedGroup(
    rule: RepoRule,
    prNumber: number,
    guard?: GenerationGuard,
  ): Promise<
    | { kind: 'scheduled'; pendingAt: string; result?: DismissPrGroupResult }
    | { kind: 'existing'; pendingAt: string; result?: DismissPrGroupResult }
    | { kind: 'skipped'; reason: string; result?: DismissPrGroupResult }
  > {
    this.assertGenerationCurrent(guard);
    const prKey = makePrKey(rule.repo, prNumber);
    const delayMinutes = rule.dismissDelayMinutes ?? DEFAULT_DISMISS_DELAY_MINUTES;
    const pendingAt = new Date(this.now() + delayMinutes * 60_000).toISOString();
    const generation = await this.stateStore.update(s => {
      const group = s.prGroups[prKey];
      if (!group || group.status !== 'closed' || !group.chatId) return null;
      if (group.dismissedAt) return { kind: 'dismissed' as const };
      const currentGeneration = group.lifecycleGeneration ?? 1;
      if (group.pendingDismissAt) {
        return {
          kind: 'existing' as const,
          pendingAt: group.dismissNextAttemptAt ?? group.pendingDismissAt,
          generation: currentGeneration,
        };
      }
      if (group.dismissOutcome) {
        return { kind: 'terminal' as const, status: group.dismissOutcome.status };
      }
      group.pendingDismissAt = pendingAt;
      group.pendingDismissGeneration = currentGeneration;
      group.dismissNextAttemptAt = pendingAt;
      group.dismissAttemptCount = 0;
      delete group.dismissLastAttemptAt;
      delete group.dismissTargetSessionIds;
      group.updatedAt = new Date(this.now()).toISOString();
      return { kind: 'scheduled' as const, pendingAt, generation: currentGeneration };
    });
    if (!generation) return { kind: 'skipped', reason: 'group_not_closed' };
    if (generation.kind === 'dismissed') return { kind: 'skipped', reason: 'already_dismissed' };
    if (generation.kind === 'terminal') {
      return { kind: 'skipped', reason: `dismiss_${generation.status}` };
    }
    if (generation.kind === 'existing') {
      return { kind: 'existing', pendingAt: generation.pendingAt };
    }

    this.assertGenerationCurrent(guard);
    const group = (await this.stateStore.load()).prGroups[prKey];
    await this.stateStore.appendEvent({
      level: 'info',
      kind: 'pr_group_dismiss_scheduled',
      repo: rule.repo,
      prNumber,
      ...(group?.chatId ? { chatId: group.chatId } : {}),
      message: `Scheduled PR group dismiss ${delayMinutes === 0 ? 'immediately' : `in ${delayMinutes} minute(s)`} (generation=${generation.generation})`,
      details: {
        generation: generation.generation,
        delayMinutes,
        pendingDismissAt: pendingAt,
        cleanupWorktrees: rule.cleanupWorktreesOnDismiss ?? DEFAULT_CLEANUP_WORKTREES_ON_DISMISS,
      },
    });

    if (delayMinutes > 0) {
      this.armDismissTimer(prKey, pendingAt);
      return { kind: 'scheduled', pendingAt };
    }
    const result = await this.executeDismissTask(rule, prNumber, { guard });
    return { kind: 'scheduled', pendingAt, result };
  }

  private async executeDismissTask(
    initialRule: RepoRule,
    prNumber: number,
    opts?: { guard?: GenerationGuard; manual?: boolean; maxAttempts?: number },
  ): Promise<DismissPrGroupResult> {
    const manual = opts?.manual === true;
    const prKey = makePrKey(initialRule.repo, prNumber);
    const state = await this.stateStore.load();
    const group = state.prGroups[prKey];
    const base = {
      repo: initialRule.repo,
      prNumber,
      ...(group?.chatId ? { chatId: group.chatId } : {}),
      attempt: group?.dismissAttemptCount ?? 0,
    };
    const rule = this.findRuleByRepo(initialRule.repo);
    if (
      !rule ||
      !group?.chatId ||
      !group.pendingDismissAt ||
      group.status !== 'closed' ||
      group.dismissedAt
    ) {
      return { ...base, status: 'cancelled', reason: 'pending_dismiss_not_found' };
    }
    if (!manual && (!rule.enabled || rule.autoDismissOnClose !== true)) {
      return { ...base, status: 'cancelled', reason: 'auto_dismiss_disabled' };
    }
    if (opts?.guard) this.assertGenerationCurrent(opts.guard);

    const { github, bridge } = this.ensureClients(state.rateLimits);
    const [owner, repo] = rule.repo.split('/');
    if (!owner || !repo) return { ...base, status: 'cancelled', reason: 'invalid_repo_slug' };
    const expectedGeneration = group.lifecycleGeneration ?? 1;
    let latestPr: PullRequestInfo | undefined;
    try {
      const result = await bridge.dismissPrGroup({
        rule,
        prNumber,
        expectedGeneration,
        expectedPendingAt: group.pendingDismissAt,
        ...(opts?.maxAttempts !== undefined ? { maxAttempts: opts.maxAttempts } : {}),
        isCurrent: () => {
          if (opts?.guard && !this.isGuardActive(opts.guard)) return false;
          const liveRule = this.findRuleByRepo(rule.repo);
          return Boolean(
            liveRule &&
              (manual || (liveRule.enabled && liveRule.autoDismissOnClose === true)),
          );
        },
        revalidatePrState: async () => {
          latestPr = await github.getPullRequest(owner, repo, prNumber, {
            priority: 'non_core',
            ...(manual ? { bypassPauseCheck: true } : {}),
            ...(opts?.guard?.signal ? { signal: opts.guard.signal } : {}),
          });
          return latestPr.state;
        },
      });
      if (
        result.status === 'cancelled' &&
        result.reason === 'pr_reopened' &&
        latestPr &&
        !manual
      ) {
        await this.handlePrReopened(rule, latestPr, false, opts?.guard);
      }
      return result;
    } finally {
      await this.refreshDismissTimer(prKey);
    }
  }

  private async markGroupClosedIdempotently(
    repo: string,
    prNumber: number,
    headSha: string,
    guard?: GenerationGuard,
  ): Promise<void> {
    this.assertGenerationCurrent(guard);
    const prKey = makePrKey(repo, prNumber);
    await this.stateStore.update(s => {
      if (guard && !this.isGuardActive(guard)) return;
      const g = s.prGroups[prKey];
      if (g) {
        g.status = 'closed';
        g.lastHeadSha = headSha;
        g.updatedAt = new Date(this.now()).toISOString();
      }
    });
  }

  /**
   * Explicit reopen lifecycle handler (used by BOTH poller and webhook):
   * - If a group exists for this PR, increments `lifecycleGeneration` and either
   *   completes unfinished kickoff/top-notice steps via HostBridge or reactivates directly.
   * - If no group exists yet, evaluates `opened` rule and creates a group with the new generation.
   */
  private async handlePrReopened(
    rule: RepoRule,
    pr: PullRequestInfo,
    dryRun: boolean,
    guard?: GenerationGuard,
  ): Promise<SyncActionPreview> {
    this.assertGenerationCurrent(guard);
    const prKey = makePrKey(rule.repo, pr.number);
    const state = await this.stateStore.load();
    this.assertGenerationCurrent(guard);
    const existingGroup = state.prGroups[prKey];

    if (existingGroup && existingGroup.chatId) {
      if (dryRun) {
        return {
          repo: rule.repo,
          prNumber: pr.number,
          action: 'resume_group',
          reason: 'reopened_reactivate',
          chatId: existingGroup.chatId,
        };
      }

      const nextGen = (existingGroup.lifecycleGeneration ?? 1) + 1;
      const chatWasDisbanded = isDisbandedChatDismissal(existingGroup);
      const chatWasRetained = isRetainedChatDismissal(existingGroup);
      const dismissCompleted =
        Boolean(existingGroup.dismissedAt) || chatWasDisbanded || chatWasRetained;
      const hadPendingDismiss = Boolean(existingGroup.pendingDismissAt);
      const needsCompletion =
        dismissCompleted ||
        !isPrGroupComplete(
          { ...existingGroup, status: 'active' },
          rule,
        );

      if (needsCompletion) {
        // Bump generation and set status='creating' BEFORE delegating to bridge even if
        // existingGroup.status had not transitioned to 'closed' yet (e.g. onPrClosed was false).
        await this.stateStore.update(s => {
          if (guard && !this.isGuardActive(guard)) return;
          const g = s.prGroups[prKey];
          if (g) {
            g.lifecycleGeneration = nextGen;
            g.status = 'creating';
            g.lastHeadSha = pr.headSha;
            clearPendingDismissFields(g);
            resetAuthorInviteRetryForReopen(g);
            // The bridge needs the terminal outcome to distinguish a retained chat
            // from a disbanded one; clear it only after that classification succeeds.
            if (!dismissCompleted) {
              delete g.dismissOutcome;
              delete g.dismissAttemptCount;
              delete g.dismissLastAttemptAt;
            }
            g.updatedAt = new Date(this.now()).toISOString();
          }
        });
        const dismissTimer = this.dismissTimers.get(prKey);
        if (dismissTimer) clearTimeout(dismissTimer);
        this.dismissTimers.delete(prKey);
        if (hadPendingDismiss) {
          await this.stateStore.appendEvent({
            level: 'info',
            kind: 'pr_group_dismiss_cancelled',
            repo: rule.repo,
            prNumber: pr.number,
            ...(existingGroup.chatId ? { chatId: existingGroup.chatId } : {}),
            message: `Cancelled pending PR group dismiss on PR reopen (generation=${nextGen})`,
            details: { reason: 'pr_reopened', generation: nextGen },
          });
        }
        this.assertGenerationCurrent(guard);
        const { github, bridge } = this.ensureClients(state.rateLimits);
        const res = await bridge.ensurePrReviewGroup({ rule, pr, githubClient: github });
        return {
          repo: rule.repo,
          prNumber: pr.number,
          action: 'resume_group',
          reason: chatWasDisbanded
            ? 'reopened_recreating_dismissed_group'
            : chatWasRetained
              ? 'reopened_resuming_retained_chat'
              : 'reopened_resumed_incomplete',
          chatId: res.record.chatId,
          groupName: res.record.groupName,
        };
      }

      await this.stateStore.update(s => {
        if (guard && !this.isGuardActive(guard)) return;
        const g = s.prGroups[prKey];
        if (g) {
          g.status = 'active';
          g.lifecycleGeneration = nextGen;
          g.lastHeadSha = pr.headSha;
          clearPendingDismissFields(g);
          resetAuthorInviteRetryForReopen(g);
          delete g.dismissOutcome;
          delete g.dismissAttemptCount;
          delete g.dismissLastAttemptAt;
          g.updatedAt = new Date(this.now()).toISOString();
        }
      });
      const dismissTimer = this.dismissTimers.get(prKey);
      if (dismissTimer) clearTimeout(dismissTimer);
      this.dismissTimers.delete(prKey);
      if (hadPendingDismiss) {
        await this.stateStore.appendEvent({
          level: 'info',
          kind: 'pr_group_dismiss_cancelled',
          repo: rule.repo,
          prNumber: pr.number,
          chatId: existingGroup.chatId,
          message: `Cancelled pending PR group dismiss on PR reopen (generation=${nextGen})`,
          details: { reason: 'pr_reopened', generation: nextGen },
        });
      }
      await this.stateStore.appendEvent({
        level: 'info',
        kind: 'pr_reopened_reactivated',
        repo: rule.repo,
        prNumber: pr.number,
        chatId: existingGroup.chatId,
        message: `Reactivated group ${existingGroup.chatId} on PR reopen (generation=${nextGen})`,
      });
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: 'resume_group',
        reason: 'reopened_reactivated',
        chatId: existingGroup.chatId,
      };
    }

    // No existing group: apply the same trigger selection as polling Case 2 so
    // ready_for_review-only rules (and webhook reopen) do not hard-code a
    // disabled 'opened' trigger. A draft under ready-only waits for the ready
    // transition and is not created here.
    const trigger = selectDiscoveryTrigger(rule, pr);
    if (!trigger) {
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: 'skip_filtered',
        reason: 'trigger_opened_not_enabled',
      };
    }
    const match = evaluateRepoRule(rule, pr, trigger);
    if (!match.matched) {
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: 'skip_filtered',
        reason: match.reason,
      };
    }
    const nextGen = (existingGroup?.lifecycleGeneration ?? 1) + 1;
    return this.handleGroupTrigger(rule, pr, trigger, dryRun, nextGen, guard);
  }

  private async checkAndRecordCreationQuota(repoKey: string): Promise<boolean> {
    const limit = this.config.service.maxGroupCreatesPerRepoPerHour;
    const cutoff = this.now() - 3_600_000;
    return this.stateStore.update(s => {
      const repoState = s.repos[repoKey] ?? { knownPrs: {} };
      const recent = (repoState.recentCreations ?? []).filter(ts => ts > cutoff);
      if (recent.length >= limit) {
        repoState.recentCreations = recent;
        s.repos[repoKey] = repoState;
        return false;
      }
      recent.push(this.now());
      repoState.recentCreations = recent;
      s.repos[repoKey] = repoState;
      return true;
    });
  }

  private async handleGroupTrigger(
    rule: RepoRule,
    pr: PullRequestInfo,
    eventKind: EventKind,
    dryRun: boolean,
    generationOverride?: number,
    guard?: GenerationGuard,
  ): Promise<SyncActionPreview> {
    this.assertGenerationCurrent(guard);
    const prKey = makePrKey(rule.repo, pr.number);
    const repoKey = normalizeRepoKey(rule.repo);
    const state = await this.stateStore.load();
    this.assertGenerationCurrent(guard);

    const existingGroup = state.prGroups[prKey];
    const generation = generationOverride ?? existingGroup?.lifecycleGeneration ?? 1;
    const dedupKey = makeEventDedupKey(rule.repo, pr.number, pr.headSha, eventKind, generation);

    if (isPrGroupComplete(existingGroup, rule)) {
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: 'skip_dedup',
        reason: 'group_already_active',
        chatId: existingGroup!.chatId,
      };
    }

    const incompleteExisting = Boolean(existingGroup && !isPrGroupComplete(existingGroup, rule));
    if (
      eventKind !== 'manual_open' &&
      !incompleteExisting &&
      Object.hasOwn(state.processedEvents, dedupKey)
    ) {
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: 'skip_dedup',
        reason: 'event_already_processed',
      };
    }

    const groupName = renderSafeGroupName(rule.groupNameTemplate, pr);
    if (dryRun) {
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: incompleteExisting ? 'resume_group' : 'create_group',
        groupName,
        ...(existingGroup?.chatId ? { chatId: existingGroup.chatId } : {}),
      };
    }

    if (!existingGroup && eventKind !== 'manual_open') {
      const allowed = await this.checkAndRecordCreationQuota(repoKey);
      this.assertGenerationCurrent(guard);
      if (!allowed) {
        await this.stateStore.appendEvent({
          level: 'warn',
          kind: 'group_creation_rate_capped',
          repo: rule.repo,
          prNumber: pr.number,
          message: `Skipped group creation for ${prKey}: hourly cap (${this.config.service.maxGroupCreatesPerRepoPerHour}) reached`,
        });
        return {
          repo: rule.repo,
          prNumber: pr.number,
          action: 'skip_rate_limited',
          reason: 'hourly_group_creation_cap',
        };
      }
    }

    this.assertGenerationCurrent(guard);
    const { github, bridge } = this.ensureClients(state.rateLimits);
    const result = await bridge.ensurePrReviewGroup({
      rule,
      pr,
      githubClient: github,
    });

    const finalGen = result.record.lifecycleGeneration ?? generation;
    await this.stateStore.markEventProcessed(rule.repo, pr.number, pr.headSha, eventKind, finalGen);
    // Fire only after HostBridge has completed kickoff/readback/activation and
    // the lifecycle dedup record is durable. Scheduling itself is synchronous.
    this.schedulePostHooks({
      rule,
      event: 'group_created',
      pr,
      chatId: result.record.chatId!,
      previousHeadSha: existingGroup?.lastHeadSha ?? '',
      guard,
    });
    return {
      repo: rule.repo,
      prNumber: pr.number,
      action: result.reusedExisting ? 'resume_group' : 'create_group',
      chatId: result.record.chatId,
      groupName: result.record.groupName,
    };
  }

  private async handlePeriodicAuthorInviteRetry(
    rule: RepoRule,
    pr: PullRequestInfo,
    group: PrGroupRecord,
    guard?: GenerationGuard,
  ): Promise<SyncActionPreview> {
    this.assertGenerationCurrent(guard);
    if (!group.chatId) {
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: 'skip_filtered',
        reason: 'author_invite_retry_without_chat',
      };
    }
    const state = await this.stateStore.load();
    this.assertGenerationCurrent(guard);
    const liveRule = this.findRuleByRepo(rule.repo);
    if (!liveRule?.enabled || liveRule.authorInvite?.enabled !== true) {
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: 'retry_author_invite',
        reason: 'author_invite_retry_disabled',
        chatId: group.chatId,
      };
    }
    const { github, bridge } = this.ensureClients(state.rateLimits);
    try {
      const outcome = await bridge.ensureAuthorInvitedForExistingGroup({
        rule,
        pr,
        chatId: group.chatId,
        githubClient: github,
        trigger: 'periodic_retry',
        liveGuard: () => {
          if (!this.isGuardActive(guard)) return false;
          const currentRule = this.findRuleByRepo(rule.repo);
          return Boolean(currentRule?.enabled && currentRule.authorInvite?.enabled === true);
        },
      });
      this.assertGenerationCurrent(guard);
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: 'retry_author_invite',
        reason: outcome ? `author_invite_${outcome.status}` : 'author_invite_retry_skipped',
        chatId: group.chatId,
      };
    } catch (err) {
      if (isAbortError(err)) throw err;
      await this.stateStore
        .appendEvent({
          level: 'warn',
          kind: 'author_invite_periodic_retry_error',
          repo: rule.repo,
          prNumber: pr.number,
          chatId: group.chatId,
          message: `Automatic author invite retry failed without blocking PR polling: ${formatSafeError(err, this.registry)}`,
        })
        .catch(() => {});
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: 'retry_author_invite',
        reason: 'author_invite_retry_error',
        chatId: group.chatId,
      };
    }
  }

  private async handleNewCommit(
    rule: RepoRule,
    pr: PullRequestInfo,
    previousHeadSha: string,
    dryRun: boolean,
    guard?: GenerationGuard,
  ): Promise<SyncActionPreview> {
    this.assertGenerationCurrent(guard);
    if (previousHeadSha === pr.headSha) {
      return { repo: rule.repo, prNumber: pr.number, action: 'skip_dedup', reason: 'same_head_sha' };
    }
    const prKey = makePrKey(rule.repo, pr.number);
    const state = await this.stateStore.load();
    this.assertGenerationCurrent(guard);

    const group = state.prGroups[prKey];
    if (!group?.chatId || group.status !== 'active') {
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: 'skip_filtered',
        reason: 'no_active_group',
      };
    }

    const generation = group.lifecycleGeneration ?? 1;
    const dedupKey = makeEventDedupKey(rule.repo, pr.number, pr.headSha, 'new_commit', generation);
    if (Object.hasOwn(state.processedEvents, dedupKey)) {
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: 'skip_dedup',
        reason: 'commit_already_notified',
      };
    }

    if (dryRun) {
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: rule.onNewCommit ? 'notify_new_commit' : 'skip_filtered',
        ...(rule.onNewCommit ? {} : { reason: 'on_new_commit_disabled' }),
        chatId: group.chatId,
      };
    }

    this.assertGenerationCurrent(guard);
    const { github, bridge } = this.ensureClients(state.rateLimits);

    if ((rule.ignoreCommitAuthors?.length ?? 0) > 0) {
      const [owner, repo] = rule.repo.split('/');
      if (!owner || !repo) {
        throw new Error(`Invalid repository slug: ${rule.repo}`);
      }

      let identity: GitHubCommitIdentity;
      try {
        identity = await github.getCommitIdentity(owner, repo, pr.headSha, {
          signal: guard?.signal,
        });
      } catch (err) {
        if (isAbortError(err) || isGitHubRateLimitError(err)) throw err;
        await this.stateStore.appendEvent({
          level: 'warn',
          kind: 'pr_new_commit_author_lookup_failed',
          repo: rule.repo,
          prNumber: pr.number,
          chatId: group.chatId,
          message: `Failed to read commit author for new head ${pr.headSha.slice(0, 12)}; will retry without advancing the group head: ${formatSafeError(err, this.registry)}`,
          details: { headSha: pr.headSha, willRetry: true },
        });
        throw err;
      }
      this.assertGenerationCurrent(guard);

      const ignored = matchIgnoredCommitAuthor(rule, identity);
      if (ignored) {
        const nowIso = new Date(this.now()).toISOString();
        await this.stateStore.update(s => {
          if (guard && !this.isGuardActive(guard)) return;
          const g = s.prGroups[prKey];
          if (g) {
            g.lastHeadSha = pr.headSha;
            g.updatedAt = nowIso;
          }
          Object.defineProperty(s.processedEvents, dedupKey, {
            value: nowIso,
            enumerable: true,
            writable: true,
            configurable: true,
          });
        });
        this.assertGenerationCurrent(guard);
        await this.stateStore.appendEvent({
          level: 'info',
          kind: 'pr_new_commit_ignored_author',
          repo: rule.repo,
          prNumber: pr.number,
          chatId: group.chatId,
          message: `Ignored new head ${pr.headSha.slice(0, 12)} from configured commit author (${ignored.field})`,
          details: {
            headSha: pr.headSha,
            matchedRuleItem: ignored.ruleItem,
            matchedField: ignored.field,
          },
        });
        return {
          repo: rule.repo,
          prNumber: pr.number,
          action: 'skip_filtered',
          reason: 'ignored_commit_author',
          chatId: group.chatId,
        };
      }
    }

    if (
      rule.onNewCommit &&
      rule.authorInvite?.enabled === true &&
      rule.authorInvite.onNewCommit !== false
    ) {
      try {
        await bridge.ensureAuthorInvitedForExistingGroup({
          rule,
          pr,
          chatId: group.chatId,
          githubClient: github,
          trigger: 'new_commit',
        });
      } catch (err) {
        if (isAbortError(err)) throw err;
        await this.stateStore
          .appendEvent({
            level: 'warn',
            kind: 'author_invite_backfill_error',
            repo: rule.repo,
            prNumber: pr.number,
            chatId: group.chatId,
            message: `Author invite backfill on new commit failed (continuing notification): ${formatSafeError(err, this.registry)}`,
          })
          .catch(() => {});
      }
      this.assertGenerationCurrent(guard);
    }

    let sendRes: { mentionedOpenId?: string; warning?: string } | undefined;
    if (rule.onNewCommit) {
      const kickoffBotAppId =
        rule.mentionKickoffOnNewCommit === true && rule.kickoffBotAppId
          ? rule.kickoffBotAppId
          : undefined;
      // Reserve headroom for `<at user_id="ou_..."></at> ` so XML metadata shrinks cleanly without exceeding MAX_IPC_TEXT_BYTES.
      const reservedMentionBytes = kickoffBotAppId ? 180 : 0;
      const content = buildNewCommitMessage(pr, previousHeadSha, {
        template: rule.newCommitPromptTemplate,
        maxUtf8Bytes: MAX_IPC_TEXT_BYTES - reservedMentionBytes,
      });
      sendRes = await bridge.sendFollowUpUpdate({
        creatorLarkAppId: group.creatorLarkAppId,
        chatId: group.chatId,
        dedupSeed: dedupKey,
        content,
        ...(kickoffBotAppId ? { kickoffBotAppId } : {}),
        repo: rule.repo,
        prNumber: pr.number,
      });
    }

    await this.stateStore.update(s => {
      const g = s.prGroups[prKey];
      if (g) {
        g.lastHeadSha = pr.headSha;
        g.updatedAt = new Date(this.now()).toISOString();
      }
      Object.defineProperty(s.processedEvents, dedupKey, {
        value: new Date(this.now()).toISOString(),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    });

    if (sendRes) {
      await this.stateStore.appendEvent({
        level: 'info',
        kind: 'pr_new_commit_notified',
        repo: rule.repo,
        prNumber: pr.number,
        chatId: group.chatId,
        message: `Notified group ${group.chatId} of new head ${pr.headSha.slice(0, 12)}${sendRes.mentionedOpenId ? ' (mentioned kickoff bot)' : ''}`,
        details: {
          ...(sendRes.mentionedOpenId ? { mentionedOpenId: sendRes.mentionedOpenId } : {}),
          ...(sendRes.warning ? { mentionWarning: sendRes.warning } : {}),
          customTemplate: Boolean(rule.newCommitPromptTemplate),
        },
      });
    }

    // When onNewCommit is false but a pr_updated hook exists, the head cursor
    // still advances and the hook runs without sending a Feishu/Lark wake-up.
    this.schedulePostHooks({
      rule,
      event: 'pr_updated',
      pr,
      chatId: group.chatId,
      previousHeadSha,
      guard,
    });

    return {
      repo: rule.repo,
      prNumber: pr.number,
      action: sendRes ? 'notify_new_commit' : 'skip_filtered',
      ...(sendRes ? {} : { reason: 'on_new_commit_disabled' }),
      chatId: group.chatId,
    };
  }

  /**
   * Handles PR closure with generation-scoped dedup AND idempotent `closed` state landing:
   * even if the close notification for this (headSha, generation) was already sent,
   * `prGroups[prKey].status` is ALWAYS persisted as `'closed'` so state never diverges.
   */
  private async handlePrClosed(
    rule: RepoRule,
    pr: PullRequestInfo,
    dryRun: boolean,
    guard?: GenerationGuard,
  ): Promise<SyncActionPreview> {
    this.assertGenerationCurrent(guard);
    const prKey = makePrKey(rule.repo, pr.number);
    const state = await this.stateStore.load();
    this.assertGenerationCurrent(guard);

    const group = state.prGroups[prKey];
    if (!group?.chatId) {
      if (group && !dryRun && group.status !== 'closed') {
        await this.markGroupClosedIdempotently(rule.repo, pr.number, pr.headSha, guard);
      }
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: 'skip_filtered',
        reason: 'no_active_group',
      };
    }

    const generation = group.lifecycleGeneration ?? 1;
    const dedupKey = makeEventDedupKey(rule.repo, pr.number, pr.headSha, 'pr_closed', generation);
    const closeAlreadyProcessed = Object.hasOwn(state.processedEvents, dedupKey);
    const alreadyClosed = group.status === 'closed';

    if (dryRun) {
      if (
        rule.autoDismissOnClose === true &&
        !group.dismissedAt &&
        !group.dismissOutcome
      ) {
        return {
          repo: rule.repo,
          prNumber: pr.number,
          action:
            (rule.dismissDelayMinutes ?? DEFAULT_DISMISS_DELAY_MINUTES) > 0
              ? 'schedule_dismiss'
              : 'dismiss_pr_group',
          reason: group.pendingDismissAt ? 'dismiss_already_scheduled' : 'dry_run',
          chatId: group.chatId,
        };
      }
      if (alreadyClosed) {
        return {
          repo: rule.repo,
          prNumber: pr.number,
          action: 'skip_dedup',
          reason: 'already_closed',
          chatId: group.chatId,
        };
      }
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: rule.onPrClosed && !closeAlreadyProcessed ? 'notify_pr_closed' : 'skip_dedup',
        ...(rule.onPrClosed && !closeAlreadyProcessed
          ? {}
          : { reason: closeAlreadyProcessed ? 'close_already_notified' : 'on_pr_closed_disabled' }),
        chatId: group.chatId,
      };
    }

    let notified = false;
    const needsCloseReceipt =
      rule.onPrClosed &&
      !closeAlreadyProcessed &&
      !group.dismissedAt &&
      (!alreadyClosed || rule.autoDismissOnClose === true);
    if (!alreadyClosed || needsCloseReceipt) {
      // The close receipt is deliberately completed BEFORE any delay scheduling or
      // dismiss IPC. Failure leaves dismissal unscheduled and retryable (and a new
      // closure remains active rather than being marked closed).
      if (needsCloseReceipt) {
        this.assertGenerationCurrent(guard);
        const { bridge } = this.ensureClients(state.rateLimits);
        await bridge.sendFollowUpUpdate({
          creatorLarkAppId: group.creatorLarkAppId,
          chatId: group.chatId,
          dedupSeed: dedupKey,
          content: buildPrClosedMessage(pr),
        });
        notified = true;
      }

      this.assertGenerationCurrent(guard);
      const landed = await this.stateStore.update(s => {
        if (guard && !this.isGuardActive(guard)) return false;
        const g = s.prGroups[prKey];
        if (g) {
          g.status = 'closed';
          g.lastHeadSha = pr.headSha;
          g.updatedAt = new Date(this.now()).toISOString();
        }
        if (notified) {
          Object.defineProperty(s.processedEvents, dedupKey, {
            value: new Date(this.now()).toISOString(),
            enumerable: true,
            writable: true,
            configurable: true,
          });
        }
        return true;
      });
      if (!landed) throw new GenerationAbortedError();

      if (notified) {
        await this.stateStore.appendEvent({
          level: 'info',
          kind: 'pr_closed_notified',
          repo: rule.repo,
          prNumber: pr.number,
          chatId: group.chatId,
          message: `Notified group ${group.chatId} that PR was ${pr.merged ? 'merged' : 'closed'}`,
        });
      }
      this.schedulePostHooks({
        rule,
        event: 'pr_closed',
        pr,
        chatId: group.chatId,
        previousHeadSha: group.lastHeadSha,
        guard,
      });
    }

    if (rule.autoDismissOnClose === true) {
      const dismissal = await this.scheduleDismissForClosedGroup(rule, pr.number, guard);
      if (dismissal.kind === 'scheduled') {
        const delayed = (rule.dismissDelayMinutes ?? DEFAULT_DISMISS_DELAY_MINUTES) > 0;
        return {
          repo: rule.repo,
          prNumber: pr.number,
          action: delayed ? 'schedule_dismiss' : 'dismiss_pr_group',
          ...(dismissal.result?.status
            ? { reason: dismissal.result.status }
            : { reason: delayed ? 'delayed' : 'completed' }),
          chatId: group.chatId,
        };
      }
      if (notified) {
        return {
          repo: rule.repo,
          prNumber: pr.number,
          action: 'notify_pr_closed',
          chatId: group.chatId,
        };
      }
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: 'skip_dedup',
        reason:
          dismissal.kind === 'existing'
            ? 'dismiss_already_scheduled'
            : dismissal.reason,
        chatId: group.chatId,
      };
    }

    if (notified) {
      return {
        repo: rule.repo,
        prNumber: pr.number,
        action: 'notify_pr_closed',
        chatId: group.chatId,
      };
    }
    return {
      repo: rule.repo,
      prNumber: pr.number,
      action: 'skip_dedup',
      reason: alreadyClosed
        ? 'already_closed'
        : closeAlreadyProcessed
          ? 'close_already_notified'
          : 'on_pr_closed_disabled',
      chatId: group.chatId,
    };
  }

  /**
   * Authoritative repository poll:
   * - Captures `pollGen` + `AbortSignal` so hot-reloading active->dormant aborts
   *   in-flight pagination & prevents any post-dormant external calls or state writes.
   * - Validates multi-page repositories across all pages (including legacy state
   *   cold restart inference and 3+ pages).
   * - Syncs closed status for ALL non-closed groups (including `onPrClosed: false`
   *   and `creating`) and never advances ETag on ANY per-PR error or close failure.
   */
  async pollRepo(
    initialRule: RepoRule,
    opts?: { dryRun?: boolean; bypassEtag?: boolean; waitForInFlight?: boolean; allowDisabledDryRun?: boolean },
  ): Promise<SyncActionPreview[]> {
    const repoKey = normalizeRepoKey(initialRule.repo);
    const dryRun = opts?.dryRun === true;

    if (!dryRun) {
      while (true) {
        const existing = this.pollInFlight.get(repoKey);
        if (!existing) break;
        if (!opts?.waitForInFlight) {
          return [];
        }
        await existing.catch(() => {});
      }
    }

    // Re-resolve LIVE rule AFTER waiting for any in-flight poll so disabling the repo
    // during the wait immediately halts rather than using a stale rule snapshot!
    const liveRule = this.findRuleByRepo(repoKey);
    if (!liveRule) {
      return [];
    }
    if (!liveRule.enabled && !(dryRun && opts?.allowDisabledDryRun)) {
      return [];
    }
    const rule = liveRule;

    const pollGen = this.generation;
    const signal = this.generationAbort.signal;
    const pollGuard: GenerationGuard =
      dryRun && opts?.allowDisabledDryRun
        ? { gen: pollGen, signal }
        : { gen: pollGen, repoKey, signal };

    const runPoll = async (): Promise<SyncActionPreview[]> => {
      if (!this.isGenerationCurrent(pollGen, signal)) return [];

      const state = await this.stateStore.load();
      if (!this.isGenerationCurrent(pollGen, signal)) return [];

      const { github } = this.ensureClients(state.rateLimits);
      const [owner, repo] = rule.repo.split('/');
      if (!owner || !repo) {
        return [{ repo: rule.repo, action: 'error', reason: 'invalid_repo_slug' }];
      }

      const repoState = state.repos[repoKey] ?? { knownPrs: {} };
      const currentFilterHash = computeRuleFilterHash(rule);
      const filtersChanged = Boolean(
        repoState.filterHash && repoState.filterHash !== currentFilterHash,
      );
      const hasIncompleteGroups = Object.values(state.prGroups).some(
        g =>
          normalizeRepoKey(g.repo) === repoKey &&
          g.status !== 'closed' &&
          !isPrGroupComplete(g, rule),
      );
      const hasDueAuthorInviteRetry = Object.values(state.prGroups).some(
        g =>
          normalizeRepoKey(g.repo) === repoKey &&
          g.status === 'active' &&
          rule.authorInvite?.enabled === true &&
          isAuthorInviteRetryDue(g.authorInvite, this.now()),
      );

      // Infer previousPageCount from open knownPrs on legacy state.json lacking lastPageCount
      let inferredPageCount = repoState.lastPageCount;
      if (inferredPageCount === undefined) {
        const openKnownCount = Object.values(repoState.knownPrs ?? {}).filter(
          c => c.state === 'open',
        ).length;
        if (openKnownCount >= 100) {
          inferredPageCount = Math.floor(openKnownCount / 100) + 1;
        }
      }

      const useEtag =
        !dryRun &&
        !opts?.bypassEtag &&
        !filtersChanged &&
        !hasIncompleteGroups &&
        !hasDueAuthorInviteRetry &&
        Boolean(repoState.baselineCapturedAt);

      let listRes;
      try {
        listRes = await github.listOpenPullRequests(owner, repo, {
          persistedEtag: useEtag ? repoState.etag : undefined,
          persistedEtagKey: useEtag ? repoState.etagKey : undefined,
          previousPageCount: inferredPageCount,
          previousTruncated: repoState.lastTruncated,
          bypassEtag: !useEtag,
          skipCacheWrite: dryRun,
          expectFreshIfNoPersistedEtag: !dryRun && Boolean(repoState.baselineCapturedAt) && !repoState.etag,
          priority: 'core',
          signal,
        });
      } catch (err) {
        if (isAbortError(err) || !this.isGenerationCurrent(pollGen, signal)) {
          return [];
        }
        await this.persistRateLimits(pollGen);
        if (!this.isGenerationCurrent(pollGen, signal)) return [];
        if (err instanceof GitHubRateLimitPausedError) {
          if (!dryRun) {
            await this.stateStore.update(s => {
              if (!this.isGenerationCurrent(pollGen, signal)) return;
              const r = s.repos[repoKey] ?? { knownPrs: {} };
              r.lastPollAt = new Date(this.now()).toISOString();
              r.lastPollStatus = 'rate_limited';
              r.lastError = err.message;
              s.repos[repoKey] = r;
            });
          }
          return [{ repo: rule.repo, action: 'skip_rate_limited', reason: err.reason }];
        }
        const safeErr = formatSafeError(err, this.registry);
        if (!dryRun) {
          await this.stateStore.update(s => {
            if (!this.isGenerationCurrent(pollGen, signal)) return;
            const r = s.repos[repoKey] ?? { knownPrs: {} };
            r.lastPollAt = new Date(this.now()).toISOString();
            r.lastPollStatus = 'error';
            r.lastError = safeErr;
            s.repos[repoKey] = r;
          });
        }
        return [{ repo: rule.repo, action: 'error', reason: safeErr }];
      }

      if (!this.isGenerationCurrent(pollGen, signal)) return [];
      await this.persistRateLimits(pollGen);
      if (!this.isGenerationCurrent(pollGen, signal)) return [];

      if (listRes.notModified) {
        if (!dryRun) {
          await this.stateStore.update(s => {
            if (!this.isGenerationCurrent(pollGen, signal)) return;
            const r = s.repos[repoKey] ?? { knownPrs: {} };
            r.etag = listRes.etag ?? r.etag;
            r.etagKey = listRes.etagKey;
            r.lastPageCount = listRes.pageCount;
            r.lastTruncated = listRes.truncated;
            r.lastPollAt = new Date(this.now()).toISOString();
            r.lastPollStatus = 'not_modified';
            delete r.lastError;
            s.repos[repoKey] = r;
          });
        }
        return [{ repo: rule.repo, action: 'skip_not_modified', reason: 'etag_304' }];
      }

      // FIRST-RUN BASELINE SNAPSHOT: capture all currently open PRs WITHOUT creating any groups!
      if (!repoState.baselineCapturedAt) {
        if (!this.isGenerationCurrent(pollGen, signal)) return [];
        if (listRes.truncated) {
          await this.stateStore.appendEvent({
            level: 'warn',
            kind: 'baseline_truncated_warning',
            repo: rule.repo,
            message: `Baseline snapshot hit pagination cap (${listRes.pulls.length} open PRs)`,
          });
        }
        const nowIso = new Date(this.now()).toISOString();
        if (!dryRun && this.isGenerationCurrent(pollGen, signal)) {
          await this.stateStore.update(s => {
            if (!this.isGenerationCurrent(pollGen, signal)) return;
            const knownPrs: Record<
              string,
              { headSha: string; draft: boolean; state: 'open' | 'closed'; updatedAt: string }
            > = {};
            for (const pr of listRes.pulls) {
              knownPrs[String(pr.number)] = {
                headSha: pr.headSha,
                draft: pr.draft,
                state: 'open',
                updatedAt: pr.updatedAt || nowIso,
              };
            }
            s.repos[repoKey] = {
              etag: listRes.etag,
              etagKey: listRes.etagKey,
              lastPageCount: listRes.pageCount,
              lastTruncated: listRes.truncated,
              filterHash: currentFilterHash,
              baselineCapturedAt: nowIso,
              lastPollAt: nowIso,
              lastPollStatus: 'baseline',
              knownPrs,
            };
          });
          await this.stateStore.appendEvent({
            level: 'info',
            kind: 'baseline_captured',
            repo: rule.repo,
            message: `Captured initial baseline of ${listRes.pulls.length} open PR(s) without creating groups`,
          });
        }
        return [
          {
            repo: rule.repo,
            action: 'baseline_captured',
            reason: `captured_${listRes.pulls.length}_open_prs`,
          },
        ];
      }

      // Normal incremental poll after baseline
      const actions: SyncActionPreview[] = [];
      const failedPrNumbers = new Set<number>();
      const deferredPrNumbers = new Set<number>();
      let firstErrorReason: string | undefined;
      const openNumbers = new Set<number>();

      // FIFO fairness: GitHub lists PRs newest/updated-first, which let freshly
      // updated PRs consume the hourly creation quota while older open PRs starve.
      // Scan oldest-created first (PR number breaks identical timestamps). Every
      // per-PR case is independent, so notifications/cleanup keep their semantics.
      const orderedPulls = [...listRes.pulls].sort(comparePrCreationOrder);
      // Persisted filter-skip markers carried into this poll, keyed by PR number.
      // The value is the skip snapshot used for relaxation-proof re-evaluation;
      // entries are removed when the PR gets a group or its lifecycle transition
      // is owned by another trigger (Case 3).
      const filterSkipByNumber = new Map<number, FilterSkipInfo>();
      for (const pr of orderedPulls) {
        const cursor = repoState.knownPrs[String(pr.number)];
        if (cursor?.filteredOut === true && cursor.filterSkip) {
          filterSkipByNumber.set(pr.number, cursor.filterSkip);
        }
      }

      const runQueuedPr = async (
        prNumber: number,
        fn: (guard: GenerationGuard) => Promise<SyncActionPreview>,
      ): Promise<SyncActionPreview | undefined> => {
        if (!this.isGenerationCurrent(pollGen, signal)) return undefined;
        if (dryRun) {
          try {
            const action = await fn(pollGuard);
            actions.push(action);
            return action;
          } catch (err) {
            if (isAbortError(err) || !this.isGenerationCurrent(pollGen, signal)) return undefined;
            throw err;
          }
        }
        const prKey = makePrKey(rule.repo, prNumber);
        try {
          const action = await this.queue.enqueue(prKey, async taskSignal => {
            const combinedGuard: GenerationGuard = { gen: pollGen, repoKey, signal: taskSignal };
            this.assertGenerationCurrent(combinedGuard);
            return fn(combinedGuard);
          });
          if (this.isGenerationCurrent(pollGen, signal)) {
            if (action.action === 'skip_rate_limited') {
              deferredPrNumbers.add(prNumber);
            }
            actions.push(action);
          }
          return action;
        } catch (err) {
          if (isAbortError(err) || !this.isGenerationCurrent(pollGen, signal)) return undefined;
          const reason = formatSafeError(err, this.registry);
          if (isGitHubRateLimitError(err)) {
            deferredPrNumbers.add(prNumber);
            const rateAction: SyncActionPreview = {
              repo: rule.repo,
              prNumber,
              action: 'skip_rate_limited',
              reason: err instanceof GitHubRateLimitPausedError ? err.reason : reason,
            };
            actions.push(rateAction);
            return rateAction;
          }
          failedPrNumbers.add(prNumber);
          if (!firstErrorReason) firstErrorReason = reason;
          const errorAction: SyncActionPreview = {
            repo: rule.repo,
            prNumber,
            action: 'error',
            reason,
          };
          actions.push(errorAction);
          return errorAction;
        }
      };

      for (const pr of orderedPulls) {
        if (!this.isGenerationCurrent(pollGen, signal)) return [];
        openNumbers.add(pr.number);
        const prevCursor = repoState.knownPrs[String(pr.number)];
        const prKey = makePrKey(rule.repo, pr.number);
        const existingGroup = state.prGroups[prKey];

        // A group record means the PR is no longer pending purely on filters.
        if (existingGroup) {
          filterSkipByNumber.delete(pr.number);
        }

        // Case 0: Closed PR or closed group reopened!
        if (prevCursor?.state === 'closed' || existingGroup?.status === 'closed') {
          const reopenAction = await runQueuedPr(pr.number, g =>
            this.handlePrReopened(rule, pr, dryRun, g),
          );
          if (reopenAction?.action === 'skip_filtered') {
            // handlePrReopened selects the applicable trigger (opened or
            // ready_for_review). Trigger-disabled outcomes return no info and
            // leave any seeded marker untouched (preserve semantics).
            const reopenTrigger = selectDiscoveryTrigger(rule, pr);
            const info = reopenTrigger
              ? buildFilterSkipInfo(rule, pr, reopenTrigger, reopenAction.reason)
              : undefined;
            if (info) filterSkipByNumber.set(pr.number, info);
          } else if (reopenAction && reopenAction.action !== 'skip_rate_limited') {
            filterSkipByNumber.delete(pr.number);
          }
          continue;
        }

        // Case 1: Incomplete crash-interrupted or unfinished group -> resume immediately
        if (existingGroup && !isPrGroupComplete(existingGroup, rule)) {
          await runQueuedPr(pr.number, g =>
            this.handleGroupTrigger(rule, pr, 'opened', dryRun, undefined, g),
          );
          filterSkipByNumber.delete(pr.number);
          continue;
        }

        // Case 2: Newly discovered PR since baseline
        if (!prevCursor) {
          const trigger = selectDiscoveryTrigger(rule, pr);
          if (!trigger) {
            // No enabled trigger applies to this PR state (e.g. a draft under
            // ready_for_review-only). Do NOT persist a re-enqueue marker: the
            // draft->ready transition (Case 3) owns the future decision.
            const openedMatch = evaluateRepoRule(rule, pr, 'opened');
            actions.push({
              repo: rule.repo,
              prNumber: pr.number,
              action: 'skip_filtered',
              reason: openedMatch.reason ?? 'trigger_not_enabled',
            });
            continue;
          }
          const match = evaluateRepoRule(rule, pr, trigger);
          if (!match.matched) {
            const info = buildFilterSkipInfo(rule, pr, trigger, match.reason);
            if (info) filterSkipByNumber.set(pr.number, info);
            actions.push({
              repo: rule.repo,
              prNumber: pr.number,
              action: 'skip_filtered',
              reason: match.reason,
            });
          } else {
            const createAction = await runQueuedPr(pr.number, g =>
              this.handleGroupTrigger(rule, pr, trigger, dryRun, undefined, g),
            );
            if (createAction?.action !== 'skip_rate_limited') {
              filterSkipByNumber.delete(pr.number);
            }
          }
          continue;
        }

        // Case 3: Draft -> ready_for_review transition (even for baseline drafts!)
        if (prevCursor.draft && !pr.draft) {
          const match = evaluateRepoRule(rule, pr, 'ready_for_review');
          if (match.matched) {
            const readyAction = await runQueuedPr(pr.number, g =>
              this.handleGroupTrigger(rule, pr, 'ready_for_review', dryRun, undefined, g),
            );
            if (readyAction?.action !== 'skip_rate_limited') {
              filterSkipByNumber.delete(pr.number);
            }
          } else if (isTriggerDisabledReason(match.reason)) {
            // ready_for_review is not enabled: this lifecycle transition is not a
            // creation event. Clear any stale draft-era marker so an unrelated
            // rule hash change cannot retroactively create via another trigger.
            filterSkipByNumber.delete(pr.number);
            actions.push({
              repo: rule.repo,
              prNumber: pr.number,
              action: 'skip_filtered',
              reason: match.reason,
            });
          } else {
            // Real filter rejection under the enabled ready_for_review trigger;
            // record it with the trigger so a genuine relaxation can re-enqueue.
            const info = buildFilterSkipInfo(rule, pr, 'ready_for_review', match.reason);
            if (info) filterSkipByNumber.set(pr.number, info);
            actions.push({
              repo: rule.repo,
              prNumber: pr.number,
              action: 'skip_filtered',
              reason: match.reason,
            });
          }
          continue;
        }

        // Case 2b: PR explicitly skipped by a creation filter (filterSkip marker).
        // Re-evaluate only when creation-relevant rule fields changed AND the same
        // PR state captured at skip time now passes under the recorded trigger.
        // This proves the rule genuinely relaxed the skip condition; unrelated
        // behavior-only hash changes and PR lifecycle changes cannot trigger it.
        const skipInfo = prevCursor.filteredOut === true ? prevCursor.filterSkip : undefined;
        if (skipInfo && !existingGroup) {
          const matcherHash = computeRuleMatcherHash(rule);
          if (skipInfo.matcherHash !== matcherHash) {
            const snapshotMatch = evaluateRepoRule(rule, skipInfo.pr, skipInfo.trigger);
            const liveMatch = evaluateRepoRule(rule, pr, skipInfo.trigger);
            if (snapshotMatch.matched && liveMatch.matched) {
              const reenqueueAction = await runQueuedPr(pr.number, g =>
                this.handleGroupTrigger(
                  rule,
                  pr,
                  skipInfo.trigger,
                  dryRun,
                  undefined,
                  g,
                ),
              );
              if (reenqueueAction?.action !== 'skip_rate_limited') {
                filterSkipByNumber.delete(pr.number);
              }
            }
          }
          // Always consume this PR here: without a genuine relaxation there is no
          // action and the marker is retained for a future relevant change.
          continue;
        }

        // Case 4: New head on an active PR group. Model notification remains
        // optional; pr_updated postHooks can independently track this head.
        if (
          (rule.onNewCommit || this.hasEnabledPostHook(rule, 'pr_updated')) &&
          existingGroup?.status === 'active' &&
          existingGroup.lastHeadSha !== pr.headSha
        ) {
          await runQueuedPr(pr.number, g =>
            this.handleNewCommit(rule, pr, existingGroup.lastHeadSha, dryRun, g),
          );
          filterSkipByNumber.delete(pr.number);
          continue;
        }

        // Case 5: A transient group-setup invite failure retries on the normal polling cadence,
        // even for a single-commit PR. The bridge rechecks eligibility under the per-PR lock.
        if (
          !dryRun &&
          existingGroup?.status === 'active' &&
          rule.authorInvite?.enabled === true &&
          isAuthorInviteRetryDue(existingGroup.authorInvite, this.now())
        ) {
          await runQueuedPr(pr.number, g =>
            this.handlePeriodicAuthorInviteRetry(rule, pr, existingGroup, g),
          );
          filterSkipByNumber.delete(pr.number);
        }
      }

      // Case 6: ALL non-closed groups missing from a non-truncated open PR scan
      // (keeps prGroups in sync even when onPrClosed is false or group was stuck in creating!)
      if (!listRes.truncated && this.isGenerationCurrent(pollGen, signal)) {
        for (const group of Object.values(state.prGroups)) {
          if (!this.isGenerationCurrent(pollGen, signal)) return [];
          if (
            normalizeRepoKey(group.repo) !== repoKey ||
            group.status === 'closed' ||
            openNumbers.has(group.prNumber)
          ) {
            continue;
          }
          try {
            const latestPr = await github.getPullRequest(owner, repo, group.prNumber, {
              priority: 'non_core',
              signal,
            });
            if (!this.isGenerationCurrent(pollGen, signal)) return [];
            if (latestPr.state === 'closed') {
              if (
                group.chatId &&
                (rule.autoDismissOnClose === true ||
                  (rule.onPrClosed && group.status === 'active'))
              ) {
                await runQueuedPr(group.prNumber, g =>
                  this.handlePrClosed(rule, latestPr, dryRun, g),
                );
              } else if (!dryRun) {
                await this.markGroupClosedIdempotently(
                  rule.repo,
                  group.prNumber,
                  latestPr.headSha,
                  pollGuard,
                );
                if (group.chatId) {
                  this.schedulePostHooks({
                    rule,
                    event: 'pr_closed',
                    pr: latestPr,
                    chatId: group.chatId,
                    previousHeadSha: group.lastHeadSha,
                    guard: pollGuard,
                  });
                }
              }
            }
          } catch (err) {
            if (isAbortError(err) || !this.isGenerationCurrent(pollGen, signal)) return [];
            const reason = formatSafeError(err, this.registry);
            failedPrNumbers.add(group.prNumber);
            if (!firstErrorReason) firstErrorReason = reason;
            if (err instanceof GitHubRateLimitPausedError) {
              actions.push({
                repo: rule.repo,
                prNumber: group.prNumber,
                action: 'skip_rate_limited',
                reason: err.reason,
              });
            } else {
              actions.push({
                repo: rule.repo,
                prNumber: group.prNumber,
                action: 'error',
                reason,
              });
            }
          }
        }
      }

      if (!this.isGenerationCurrent(pollGen, signal)) return [];

      // Persist updated repo cursor & ETag ONLY cleanly:
      // If ANY PR task failed OR was deferred (e.g. hourly group-creation cap / rate limit),
      // DO NOT advance ETag and DO NOT mark those PRs in knownPrs so they retry cleanly!
      if (!dryRun) {
        const hadPrError = failedPrNumbers.size > 0;
        const hadDeferred = deferredPrNumbers.size > 0;
        const shouldHoldEtag = hadPrError || hadDeferred;
        const nowIso = new Date(this.now()).toISOString();
        if (shouldHoldEtag) {
          github.clearEtagCache();
        }
        await this.stateStore.update(s => {
          if (!this.isGenerationCurrent(pollGen, signal)) return;
          const r = s.repos[repoKey] ?? { knownPrs: {} };
          if (!shouldHoldEtag) {
            r.etag = listRes.etag;
            r.etagKey = listRes.etagKey;
            r.lastPageCount = listRes.pageCount;
            r.lastTruncated = listRes.truncated;
            r.lastPollStatus = 'ok';
            delete r.lastError;
          } else {
            delete r.etag;
            delete r.etagKey;
            r.lastPageCount = listRes.pageCount;
            r.lastTruncated = listRes.truncated;
            if (hadPrError) {
              r.lastPollStatus = 'error';
              r.lastError = firstErrorReason ?? 'one or more PR actions failed';
            } else {
              r.lastPollStatus = 'rate_limited';
              r.lastError = 'deferred PR(s) pending hourly group creation cap or rate limit';
            }
          }
          // Advance the filter hash only when the poll fully settled. If a PR was
          // deferred/failed (e.g. hourly creation cap while re-enqueueing a
          // filteredOut PR), keep the previous hash so filtersChanged stays true
          // on the next poll and Case 2b retries the still-pending candidates
          // instead of treating their marker cursors as settled.
          if (!shouldHoldEtag) {
            r.filterHash = currentFilterHash;
          }
          r.lastPollAt = nowIso;

          const nextKnown: typeof r.knownPrs = { ...r.knownPrs };
          for (const pr of orderedPulls) {
            if (failedPrNumbers.has(pr.number) || deferredPrNumbers.has(pr.number)) continue;
            const skip = filterSkipByNumber.get(pr.number);
            nextKnown[String(pr.number)] = {
              headSha: pr.headSha,
              draft: pr.draft,
              state: 'open',
              updatedAt: pr.updatedAt || nowIso,
              // Persist the filter-skip marker + trigger/snapshot so a genuine
              // rule relaxation can re-enqueue this PR. Absent for normal/baseline.
              ...(skip ? { filteredOut: true as const, filterSkip: skip } : {}),
            };
          }
          if (!listRes.truncated) {
            for (const [numStr, cur] of Object.entries(nextKnown)) {
              const num = Number(numStr);
              if (
                !openNumbers.has(num) &&
                !failedPrNumbers.has(num) &&
                !deferredPrNumbers.has(num) &&
                cur.state === 'open'
              ) {
                nextKnown[numStr] = { ...cur, state: 'closed', updatedAt: nowIso };
              }
            }
          }
          r.knownPrs = nextKnown;
          s.repos[repoKey] = r;
        });
      }

      return actions;
    };

    if (dryRun) {
      return runPoll();
    }

    const promise = runPoll().finally(() => {
      if (this.pollInFlight.get(repoKey) === promise) {
        this.pollInFlight.delete(repoKey);
      }
    });
    this.pollInFlight.set(repoKey, promise);
    return promise;
  }

  async sync(opts?: { repo?: string; dryRun?: boolean }): Promise<SyncResult> {
    const dryRun = opts?.dryRun === true;
    const syncGen = this.generation;
    const initialRepoKeys = opts?.repo
      ? [normalizeRepoKey(opts.repo)]
      : this.getEnabledRules().map(r => normalizeRepoKey(r.repo));

    if (opts?.repo && !this.findRuleByRepo(opts.repo)) {
      return {
        ok: false,
        dryRun,
        mode: this.getMode(),
        actions: [],
        errors: [`No configured rule found for repository "${opts.repo}"`],
      };
    }
    if (initialRepoKeys.length === 0) {
      return {
        ok: true,
        dryRun,
        mode: this.getMode(),
        actions: [],
        errors: [],
      };
    }

    const actions: SyncActionPreview[] = [];
    const errors: string[] = [];

    for (const repoKey of initialRepoKeys) {
      // Re-resolve current rule & enabled state BEFORE every repo iteration (never reuse stale snapshots!)
      const liveRule = this.findRuleByRepo(repoKey);
      if (!liveRule) continue;
      if (!liveRule.enabled && !(dryRun && opts?.repo)) continue;
      if (!opts?.repo && this.generation !== syncGen && this.getEnabledRules().length === 0) {
        break;
      }

      try {
        const repoActions = await this.pollRepo(liveRule, {
          dryRun,
          bypassEtag: dryRun,
          waitForInFlight: true,
          allowDisabledDryRun: Boolean(opts?.repo),
        });
        actions.push(...repoActions);
        for (const a of repoActions) {
          if (a.action === 'error' && a.reason) {
            errors.push(`${liveRule.repo}: ${a.reason}`);
          }
        }
      } catch (err) {
        errors.push(`${liveRule.repo}: ${formatSafeError(err, this.registry)}`);
      }
    }

    return {
      ok: errors.length === 0,
      dryRun,
      mode: this.getMode(),
      actions,
      errors,
    };
  }

  /**
   * Preview or explicitly reclaim tracked groups whose GitHub PR is still closed.
   * Defaults to dry-run. Unlike automatic close handling, this explicit operator
   * action also works for legacy groups when autoDismissOnClose is currently off.
   */
  async dismissClosed(opts?: { repo?: string; dryRun?: boolean }): Promise<DismissClosedResult> {
    const dryRun = opts?.dryRun !== false;
    const items: DismissClosedItem[] = [];
    const errors: string[] = [];
    let state;
    try {
      if (opts?.repo) validateRepoSlug(opts.repo);
      state = await this.stateStore.load();
    } catch (err) {
      const error = formatSafeError(err, this.registry);
      return {
        ok: false,
        dryRun,
        items: [],
        summary: { scanned: 0, wouldDismiss: 0, dismissed: 0, skipped: 0, failed: 1 },
        errors: [error],
      };
    }
    const repoKey = opts?.repo ? normalizeRepoKey(opts.repo) : undefined;
    const candidates = Object.values(state.prGroups)
      .filter(
        group =>
          group.status === 'closed' &&
          Boolean(group.chatId) &&
          !group.dismissedAt &&
          (!repoKey || normalizeRepoKey(group.repo) === repoKey),
      )
      .sort((a, b) => a.repo.localeCompare(b.repo) || a.prNumber - b.prNumber);
    const { github, bridge } = this.ensureClients(state.rateLimits);

    for (const group of candidates) {
      const rule = this.findRuleByRepo(group.repo);
      if (!rule) {
        items.push({
          repo: group.repo,
          prNumber: group.prNumber,
          chatId: group.chatId,
          action: 'skipped',
          reason: 'no_repo_rule',
        });
        continue;
      }
      if (dryRun) {
        try {
          const [owner, repo] = rule.repo.split('/');
          if (!owner || !repo) throw new Error('Invalid repository slug');
          const pr = await github.getPullRequest(owner, repo, group.prNumber, {
            priority: 'non_core',
            bypassPauseCheck: true,
          });
          const worktreePreview =
            pr.state === 'closed'
              ? await bridge.previewDismissWorktrees({ rule, group })
              : undefined;
          items.push({
            repo: group.repo,
            prNumber: group.prNumber,
            chatId: group.chatId,
            action: pr.state === 'closed' ? 'would_dismiss' : 'skipped',
            keepChat: rule.keepChatOnDismiss === true,
            ...(pr.state === 'closed' ? {} : { reason: 'pr_reopened' }),
            ...(worktreePreview ? { worktreePreview } : {}),
          });
        } catch (err) {
          const error = formatSafeError(err, this.registry);
          items.push({
            repo: group.repo,
            prNumber: group.prNumber,
            chatId: group.chatId,
            action: 'failed',
            reason: error,
          });
          errors.push(`${group.repo}#${group.prNumber}: ${error}`);
        }
        continue;
      }

      const pendingAt = new Date(this.now()).toISOString();
      const scheduled = await this.stateStore.update(s => {
        const cur = s.prGroups[makePrKey(group.repo, group.prNumber)];
        if (!cur || cur.status !== 'closed' || !cur.chatId || cur.dismissedAt) return null;
        const generation = cur.lifecycleGeneration ?? 1;
        cur.pendingDismissAt = pendingAt;
        cur.pendingDismissGeneration = generation;
        cur.dismissNextAttemptAt = pendingAt;
        cur.dismissAttemptCount = 0;
        delete cur.dismissLastAttemptAt;
        delete cur.dismissOutcome;
        delete cur.dismissTargetSessionIds;
        cur.updatedAt = pendingAt;
        return { generation, chatId: cur.chatId };
      });
      if (!scheduled) {
        items.push({
          repo: group.repo,
          prNumber: group.prNumber,
          chatId: group.chatId,
          action: 'skipped',
          reason: 'group_changed',
        });
        continue;
      }
      await this.stateStore.appendEvent({
        level: 'info',
        kind: 'pr_group_dismiss_scheduled',
        repo: group.repo,
        prNumber: group.prNumber,
        chatId: scheduled.chatId,
        message: `Scheduled explicit manual dismiss for closed PR group ${scheduled.chatId}`,
        details: {
          trigger: 'manual_dismiss_closed',
          generation: scheduled.generation,
          delayMinutes: 0,
          pendingDismissAt: pendingAt,
          cleanupWorktrees: rule.cleanupWorktreesOnDismiss ?? DEFAULT_CLEANUP_WORKTREES_ON_DISMISS,
        },
      });

      try {
        const result = await this.queue.enqueue(
          makePrKey(group.repo, group.prNumber),
          async () =>
            this.executeDismissTask(rule, group.prNumber, {
              manual: true,
              maxAttempts: 1,
            }),
        );
        if (result.status === 'dismissed' || result.status === 'closed') {
          items.push({
            repo: group.repo,
            prNumber: group.prNumber,
            chatId: group.chatId,
            action: 'dismissed',
            keepChat: rule.keepChatOnDismiss === true,
            ...(result.outcome ? { dismissOutcome: result.outcome } : {}),
          });
        } else if (
          result.status === 'already_dismissed' ||
          result.status === 'cancelled'
        ) {
          items.push({
            repo: group.repo,
            prNumber: group.prNumber,
            chatId: group.chatId,
            action: 'skipped',
            keepChat: rule.keepChatOnDismiss === true,
            reason: result.reason ?? result.status,
            ...(result.outcome ? { dismissOutcome: result.outcome } : {}),
          });
        } else {
          const reason = result.outcome?.error ?? result.reason ?? result.status;
          items.push({
            repo: group.repo,
            prNumber: group.prNumber,
            chatId: group.chatId,
            action: 'failed',
            keepChat: rule.keepChatOnDismiss === true,
            reason,
            ...(result.outcome ? { dismissOutcome: result.outcome } : {}),
          });
          errors.push(`${group.repo}#${group.prNumber}: ${reason}`);
        }
      } catch (err) {
        const error = formatSafeError(err, this.registry);
        items.push({
          repo: group.repo,
          prNumber: group.prNumber,
          chatId: group.chatId,
          action: 'failed',
          reason: error,
        });
        errors.push(`${group.repo}#${group.prNumber}: ${error}`);
      }
    }

    const summary = {
      scanned: candidates.length,
      wouldDismiss: items.filter(item => item.action === 'would_dismiss').length,
      dismissed: items.filter(item => item.action === 'dismissed').length,
      skipped: items.filter(item => item.action === 'skipped').length,
      failed: items.filter(item => item.action === 'failed').length,
    };
    return { ok: errors.length === 0, dryRun, items, summary, errors };
  }

  /**
   * Explicit manual PR trigger (`github:open-pr owner/repo#N [--dry-run]` or Dashboard action).
   * Explicitly allowed to backfill pre-existing baseline PRs AND resume incomplete
   * groups (e.g. unverified kickoff or unset top notice) without creating a duplicate group!
   */
  async openPr(opts: {
    repo: string;
    prNumber: number;
    dryRun?: boolean;
  }): Promise<OpenPrResult> {
    const dryRun = opts.dryRun === true;
    let canonicalRepo: string;
    try {
      canonicalRepo = validateRepoSlug(opts.repo);
    } catch (err) {
      return {
        ok: false,
        dryRun,
        repo: opts.repo,
        prNumber: opts.prNumber,
        action: 'error',
        error: formatSafeError(err, this.registry),
      };
    }

    if (!Number.isSafeInteger(opts.prNumber) || opts.prNumber < 1) {
      return {
        ok: false,
        dryRun,
        repo: canonicalRepo,
        prNumber: opts.prNumber,
        action: 'error',
        error: 'PR number must be a positive safe integer',
      };
    }

    const rule = this.findRuleByRepo(canonicalRepo);
    if (!rule) {
      return {
        ok: false,
        dryRun,
        repo: canonicalRepo,
        prNumber: opts.prNumber,
        action: 'error',
        error: `No repository rule configured for ${canonicalRepo}`,
      };
    }

    if (!rule.creatorBotAppId) {
      return {
        ok: false,
        dryRun,
        repo: canonicalRepo,
        prNumber: opts.prNumber,
        action: 'error',
        error: `Repository rule ${canonicalRepo} has no creatorBotAppId configured`,
      };
    }

    try {
      const state = await this.stateStore.load();
      const { github, bridge } = this.ensureClients(state.rateLimits);
      const [owner, repo] = canonicalRepo.split('/');
      const pr = await github.getPullRequest(owner!, repo!, opts.prNumber, {
        priority: 'core',
        bypassPauseCheck: true,
      });
      await this.persistRateLimits();

      const prKey = makePrKey(rule.repo, pr.number);
      const repoKey = normalizeRepoKey(rule.repo);
      const existing = state.prGroups[prKey];
      const groupName = renderSafeGroupName(rule.groupNameTemplate, pr);

      if (isPrGroupComplete(existing, rule)) {
        return {
          ok: true,
          dryRun,
          repo: rule.repo,
          prNumber: pr.number,
          action: 'already_active',
          chatId: existing!.chatId,
          shareLink: existing!.shareLink ?? null,
          kickoffMessageId: existing!.kickoffMessageId ?? null,
          kickoffVerified: existing!.kickoffVerified,
          topNoticeSet: existing!.topNoticeSet,
          shareLinkPosted: existing!.shareLinkPosted,
          ...(existing!.authorInvite ? { authorInvite: existing!.authorInvite } : {}),
          groupName: existing!.groupName,
        };
      }

      if (dryRun) {
        return {
          ok: true,
          dryRun: true,
          repo: rule.repo,
          prNumber: pr.number,
          action: existing ? 'would_resume' : 'would_create',
          ...(existing?.chatId ? { chatId: existing.chatId } : {}),
          groupName,
          kickoffPreview: buildKickoffPrompt(rule.kickoffPromptTemplate, pr, {
            metadataMode: rule.metadataMode,
          }),
        };
      }

      return await this.queue.enqueue<OpenPrResult>(prKey, async () => {
        const orchestrated = await bridge.ensurePrReviewGroup({
          rule,
          pr,
          githubClient: github,
        });
        const finalGen = orchestrated.record.lifecycleGeneration ?? 1;
        await this.stateStore.markEventProcessed(
          rule.repo,
          pr.number,
          pr.headSha,
          'manual_open',
          finalGen,
        );
        // Sync knownPrs & invalidate repo ETag so subsequent polls do not get a stale 304
        // or spuriously re-trigger reopen on a reactivated PR!
        await this.stateStore.update(s => {
          const r = s.repos[repoKey] ?? { knownPrs: {} };
          r.knownPrs[String(pr.number)] = {
            headSha: pr.headSha,
            draft: pr.draft,
            state: pr.state,
            updatedAt: pr.updatedAt || new Date(this.now()).toISOString(),
          };
          delete r.etag;
          delete r.etagKey;
          s.repos[repoKey] = r;
        });
        this.githubClient?.clearEtagCache();
        this.schedulePostHooks({
          rule,
          event: 'group_created',
          pr,
          chatId: orchestrated.record.chatId!,
          previousHeadSha: existing?.lastHeadSha ?? '',
        });

        return {
          ok: true,
          dryRun: false,
          repo: rule.repo,
          prNumber: pr.number,
          action: orchestrated.reusedExisting ? 'resumed' : 'created',
          chatId: orchestrated.record.chatId,
          shareLink: orchestrated.record.shareLink ?? null,
          kickoffMessageId: orchestrated.record.kickoffMessageId ?? null,
          kickoffVerified: orchestrated.record.kickoffVerified,
          topNoticeSet: orchestrated.record.topNoticeSet,
          shareLinkPosted: orchestrated.record.shareLinkPosted,
          ...(orchestrated.record.authorInvite ? { authorInvite: orchestrated.record.authorInvite } : {}),
          groupName: orchestrated.record.groupName,
        };
      });
    } catch (err) {
      return {
        ok: false,
        dryRun,
        repo: canonicalRepo,
        prNumber: opts.prNumber,
        action: 'error',
        error: formatSafeError(err, this.registry),
      };
    }
  }

  /**
   * Safely adopts a single pre-existing Feishu/Lark PR review group into plugin state
   * (`botmux github:adopt-group <owner/repo#N> <oc_chatId> [--dry-run] [--json]`):
   * - Validates repo matches a configured rule, chatId has valid `oc_...` format and
   *   actually exists in creator bot's `listCreatorGroups` (prevents forged / non-member chatId).
   * - Fetches current PR headSha/state/draft from GitHub and atomically writes
   *   `state.prGroups[prKey]` (with `adopted: true` and completion flags so no duplicate
   *   kickoff/top-notice/PR-comment is ever posted) plus `state.repos[repoKey].knownPrs[N]`.
   * - `--dry-run` performs zero writes to `state.json` or `events.jsonl` and sends zero messages.
   */
  async adoptGroup(opts: {
    repo: string;
    prNumber: number;
    chatId: string;
    dryRun?: boolean;
  }): Promise<AdoptGroupResult> {
    const dryRun = opts.dryRun === true;
    const rawChatId = typeof opts.chatId === 'string' ? opts.chatId.trim() : '';

    let canonicalRepo: string;
    try {
      canonicalRepo = validateRepoSlug(opts.repo);
    } catch (err) {
      return {
        ok: false,
        dryRun,
        repo: opts.repo,
        prNumber: opts.prNumber,
        chatId: rawChatId,
        action: 'error',
        error: formatSafeError(err, this.registry),
      };
    }

    if (!Number.isSafeInteger(opts.prNumber) || opts.prNumber < 1) {
      return {
        ok: false,
        dryRun,
        repo: canonicalRepo,
        prNumber: opts.prNumber,
        chatId: rawChatId,
        action: 'error',
        error: 'PR number must be a positive safe integer',
      };
    }

    if (!CHAT_ID_RE.test(rawChatId)) {
      return {
        ok: false,
        dryRun,
        repo: canonicalRepo,
        prNumber: opts.prNumber,
        chatId: rawChatId,
        action: 'error',
        error: `Invalid chatId "${rawChatId}" (expected oc_...)`,
      };
    }

    const rule = this.findRuleByRepo(canonicalRepo);
    if (!rule) {
      return {
        ok: false,
        dryRun,
        repo: canonicalRepo,
        prNumber: opts.prNumber,
        chatId: rawChatId,
        action: 'error',
        error: `No repository rule configured for ${canonicalRepo}`,
      };
    }
    if (!rule.creatorBotAppId) {
      return {
        ok: false,
        dryRun,
        repo: canonicalRepo,
        prNumber: opts.prNumber,
        chatId: rawChatId,
        action: 'error',
        error: `Repository rule ${canonicalRepo} has no creatorBotAppId configured`,
      };
    }

    try {
      const state = await this.stateStore.load();
      const { github, bridge } = this.ensureClients(state.rateLimits);

      const listed = await bridge.listCreatorGroups(rule.creatorBotAppId);
      if (!listed) {
        return {
          ok: false,
          dryRun,
          repo: rule.repo,
          prNumber: opts.prNumber,
          chatId: rawChatId,
          action: 'error',
          error: `Creator bot daemon IPC is unavailable for ${rule.creatorBotAppId}; cannot verify chatId membership`,
        };
      }

      const matchedGroup = listed.groups.find(g => g.chatId === rawChatId);
      if (!matchedGroup) {
        return {
          ok: false,
          dryRun,
          repo: rule.repo,
          prNumber: opts.prNumber,
          chatId: rawChatId,
          action: 'error',
          error: `Chat ID ${rawChatId} was not found in creator bot ${rule.creatorBotAppId} group list`,
        };
      }

      const prKey = makePrKey(rule.repo, opts.prNumber);
      const repoKey = normalizeRepoKey(rule.repo);

      for (const [otherKey, otherGroup] of Object.entries(state.prGroups)) {
        if (otherKey !== prKey && otherGroup.chatId === rawChatId) {
          return {
            ok: false,
            dryRun,
            repo: rule.repo,
            prNumber: opts.prNumber,
            chatId: rawChatId,
            action: 'conflict',
            reason: 'chat_already_bound_to_other_pr',
            error: `Chat ID ${rawChatId} is already tracked by another PR (${otherKey})`,
          };
        }
      }

      const existing = state.prGroups[prKey];
      if (existing?.status === 'creating' && existing.createAttempt?.outcomeUnknown) {
        return {
          ok: false,
          dryRun,
          repo: rule.repo,
          prNumber: opts.prNumber,
          chatId: rawChatId,
          action: 'conflict',
          reason: 'group_creation_in_progress',
          error: `${prKey} has an in-flight group creation with unknown outcome; refusing to overwrite`,
        };
      }
      if (existing?.chatId && existing.chatId !== rawChatId) {
        return {
          ok: false,
          dryRun,
          repo: rule.repo,
          prNumber: opts.prNumber,
          chatId: rawChatId,
          existingChatId: existing.chatId,
          action: 'conflict',
          reason: 'pr_already_tracked_different_chat',
          error: `${prKey} is already tracked with a different chatId (${existing.chatId})`,
        };
      }

      const [owner, repo] = canonicalRepo.split('/');
      const pr = await github.getPullRequest(owner!, repo!, opts.prNumber, {
        priority: 'core',
        bypassPauseCheck: true,
      });

      const groupName =
        matchedGroup.name?.trim() || renderSafeGroupName(rule.groupNameTemplate, pr);

      if (
        existing &&
        existing.chatId === rawChatId &&
        ((pr.state === 'open' && isPrGroupComplete(existing, rule)) ||
          (pr.state === 'closed' && existing.status === 'closed'))
      ) {
        return {
          ok: true,
          dryRun,
          repo: rule.repo,
          prNumber: pr.number,
          chatId: rawChatId,
          groupName: existing.groupName,
          headSha: existing.lastHeadSha,
          prState: pr.state,
          draft: pr.draft,
          action: 'already_adopted',
          reason: 'already_tracked_same_chat',
        };
      }

      if (dryRun) {
        return {
          ok: true,
          dryRun: true,
          repo: rule.repo,
          prNumber: pr.number,
          chatId: rawChatId,
          groupName,
          headSha: pr.headSha,
          prState: pr.state,
          draft: pr.draft,
          action: 'would_adopt',
        };
      }

      return await this.queue.enqueue<AdoptGroupResult>(prKey, async () => {
        const nowIso = new Date(this.now()).toISOString();
        const outcome = await this.stateStore.update<
          | { kind: 'conflict'; reason: string; error: string; existingChatId?: string }
          | { kind: 'already_adopted'; groupName: string; headSha: string }
          | { kind: 'adopted'; groupName: string }
        >(s => {
          for (const [otherKey, otherGroup] of Object.entries(s.prGroups)) {
            if (otherKey !== prKey && otherGroup.chatId === rawChatId) {
              return {
                kind: 'conflict',
                reason: 'chat_already_bound_to_other_pr',
                error: `Chat ID ${rawChatId} is already tracked by another PR (${otherKey})`,
              };
            }
          }
          const cur = s.prGroups[prKey];
          if (cur?.status === 'creating' && cur.createAttempt?.outcomeUnknown) {
            return {
              kind: 'conflict',
              reason: 'group_creation_in_progress',
              error: `${prKey} has an in-flight group creation with unknown outcome; refusing to overwrite`,
            };
          }
          if (cur?.chatId && cur.chatId !== rawChatId) {
            return {
              kind: 'conflict',
              reason: 'pr_already_tracked_different_chat',
              existingChatId: cur.chatId,
              error: `${prKey} is already tracked with a different chatId (${cur.chatId})`,
            };
          }
          if (
            cur &&
            cur.chatId === rawChatId &&
            ((pr.state === 'open' && isPrGroupComplete(cur, rule)) ||
              (pr.state === 'closed' && cur.status === 'closed'))
          ) {
            return {
              kind: 'already_adopted',
              groupName: cur.groupName,
              headSha: cur.lastHeadSha,
            };
          }

          s.prGroups[prKey] = {
            status: pr.state === 'closed' ? 'closed' : 'active',
            repo: rule.repo,
            prNumber: pr.number,
            chatId: rawChatId,
            groupName,
            creatorLarkAppId: rule.creatorBotAppId,
            ...(rule.kickoffBotAppId ? { kickoffBotAppId: rule.kickoffBotAppId } : {}),
            adopted: true,
            kickoffVerified: true,
            topNoticeSet: true,
            shareLinkPosted: true,
            lifecycleGeneration: cur?.lifecycleGeneration ?? 1,
            lastHeadSha: pr.headSha,
            createdAt: cur?.createdAt ?? nowIso,
            updatedAt: nowIso,
          };

          const r = s.repos[repoKey] ?? { knownPrs: {} };
          r.knownPrs[String(pr.number)] = {
            headSha: pr.headSha,
            draft: pr.draft,
            state: pr.state,
            updatedAt: pr.updatedAt || nowIso,
          };
          delete r.etag;
          delete r.etagKey;
          s.repos[repoKey] = r;

          return { kind: 'adopted', groupName };
        });

        if (outcome.kind === 'conflict') {
          return {
            ok: false,
            dryRun: false,
            repo: rule.repo,
            prNumber: pr.number,
            chatId: rawChatId,
            ...(outcome.existingChatId ? { existingChatId: outcome.existingChatId } : {}),
            action: 'conflict',
            reason: outcome.reason,
            error: outcome.error,
          };
        }

        if (outcome.kind === 'already_adopted') {
          return {
            ok: true,
            dryRun: false,
            repo: rule.repo,
            prNumber: pr.number,
            chatId: rawChatId,
            groupName: outcome.groupName,
            headSha: outcome.headSha,
            prState: pr.state,
            draft: pr.draft,
            action: 'already_adopted',
            reason: 'already_tracked_same_chat',
          };
        }

        this.githubClient?.clearEtagCache();
        await this.persistRateLimits();
        await this.stateStore.appendEvent({
          level: 'info',
          kind: 'group_adopted',
          repo: rule.repo,
          prNumber: pr.number,
          chatId: rawChatId,
          message: `Adopted existing review group ${rawChatId} (${groupName}) for ${prKey} at ${pr.headSha.slice(0, 12)}`,
        });

        return {
          ok: true,
          dryRun: false,
          repo: rule.repo,
          prNumber: pr.number,
          chatId: rawChatId,
          groupName,
          headSha: pr.headSha,
          prState: pr.state,
          draft: pr.draft,
          action: 'adopted',
        };
      });
    } catch (err) {
      return {
        ok: false,
        dryRun,
        repo: rule.repo,
        prNumber: opts.prNumber,
        chatId: rawChatId,
        action: 'error',
        error: formatSafeError(err, this.registry),
      };
    }
  }

  /**
   * Scans enabled repository rules, fetches open GitHub PRs and creator bot's existing
   * Feishu/Lark groups, matches untracked PRs via `groupNameMatchesPr()` (including
   * `existingGroupPrefixTemplate` and derived prefixes), skips ambiguous/conflicting
   * matches with detailed reporting, and atomically adopts unambiguous matches.
   * `--dry-run` performs zero writes to `state.json` or `events.jsonl` and sends zero messages.
   */
  async adoptGroups(opts?: { repo?: string; dryRun?: boolean }): Promise<AdoptGroupsResult> {
    const dryRun = opts?.dryRun === true;
    const summary = {
      scannedRepos: 0,
      scannedOpenPrs: 0,
      adopted: 0,
      wouldAdopt: 0,
      skipped: 0,
      conflicts: 0,
      errors: 0,
    };
    const items: AdoptGroupsItem[] = [];
    const warnings: string[] = [];
    const errors: string[] = [];

    let targetRules: RepoRule[];
    if (opts?.repo) {
      let canonicalRepo: string;
      try {
        canonicalRepo = validateRepoSlug(opts.repo);
      } catch (err) {
        const msg = formatSafeError(err, this.registry);
        errors.push(msg);
        summary.errors = errors.length;
        return { ok: false, dryRun, items, summary, warnings, errors };
      }
      const rule = this.findRuleByRepo(canonicalRepo);
      if (!rule) {
        errors.push(`No configured rule found for repository "${canonicalRepo}"`);
        summary.errors = errors.length;
        return { ok: false, dryRun, items, summary, warnings, errors };
      }
      if (!rule.enabled) {
        errors.push(
          `Repository rule "${canonicalRepo}" is disabled; enable it before scanning groups or use github:adopt-group for a single PR`,
        );
        summary.errors = errors.length;
        return { ok: false, dryRun, items, summary, warnings, errors };
      }
      targetRules = [rule];
    } else {
      targetRules = this.getEnabledRules();
    }

    if (targetRules.length === 0) {
      return { ok: true, dryRun, items, summary, warnings, errors };
    }

    const state = await this.stateStore.load();
    const { github, bridge } = this.ensureClients(state.rateLimits);

    // Map already-bound chatIds -> prKey so we never steal a group belonging to another PR
    const boundChatIds = new Map<string, string>();
    for (const [prKey, rec] of Object.entries(state.prGroups)) {
      if (rec.chatId) {
        boundChatIds.set(rec.chatId, prKey);
      }
    }

    // Cache creator group listings per creatorBotAppId
    const creatorGroupsCache = new Map<
      string,
      { ok: true; groups: DaemonGroupItem[] } | { ok: false; error: string }
    >();

    interface PendingAdoptCandidate {
      rule: RepoRule;
      pr: PullRequestInfo;
      prKey: string;
      chatId: string;
      groupName: string;
    }
    const candidatesByChatId = new Map<string, PendingAdoptCandidate[]>();

    for (const rule of targetRules) {
      summary.scannedRepos++;

      let creatorRes = creatorGroupsCache.get(rule.creatorBotAppId);
      if (!creatorRes) {
        try {
          const listed = await bridge.listCreatorGroups(rule.creatorBotAppId);
          if (!listed) {
            creatorRes = {
              ok: false,
              error: `Creator bot daemon IPC is unavailable for ${rule.creatorBotAppId}`,
            };
          } else {
            creatorRes = {
              ok: true,
              groups: listed.groups.filter(g => CHAT_ID_RE.test(g.chatId)),
            };
          }
        } catch (err) {
          creatorRes = {
            ok: false,
            error: formatSafeError(err, this.registry),
          };
        }
        creatorGroupsCache.set(rule.creatorBotAppId, creatorRes);
      }

      if (!creatorRes.ok) {
        const msg = `${rule.repo}: ${creatorRes.error}`;
        errors.push(msg);
        summary.errors++;
        continue;
      }

      const [owner, repo] = rule.repo.split('/');
      if (!owner || !repo) {
        errors.push(`${rule.repo}: invalid repository slug`);
        summary.errors++;
        continue;
      }

      let pulls: PullRequestInfo[];
      try {
        const listRes = await github.listOpenPullRequests(owner, repo, {
          bypassEtag: true,
          skipCacheWrite: true,
          priority: 'core',
        });
        pulls = listRes.pulls;
        if (listRes.truncated) {
          warnings.push(
            `${rule.repo}: open PR list hit pagination cap (${listRes.pulls.length} PRs scanned)`,
          );
        }
      } catch (err) {
        const msg = `${rule.repo}: ${formatSafeError(err, this.registry)}`;
        errors.push(msg);
        summary.errors++;
        continue;
      }

      const matchOpts: GroupNameMatchOptions = {
        existingGroupPrefixTemplate: rule.existingGroupPrefixTemplate,
        groupNameTemplate: rule.groupNameTemplate,
      };

      for (const pr of pulls) {
        summary.scannedOpenPrs++;
        const prKey = makePrKey(rule.repo, pr.number);
        const existing = state.prGroups[prKey];

        if (existing?.chatId) {
          summary.skipped++;
          items.push({
            repo: rule.repo,
            prNumber: pr.number,
            action: 'skipped',
            chatId: existing.chatId,
            groupName: existing.groupName,
            reason: 'already_tracked',
          });
          continue;
        }
        if (existing?.status === 'creating' && existing.createAttempt?.outcomeUnknown) {
          summary.skipped++;
          items.push({
            repo: rule.repo,
            prNumber: pr.number,
            action: 'skipped',
            reason: 'group_creation_in_progress',
          });
          continue;
        }

        const expectedGroupName = renderSafeGroupName(rule.groupNameTemplate, pr);
        const matched = creatorRes.groups.filter(g =>
          groupNameMatchesPr(g.name, expectedGroupName, rule.repo, pr.number, matchOpts),
        );

        if (matched.length === 0) {
          continue;
        }

        if (matched.length > 1) {
          summary.conflicts++;
          items.push({
            repo: rule.repo,
            prNumber: pr.number,
            action: 'conflict',
            reason: 'multiple_matching_groups',
            candidateChatIds: matched.map(m => m.chatId),
          });
          continue;
        }

        const onlyMatch = matched[0]!;
        const existingOwner = boundChatIds.get(onlyMatch.chatId);
        if (existingOwner && existingOwner !== prKey) {
          summary.conflicts++;
          items.push({
            repo: rule.repo,
            prNumber: pr.number,
            action: 'conflict',
            chatId: onlyMatch.chatId,
            groupName: onlyMatch.name?.trim() || expectedGroupName,
            reason: 'chat_already_bound_to_other_pr',
            conflictPrKeys: [existingOwner],
          });
          continue;
        }

        const list = candidatesByChatId.get(onlyMatch.chatId) ?? [];
        list.push({
          rule,
          pr,
          prKey,
          chatId: onlyMatch.chatId,
          groupName: onlyMatch.name?.trim() || expectedGroupName,
        });
        candidatesByChatId.set(onlyMatch.chatId, list);
      }
    }

    // Phase 2: Detect cross-PR collisions where a single chatId matched multiple PRs
    const confirmed: PendingAdoptCandidate[] = [];
    for (const [chatId, list] of candidatesByChatId.entries()) {
      if (list.length > 1) {
        const allPrKeys = list.map(c => c.prKey);
        for (const c of list) {
          summary.conflicts++;
          items.push({
            repo: c.rule.repo,
            prNumber: c.pr.number,
            action: 'conflict',
            chatId,
            groupName: c.groupName,
            reason: 'chat_matched_multiple_prs',
            conflictPrKeys: allPrKeys.filter(k => k !== c.prKey),
          });
        }
        continue;
      }
      confirmed.push(list[0]!);
    }

    // Phase 3: Preview (dry-run) OR atomic adoption into state.json
    if (dryRun) {
      for (const c of confirmed) {
        summary.wouldAdopt++;
        items.push({
          repo: c.rule.repo,
          prNumber: c.pr.number,
          action: 'would_adopt',
          chatId: c.chatId,
          groupName: c.groupName,
          headSha: c.pr.headSha,
        });
      }
      return {
        ok: errors.length === 0,
        dryRun: true,
        items,
        summary,
        warnings,
        errors,
      };
    }

    let adoptedAny = false;
    for (const c of confirmed) {
      try {
        const item = await this.queue.enqueue<AdoptGroupsItem>(c.prKey, async () => {
          const repoKey = normalizeRepoKey(c.rule.repo);
          const nowIso = new Date(this.now()).toISOString();
          const res = await this.stateStore.update<AdoptGroupsItem>(s => {
            for (const [otherKey, otherGroup] of Object.entries(s.prGroups)) {
              if (otherKey !== c.prKey && otherGroup.chatId === c.chatId) {
                return {
                  repo: c.rule.repo,
                  prNumber: c.pr.number,
                  action: 'conflict',
                  chatId: c.chatId,
                  groupName: c.groupName,
                  reason: 'chat_already_bound_to_other_pr',
                  conflictPrKeys: [otherKey],
                };
              }
            }
            const cur = s.prGroups[c.prKey];
            if (cur?.status === 'creating' && cur.createAttempt?.outcomeUnknown) {
              return {
                repo: c.rule.repo,
                prNumber: c.pr.number,
                action: 'skipped',
                reason: 'group_creation_in_progress',
              };
            }
            if (cur?.chatId) {
              return {
                repo: c.rule.repo,
                prNumber: c.pr.number,
                action: 'skipped',
                chatId: cur.chatId,
                groupName: cur.groupName,
                reason: 'already_tracked',
              };
            }

            s.prGroups[c.prKey] = {
              status: 'active',
              repo: c.rule.repo,
              prNumber: c.pr.number,
              chatId: c.chatId,
              groupName: c.groupName,
              creatorLarkAppId: c.rule.creatorBotAppId,
              ...(c.rule.kickoffBotAppId ? { kickoffBotAppId: c.rule.kickoffBotAppId } : {}),
              adopted: true,
              kickoffVerified: true,
              topNoticeSet: true,
              shareLinkPosted: true,
              lifecycleGeneration: cur?.lifecycleGeneration ?? 1,
              lastHeadSha: c.pr.headSha,
              createdAt: cur?.createdAt ?? nowIso,
              updatedAt: nowIso,
            };

            const r = s.repos[repoKey] ?? { knownPrs: {} };
            r.knownPrs[String(c.pr.number)] = {
              headSha: c.pr.headSha,
              draft: c.pr.draft,
              state: c.pr.state,
              updatedAt: c.pr.updatedAt || nowIso,
            };
            delete r.etag;
            delete r.etagKey;
            s.repos[repoKey] = r;

            return {
              repo: c.rule.repo,
              prNumber: c.pr.number,
              action: 'adopted',
              chatId: c.chatId,
              groupName: c.groupName,
              headSha: c.pr.headSha,
            };
          });

          if (res.action === 'adopted') {
            await this.stateStore.appendEvent({
              level: 'info',
              kind: 'group_adopted',
              repo: c.rule.repo,
              prNumber: c.pr.number,
              chatId: c.chatId,
              message: `Batch-adopted existing review group ${c.chatId} (${c.groupName}) for ${c.prKey} at ${c.pr.headSha.slice(0, 12)}`,
            });
          }
          return res;
        });

        items.push(item);
        if (item.action === 'adopted') {
          summary.adopted++;
          adoptedAny = true;
        } else if (item.action === 'skipped') {
          summary.skipped++;
        } else if (item.action === 'conflict') {
          summary.conflicts++;
        }
      } catch (err) {
        const msg = formatSafeError(err, this.registry);
        summary.errors++;
        errors.push(`${c.prKey}: ${msg}`);
        items.push({
          repo: c.rule.repo,
          prNumber: c.pr.number,
          action: 'error',
          chatId: c.chatId,
          reason: msg,
        });
      }
    }

    if (adoptedAny) {
      this.githubClient?.clearEtagCache();
    }
    await this.persistRateLimits();

    return {
      ok: errors.length === 0,
      dryRun: false,
      items,
      summary,
      warnings,
      errors,
    };
  }

  async testAuth(opts?: { repo?: string; timeoutMs?: number }): Promise<AuthTestResult> {
    const state = await this.stateStore.load();
    const { github } = this.ensureClients(state.rateLimits);
    const res = await github.testAuth(opts);
    await this.persistRateLimits();
    return res;
  }
}
