import { spawn, type ChildProcess } from 'node:child_process';
import type {
  EventLogEntry,
  PostHookConfig,
  PostHookEvent,
  PullRequestInfo,
  RepoRule,
} from '../types.ts';
import { DEFAULT_POST_HOOK_TIMEOUT_MS } from '../types.ts';
import { makeSanitizedChildEnv } from '../host/author-invite.ts';
import { SecretRegistry, defaultSecretRegistry } from '../security/redact.ts';
import { truncateUtf8Bytes } from '../security/sanitize.ts';
import { StateStore, makePrKey } from '../state/store.ts';

const MAX_CAPTURE_BYTES = 64 * 1024;
const MAX_LOG_OUTPUT_BYTES = 512;
const SIGKILL_GRACE_MS = 250;
const EXIT_CLOSE_FALLBACK_MS = 300;

export interface PostHookStdinPayload {
  schemaVersion: 1;
  provider: 'github';
  event: PostHookEvent;
  triggeredAt: string;
  repo: string;
  prNumber: number;
  prKey: string;
  chatId: string;
  url: string;
  title: string;
  state: 'open' | 'closed';
  merged: boolean;
  draft: boolean;
  headSha: string;
  previousHeadSha: string;
  baseBranch: string;
  headBranch: string;
  author: { login: string };
}

interface PostHookTask {
  ruleId: string;
  hookIndex: number;
  hookId: string;
  queueKey: string;
  event: PostHookEvent;
  config: PostHookConfig;
  payload: PostHookStdinPayload;
  stdin: string;
  cancelled: boolean;
  child?: ChildProcess;
}

interface CapturedOutput {
  chunks: Buffer[];
  length: number;
  truncated: boolean;
}

interface ProcessResult {
  exitCode: number | null;
  signal: string | null;
  errorCode?: string;
  timedOut: boolean;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
}

export interface PostHookRunnerOptions {
  stateStore: StateStore;
  registry?: SecretRegistry;
  maxConcurrency?: number;
  maxGlobalPending?: number;
}

function captureOutput(): CapturedOutput {
  return { chunks: [], length: 0, truncated: false };
}

function appendCaptured(target: CapturedOutput, raw: Buffer | string): void {
  const chunk = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
  const remaining = MAX_CAPTURE_BYTES - target.length;
  if (remaining > 0) {
    const kept = chunk.subarray(0, remaining);
    target.chunks.push(kept);
    target.length += kept.length;
  }
  if (chunk.length > remaining) target.truncated = true;
}

function capturedText(target: CapturedOutput): string {
  return Buffer.concat(target.chunks, target.length).toString('utf8');
}

function killProcessTree(child: ChildProcess, signal: NodeJS.Signals): void {
  const pid = child.pid;
  // detached:true makes the child the process-group leader on POSIX. Never
  // negate the host PID; only a positive, distinct child PID is acceptable.
  if (!pid || pid <= 0 || pid === process.pid) return;

  if (process.platform === 'win32') {
    try {
      const killer = spawn('taskkill', ['/pid', String(pid), '/T', '/F'], {
        shell: false,
        stdio: 'ignore',
        windowsHide: true,
      });
      killer.once('error', () => {});
      killer.unref();
    } catch {
      try {
        child.kill('SIGKILL');
      } catch {
        // Process-tree cleanup is best-effort and never reaches the watcher.
      }
    }
    return;
  }

  try {
    // The negative child PID addresses only the detached child's process group,
    // including grandchildren that inherited its stdout/stderr pipes.
    process.kill(-pid, signal);
  } catch {
    try {
      child.kill(signal);
    } catch {
      // ESRCH and platform-specific kill failures are isolated from the watcher.
    }
  }
}

/**
 * Independent, bounded fire-and-forget executor for PR lifecycle postHooks.
 *
 * Admission and process startup never run on PerPrSerialQueue. `schedule()` only
 * snapshots small immutable values and enqueues; spawning is deferred to a
 * microtask. A `(prKey, ruleId, hookIndex)` key has at most one running process
 * and one pending task. A newer pending task replaces the older one
 * (latest-wins coalescing) and records `post_hook_dropped`.
 */
export class PostHookRunner {
  private readonly stateStore: StateStore;
  private readonly registry: SecretRegistry;
  private readonly maxConcurrency: number;
  private readonly maxGlobalPending: number;
  private readonly ready: PostHookTask[] = [];
  private readonly pendingByKey = new Map<string, PostHookTask>();
  private readonly runningByKey = new Set<string>();
  private readonly children = new Set<ChildProcess>();
  private readonly logWrites = new Set<Promise<void>>();
  private readonly idleWaiters = new Set<() => void>();
  private runningCount = 0;
  private stopping = false;
  private pumpScheduled = false;

  constructor(opts: PostHookRunnerOptions) {
    this.stateStore = opts.stateStore;
    this.registry = opts.registry ?? defaultSecretRegistry;
    this.maxConcurrency = Math.max(1, Math.min(opts.maxConcurrency ?? 4, 32));
    this.maxGlobalPending = Math.max(1, Math.min(opts.maxGlobalPending ?? 64, 4096));
  }

  isStopping(): boolean {
    return this.stopping;
  }

  stats(): { active: number; queued: number; pending: number; childProcesses: number } {
    return {
      active: this.runningCount,
      queued: this.pendingByKey.size,
      pending: this.runningCount + this.pendingByKey.size,
      childProcesses: this.children.size,
    };
  }

  /**
   * Synchronously schedules matching hooks and always returns immediately.
   * No PR-controlled value is ever copied into command or args.
   */
  schedule(opts: {
    rule: RepoRule;
    event: PostHookEvent;
    pr: PullRequestInfo;
    chatId: string;
    previousHeadSha?: string;
  }): void {
    try {
      const prKey = makePrKey(opts.rule.repo, opts.pr.number);
      const payloadBase: Omit<PostHookStdinPayload, 'event' | 'triggeredAt'> = {
        schemaVersion: 1,
        provider: 'github',
        repo: opts.pr.repo,
        prNumber: opts.pr.number,
        prKey,
        chatId: opts.chatId,
        url: opts.pr.htmlUrl,
        title: opts.pr.title,
        state: opts.pr.state,
        merged: opts.pr.merged,
        draft: opts.pr.draft,
        headSha: opts.pr.headSha,
        previousHeadSha: opts.previousHeadSha ?? '',
        baseBranch: opts.pr.baseBranch,
        headBranch: opts.pr.headBranch,
        author: { login: opts.pr.author },
      };

      for (let index = 0; index < (opts.rule.postHooks?.length ?? 0); index++) {
        const hook = opts.rule.postHooks![index]!;
        if (hook.enabled === false || !hook.events.includes(opts.event)) continue;
        const hookId = hook.id?.trim() || `postHooks[${index}]`;
        const payload: PostHookStdinPayload = {
          ...payloadBase,
          event: opts.event,
          triggeredAt: new Date().toISOString(),
          author: { ...payloadBase.author },
        };
        const task: PostHookTask = {
          ruleId: opts.rule.id,
          hookIndex: index,
          hookId,
          queueKey: `${prKey}\0${opts.rule.id}\0${index}`,
          event: opts.event,
          config: {
            ...hook,
            events: [...hook.events],
            ...(hook.args ? { args: [...hook.args] } : {}),
          },
          payload,
          stdin: JSON.stringify(payload),
          cancelled: false,
        };
        this.admit(task);
      }
    } catch {
      // Scheduling is best-effort and must never throw into the review path.
    }
  }

  private admit(task: PostHookTask): void {
    if (this.stopping) {
      this.recordDropped(task, 'stopping');
      return;
    }

    const previous = this.pendingByKey.get(task.queueKey);
    if (previous) {
      const previousIndex = this.ready.indexOf(previous);
      if (previousIndex >= 0) this.ready.splice(previousIndex, 1);
      previous.cancelled = true;
      this.pendingByKey.set(task.queueKey, task);
      this.ready.push(task);
      this.recordDropped(previous, 'superseded');
      this.schedulePump();
      return;
    }

    if (this.pendingByKey.size >= this.maxGlobalPending) {
      this.recordDropped(task, 'global_queue_full');
      return;
    }

    this.pendingByKey.set(task.queueKey, task);
    this.ready.push(task);
    this.schedulePump();
  }

  private schedulePump(): void {
    if (this.pumpScheduled || this.stopping) return;
    this.pumpScheduled = true;
    queueMicrotask(() => {
      this.pumpScheduled = false;
      this.pump();
    });
  }

  private pump(): void {
    if (this.stopping) {
      this.notifyIdleIfNeeded();
      return;
    }

    while (this.runningCount < this.maxConcurrency) {
      let selectedIndex = -1;
      for (let i = 0; i < this.ready.length; i++) {
        const candidate = this.ready[i]!;
        if (candidate.cancelled) continue;
        if (!this.runningByKey.has(candidate.queueKey)) {
          selectedIndex = i;
          break;
        }
      }
      if (selectedIndex < 0) break;

      const [task] = this.ready.splice(selectedIndex, 1);
      if (!task || task.cancelled) continue;
      if (this.pendingByKey.get(task.queueKey) === task) {
        this.pendingByKey.delete(task.queueKey);
      }
      if (this.runningByKey.has(task.queueKey)) continue;

      this.runningByKey.add(task.queueKey);
      this.runningCount++;
      void this.execute(task)
        .catch(() => {
          // execute() contains its own isolation boundary; this is a final guard.
        })
        .finally(() => {
          if (task.child) this.children.delete(task.child);
          task.child = undefined;
          this.runningByKey.delete(task.queueKey);
          this.runningCount = Math.max(0, this.runningCount - 1);
          this.pump();
          this.notifyIdleIfNeeded();
        });
    }

    // Remove cancelled entries left in the small bounded ready array.
    if (this.ready.some(task => task.cancelled)) {
      for (let i = this.ready.length - 1; i >= 0; i--) {
        if (this.ready[i]?.cancelled) this.ready.splice(i, 1);
      }
    }
    this.notifyIdleIfNeeded();
  }

  private async execute(task: PostHookTask): Promise<void> {
    const startedAt = Date.now();
    let result: ProcessResult;
    try {
      result = await this.spawnAndCollect(task);
    } catch (err) {
      result = {
        exitCode: null,
        signal: null,
        errorCode:
          typeof (err as NodeJS.ErrnoException | null)?.code === 'string'
            ? (err as NodeJS.ErrnoException).code
            : 'SPAWN_ERROR',
        timedOut: false,
        stdout: '',
        stderr: '',
        stdoutTruncated: false,
        stderrTruncated: false,
      };
    }
    const durationMs = Math.max(0, Date.now() - startedAt);
    const details = this.resultDetails(task, result, durationMs);

    if (result.timedOut) {
      await this.recordEvent(task, {
        level: 'warn',
        kind: 'post_hook_timed_out',
        message: `Post hook ${task.hookId} timed out after ${durationMs}ms (${task.event})`,
        details,
      });
      return;
    }
    if (result.exitCode === 0 && !result.errorCode && !result.signal) {
      await this.recordEvent(task, {
        level: 'info',
        kind: 'post_hook_succeeded',
        message: `Post hook ${task.hookId} succeeded (${task.event})`,
        details,
      });
      return;
    }
    await this.recordEvent(task, {
      level: 'warn',
      kind: 'post_hook_failed',
      message: `Post hook ${task.hookId} failed (${task.event})`,
      details,
    });
  }

  private resultDetails(
    task: PostHookTask,
    result: ProcessResult,
    durationMs: number,
  ): Record<string, unknown> {
    const stdout = truncateUtf8Bytes(this.registry.redactString(result.stdout), MAX_LOG_OUTPUT_BYTES);
    const stderr = truncateUtf8Bytes(this.registry.redactString(result.stderr), MAX_LOG_OUTPUT_BYTES);
    return {
      hookId: task.hookId,
      event: task.event,
      durationMs,
      exitCode: result.exitCode,
      signal: result.signal,
      ...(result.errorCode ? { errorCode: result.errorCode } : {}),
      ...(stdout ? { stdout } : {}),
      ...(stderr ? { stderr } : {}),
      ...(result.stdoutTruncated ? { stdoutTruncated: true } : {}),
      ...(result.stderrTruncated ? { stderrTruncated: true } : {}),
    };
  }

  private spawnAndCollect(task: PostHookTask): Promise<ProcessResult> {
    return new Promise(resolvePromise => {
      const stdout = captureOutput();
      const stderr = captureOutput();
      let settled = false;
      let timedOut = false;
      let spawnErrorCode: string | undefined;
      let child: ChildProcess;

      try {
        child = spawn(task.config.command, task.config.args ?? [], {
          shell: false,
          detached: process.platform !== 'win32',
          windowsHide: true,
          cwd: task.config.cwd,
          env: makeSanitizedChildEnv(),
          stdio: ['pipe', 'pipe', 'pipe'],
        });
      } catch (err) {
        resolvePromise({
          exitCode: null,
          signal: null,
          errorCode:
            typeof (err as NodeJS.ErrnoException | null)?.code === 'string'
              ? (err as NodeJS.ErrnoException).code
              : 'SPAWN_ERROR',
          timedOut: false,
          stdout: '',
          stderr: '',
          stdoutTruncated: false,
          stderrTruncated: false,
        });
        return;
      }

      task.child = child;
      this.children.add(child);
      let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
      let killHandle: ReturnType<typeof setTimeout> | undefined;
      let exitCloseHandle: ReturnType<typeof setTimeout> | undefined;

      const finish = (exitCode: number | null, signal: string | null): void => {
        if (settled) return;
        settled = true;
        if (timeoutHandle) clearTimeout(timeoutHandle);
        if (killHandle) clearTimeout(killHandle);
        if (exitCloseHandle) clearTimeout(exitCloseHandle);
        this.children.delete(child);
        resolvePromise({
          exitCode,
          signal,
          ...(spawnErrorCode ? { errorCode: spawnErrorCode } : {}),
          timedOut,
          stdout: capturedText(stdout),
          stderr: capturedText(stderr),
          stdoutTruncated: stdout.truncated,
          stderrTruncated: stderr.truncated,
        });
      };

      child.once('error', err => {
        const code = (err as NodeJS.ErrnoException).code;
        if (typeof code === 'string') spawnErrorCode = code;
        // Failed spawns (notably ENOENT) have no pid and may not emit close on
        // every supported runtime. Successful spawns wait for exit/close instead.
        if (!child.pid) finish(null, null);
      });
      child.once('exit', (code, signal) => {
        // Node emits close only after every inherited stdio pipe reaches EOF. A
        // long-lived grandchild can therefore hold close forever after the direct
        // child exited. Bound that window, detach the streams, and settle from the
        // authoritative exit result so the runner slot and audit cannot leak.
        exitCloseHandle = setTimeout(() => {
          if (settled) return;
          child.stdin?.destroy();
          child.stdout?.destroy();
          child.stderr?.destroy();
          finish(code, signal);
        }, EXIT_CLOSE_FALLBACK_MS);
        exitCloseHandle.unref?.();
      });
      child.once('close', (code, signal) => finish(code, signal));

      child.stdout?.on('data', chunk => appendCaptured(stdout, chunk));
      child.stderr?.on('data', chunk => appendCaptured(stderr, chunk));
      child.stdout?.on('error', () => {});
      child.stderr?.on('error', () => {});
      if (child.stdin) {
        child.stdin.on('error', () => {
          // EPIPE is expected when a script exits before reading stdin.
        });
        child.stdin.end(task.stdin, 'utf8');
      }

      timeoutHandle = setTimeout(() => {
        if (settled) return;
        // The direct child may already have emitted exit while a grandchild still
        // holds the pipes. The detached process group remains addressable by pid.
        timedOut = true;
        killProcessTree(child, 'SIGTERM');
        killHandle = setTimeout(() => {
          if (!settled) killProcessTree(child, 'SIGKILL');
        }, SIGKILL_GRACE_MS);
        killHandle.unref?.();
      }, task.config.timeoutMs ?? DEFAULT_POST_HOOK_TIMEOUT_MS);
      timeoutHandle.unref?.();
    });
  }

  private recordDropped(task: PostHookTask, reason: string): void {
    void this.recordEvent(task, {
      level: 'warn',
      kind: 'post_hook_dropped',
      message: `Post hook ${task.hookId} was dropped (${reason})`,
      details: {
        hookId: task.hookId,
        event: task.event,
        reason,
        durationMs: 0,
      },
    });
  }

  private recordEvent(
    task: PostHookTask,
    entry: Omit<EventLogEntry, 'ts' | 'repo' | 'prNumber' | 'chatId'>,
  ): Promise<void> {
    const write = this.stateStore
      .appendEvent({
        ...entry,
        repo: task.payload.repo,
        prNumber: task.payload.prNumber,
        chatId: task.payload.chatId,
      })
      .catch(() => {
        // Event-log failures are also isolated from review execution.
      });
    this.logWrites.add(write);
    void write.then(() => {
      this.logWrites.delete(write);
      this.notifyIdleIfNeeded();
    });
    return write;
  }

  private isIdle(): boolean {
    return (
      this.runningCount === 0 &&
      this.pendingByKey.size === 0 &&
      this.ready.every(task => task.cancelled) &&
      this.logWrites.size === 0
    );
  }

  private notifyIdleIfNeeded(): void {
    if (!this.isIdle()) return;
    for (const resolve of this.idleWaiters) resolve();
    this.idleWaiters.clear();
  }

  /** Waits for all accepted work and audit writes without blocking the caller that scheduled it. */
  async drain(): Promise<void> {
    if (this.isIdle()) return;
    await new Promise<void>(resolvePromise => {
      this.idleWaiters.add(resolvePromise);
      this.notifyIdleIfNeeded();
    });
  }

  /**
   * Permanently stops admission, drops pending tasks, and terminates every
   * tracked active child (SIGTERM, then SIGKILL). Late close events remain
   * tracked until process cleanup finishes.
   */
  async shutdown(timeoutMs = 1_000): Promise<void> {
    if (!this.stopping) {
      this.stopping = true;
      const pending = Array.from(this.pendingByKey.values());
      this.pendingByKey.clear();
      for (const task of this.ready) task.cancelled = true;
      this.ready.length = 0;
      for (const task of pending) this.recordDropped(task, 'shutdown');
      for (const child of this.children) {
        killProcessTree(child, 'SIGTERM');
        const killTimer = setTimeout(() => {
          if (this.children.has(child)) killProcessTree(child, 'SIGKILL');
        }, SIGKILL_GRACE_MS);
        killTimer.unref?.();
      }
      this.notifyIdleIfNeeded();
    }
    if (this.isIdle()) return;

    await new Promise<void>(resolvePromise => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        this.idleWaiters.delete(finish);
        resolvePromise();
      };
      const timer = setTimeout(() => {
        for (const child of this.children) killProcessTree(child, 'SIGKILL');
        finish();
      }, Math.max(0, timeoutMs));
      timer.unref?.();
      this.idleWaiters.add(finish);
      this.notifyIdleIfNeeded();
    });
  }
}
