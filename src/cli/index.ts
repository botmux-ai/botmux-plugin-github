import { dirname } from 'node:path';
import type {
  AdoptGroupResult,
  AdoptGroupsResult,
  AuthTestResult,
  DismissClosedResult,
  OpenPrResult,
  PluginConfig,
  SyncResult,
} from '../types.ts';
import { loadPluginConfig, readControlTokenIfExists, resolvePluginHome } from '../config/store.ts';
import { redactConfig, registerConfigSecrets, validateRepoSlug } from '../config/schema.ts';
import { StateStore } from '../state/store.ts';
import { GitHubWatcher } from '../engine/watcher.ts';
import { loopbackRequest } from '../security/net.ts';
import { SecretRegistry, formatSafeError } from '../security/redact.ts';

export interface CliConfigApi {
  path?: string;
  get?<T = unknown>(key?: string): T | undefined;
}

export interface CliApi {
  runtime?: string;
  logger?: Console;
  config?: CliConfigApi;
}

export interface CliContext {
  args?: string[];
  api?: CliApi;
}

type ServiceRpcOutcome =
  | { kind: 'ok'; status: number; port: number; json: unknown }
  | { kind: 'http_error'; status: number; port: number; json: unknown }
  | { kind: 'timeout'; port: number; error: string }
  | { kind: 'unreachable' };

function parseBooleanFlag(
  flags: Record<string, string | boolean>,
  name: string,
): boolean {
  const raw = flags[name];
  if (raw === undefined) return false;
  if (raw === true) return true;
  if (raw === false) return false;
  const norm = raw.trim().toLowerCase();
  if (norm === 'true' || norm === '1') return true;
  if (norm === 'false' || norm === '0') return false;
  throw new Error(`Invalid boolean value for --${name}: "${raw}" (expected true or false)`);
}

function parseFlags(args: string[]): { flags: Record<string, string | boolean>; positional: string[] } {
  const flags: Record<string, string | boolean> = {};
  const positional: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (token === '--') {
      positional.push(...args.slice(i + 1));
      break;
    }
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq >= 0) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const name = token.slice(2);
        const next = args[i + 1];
        if (next !== undefined && !next.startsWith('--') && name !== 'dry-run' && name !== 'json') {
          flags[name] = next;
          i++;
        } else {
          flags[name] = true;
        }
      }
    } else {
      positional.push(token);
    }
  }
  return { flags, positional };
}

function assertAllowedArgs(
  flags: Record<string, string | boolean>,
  positional: string[],
  opts: { allowedFlags: readonly string[]; maxPositional: number },
): void {
  const allowed = new Set(opts.allowedFlags);
  for (const key of Object.keys(flags)) {
    if (!allowed.has(key)) {
      throw new Error(`Unknown option: --${key}`);
    }
  }
  if (positional.length > opts.maxPositional) {
    throw new Error(`Unexpected argument: "${positional[opts.maxPositional]}"`);
  }
  for (const pos of positional) {
    if (pos.startsWith('-')) {
      throw new Error(`Unknown option: "${pos}"`);
    }
  }
}

export function parsePrSpec(spec: string): { repo: string; prNumber: number } | null {
  const trimmed = spec.trim();
  const hashIdx = trimmed.lastIndexOf('#');
  if (hashIdx <= 0) return null;
  const repoRaw = trimmed.slice(0, hashIdx).trim();
  const numStr = trimmed.slice(hashIdx + 1).trim();
  if (!/^\d+$/.test(numStr)) return null;
  const prNumber = Number(numStr);
  if (!Number.isSafeInteger(prNumber) || prNumber < 1) return null;
  try {
    const repo = validateRepoSlug(repoRaw);
    return { repo, prNumber };
  } catch {
    return null;
  }
}

async function resolveCliHome(ctx?: CliContext, api?: CliApi): Promise<string> {
  const cfgPath = api?.config?.path ?? ctx?.api?.config?.path;
  if (cfgPath) return dirname(cfgPath);
  return resolvePluginHome();
}

function candidatePorts(boundPort: number | undefined, configPort: number): number[] {
  const envPort = Number(process.env.BOTMUX_GITHUB_PORT ?? '');
  const out: number[] = [];
  for (const p of [boundPort, configPort, envPort]) {
    if (typeof p === 'number' && Number.isInteger(p) && p >= 1 && p <= 65535 && !out.includes(p)) {
      out.push(p);
    }
  }
  return out;
}

async function callRunningService(opts: {
  pluginHome: string;
  ports: number[];
  method: 'GET' | 'POST';
  path: string;
  body?: unknown;
  timeoutMs: number;
}): Promise<ServiceRpcOutcome> {
  const token = await readControlTokenIfExists(opts.pluginHome);
  if (!token) return { kind: 'unreachable' };
  const bodyStr = opts.body !== undefined ? JSON.stringify(opts.body) : undefined;

  for (const port of opts.ports) {
    const headers: Record<string, string> = {
      Host: `127.0.0.1:${port}`,
      'X-Botmux-Github-Token': token,
      ...(opts.method === 'POST'
        ? {
            'Content-Type': 'application/json',
            'X-Botmux-Plugin-Control': '1',
          }
        : {}),
    };
    try {
      const res = await loopbackRequest({
        host: '127.0.0.1',
        port,
        method: opts.method,
        path: opts.path,
        headers,
        body: bodyStr,
        timeoutMs: opts.timeoutMs,
      });
      const json = res.body.length > 0 ? JSON.parse(res.body.toString('utf8')) : null;
      if (res.status >= 200 && res.status < 300) {
        return { kind: 'ok', status: res.status, port, json };
      }
      return { kind: 'http_error', status: res.status, port, json };
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException)?.code;
      // CRITICAL: For mutating POST calls, ONLY ECONNREFUSED/EHOSTUNREACH means the
      // service was unreachable; ECONNRESET after connecting means unknown outcome and
      // MUST NOT fall back to spawning a second in-process watcher!
      if (
        code === 'ECONNREFUSED' ||
        code === 'EHOSTUNREACH' ||
        (opts.method === 'GET' && code === 'ECONNRESET')
      ) {
        continue;
      }
      return {
        kind: 'timeout',
        port,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }
  return { kind: 'unreachable' };
}

async function createInProcessWatcher(
  pluginHome: string,
  config: PluginConfig,
  registry: SecretRegistry,
): Promise<GitHubWatcher> {
  const allowInsecure = process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API === '1';
  const stateStore = new StateStore(pluginHome, registry);
  return new GitHubWatcher({
    config,
    stateStore,
    registry,
    allowInsecureLocalApiForTests: allowInsecure,
  });
}

const CLI_POST_HOOK_DRAIN_TIMEOUT_MS = 2_000;

/** Runs a one-shot live fallback and always converges its isolated postHook runner. */
async function runWithInProcessWatcher<T>(opts: {
  pluginHome: string;
  config: PluginConfig;
  registry: SecretRegistry;
  dryRun: boolean;
  action: (watcher: GitHubWatcher) => Promise<T>;
}): Promise<T> {
  const watcher = await createInProcessWatcher(opts.pluginHome, opts.config, opts.registry);
  try {
    return await opts.action(watcher);
  } finally {
    try {
      if (!opts.dryRun) {
        const runner = watcher.getPostHookRunner();
        let drainTimer: ReturnType<typeof setTimeout> | undefined;
        try {
          await Promise.race([
            runner.drain(),
            new Promise<void>(resolvePromise => {
              drainTimer = setTimeout(resolvePromise, CLI_POST_HOOK_DRAIN_TIMEOUT_MS);
            }),
          ]);
        } finally {
          if (drainTimer) clearTimeout(drainTimer);
        }
        await runner.shutdown(500).catch(() => {});
      }
    } finally {
      await watcher.stop(500, { persistRateLimits: !opts.dryRun }).catch(() => {});
    }
  }
}

function formatStatusText(data: {
  online: boolean;
  mode: string;
  port: number;
  config: ReturnType<typeof redactConfig>;
  rateLimits: Record<string, unknown>;
  repos: Record<string, unknown>;
  prGroups: Record<string, unknown>;
}): string {
  const lines: string[] = [];
  lines.push('@botmux-ai/plugin-github status');
  lines.push(`  Service: ${data.online ? 'online' : 'offline'} (mode=${data.mode}, port=${data.port})`);
  lines.push(
    `  Auth: mode=${data.config.github.mode}, apiBaseUrl=${data.config.github.apiBaseUrl}, hasPat=${data.config.github.hasPat}, hasAppKey=${data.config.github.app.hasPrivateKey}`,
  );
  lines.push(
    `  Webhook: enabled=${data.config.webhook.enabled}, hasSecret=${data.config.webhook.hasSecret}, path=${data.config.webhook.path}`,
  );

  const rl = data.rateLimits as {
    core?: { remaining: number; limit: number; resetAt: string; low: boolean };
    search?: { remaining: number; limit: number; resetAt: string; low: boolean };
    pausedUntil?: string;
  };
  if (rl.core) {
    lines.push(
      `  RateLimit (core): ${rl.core.remaining}/${rl.core.limit} (low=${rl.core.low}, reset=${rl.core.resetAt})`,
    );
  }
  if (rl.search) {
    lines.push(
      `  RateLimit (search): ${rl.search.remaining}/${rl.search.limit} (low=${rl.search.low}, reset=${rl.search.resetAt})`,
    );
  }
  if (rl.pausedUntil) {
    lines.push(`  Backoff Paused Until: ${rl.pausedUntil}`);
  }

  lines.push(`  Repos (${data.config.repos.length} configured):`);
  if (data.config.repos.length === 0) {
    lines.push('    (none - service stays dormant with zero GitHub/Feishu requests)');
  } else {
    for (const r of data.config.repos) {
      const rs = data.repos[r.repo.toLowerCase()] as
        | { baselineCapturedAt?: string; lastPollStatus?: string; lastPollAt?: string }
        | undefined;
      lines.push(
        `    - ${r.repo} [enabled=${r.enabled}] creator=${r.creatorBotAppId || '(unset)'} kickoff=${r.kickoffBotAppId || '(none)'} baseline=${rs?.baselineCapturedAt ? 'yes' : 'pending'} last=${rs?.lastPollStatus ?? 'never'}`,
      );
    }
  }

  const groups = Object.values(data.prGroups) as Array<{
    repo: string;
    prNumber: number;
    status: string;
    chatId?: string;
    topNoticeSet?: boolean;
    authorInvite?: { status?: string; login?: string };
  }>;
  lines.push(`  PR Groups (${groups.length} tracked):`);
  for (const g of groups.slice(0, 15)) {
    const inviteTag = g.authorInvite?.status ? ` authorInvite=${g.authorInvite.status}` : '';
    lines.push(
      `    - ${g.repo}#${g.prNumber} status=${g.status} chatId=${g.chatId ?? '(pending)'} topNotice=${g.topNoticeSet ? 'yes' : 'no'}${inviteTag}`,
    );
  }
  return lines.join('\n');
}

const commands = {
  'github:status': {
    description: 'Show GitHub plugin service status, rate limits, repo rules, and PR group mappings.',
    async run(ctx?: CliContext, api?: CliApi): Promise<string | number> {
      const { flags, positional } = parseFlags(ctx?.args ?? []);
      const registry = new SecretRegistry();
      let asJson = false;

      try {
        asJson = parseBooleanFlag(flags, 'json');
        assertAllowedArgs(flags, positional, { allowedFlags: ['json'], maxPositional: 0 });
        const pluginHome = await resolveCliHome(ctx, api);
        const allowInsecure = process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API === '1';
        const config = await loadPluginConfig(pluginHome, {
          allowInsecureLocalApiForTests: allowInsecure,
        });
        registerConfigSecrets(config, registry);
        const stateStore = new StateStore(pluginHome, registry);
        const state = await stateStore.load();

        const live = await callRunningService({
          pluginHome,
          ports: candidatePorts(state.service.boundPort, config.service.port),
          method: 'GET',
          path: '/api/status',
          timeoutMs: 2_000,
        });

        const liveObj =
          live.kind === 'ok' && live.json && typeof live.json === 'object'
            ? (live.json as Record<string, unknown>)
            : null;

        const summary = {
          online: Boolean(liveObj),
          mode:
            typeof liveObj?.mode === 'string'
              ? liveObj.mode
              : config.repos.some(r => r.enabled)
                ? state.service.mode
                : 'dormant',
          port:
            typeof liveObj?.port === 'number'
              ? liveObj.port
              : live.kind === 'ok'
                ? live.port
                : config.service.port,
          config: redactConfig(config),
          rateLimits: (liveObj?.rateLimits ?? state.rateLimits) as Record<string, unknown>,
          repos: (liveObj?.repos ?? state.repos) as Record<string, unknown>,
          prGroups: (liveObj?.prGroups ?? state.prGroups) as Record<string, unknown>,
        };

        if (asJson) {
          return JSON.stringify(summary, null, 2);
        }
        return formatStatusText(summary);
      } catch (err) {
        const safeErr = formatSafeError(err, registry);
        if (asJson) {
          console.log(JSON.stringify({ ok: false, error: safeErr }, null, 2));
        } else {
          console.error(`GitHub status FAILED: ${safeErr}`);
        }
        return 1;
      }
    },
  },

  'github:sync': {
    description: 'Trigger an immediate GitHub PR poll/sync [--repo owner/repo] [--dry-run] [--json].',
    async run(ctx?: CliContext, api?: CliApi): Promise<string | number> {
      const { flags, positional } = parseFlags(ctx?.args ?? []);
      const registry = new SecretRegistry();
      let asJson = false;

      try {
        asJson = parseBooleanFlag(flags, 'json');
        assertAllowedArgs(flags, positional, { allowedFlags: ['repo', 'dry-run', 'json'], maxPositional: 0 });
        const dryRun = parseBooleanFlag(flags, 'dry-run');
        if (flags.repo === true || (typeof flags.repo === 'string' && !flags.repo.trim())) {
          const msg = 'Missing value for --repo (expected owner/repo)';
          if (asJson) console.log(JSON.stringify({ ok: false, error: msg }, null, 2));
          else console.error(msg);
          return 1;
        }
        const repo = typeof flags.repo === 'string' ? flags.repo.trim() : undefined;

        const pluginHome = await resolveCliHome(ctx, api);
        const allowInsecure = process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API === '1';
        const config = await loadPluginConfig(pluginHome, {
          allowInsecureLocalApiForTests: allowInsecure,
        });
        registerConfigSecrets(config, registry);
        const stateStore = new StateStore(pluginHome, registry);
        const state = await stateStore.load();

        let result: SyncResult;
        const live = await callRunningService({
          pluginHome,
          ports: candidatePorts(state.service.boundPort, config.service.port),
          method: 'POST',
          path: '/api/sync',
          body: { ...(repo ? { repo } : {}), dryRun, async: false },
          timeoutMs: 30_000,
        });

        if (live.kind === 'unreachable') {
          result = await runWithInProcessWatcher({
            pluginHome,
            config,
            registry,
            dryRun,
            action: watcher => watcher.sync({ repo, dryRun }),
          });
        } else if (live.kind === 'ok' && live.json && typeof live.json === 'object') {
          result = live.json as SyncResult;
        } else {
          const msg =
            live.kind === 'timeout'
              ? `Live service timed out during sync: ${live.error}`
              : `Live service returned invalid response (HTTP ${live.status}) during sync`;
          if (asJson) {
            console.log(JSON.stringify({ ok: false, error: msg }, null, 2));
          } else {
            console.error(`GitHub sync FAILED: ${msg}`);
          }
          return 1;
        }

        if (asJson) {
          console.log(JSON.stringify(result, null, 2));
          return result.ok ? 0 : 1;
        }

        const lines = [
          `GitHub sync ${result.ok ? 'succeeded' : 'completed with errors'} (mode=${result.mode}, dryRun=${result.dryRun})`,
        ];
        if (result.actions.length === 0) {
          lines.push('  No actions.');
        } else {
          for (const a of result.actions) {
            const target = a.prNumber ? `${a.repo}#${a.prNumber}` : a.repo;
            lines.push(
              `  - ${target}: ${a.action}${a.chatId ? ` (chatId=${a.chatId})` : ''}${a.reason ? ` [${a.reason}]` : ''}`,
            );
          }
        }
        for (const e of result.errors) {
          lines.push(`  ERROR: ${e}`);
        }
        if (!result.ok) {
          console.error(lines.join('\n'));
          return 1;
        }
        return lines.join('\n');
      } catch (err) {
        const safeErr = formatSafeError(err, registry);
        if (asJson) {
          console.log(JSON.stringify({ ok: false, error: safeErr }, null, 2));
        } else {
          console.error(`GitHub sync FAILED: ${safeErr}`);
        }
        return 1;
      }
    },
  },

  'github:dismiss-closed': {
    description:
      'Preview or explicitly dismiss tracked closed-PR groups with read-only worktree decisions [--repo owner/repo] [--dry-run=false] [--json]. Defaults to --dry-run; worktree cleanup defaults to none.',
    async run(ctx?: CliContext, api?: CliApi): Promise<string | number> {
      const { flags, positional } = parseFlags(ctx?.args ?? []);
      const registry = new SecretRegistry();
      let asJson = false;

      try {
        asJson = parseBooleanFlag(flags, 'json');
        assertAllowedArgs(flags, positional, {
          allowedFlags: ['repo', 'dry-run', 'json'],
          maxPositional: 0,
        });
        const dryRun = flags['dry-run'] === undefined ? true : parseBooleanFlag(flags, 'dry-run');
        if (flags.repo === true || (typeof flags.repo === 'string' && !flags.repo.trim())) {
          const msg = 'Missing value for --repo (expected owner/repo)';
          if (asJson) console.log(JSON.stringify({ ok: false, error: msg }, null, 2));
          else console.error(msg);
          return 1;
        }
        const repo = typeof flags.repo === 'string' ? flags.repo.trim() : undefined;
        const pluginHome = await resolveCliHome(ctx, api);
        const allowInsecure = process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API === '1';
        const config = await loadPluginConfig(pluginHome, {
          allowInsecureLocalApiForTests: allowInsecure,
        });
        registerConfigSecrets(config, registry);
        const stateStore = new StateStore(pluginHome, registry);
        const state = await stateStore.load();
        const runFallback = () =>
          runWithInProcessWatcher({
            pluginHome,
            config,
            registry,
            dryRun,
            action: watcher => watcher.dismissClosed({ ...(repo ? { repo } : {}), dryRun }),
          });

        let result: DismissClosedResult;
        const live = await callRunningService({
          pluginHome,
          ports: candidatePorts(state.service.boundPort, config.service.port),
          method: 'POST',
          path: '/api/dismiss-closed',
          body: { ...(repo ? { repo } : {}), dryRun },
          timeoutMs: 120_000,
        });
        if (
          live.kind === 'unreachable' ||
          (live.kind === 'http_error' && live.status === 404)
        ) {
          result = await runFallback();
        } else if (
          (live.kind === 'ok' || live.kind === 'http_error') &&
          live.json &&
          typeof live.json === 'object'
        ) {
          result = live.json as DismissClosedResult;
        } else {
          const msg =
            live.kind === 'timeout'
              ? `Live service timed out during dismiss-closed: ${live.error}; check github:status before retrying`
              : `Live service returned invalid response (HTTP ${live.status}) during dismiss-closed`;
          if (asJson) console.log(JSON.stringify({ ok: false, error: msg }, null, 2));
          else console.error(msg);
          return 1;
        }

        if (asJson) {
          console.log(JSON.stringify(result, null, 2));
          return result.ok ? 0 : 1;
        }
        const s = result.summary;
        const lines = [
          `GitHub dismiss-closed ${result.ok ? 'completed' : 'completed with errors'} (dryRun=${result.dryRun})`,
          `  Scanned: ${s.scanned}; ${result.dryRun ? `wouldDismiss=${s.wouldDismiss}` : `dismissed=${s.dismissed}`}, skipped=${s.skipped}, failed=${s.failed}`,
        ];
        if (result.dryRun) {
          lines.push('  Read-only preview. Re-run with --dry-run=false to dismiss the listed groups.');
        }
        for (const item of result.items) {
          lines.push(
            `  - ${item.repo}#${item.prNumber}: ${item.action}${item.chatId ? ` (chatId=${item.chatId})` : ''}${item.reason ? ` [${item.reason}]` : ''}`,
          );
          if (item.action === 'would_dismiss' || item.action === 'dismissed') {
            const retained = item.dismissOutcome
              ? item.dismissOutcome.chatDisbanded === false
              : item.keepChat === true;
            lines.push(
              retained
                ? '    Chat handling: retain chat and history (disbandChat=false; 保留群聊与历史消息)'
                : '    Chat handling: disband chat (disbandChat=true; 解散群聊并清空聊天记录)',
            );
          }
          const preview = item.worktreePreview;
          if (preview) {
            lines.push(`    Worktree cleanup policy: ${preview.policy}`);
            for (const dir of preview.worktreesToClean) {
              lines.push(`    Would clean linked worktree: ${dir}`);
            }
            for (const skipped of preview.worktreesSkipped) {
              lines.push(
                `    Would skip worktree: ${skipped.dir} [reason=${skipped.reason}${skipped.activeCount !== undefined ? `, activeCount=${skipped.activeCount}` : ''}]${skipped.error ? ` - ${skipped.error}` : ''}`,
              );
            }
            if (preview.warning) lines.push(`    WARN: ${preview.warning}`);
          }
        }
        for (const error of result.errors) lines.push(`  ERROR: ${error}`);
        if (!result.ok) {
          console.error(lines.join('\n'));
          return 1;
        }
        return lines.join('\n');
      } catch (err) {
        const safeErr = formatSafeError(err, registry);
        if (asJson) console.log(JSON.stringify({ ok: false, error: safeErr }, null, 2));
        else console.error(`GitHub dismiss-closed FAILED: ${safeErr}`);
        return 1;
      }
    },
  },

  'github:open-pr': {
    description: 'Explicitly create or resume a Botmux review group for <owner/repo#N> [--dry-run] [--json].',
    async run(ctx?: CliContext, api?: CliApi): Promise<string | number> {
      const { flags, positional } = parseFlags(ctx?.args ?? []);
      const registry = new SecretRegistry();
      let asJson = false;
      let specRaw = positional[0] ?? '';

      try {
        asJson = parseBooleanFlag(flags, 'json');
        assertAllowedArgs(flags, positional, { allowedFlags: ['dry-run', 'json'], maxPositional: 1 });
        const dryRun = parseBooleanFlag(flags, 'dry-run');
        const parsed = parsePrSpec(specRaw);
        if (!parsed) {
          const msg = 'Usage: botmux github:open-pr <owner/repo#N> [--dry-run] [--json]';
          if (asJson) {
            console.log(JSON.stringify({ ok: false, error: msg }, null, 2));
          } else {
            console.error(msg);
          }
          return 1;
        }

        const pluginHome = await resolveCliHome(ctx, api);
        const allowInsecure = process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API === '1';
        const config = await loadPluginConfig(pluginHome, {
          allowInsecureLocalApiForTests: allowInsecure,
        });
        registerConfigSecrets(config, registry);
        const stateStore = new StateStore(pluginHome, registry);
        const state = await stateStore.load();

        let result: OpenPrResult;
        const live = await callRunningService({
          pluginHome,
          ports: candidatePorts(state.service.boundPort, config.service.port),
          method: 'POST',
          path: '/api/open-pr',
          body: { repo: parsed.repo, prNumber: parsed.prNumber, dryRun },
          timeoutMs: 45_000,
        });

        if (live.kind === 'unreachable') {
          result = await runWithInProcessWatcher({
            pluginHome,
            config,
            registry,
            dryRun,
            action: watcher =>
              watcher.openPr({
                repo: parsed.repo,
                prNumber: parsed.prNumber,
                dryRun,
              }),
          });
        } else if (
          (live.kind === 'ok' || live.kind === 'http_error') &&
          live.json &&
          typeof live.json === 'object'
        ) {
          result = live.json as OpenPrResult;
        } else {
          const msg =
            live.kind === 'timeout'
              ? `Live service timed out during open-pr (${live.error}); check github:status before retrying`
              : `Live service returned empty/invalid response (HTTP ${live.status}) during open-pr; check github:status before retrying`;
          if (asJson) {
            console.log(JSON.stringify({ ok: false, error: msg }, null, 2));
          } else {
            console.error(msg);
          }
          return 1;
        }

        if (asJson) {
          console.log(JSON.stringify(result, null, 2));
          return result.ok ? 0 : 1;
        }

        if (!result.ok) {
          console.error(`Failed to open PR ${parsed.repo}#${parsed.prNumber}: ${result.error}`);
          return 1;
        }

        const lines = [
          `${result.repo}#${result.prNumber}: ${result.action}${result.dryRun ? ' (dry-run)' : ''}`,
        ];
        if (result.groupName) lines.push(`  Group Name: ${result.groupName}`);
        if (result.chatId) lines.push(`  Chat ID: ${result.chatId}`);
        if (result.shareLink) lines.push(`  Share Link: ${result.shareLink}`);
        if (result.kickoffMessageId) {
          lines.push(
            `  Kickoff Message: ${result.kickoffMessageId} (verified=${Boolean(result.kickoffVerified)})`,
          );
        }
        if (result.topNoticeSet !== undefined) {
          lines.push(`  Top Notice Set: ${result.topNoticeSet}`);
        }
        if (result.authorInvite) {
          lines.push(
            `  Author Invite: ${result.authorInvite.status} (${result.authorInvite.login}${result.authorInvite.error ? ` - ${result.authorInvite.error}` : ''})`,
          );
        }
        return lines.join('\n');
      } catch (err) {
        const safeErr = formatSafeError(err, registry);
        if (asJson) {
          console.log(JSON.stringify({ ok: false, error: safeErr }, null, 2));
        } else {
          console.error(`Failed to open PR ${specRaw || '<spec>'}: ${safeErr}`);
        }
        return 1;
      }
    },
  },

  'github:test-auth': {
    description: 'Test configured GitHub authentication (PAT, GitHub App, or gh auth token) [--repo owner/repo] [--json].',
    async run(ctx?: CliContext, api?: CliApi): Promise<string | number> {
      const { flags, positional } = parseFlags(ctx?.args ?? []);
      const registry = new SecretRegistry();
      let asJson = false;

      try {
        asJson = parseBooleanFlag(flags, 'json');
        assertAllowedArgs(flags, positional, { allowedFlags: ['repo', 'json'], maxPositional: 0 });
        if (flags.repo === true || (typeof flags.repo === 'string' && !flags.repo.trim())) {
          const msg = 'Missing value for --repo (expected owner/repo)';
          if (asJson) console.log(JSON.stringify({ ok: false, error: msg }, null, 2));
          else console.error(msg);
          return 1;
        }
        const repo = typeof flags.repo === 'string' ? flags.repo.trim() : undefined;

        const pluginHome = await resolveCliHome(ctx, api);
        const allowInsecure = process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API === '1';
        const config = await loadPluginConfig(pluginHome, {
          allowInsecureLocalApiForTests: allowInsecure,
        });
        registerConfigSecrets(config, registry);
        const stateStore = new StateStore(pluginHome, registry);
        const state = await stateStore.load();

        let result: AuthTestResult;
        const live = await callRunningService({
          pluginHome,
          ports: candidatePorts(state.service.boundPort, config.service.port),
          method: 'POST',
          path: '/api/test-auth',
          body: { ...(repo ? { repo } : {}) },
          timeoutMs: 12_000,
        });

        if (live.kind === 'ok' && live.json && typeof live.json === 'object') {
          result = live.json as AuthTestResult;
        } else {
          const watcher = await createInProcessWatcher(pluginHome, config, registry);
          result = await watcher.testAuth({ repo, timeoutMs: 10_000 });
        }

        if (asJson) {
          console.log(JSON.stringify(result, null, 2));
          return result.ok ? 0 : 1;
        }

        if (!result.ok) {
          console.error(`GitHub auth test FAILED (${result.authMode}): ${result.error}`);
          return 1;
        }

        const lines = [
          'GitHub auth test OK',
          `  Method: ${result.resolvedMethod ?? result.authMode} (configured=${result.authMode})`,
          `  API Base: ${result.apiBaseUrl}`,
          `  Identity: ${result.identity ?? 'authenticated'}`,
        ];
        if (result.scopes && result.scopes.length > 0) {
          lines.push(`  Scopes: ${result.scopes.join(', ')}`);
        }
        if (result.rateLimit) {
          lines.push(
            `  Core Rate Limit: ${result.rateLimit.remaining}/${result.rateLimit.limit} (reset=${result.rateLimit.resetAt})`,
          );
        }
        if (result.repoAccess) {
          lines.push(
            `  Repo Access (${result.repoAccess.repo}): ${result.repoAccess.ok ? 'OK' : `FAILED (${result.repoAccess.error})`}`,
          );
        }
        return lines.join('\n');
      } catch (err) {
        const safeErr = formatSafeError(err, registry);
        if (asJson) {
          console.log(JSON.stringify({ ok: false, error: safeErr }, null, 2));
        } else {
          console.error(`GitHub auth test FAILED: ${safeErr}`);
        }
        return 1;
      }
    },
  },

  'github:adopt-group': {
    description:
      'Safely adopt an existing Feishu/Lark PR review group for <owner/repo#N> <oc_chatId> [--dry-run] [--json].',
    async run(ctx?: CliContext, api?: CliApi): Promise<string | number> {
      const { flags, positional } = parseFlags(ctx?.args ?? []);
      const registry = new SecretRegistry();
      let asJson = false;
      const specRaw = positional[0] ?? '';
      const chatIdRaw = positional[1] ?? '';

      try {
        asJson = parseBooleanFlag(flags, 'json');
        assertAllowedArgs(flags, positional, {
          allowedFlags: ['dry-run', 'json'],
          maxPositional: 2,
        });
        const dryRun = parseBooleanFlag(flags, 'dry-run');
        const parsed = parsePrSpec(specRaw);
        const chatId = chatIdRaw.trim();
        if (!parsed || !chatId) {
          const msg =
            'Usage: botmux github:adopt-group <owner/repo#N> <oc_chatId> [--dry-run] [--json]';
          if (asJson) {
            console.log(JSON.stringify({ ok: false, error: msg }, null, 2));
          } else {
            console.error(msg);
          }
          return 1;
        }

        const pluginHome = await resolveCliHome(ctx, api);
        const allowInsecure = process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API === '1';
        const config = await loadPluginConfig(pluginHome, {
          allowInsecureLocalApiForTests: allowInsecure,
        });
        registerConfigSecrets(config, registry);
        const stateStore = new StateStore(pluginHome, registry);
        const state = await stateStore.load();

        let result: AdoptGroupResult;
        const live = await callRunningService({
          pluginHome,
          ports: candidatePorts(state.service.boundPort, config.service.port),
          method: 'POST',
          path: '/api/adopt-group',
          body: { repo: parsed.repo, prNumber: parsed.prNumber, chatId, dryRun },
          timeoutMs: 25_000,
        });

        if (live.kind === 'unreachable') {
          result = await runWithInProcessWatcher({
            pluginHome,
            config,
            registry,
            dryRun,
            action: watcher =>
              watcher.adoptGroup({
                repo: parsed.repo,
                prNumber: parsed.prNumber,
                chatId,
                dryRun,
              }),
          });
        } else if (
          (live.kind === 'ok' || live.kind === 'http_error') &&
          live.json &&
          typeof live.json === 'object'
        ) {
          result = live.json as AdoptGroupResult;
        } else {
          const msg =
            live.kind === 'timeout'
              ? `Live service timed out during adopt-group (${live.error}); check github:status before retrying`
              : `Live service returned empty/invalid response (HTTP ${live.status}) during adopt-group`;
          if (asJson) {
            console.log(JSON.stringify({ ok: false, error: msg }, null, 2));
          } else {
            console.error(msg);
          }
          return 1;
        }

        if (asJson) {
          console.log(JSON.stringify(result, null, 2));
          return result.ok ? 0 : 1;
        }

        if (!result.ok) {
          console.error(
            `Failed to adopt group ${chatId} for ${parsed.repo}#${parsed.prNumber}: ${result.error ?? result.reason ?? 'unknown error'}`,
          );
          return 1;
        }

        const lines = [
          `${result.repo}#${result.prNumber}: ${result.action}${result.dryRun ? ' (dry-run)' : ''}`,
          `  Chat ID: ${result.chatId}`,
        ];
        if (result.groupName) lines.push(`  Group Name: ${result.groupName}`);
        if (result.headSha) lines.push(`  Head SHA: ${result.headSha.slice(0, 12)}`);
        if (result.prState) lines.push(`  PR State: ${result.prState}${result.draft ? ' (draft)' : ''}`);
        if (result.reason) lines.push(`  Reason: ${result.reason}`);
        return lines.join('\n');
      } catch (err) {
        const safeErr = formatSafeError(err, registry);
        if (asJson) {
          console.log(JSON.stringify({ ok: false, error: safeErr }, null, 2));
        } else {
          console.error(`Failed to adopt group: ${safeErr}`);
        }
        return 1;
      }
    },
  },

  'github:adopt-groups': {
    description:
      'Scan enabled repository rules and batch-adopt matching pre-existing PR review groups [--repo owner/repo] [--dry-run] [--json].',
    async run(ctx?: CliContext, api?: CliApi): Promise<string | number> {
      const { flags, positional } = parseFlags(ctx?.args ?? []);
      const registry = new SecretRegistry();
      let asJson = false;

      try {
        asJson = parseBooleanFlag(flags, 'json');
        assertAllowedArgs(flags, positional, {
          allowedFlags: ['repo', 'dry-run', 'json'],
          maxPositional: 0,
        });
        const dryRun = parseBooleanFlag(flags, 'dry-run');
        if (flags.repo === true || (typeof flags.repo === 'string' && !flags.repo.trim())) {
          const msg = 'Missing value for --repo (expected owner/repo)';
          if (asJson) console.log(JSON.stringify({ ok: false, error: msg }, null, 2));
          else console.error(msg);
          return 1;
        }
        const repo = typeof flags.repo === 'string' ? flags.repo.trim() : undefined;

        const pluginHome = await resolveCliHome(ctx, api);
        const allowInsecure = process.env.BOTMUX_GITHUB_ALLOW_INSECURE_TEST_API === '1';
        const config = await loadPluginConfig(pluginHome, {
          allowInsecureLocalApiForTests: allowInsecure,
        });
        registerConfigSecrets(config, registry);
        const stateStore = new StateStore(pluginHome, registry);
        const state = await stateStore.load();

        let result: AdoptGroupsResult;
        const live = await callRunningService({
          pluginHome,
          ports: candidatePorts(state.service.boundPort, config.service.port),
          method: 'POST',
          path: '/api/adopt-groups',
          body: { ...(repo ? { repo } : {}), dryRun },
          timeoutMs: 45_000,
        });

        if (live.kind === 'unreachable') {
          result = await runWithInProcessWatcher({
            pluginHome,
            config,
            registry,
            dryRun,
            action: watcher => watcher.adoptGroups({ ...(repo ? { repo } : {}), dryRun }),
          });
        } else if (
          (live.kind === 'ok' || live.kind === 'http_error') &&
          live.json &&
          typeof live.json === 'object'
        ) {
          result = live.json as AdoptGroupsResult;
        } else {
          const msg =
            live.kind === 'timeout'
              ? `Live service timed out during adopt-groups (${live.error}); check github:status before retrying`
              : `Live service returned empty/invalid response (HTTP ${live.status}) during adopt-groups`;
          if (asJson) {
            console.log(JSON.stringify({ ok: false, error: msg }, null, 2));
          } else {
            console.error(msg);
          }
          return 1;
        }

        if (asJson) {
          console.log(JSON.stringify(result, null, 2));
          return result.ok ? 0 : 1;
        }

        const s = result.summary;
        if (!s || !Array.isArray(result.items)) {
          const fallbackErr =
            typeof (result as unknown as { error?: unknown }).error === 'string'
              ? (result as unknown as { error: string }).error
              : 'unexpected response from live service (restart the plugin service if recently upgraded)';
          console.error(`GitHub adopt-groups FAILED: ${fallbackErr}`);
          return 1;
        }
        const lines = [
          `GitHub adopt-groups ${result.ok ? 'completed' : 'completed with errors'} (dryRun=${result.dryRun})`,
          `  Scanned: ${s.scannedRepos} repo(s), ${s.scannedOpenPrs} open PR(s)`,
          `  Summary: ${result.dryRun ? `wouldAdopt=${s.wouldAdopt}` : `adopted=${s.adopted}`}, skipped=${s.skipped}, conflicts=${s.conflicts}, errors=${s.errors}`,
        ];
        for (const item of result.items) {
          const target = `${item.repo}#${item.prNumber}`;
          const extra: string[] = [];
          if (item.chatId) extra.push(`chatId=${item.chatId}`);
          if (item.groupName) extra.push(`name="${item.groupName}"`);
          if (item.reason) extra.push(`[${item.reason}]`);
          if (item.candidateChatIds && item.candidateChatIds.length > 0) {
            extra.push(`candidates=${item.candidateChatIds.join(',')}`);
          }
          if (item.conflictPrKeys && item.conflictPrKeys.length > 0) {
            extra.push(`conflictsWith=${item.conflictPrKeys.join(',')}`);
          }
          lines.push(`  - ${target}: ${item.action}${extra.length ? ` ${extra.join(' ')}` : ''}`);
        }
        for (const w of result.warnings) {
          lines.push(`  WARN: ${w}`);
        }
        for (const e of result.errors) {
          lines.push(`  ERROR: ${e}`);
        }
        if (!result.ok) {
          console.error(lines.join('\n'));
          return 1;
        }
        return lines.join('\n');
      } catch (err) {
        const safeErr = formatSafeError(err, registry);
        if (asJson) {
          console.log(JSON.stringify({ ok: false, error: safeErr }, null, 2));
        } else {
          console.error(`GitHub adopt-groups FAILED: ${safeErr}`);
        }
        return 1;
      }
    },
  },
};

export default commands;
