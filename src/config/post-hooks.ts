import type { PostHookConfig, PostHookEvent } from '../types.ts';
import {
  MAX_POST_HOOK_ARGS,
  MAX_POST_HOOKS_PER_REPO,
} from '../types.ts';
import {
  validateExecutableRef,
  type ValidationResult,
} from './author-invite.ts';

const POST_HOOK_EVENTS: readonly PostHookEvent[] = [
  'group_created',
  'pr_updated',
  'pr_closed',
];
const ALLOWED_KEYS = new Set(['id', 'enabled', 'events', 'command', 'args', 'timeoutMs', 'cwd']);
const CONTROL_RE = /[\x00-\x1f\x7f]/;

export function isPostHookEvent(value: unknown): value is PostHookEvent {
  return typeof value === 'string' && (POST_HOOK_EVENTS as readonly string[]).includes(value);
}

export function validatePostHooksConfig(
  raw: unknown,
  fieldPrefix: string,
): ValidationResult<PostHookConfig[]> {
  if (raw === undefined) return { ok: true, value: [] };
  if (!Array.isArray(raw)) {
    return { ok: false, error: `Config field "${fieldPrefix}" must be an array` };
  }
  if (raw.length > MAX_POST_HOOKS_PER_REPO) {
    return {
      ok: false,
      error: `Config field "${fieldPrefix}" must contain at most ${MAX_POST_HOOKS_PER_REPO} items`,
    };
  }

  const hooks: PostHookConfig[] = [];
  for (let i = 0; i < raw.length; i++) {
    const item = raw[i];
    const prefix = `${fieldPrefix}[${i}]`;
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return { ok: false, error: `Config field "${prefix}" must be a JSON object` };
    }
    const obj = item as Record<string, unknown>;
    for (const key of Object.keys(obj)) {
      if (!ALLOWED_KEYS.has(key)) {
        return { ok: false, error: `Config field "${prefix}.${key}" is not supported` };
      }
    }

    let id: string | undefined;
    if (obj.id !== undefined) {
      if (typeof obj.id !== 'string') {
        return { ok: false, error: `Config field "${prefix}.id" must be a string` };
      }
      id = obj.id.trim();
      if (!id || id.length > 128 || CONTROL_RE.test(id)) {
        return {
          ok: false,
          error: `Config field "${prefix}.id" must be 1-128 characters without control characters`,
        };
      }
    }

    if (obj.enabled !== undefined && typeof obj.enabled !== 'boolean') {
      return { ok: false, error: `Config field "${prefix}.enabled" must be a boolean` };
    }
    const enabled = obj.enabled !== false;

    if (!Array.isArray(obj.events) || obj.events.length === 0) {
      return {
        ok: false,
        error: `Config field "${prefix}.events" must be a non-empty array of postHook events`,
      };
    }
    const events: PostHookEvent[] = [];
    for (let eventIndex = 0; eventIndex < obj.events.length; eventIndex++) {
      const event = obj.events[eventIndex];
      if (!isPostHookEvent(event)) {
        return {
          ok: false,
          error: `Config field "${prefix}.events[${eventIndex}]" must be "group_created", "pr_updated", or "pr_closed"`,
        };
      }
      if (!events.includes(event)) events.push(event);
    }

    if (typeof obj.command !== 'string') {
      return { ok: false, error: `Config field "${prefix}.command" must be a string` };
    }
    const commandCheck = validateExecutableRef(obj.command, `${prefix}.command`);
    if (!commandCheck.ok) return commandCheck;

    let args: string[] | undefined;
    if (obj.args !== undefined) {
      if (!Array.isArray(obj.args)) {
        return { ok: false, error: `Config field "${prefix}.args" must be an array of strings` };
      }
      if (obj.args.length > MAX_POST_HOOK_ARGS) {
        return {
          ok: false,
          error: `Config field "${prefix}.args" must contain at most ${MAX_POST_HOOK_ARGS} items`,
        };
      }
      args = [];
      for (let argIndex = 0; argIndex < obj.args.length; argIndex++) {
        const arg = obj.args[argIndex];
        if (typeof arg !== 'string' || arg.includes('\0')) {
          return {
            ok: false,
            error: `Config field "${prefix}.args[${argIndex}]" must be a string without NUL bytes`,
          };
        }
        args.push(arg);
      }
    }

    let timeoutMs: number | undefined;
    if (obj.timeoutMs !== undefined) {
      if (
        typeof obj.timeoutMs !== 'number' ||
        !Number.isInteger(obj.timeoutMs) ||
        obj.timeoutMs < 1_000 ||
        obj.timeoutMs > 60_000
      ) {
        return {
          ok: false,
          error: `Config field "${prefix}.timeoutMs" must be an integer between 1000 and 60000`,
        };
      }
      timeoutMs = obj.timeoutMs;
    }

    let cwd: string | undefined;
    if (obj.cwd !== undefined) {
      if (typeof obj.cwd !== 'string') {
        return { ok: false, error: `Config field "${prefix}.cwd" must be a string` };
      }
      const trimmed = obj.cwd.trim();
      if (
        !trimmed ||
        !trimmed.startsWith('/') ||
        trimmed.includes('\0') ||
        trimmed.split('/').some(segment => segment === '..')
      ) {
        return {
          ok: false,
          error: `Config field "${prefix}.cwd" must be an absolute path without NUL bytes or ".." segments`,
        };
      }
      cwd = trimmed;
    }

    hooks.push({
      ...(id ? { id } : {}),
      enabled,
      events,
      command: commandCheck.value,
      ...(args !== undefined ? { args } : {}),
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      ...(cwd ? { cwd } : {}),
    });
  }
  return { ok: true, value: hooks };
}

export function clonePostHooksConfig(hooks: PostHookConfig[] | undefined): PostHookConfig[] {
  return (hooks ?? []).map(hook => ({
    ...hook,
    events: [...hook.events],
    ...(hook.args ? { args: [...hook.args] } : {}),
  }));
}
