import type {
  AuthorInviteConfig,
  AuthorInviteInviterConfig,
  AuthorInviteInviterMode,
  AuthorInviteLarkDocxTableConfig,
  AuthorInviteResolverCommandConfig,
} from '../types.ts';
import { MAX_SHARE_LINK_COMMENT_TEMPLATE_CHARS } from '../types.ts';

export const GITHUB_LOGIN_RE =
  /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:\[bot\])?$/;
export const LARK_MEMBER_ID_RE = /^(?:ou|on)_[A-Za-z0-9_-]{1,128}$/;
export const DOCX_DOCUMENT_ID_RE = /^[A-Za-z0-9_-]{4,128}$/;
export const LARK_CLI_PROFILE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

const EXECUTABLE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const CONTROL_OR_WHITESPACE_RE = /[\x00-\x1f\x7f\s]/;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_STATIC_MAP_ENTRIES = 5_000;
const MAX_RESOLVER_ARGS = 32;

export type ValidationResult<T> = { ok: true; value: T } | { ok: false; error: string };

export function validateExecutableRef(raw: string, fieldName: string): ValidationResult<string> {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: `${fieldName} must not be empty` };
  }
  if (trimmed.length > 512 || CONTROL_OR_WHITESPACE_RE.test(trimmed)) {
    return {
      ok: false,
      error: `${fieldName} must be a single executable name or absolute path without whitespace or control characters`,
    };
  }
  if (trimmed.startsWith('/')) {
    const segments = trimmed.split('/');
    if (segments.some(seg => seg === '..')) {
      return { ok: false, error: `${fieldName} must not contain ".." path segments` };
    }
    if (trimmed === '/' || trimmed.endsWith('/')) {
      return { ok: false, error: `${fieldName} must point to an executable file, not a directory` };
    }
    return { ok: true, value: trimmed };
  }
  if (!EXECUTABLE_NAME_RE.test(trimmed)) {
    return {
      ok: false,
      error: `${fieldName} must be a plain command name (e.g. "lark-cli") or an absolute path starting with "/"`,
    };
  }
  return { ok: true, value: trimmed };
}

export function validateShareLinkCommentTemplate(
  raw: unknown,
  fieldName = 'shareLinkCommentTemplate',
): ValidationResult<string | undefined> {
  if (raw === undefined) {
    return { ok: true, value: undefined };
  }
  if (typeof raw !== 'string') {
    return { ok: false, error: `Config field "${fieldName}" must be a string` };
  }
  if (raw.includes('\0')) {
    return { ok: false, error: `${fieldName} must not contain NUL bytes` };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: true, value: undefined };
  }
  if (Array.from(trimmed).length > MAX_SHARE_LINK_COMMENT_TEMPLATE_CHARS) {
    return {
      ok: false,
      error: `${fieldName} must be at most ${MAX_SHARE_LINK_COMMENT_TEMPLATE_CHARS} characters`,
    };
  }
  return { ok: true, value: trimmed };
}

export function validateStaticAuthorMap(
  raw: unknown,
  fieldName: string,
): ValidationResult<Record<string, string> | undefined> {
  if (raw === undefined) {
    return { ok: true, value: undefined };
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: `Config field "${fieldName}" must be a JSON object` };
  }
  const entries = Object.entries(raw as Record<string, unknown>);
  if (entries.length === 0) {
    return { ok: true, value: undefined };
  }
  if (entries.length > MAX_STATIC_MAP_ENTRIES) {
    return {
      ok: false,
      error: `Config field "${fieldName}" must contain at most ${MAX_STATIC_MAP_ENTRIES} entries`,
    };
  }

  const normalized: Record<string, string> = {};
  for (const [rawKey, rawVal] of entries) {
    if (FORBIDDEN_KEYS.has(rawKey)) {
      return { ok: false, error: `Config field "${fieldName}" contains forbidden key "${rawKey}"` };
    }
    const login = rawKey.trim();
    if (!GITHUB_LOGIN_RE.test(login)) {
      return {
        ok: false,
        error: `Config field "${fieldName}" contains invalid GitHub login "${login}"`,
      };
    }
    if (typeof rawVal !== 'string') {
      return {
        ok: false,
        error: `Config field "${fieldName}[${login}]" must be a Feishu/Lark open_id (ou_...) or union_id (on_...) string`,
      };
    }
    const memberId = rawVal.trim();
    if (!LARK_MEMBER_ID_RE.test(memberId)) {
      return {
        ok: false,
        error: `Config field "${fieldName}[${login}]" has invalid member ID "${memberId}" (expected ou_... or on_...)`,
      };
    }
    const lowerLogin = login.toLowerCase();
    if (Object.hasOwn(normalized, lowerLogin) && normalized[lowerLogin] !== memberId) {
      return {
        ok: false,
        error: `Config field "${fieldName}" has conflicting member IDs for GitHub login "${lowerLogin}"`,
      };
    }
    normalized[lowerLogin] = memberId;
  }

  return { ok: true, value: normalized };
}

export function validateAuthorInviteConfig(
  raw: unknown,
  fieldPrefix: string,
): ValidationResult<AuthorInviteConfig | undefined> {
  if (raw === undefined) {
    return { ok: true, value: undefined };
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: `Config field "${fieldPrefix}" must be a JSON object` };
  }
  const obj = raw as Record<string, unknown>;

  if (obj.enabled !== undefined && typeof obj.enabled !== 'boolean') {
    return { ok: false, error: `Config field "${fieldPrefix}.enabled" must be a boolean` };
  }
  const enabled = obj.enabled === true;

  let onNewCommit: boolean | undefined;
  if (obj.onNewCommit !== undefined) {
    if (typeof obj.onNewCommit !== 'boolean') {
      return { ok: false, error: `Config field "${fieldPrefix}.onNewCommit" must be a boolean` };
    }
    onNewCommit = obj.onNewCommit;
  }

  let skipShareLinkCommentWhenInGroup: boolean | undefined;
  if (obj.skipShareLinkCommentWhenInGroup !== undefined) {
    if (typeof obj.skipShareLinkCommentWhenInGroup !== 'boolean') {
      return {
        ok: false,
        error: `Config field "${fieldPrefix}.skipShareLinkCommentWhenInGroup" must be a boolean`,
      };
    }
    skipShareLinkCommentWhenInGroup = obj.skipShareLinkCommentWhenInGroup;
  }

  // 1. staticMap
  const staticCheck = validateStaticAuthorMap(obj.staticMap, `${fieldPrefix}.staticMap`);
  if (!staticCheck.ok) return staticCheck;
  const staticMap = staticCheck.value;

  // 2. larkDocxTable
  let larkDocxTable: AuthorInviteLarkDocxTableConfig | undefined;
  if (obj.larkDocxTable !== undefined) {
    if (!obj.larkDocxTable || typeof obj.larkDocxTable !== 'object' || Array.isArray(obj.larkDocxTable)) {
      return { ok: false, error: `Config field "${fieldPrefix}.larkDocxTable" must be a JSON object` };
    }
    const docx = obj.larkDocxTable as Record<string, unknown>;
    if (docx.documentId !== undefined && typeof docx.documentId !== 'string') {
      return {
        ok: false,
        error: `Config field "${fieldPrefix}.larkDocxTable.documentId" must be a string`,
      };
    }
    const documentId = typeof docx.documentId === 'string' ? docx.documentId.trim() : '';
    if (documentId) {
      if (!DOCX_DOCUMENT_ID_RE.test(documentId)) {
        return {
          ok: false,
          error: `Config field "${fieldPrefix}.larkDocxTable.documentId" ("${documentId}") must be 4-128 alphanumeric, underscore, or hyphen characters`,
        };
      }
    } else if (
      docx.profile !== undefined ||
      docx.larkCliBin !== undefined ||
      docx.cacheTtlSec !== undefined
    ) {
      return {
        ok: false,
        error: `Config field "${fieldPrefix}.larkDocxTable.documentId" is required when larkDocxTable options are set`,
      };
    }

    let profile: string | undefined;
    if (docx.profile !== undefined) {
      if (typeof docx.profile !== 'string') {
        return {
          ok: false,
          error: `Config field "${fieldPrefix}.larkDocxTable.profile" must be a string`,
        };
      }
      const trimmed = docx.profile.trim();
      if (trimmed) {
        if (!LARK_CLI_PROFILE_RE.test(trimmed)) {
          return {
            ok: false,
            error: `Config field "${fieldPrefix}.larkDocxTable.profile" contains invalid characters`,
          };
        }
        profile = trimmed;
      }
    }

    let larkCliBin: string | undefined;
    if (docx.larkCliBin !== undefined) {
      if (typeof docx.larkCliBin !== 'string') {
        return {
          ok: false,
          error: `Config field "${fieldPrefix}.larkDocxTable.larkCliBin" must be a string`,
        };
      }
      if (docx.larkCliBin.trim()) {
        const binCheck = validateExecutableRef(
          docx.larkCliBin,
          `${fieldPrefix}.larkDocxTable.larkCliBin`,
        );
        if (!binCheck.ok) return binCheck;
        larkCliBin = binCheck.value;
      }
    }

    let cacheTtlSec: number | undefined;
    if (docx.cacheTtlSec !== undefined) {
      if (
        typeof docx.cacheTtlSec !== 'number' ||
        !Number.isInteger(docx.cacheTtlSec) ||
        docx.cacheTtlSec < 0 ||
        docx.cacheTtlSec > 86_400
      ) {
        return {
          ok: false,
          error: `Config field "${fieldPrefix}.larkDocxTable.cacheTtlSec" must be an integer between 0 and 86400`,
        };
      }
      cacheTtlSec = docx.cacheTtlSec;
    }

    if (documentId) {
      larkDocxTable = {
        documentId,
        ...(profile ? { profile } : {}),
        ...(larkCliBin ? { larkCliBin } : {}),
        ...(cacheTtlSec !== undefined ? { cacheTtlSec } : {}),
      };
    }
  }

  // 3. resolverCommand
  let resolverCommand: AuthorInviteResolverCommandConfig | undefined;
  if (obj.resolverCommand !== undefined) {
    if (
      !obj.resolverCommand ||
      typeof obj.resolverCommand !== 'object' ||
      Array.isArray(obj.resolverCommand)
    ) {
      return {
        ok: false,
        error: `Config field "${fieldPrefix}.resolverCommand" must be a JSON object`,
      };
    }
    const cmdObj = obj.resolverCommand as Record<string, unknown>;
    if (cmdObj.command !== undefined && typeof cmdObj.command !== 'string') {
      return {
        ok: false,
        error: `Config field "${fieldPrefix}.resolverCommand.command" must be a string`,
      };
    }
    const rawCmd = typeof cmdObj.command === 'string' ? cmdObj.command.trim() : '';
    let command = '';
    if (rawCmd) {
      const cmdCheck = validateExecutableRef(rawCmd, `${fieldPrefix}.resolverCommand.command`);
      if (!cmdCheck.ok) return cmdCheck;
      command = cmdCheck.value;
    } else if (cmdObj.args !== undefined || cmdObj.timeoutMs !== undefined) {
      return {
        ok: false,
        error: `Config field "${fieldPrefix}.resolverCommand.command" is required when resolverCommand options are set`,
      };
    }

    let args: string[] | undefined;
    if (cmdObj.args !== undefined) {
      if (!Array.isArray(cmdObj.args)) {
        return {
          ok: false,
          error: `Config field "${fieldPrefix}.resolverCommand.args" must be an array of strings`,
        };
      }
      if (cmdObj.args.length > MAX_RESOLVER_ARGS) {
        return {
          ok: false,
          error: `Config field "${fieldPrefix}.resolverCommand.args" must contain at most ${MAX_RESOLVER_ARGS} items`,
        };
      }
      const parsedArgs: string[] = [];
      for (let i = 0; i < cmdObj.args.length; i++) {
        const item = cmdObj.args[i];
        if (typeof item !== 'string' || item.includes('\0')) {
          return {
            ok: false,
            error: `Config field "${fieldPrefix}.resolverCommand.args[${i}]" must be a string without NUL bytes`,
          };
        }
        parsedArgs.push(item);
      }
      if (parsedArgs.length > 0) args = parsedArgs;
    }

    let timeoutMs: number | undefined;
    if (cmdObj.timeoutMs !== undefined) {
      if (
        typeof cmdObj.timeoutMs !== 'number' ||
        !Number.isInteger(cmdObj.timeoutMs) ||
        cmdObj.timeoutMs < 1_000 ||
        cmdObj.timeoutMs > 60_000
      ) {
        return {
          ok: false,
          error: `Config field "${fieldPrefix}.resolverCommand.timeoutMs" must be an integer between 1000 and 60000`,
        };
      }
      timeoutMs = cmdObj.timeoutMs;
    }

    if (command) {
      resolverCommand = {
        command,
        ...(args ? { args } : {}),
        ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      };
    }
  }

  // 4. inviter
  let inviter: AuthorInviteInviterConfig | undefined;
  if (obj.inviter !== undefined) {
    if (!obj.inviter || typeof obj.inviter !== 'object' || Array.isArray(obj.inviter)) {
      return { ok: false, error: `Config field "${fieldPrefix}.inviter" must be a JSON object` };
    }
    const invObj = obj.inviter as Record<string, unknown>;
    let mode: AuthorInviteInviterMode = 'lark_cli_user';
    if (invObj.mode !== undefined) {
      if (invObj.mode !== 'lark_cli_user' && invObj.mode !== 'creator_bot') {
        return {
          ok: false,
          error: `Config field "${fieldPrefix}.inviter.mode" must be "lark_cli_user" or "creator_bot"`,
        };
      }
      mode = invObj.mode;
    }

    let profile: string | undefined;
    if (invObj.profile !== undefined) {
      if (typeof invObj.profile !== 'string') {
        return {
          ok: false,
          error: `Config field "${fieldPrefix}.inviter.profile" must be a string`,
        };
      }
      const trimmed = invObj.profile.trim();
      if (trimmed) {
        if (!LARK_CLI_PROFILE_RE.test(trimmed)) {
          return {
            ok: false,
            error: `Config field "${fieldPrefix}.inviter.profile" contains invalid characters`,
          };
        }
        profile = trimmed;
      }
    }

    let larkCliBin: string | undefined;
    if (invObj.larkCliBin !== undefined) {
      if (typeof invObj.larkCliBin !== 'string') {
        return {
          ok: false,
          error: `Config field "${fieldPrefix}.inviter.larkCliBin" must be a string`,
        };
      }
      if (invObj.larkCliBin.trim()) {
        const binCheck = validateExecutableRef(
          invObj.larkCliBin,
          `${fieldPrefix}.inviter.larkCliBin`,
        );
        if (!binCheck.ok) return binCheck;
        larkCliBin = binCheck.value;
      }
    }

    let readbackDelayMs: number | undefined;
    if (invObj.readbackDelayMs !== undefined) {
      if (
        typeof invObj.readbackDelayMs !== 'number' ||
        !Number.isInteger(invObj.readbackDelayMs) ||
        invObj.readbackDelayMs < 0 ||
        invObj.readbackDelayMs > 10_000
      ) {
        return {
          ok: false,
          error: `Config field "${fieldPrefix}.inviter.readbackDelayMs" must be an integer between 0 and 10000`,
        };
      }
      readbackDelayMs = invObj.readbackDelayMs;
    }

    inviter = {
      mode,
      ...(profile ? { profile } : {}),
      ...(larkCliBin ? { larkCliBin } : {}),
      ...(readbackDelayMs !== undefined ? { readbackDelayMs } : {}),
    };
  }

  const hasAnySource = Boolean(staticMap || larkDocxTable || resolverCommand);
  if (enabled && !hasAnySource) {
    return {
      ok: false,
      error: `Config field "${fieldPrefix}": enabling authorInvite requires at least one roster source (staticMap, larkDocxTable, or resolverCommand)`,
    };
  }

  // Keep RepoRule completely clean when authorInvite is disabled and has no configured sources or custom overrides
  const hasCustomInviter =
    inviter !== undefined &&
    (inviter.mode !== 'lark_cli_user' ||
      Boolean(inviter.profile) ||
      Boolean(inviter.larkCliBin) ||
      inviter.readbackDelayMs !== undefined);
  const hasCustomOptions =
    hasAnySource ||
    hasCustomInviter ||
    onNewCommit === false ||
    skipShareLinkCommentWhenInGroup === false;
  if (!enabled && !hasCustomOptions) {
    return { ok: true, value: undefined };
  }

  return {
    ok: true,
    value: {
      enabled,
      onNewCommit: onNewCommit ?? true,
      skipShareLinkCommentWhenInGroup: skipShareLinkCommentWhenInGroup ?? true,
      ...(staticMap ? { staticMap } : {}),
      ...(larkDocxTable ? { larkDocxTable } : {}),
      ...(resolverCommand ? { resolverCommand } : {}),
      inviter: inviter ?? { mode: 'lark_cli_user' },
    },
  };
}

export function cloneAuthorInviteConfig(
  cfg: AuthorInviteConfig | undefined,
): AuthorInviteConfig | undefined {
  if (!cfg) return undefined;
  return {
    enabled: cfg.enabled,
    ...(cfg.onNewCommit !== undefined ? { onNewCommit: cfg.onNewCommit } : {}),
    ...(cfg.skipShareLinkCommentWhenInGroup !== undefined
      ? { skipShareLinkCommentWhenInGroup: cfg.skipShareLinkCommentWhenInGroup }
      : {}),
    ...(cfg.staticMap ? { staticMap: { ...cfg.staticMap } } : {}),
    ...(cfg.larkDocxTable ? { larkDocxTable: { ...cfg.larkDocxTable } } : {}),
    ...(cfg.resolverCommand
      ? {
          resolverCommand: {
            ...cfg.resolverCommand,
            ...(cfg.resolverCommand.args ? { args: [...cfg.resolverCommand.args] } : {}),
          },
        }
      : {}),
    ...(cfg.inviter ? { inviter: { ...cfg.inviter } } : {}),
  };
}

export function formatStaticMapText(staticMap?: Record<string, string>): string {
  if (!staticMap) return '';
  return Object.entries(staticMap)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([login, memberId]) => `${login}=${memberId}`)
    .join('\n');
}

export function parseStaticMapText(
  text: string,
): ValidationResult<Record<string, string> | undefined> {
  const normalized: Record<string, string> = {};
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) {
      return {
        ok: false,
        error: `静态名单第 ${i + 1} 行格式不正确，应为 github_login=ou_xxx（实际："${line}"）`,
      };
    }
    const login = line.slice(0, eqIdx).trim();
    const memberId = line.slice(eqIdx + 1).trim();
    if (!GITHUB_LOGIN_RE.test(login) || FORBIDDEN_KEYS.has(login)) {
      return {
        ok: false,
        error: `静态名单第 ${i + 1} 行 GitHub 账号无效："${login}"`,
      };
    }
    if (!LARK_MEMBER_ID_RE.test(memberId)) {
      return {
        ok: false,
        error: `静态名单第 ${i + 1} 行飞书 ID 无效："${memberId}"（需以 ou_ 或 on_ 开头）`,
      };
    }
    const lower = login.toLowerCase();
    if (Object.hasOwn(normalized, lower) && normalized[lower] !== memberId) {
      return {
        ok: false,
        error: `静态名单存在冲突：GitHub 账号 "${lower}" 对应了多个不同的飞书 ID`,
      };
    }
    normalized[lower] = memberId;
  }
  return {
    ok: true,
    value: Object.keys(normalized).length > 0 ? normalized : undefined,
  };
}

/**
 * Formats `resolverCommand.args` losslessly for Dashboard editing:
 * - Simple args (non-empty, no leading/trailing spaces, no newlines, first item not starting with `[`)
 *   render cleanly one per line.
 * - Any arg containing empty strings, leading/trailing spaces, embedded newlines, or a leading `[`
 *   on the first item encodes as a compact JSON string array so round-trips are 100% lossless.
 */
export function formatResolverArgsText(args?: string[]): string {
  if (!args || args.length === 0) return '';
  const needsJsonEncoding =
    args[0]!.trimStart().startsWith('[') ||
    args.some(arg => arg === '' || arg !== arg.trim() || /[\r\n]/.test(arg));
  if (needsJsonEncoding) {
    return JSON.stringify(args);
  }
  return args.join('\n');
}

/**
 * Parses Dashboard `resolverCommand.args` text:
 * - Empty/whitespace-only -> undefined (no args).
 * - Text starting with `[` -> parsed strictly as a JSON array of strings (lossless for empty,
 *   whitespace-padded, and multiline args).
 * - Otherwise -> line-delimited args (blank lines ignored).
 * Always enforces `<= MAX_RESOLVER_ARGS` and rejects NUL bytes.
 */
export function parseResolverArgsText(
  text: string,
): ValidationResult<string[] | undefined> {
  if (text.includes('\0')) {
    return { ok: false, error: '外部名单解析命令参数不能包含 NUL 字符' };
  }
  const trimmed = text.trim();
  if (!trimmed) {
    return { ok: true, value: undefined };
  }

  if (trimmed.startsWith('[')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return {
        ok: false,
        error: '外部名单解析命令参数 JSON 数组格式无效（例如 ["--format", "json"]）',
      };
    }
    if (!Array.isArray(parsed)) {
      return {
        ok: false,
        error: '外部名单解析命令参数必须为 JSON 字符串数组（例如 ["--format", "json"]）',
      };
    }
    if (parsed.length > MAX_RESOLVER_ARGS) {
      return {
        ok: false,
        error: `外部名单解析命令参数最多支持 ${MAX_RESOLVER_ARGS} 项`,
      };
    }
    const out: string[] = [];
    for (let i = 0; i < parsed.length; i++) {
      const item = parsed[i];
      if (typeof item !== 'string' || item.includes('\0')) {
        return {
          ok: false,
          error: `外部名单解析命令参数第 ${i + 1} 项必须为不含 NUL 字符的字符串`,
        };
      }
      out.push(item);
    }
    return { ok: true, value: out.length > 0 ? out : undefined };
  }

  const lines = text
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(Boolean);
  if (lines.length > MAX_RESOLVER_ARGS) {
    return {
      ok: false,
      error: `外部名单解析命令参数最多支持 ${MAX_RESOLVER_ARGS} 项`,
    };
  }
  return { ok: true, value: lines.length > 0 ? lines : undefined };
}
