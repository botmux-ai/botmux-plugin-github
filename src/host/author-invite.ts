import { execFile } from 'node:child_process';
import type {
  AuthorInviteConfig,
  AuthorInviteLarkDocxTableConfig,
  AuthorInviteResolverCommandConfig,
  PrAuthorInviteState,
  PullRequestInfo,
  RepoRule,
} from '../types.ts';
import {
  DEFAULT_AUTHOR_INVITE_CACHE_TTL_SEC,
  DEFAULT_AUTHOR_INVITE_READBACK_DELAY_MS,
  DEFAULT_AUTHOR_INVITE_RESOLVER_TIMEOUT_MS,
} from '../types.ts';
import {
  DOCX_DOCUMENT_ID_RE,
  GITHUB_LOGIN_RE,
  LARK_MEMBER_ID_RE,
} from '../config/author-invite.ts';
import { SecretRegistry, defaultSecretRegistry, formatSafeError } from '../security/redact.ts';
import { loadBotsConfig, type DiscoveryOptions } from './discovery.ts';
import {
  LarkOpenApiClient,
  normalizeTrustedLarkShareLink,
  type LarkChatMember,
  type LarkMemberIdType,
} from './lark.ts';

const CHAT_ID_RE = /^oc_[A-Za-z0-9_-]{1,128}$/;
const MAX_DOCX_PAGES = 100;
const MAX_MEMBER_PAGES = 100;
const LARK_CLI_MAX_ATTEMPTS = 3;
const LARK_CLI_RETRY_DELAYS_MS = [500, 1500] as const;
export const AUTHOR_INVITE_MAX_AUTO_RETRIES = 5;
export const AUTHOR_INVITE_RETRY_BACKOFF_MS = [
  3 * 60_000,
  6 * 60_000,
  12 * 60_000,
  24 * 60_000,
  48 * 60_000,
] as const;
export const DOCX_ROSTER_MAX_STALE_MS = 24 * 60 * 60_000;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const GITHUB_PROFILE_URL_RE =
  /(?:^|[\s(（\[【<"'`,;])(?:https?:\/\/)?(?:www\.)?github\.com\/([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:\[bot\])?)(?=$|[/?#\s)）\]】>"'`,;])/gi;
const PLAIN_AT_LOGIN_RE = /^@([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:\[bot\])?)$/;
const PLAIN_LOGIN_RE = /^([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:\[bot\])?)$/;

export interface SubprocessExecOptions {
  timeoutMs: number;
  maxBufferBytes: number;
  env: Record<string, string | undefined>;
  stdin?: string;
}

export interface SubprocessExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  errorCode?: string;
  killed?: boolean;
  signal?: string | null;
}

export type SubprocessExecFn = (
  bin: string,
  args: string[],
  opts: SubprocessExecOptions,
) => Promise<SubprocessExecResult>;

export function defaultSubprocessExec(
  bin: string,
  args: string[],
  opts: SubprocessExecOptions,
): Promise<SubprocessExecResult> {
  return new Promise(resolvePromise => {
    const child = execFile(
      bin,
      args,
      {
        shell: false,
        timeout: opts.timeoutMs,
        maxBuffer: opts.maxBufferBytes,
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
    if (child.stdin) {
      child.stdin.on('error', () => {
        // Ignore EPIPE if child exits before consuming stdin
      });
      if (opts.stdin !== undefined) {
        child.stdin.end(opts.stdin, 'utf8');
      } else {
        child.stdin.end();
      }
    }
  });
}

export interface RosterEntry {
  openId: string | null;
  conflict?: boolean;
  row?: number;
}

export type RosterMap = Record<string, RosterEntry>;

export class RosterError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'RosterError';
    this.code = code;
  }
}

export type AuthorResolveResult =
  | {
      status: 'found';
      memberId: string;
      memberIdType: LarkMemberIdType;
      source: 'static_map' | 'lark_docx_table' | 'resolver_command';
    }
  | { status: 'not_in_roster' }
  | { status: 'conflict'; reason: string }
  | { status: 'error'; code: string; message: string };

export type AuthorInviteOutcome =
  | { status: 'already'; login: string; openId: string; name?: string }
  | { status: 'invited'; login: string; openId: string; name?: string }
  | { status: 'not_in_roster'; login: string }
  | { status: 'conflict'; login: string; error: string }
  | {
      status: 'failed';
      login: string;
      openId?: string;
      code?: string | number;
      error: string;
      invalidIdList?: string[];
    };

export interface AuthorInviteServiceOptions {
  larkCliExec?: SubprocessExecFn;
  resolverExec?: SubprocessExecFn;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  registry?: SecretRegistry;
}

interface LarkCliApiResponse {
  ok: boolean;
  code: number | string;
  msg: string;
  data?: Record<string, unknown>;
  type?: string;
  subtype?: string;
}

export interface AuthorInviteErrorDescriptor {
  code?: string | number;
  message?: string;
  error?: string;
  type?: string;
  subtype?: string;
}

const PERMANENT_AUTHOR_INVITE_CODES = new Set([
  'lark_user_unavailable',
  'lark_cli_not_found',
  'invalid_id_list',
  'invalid_document_id',
  'roster_table_structure',
  'roster_table_merged_cells',
  'pagination_loop',
  'pagination_cap',
]);
const TRANSIENT_LARK_CODES = new Set([429, 500, 502, 503, 504, 99991400, 99991401]);
const TRANSIENT_NETWORK_CODES = new Set([
  'eof',
  'unexpected_eof',
  'network_eof',
  'econnreset',
  'etimedout',
  'econnrefused',
  'eai_again',
  'enetunreach',
  'socket_hang_up',
  'killed',
  'sigterm',
]);

/**
 * Conservative transient-error classifier shared by CLI retries, stale roster fallback,
 * and polling backfill. Unknown and permanent failures stay fail-closed and are not retried.
 */
export function isTransientAuthorInviteError(err: AuthorInviteErrorDescriptor): boolean {
  const codeText = err.code === undefined ? '' : String(err.code).trim().toLowerCase();
  const text = [codeText, err.type, err.subtype, err.message, err.error]
    .filter((part): part is string => typeof part === 'string' && part.length > 0)
    .join('\n');
  const lower = text.toLowerCase();

  if (
    PERMANENT_AUTHOR_INVITE_CODES.has(codeText) ||
    /^(?:400|401|403|404|409|422)$/.test(codeText) ||
    /invalid_id_list|roster_table_(?:structure|merged_cells)|lark_user_unavailable/.test(lower) ||
    /permission denied|forbidden|invalid (?:argument|parameter|request|member id)/i.test(text) ||
    /requesting user|needs this user|not logged in|no user token|login required/i.test(text)
  ) {
    return false;
  }

  if (/^\d+$/.test(codeText) && TRANSIENT_LARK_CODES.has(Number(codeText))) {
    return true;
  }
  const normalizedNetworkCode = codeText.replace(/[\s-]+/g, '_');
  if (TRANSIENT_NETWORK_CODES.has(normalizedNetworkCode)) {
    return true;
  }

  return (
    /\b(?:unexpected[ -]?)?eof\b/i.test(text) ||
    /\beconnreset\b|\betimedout\b|\beconnrefused\b|\beai_again\b|\benetunreach\b/i.test(text) ||
    /socket hang up|\bkilled\b|\bsigterm\b|\btimed? ?out\b|\btimeout\b/i.test(text) ||
    /\bhttp(?: status)?[ :_-]*429\b|\bhttp(?: status)?[ :_-]*5\d{2}\b/i.test(text) ||
    /\b(?:429|5\d{2})\s+(?:error|status|service|server|bad|gateway)/i.test(text) ||
    /rate[ -]?limit|too many requests|frequency limit|system busy|service unavailable|internal server error|bad gateway|gateway timeout/i.test(
      text,
    ) ||
    /rate[ -]?limit|too_many_requests|server_error|service_unavailable|internal_error/i.test(codeText) ||
    /rate[ -]?limit|too_many_requests|server_error|service_unavailable|internal_error/i.test(lower)
  );
}

export function isAuthorInviteRetryDue(
  invite: PrAuthorInviteState | undefined,
  nowMs: number,
): boolean {
  if (
    invite?.status !== 'failed' ||
    !isTransientAuthorInviteError({ code: invite.code, message: invite.error })
  ) {
    return false;
  }
  const retryCount =
    typeof invite.retryCount === 'number' && Number.isFinite(invite.retryCount)
      ? Math.max(0, Math.floor(invite.retryCount))
      : 0;
  if (retryCount >= AUTHOR_INVITE_MAX_AUTO_RETRIES) return false;
  if (!invite.nextRetryAt) return true;
  const nextRetryMs = Date.parse(invite.nextRetryAt);
  return !Number.isFinite(nextRetryMs) || nowMs >= nextRetryMs;
}

export function authorInviteRetryDelayMs(retryCount: number): number | undefined {
  const index = Math.max(0, Math.floor(retryCount));
  return index < AUTHOR_INVITE_RETRY_BACKOFF_MS.length
    ? AUTHOR_INVITE_RETRY_BACKOFF_MS[index]
    : undefined;
}

function safeDecodeUri(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function isStandaloneUpdateNotice(value: unknown): boolean {
  return Boolean(
    value &&
      typeof value === 'object' &&
      !Array.isArray(value) &&
      Object.hasOwn(value, '_notice') &&
      Object.keys(value).every(key => key === '_notice'),
  );
}

function parseJsonFromStdout(stdout: string): unknown | undefined {
  const trimmed = stdout.trim();
  if (!trimmed) return undefined;
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (!isStandaloneUpdateNotice(parsed)) return parsed;
  } catch {
    // Fallback below handles wrapper output around the JSON payload.
  }

  // Scan lines from the end in case a wrapper printed leading info lines. A standalone
  // update notice is noise, not a successful API envelope; keep looking for the real result.
  const lines = trimmed
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(Boolean);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i]!;
    if (!line.startsWith('{') && !line.startsWith('[')) continue;
    try {
      const parsed = JSON.parse(line) as unknown;
      if (!isStandaloneUpdateNotice(parsed)) return parsed;
    } catch {
      // Keep scanning
    }
  }
  return undefined;
}

const HOST_SENSITIVE_ENV_RE = /^BOTMUX_[A-Z0-9_]*(?:TOKEN|SECRET|AUTH|PASSWORD|CREDENTIAL|PRIVATE_KEY)$/;

export function makeSanitizedChildEnv(): Record<string, string | undefined> {
  const env: Record<string, string | undefined> = { ...process.env };
  delete env.BUN_BE_BUN;
  for (const key of Object.keys(env)) {
    if (HOST_SENSITIVE_ENV_RE.test(key)) delete env[key];
  }
  return env;
}

interface LarkCliCallOptions {
  exec: SubprocessExecFn;
  bin: string;
  profile?: string;
  method: 'GET' | 'POST';
  pathname: string;
  query?: Record<string, string>;
  body?: unknown;
  timeoutMs?: number;
  registry: SecretRegistry;
  sleep?: (ms: number) => Promise<void>;
  /** For a mutating call, return true only after a readback proves a retry is safe. */
  beforeRetry?: () => Promise<boolean>;
}

function isLarkUserUnavailableText(text: string): boolean {
  return /requesting user|needs this user|not logged in|authorization|no user token|login required/i.test(
    text,
  );
}

/**
 * Invokes `lark-cli api <METHOD> /open-apis<pathname> --as user` safely with `shell: false`.
 * Supports both lark-cli v1 `{ ok, data, error }` and raw Open API `{ code, msg, data }` JSON envelopes.
 */
async function invokeLarkCliUserApiOnce(
  opts: LarkCliCallOptions,
  args: string[],
): Promise<LarkCliApiResponse> {
  const res = await opts.exec(opts.bin, args, {
    timeoutMs: opts.timeoutMs ?? 60_000,
    maxBufferBytes: 16 * 1024 * 1024,
    env: makeSanitizedChildEnv(),
    ...(opts.body !== undefined ? { stdin: JSON.stringify(opts.body) } : {}),
  });

  if (res.errorCode === 'ENOENT') {
    throw new RosterError(
      'lark_cli_not_found',
      `lark-cli executable "${opts.bin}" was not found on PATH`,
    );
  }

  const stdoutParsed = parseJsonFromStdout(res.stdout);
  const parsed =
    stdoutParsed && typeof stdoutParsed === 'object' && !Array.isArray(stdoutParsed)
      ? stdoutParsed
      : parseJsonFromStdout(res.stderr);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    const diagnosticParts = [
      res.stderr.trim(),
      res.stdout.trim(),
      res.errorCode,
      res.killed ? 'killed' : '',
      res.signal ?? '',
      `exit ${res.exitCode}`,
    ].filter(Boolean);
    const diag = opts.registry.redactString(diagnosticParts.join(' | ')).slice(0, 1200);
    const noUser = isLarkUserUnavailableText(diag);
    throw new RosterError(
      noUser ? 'lark_user_unavailable' : 'lark_cli_no_json',
      noUser
        ? `lark-cli user identity unavailable: ${diag}`
        : `lark-cli returned non-JSON output: ${diag}`,
    );
  }

  const obj = parsed as Record<string, unknown>;
  const objectData = (value: unknown): Record<string, unknown> | undefined =>
    value && typeof value === 'object' && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : undefined;
  let response: LarkCliApiResponse;
  if (obj.ok === false) {
    const errObj = objectData(obj.error) ?? {};
    const rawCode = errObj.code ?? errObj.subtype ?? errObj.type ?? obj.code;
    const code =
      typeof rawCode === 'number' || typeof rawCode === 'string' ? rawCode : 'lark_cli_error';
    const rawMsg =
      typeof errObj.message === 'string'
        ? errObj.message
        : typeof errObj.msg === 'string'
          ? errObj.msg
          : typeof obj.error === 'string'
            ? obj.error
            : typeof obj.msg === 'string'
              ? obj.msg
              : 'lark-cli API request failed';
    const safeMsg = opts.registry.redactString(rawMsg);
    const errorKind = [errObj.type, errObj.subtype]
      .filter((part): part is string => typeof part === 'string' && part.trim().length > 0)
      .join('/');
    response = {
      ok: false,
      code,
      msg: errorKind ? `${safeMsg} [${opts.registry.redactString(errorKind)}]` : safeMsg,
      data: objectData(errObj.data) ?? objectData(obj.data),
      ...(typeof errObj.type === 'string' ? { type: errObj.type } : {}),
      ...(typeof errObj.subtype === 'string' ? { subtype: errObj.subtype } : {}),
    };
  } else {
    const rawCode = obj.code;
    if (
      (typeof rawCode === 'number' || typeof rawCode === 'string') &&
      String(rawCode).trim() !== ''
    ) {
      const msg = typeof obj.msg === 'string' ? opts.registry.redactString(obj.msg) : '';
      const ok = rawCode === 0 || rawCode === '0';
      response = {
        ok,
        code: rawCode,
        msg: msg || (ok ? 'success' : 'Lark API error'),
        data: objectData(obj.data),
      };
    } else {
      response = { ok: true, code: 0, msg: 'success', data: objectData(obj.data) };
    }
  }

  if (!response.ok) {
    const authDiagnostic = opts.registry.redactString(
      [response.msg, response.type, response.subtype]
        .filter((part): part is string => typeof part === 'string' && part.length > 0)
        .join('\n'),
    );
    if (isLarkUserUnavailableText(authDiagnostic)) {
      throw new RosterError(
        'lark_user_unavailable',
        `lark-cli user identity unavailable (${String(response.code)}): ${response.msg}`,
      );
    }
  }
  return response;
}

/**
 * Supports stdout/stderr envelopes and bounded transient retry. GETs are always safe to retry;
 * mutating calls retry only after `beforeRetry` proves safety through an authoritative readback.
 */
async function callLarkCliUserApi(opts: LarkCliCallOptions): Promise<LarkCliApiResponse> {
  const args: string[] = [];
  if (opts.profile) {
    args.push('--profile', opts.profile);
  }
  args.push('api', opts.method, `/open-apis${opts.pathname}`, '--as', 'user');
  if (opts.query && Object.keys(opts.query).length > 0) {
    args.push('--params', JSON.stringify(opts.query));
  }
  if (opts.body !== undefined) {
    args.push('--data', '-');
  }

  const maxAttempts = opts.method === 'GET' || opts.beforeRetry ? LARK_CLI_MAX_ATTEMPTS : 1;
  const sleep = opts.sleep ?? (ms => new Promise<void>(resolve => setTimeout(resolve, ms)));
  const retryReadbackAllows = async (): Promise<boolean> => {
    if (!opts.beforeRetry) return true;
    try {
      return await opts.beforeRetry();
    } catch {
      // An inconclusive mutating-call readback must never authorize a blind retry.
      return false;
    }
  };

  for (let attempt = 1; ; attempt++) {
    try {
      const response = await invokeLarkCliUserApiOnce(opts, args);
      if (
        response.ok ||
        attempt >= maxAttempts ||
        !isTransientAuthorInviteError({
          code: response.code,
          message: response.msg,
          type: response.type,
          subtype: response.subtype,
        }) ||
        !(await retryReadbackAllows())
      ) {
        return response;
      }
    } catch (err) {
      const descriptor =
        err instanceof RosterError
          ? { code: err.code, message: err.message }
          : {
              code: (err as { code?: string | number })?.code,
              message: formatSafeError(err, opts.registry),
            };
      if (
        attempt >= maxAttempts ||
        !isTransientAuthorInviteError(descriptor) ||
        !(await retryReadbackAllows())
      ) {
        throw err;
      }
    }
    await sleep(LARK_CLI_RETRY_DELAYS_MS[attempt - 1] ?? 1500);
  }
}

/**
 * Pure parser for a generic 2-column Feishu/Lark Docx roster table:
 * - Strictly requires exactly 1 table, column_size === 2, even cell count, and zero merged cells.
 * - Pairs cells row-major: cells[2*r] = GitHub profile URL (or @login / plain login after header),
 *   cells[2*r + 1] = Feishu @mention_user open_id / union_id.
 * - Fail-closed conflict detection:
 *   - Multiple distinct mention_user IDs in one row's col 1 -> conflict
 *   - Multiple distinct GitHub logins in one row's col 0 -> conflict
 *   - Same GitHub login across multiple rows with different non-null member IDs -> conflict
 *   - Duplicate login where one row has no mention and another has a valid mention -> populated row wins
 */
export function parseLarkDocxRosterBlocks(blocks: unknown[]): RosterMap {
  const byId = new Map<string, Record<string, unknown>>();
  const tables: Array<Record<string, unknown>> = [];

  for (const rawBlock of blocks) {
    if (!rawBlock || typeof rawBlock !== 'object' || Array.isArray(rawBlock)) continue;
    const block = rawBlock as Record<string, unknown>;
    if (typeof block.block_id === 'string' && block.block_id) {
      byId.set(block.block_id, block);
    }
    if (block.table && typeof block.table === 'object' && !Array.isArray(block.table)) {
      tables.push(block.table as Record<string, unknown>);
    }
  }

  if (tables.length !== 1) {
    throw new RosterError(
      'roster_table_structure',
      `Roster document structure mismatch: expected 1 table, found ${tables.length}`,
    );
  }

  const table = tables[0]!;
  const cells = table.cells;
  const property =
    table.property && typeof table.property === 'object'
      ? (table.property as Record<string, unknown>)
      : null;

  if (!Array.isArray(cells) || !property || property.column_size !== 2) {
    throw new RosterError(
      'roster_table_structure',
      `Roster table structure mismatch: expected 2 columns, found ${String(property?.column_size ?? 'unknown')}`,
    );
  }

  const mergeInfo = Array.isArray(property.merge_info) ? property.merge_info : [];
  for (const m of mergeInfo) {
    if (!m || typeof m !== 'object') {
      throw new RosterError(
        'roster_table_merged_cells',
        'Roster table contains invalid merge_info; refusing row pairing',
      );
    }
    const rec = m as { row_span?: unknown; col_span?: unknown };
    if (rec.row_span !== 1 || rec.col_span !== 1) {
      throw new RosterError(
        'roster_table_merged_cells',
        'Roster table contains merged cells; row pairing is unreliable',
      );
    }
  }

  if (cells.length % 2 !== 0) {
    throw new RosterError(
      'roster_table_structure',
      `Roster table cell count (${cells.length}) is not a multiple of 2`,
    );
  }

  const readCellContent = (cellId: unknown): { texts: string[]; mentions: string[] } => {
    const texts: string[] = [];
    const mentions: string[] = [];
    const visited = new Set<string>();

    const walk = (id: unknown): void => {
      if (typeof id !== 'string' || !id || visited.has(id)) return;
      visited.add(id);
      const b = byId.get(id);
      if (!b) return;
      for (const value of Object.values(b)) {
        if (!value || typeof value !== 'object' || Array.isArray(value)) continue;
        const elements = (value as { elements?: unknown }).elements;
        if (!Array.isArray(elements)) continue;
        for (const el of elements) {
          if (!el || typeof el !== 'object') continue;
          const elObj = el as {
            text_run?: {
              content?: unknown;
              text_element_style?: { link?: { url?: unknown } };
            };
            mention_user?: { user_id?: unknown };
          };
          if (elObj.text_run) {
            if (typeof elObj.text_run.content === 'string' && elObj.text_run.content) {
              texts.push(elObj.text_run.content);
            }
            const linkUrl = elObj.text_run.text_element_style?.link?.url;
            if (typeof linkUrl === 'string' && linkUrl) {
              texts.push(linkUrl);
            }
          }
          if (typeof elObj.mention_user?.user_id === 'string') {
            const uid = elObj.mention_user.user_id.trim();
            if (LARK_MEMBER_ID_RE.test(uid)) {
              mentions.push(uid);
            }
          }
        }
      }
      if (Array.isArray(b.children)) {
        for (const childId of b.children) {
          walk(childId);
        }
      }
    };

    walk(cellId);
    return { texts, mentions };
  };

  const extractRowLogins = (
    texts: string[],
    hasMentions: boolean,
    rowIndex: number,
  ): string[] => {
    const matched = new Set<string>();
    const combinedSegments: string[] = [];
    for (const seg of texts) {
      combinedSegments.push(seg);
      const decoded = safeDecodeUri(seg);
      if (decoded !== seg) combinedSegments.push(decoded);
    }
    const joined = combinedSegments.join(' ');
    GITHUB_PROFILE_URL_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = GITHUB_PROFILE_URL_RE.exec(joined)) !== null) {
      const candidate = safeDecodeUri(m[1] ?? '').trim().toLowerCase();
      if (candidate && !FORBIDDEN_KEYS.has(candidate) && GITHUB_LOGIN_RE.test(candidate)) {
        matched.add(candidate);
      }
    }
    if (matched.size > 0) {
      return Array.from(matched);
    }

    const trimmed = texts
      .map(s => s.trim())
      .filter(Boolean)
      .join(' ')
      .trim();

    // Explicit `@login` (including `[bot]`) is unambiguously a GitHub handle even on row 0 (headerless tables).
    const atMatch = PLAIN_AT_LOGIN_RE.exec(trimmed);
    if (atMatch?.[1]) {
      const candidate = atMatch[1].toLowerCase();
      if (!FORBIDDEN_KEYS.has(candidate)) return [candidate];
    }

    // Bare plain login (no URL and no `@` prefix) skips row 0 to avoid treating a header cell as a login.
    if (rowIndex > 0 && hasMentions) {
      const plainMatch = PLAIN_LOGIN_RE.exec(trimmed);
      if (plainMatch?.[1]) {
        const candidate = plainMatch[1].toLowerCase();
        if (!FORBIDDEN_KEYS.has(candidate)) return [candidate];
      }
    }

    return [];
  };

  const map = Object.create(null) as RosterMap;
  const conflicts = new Set<string>();

  for (let r = 0; r * 2 + 1 < cells.length; r++) {
    const ghCell = readCellContent(cells[r * 2]);
    const ownerCell = readCellContent(cells[r * 2 + 1]);
    const uniqueMentions = Array.from(new Set(ownerCell.mentions));
    const logins = extractRowLogins(ghCell.texts, uniqueMentions.length > 0, r);
    if (logins.length === 0) continue;

    // Ambiguous row with multiple distinct GitHub logins -> fail-closed conflict for all of them
    if (logins.length > 1) {
      for (const login of logins) conflicts.add(login);
      continue;
    }

    const login = logins[0]!;
    // Ambiguous row with multiple distinct mentioned users -> fail-closed conflict
    if (uniqueMentions.length > 1) {
      conflicts.add(login);
      continue;
    }

    const openId = uniqueMentions[0] ?? null;
    const prev = Object.hasOwn(map, login) ? map[login] : undefined;
    if (prev && prev.openId && openId && prev.openId !== openId) {
      conflicts.add(login);
    }
    if (!prev || (!prev.openId && openId)) {
      map[login] = { openId, row: r };
    }
  }

  for (const login of conflicts) {
    map[login] = { openId: null, conflict: true };
  }
  return map;
}

function parseResolverCommandPayload(
  parsed: unknown,
  targetLoginLower: string,
): AuthorResolveResult {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      status: 'error',
      code: 'resolver_invalid_json',
      message: 'Resolver command must output a JSON object',
    };
  }
  const obj = parsed as Record<string, unknown>;

  // Contract 1: Explicit single-author response { status: "found" | "not_in_roster" | "conflict", ... }
  if (typeof obj.status === 'string') {
    if (obj.status === 'not_in_roster') {
      return { status: 'not_in_roster' };
    }
    if (obj.status === 'conflict') {
      return {
        status: 'conflict',
        reason:
          typeof obj.reason === 'string' && obj.reason.trim()
            ? obj.reason.trim()
            : 'Conflicting roster entries reported by resolverCommand',
      };
    }
    if (obj.status === 'found') {
      const rawId =
        typeof obj.openId === 'string'
          ? obj.openId.trim()
          : typeof obj.unionId === 'string'
            ? obj.unionId.trim()
            : typeof obj.memberId === 'string'
              ? obj.memberId.trim()
              : '';
      if (!LARK_MEMBER_ID_RE.test(rawId)) {
        return {
          status: 'error',
          code: 'resolver_invalid_member_id',
          message: `Resolver command returned invalid member ID "${rawId}"`,
        };
      }
      return {
        status: 'found',
        memberId: rawId,
        memberIdType: rawId.startsWith('on_') ? 'union_id' : 'open_id',
        source: 'resolver_command',
      };
    }
    return {
      status: 'error',
      code: 'resolver_invalid_status',
      message: `Resolver command returned unsupported status "${obj.status}"`,
    };
  }

  // Contract 2: Full roster map { "<login>": "ou_..." | { openId: "ou_..." | null, conflict?: boolean } }
  let matchedId: string | null = null;
  let foundConflict = false;
  for (const [k, v] of Object.entries(obj)) {
    if (FORBIDDEN_KEYS.has(k)) continue;
    if (k.trim().toLowerCase() !== targetLoginLower) continue;
    if (typeof v === 'string') {
      const id = v.trim();
      if (!id) continue;
      if (!LARK_MEMBER_ID_RE.test(id)) {
        return {
          status: 'error',
          code: 'resolver_invalid_member_id',
          message: `Resolver map entry for "${targetLoginLower}" has invalid member ID`,
        };
      }
      if (matchedId && matchedId !== id) {
        foundConflict = true;
      } else {
        matchedId = id;
      }
      continue;
    }
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      const rec = v as { openId?: unknown; unionId?: unknown; memberId?: unknown; conflict?: unknown };
      if (rec.conflict === true) {
        foundConflict = true;
        continue;
      }
      const raw =
        typeof rec.openId === 'string'
          ? rec.openId.trim()
          : typeof rec.unionId === 'string'
            ? rec.unionId.trim()
            : typeof rec.memberId === 'string'
              ? rec.memberId.trim()
              : '';
      if (!raw) continue;
      if (!LARK_MEMBER_ID_RE.test(raw)) {
        return {
          status: 'error',
          code: 'resolver_invalid_member_id',
          message: `Resolver map entry for "${targetLoginLower}" has invalid member ID`,
        };
      }
      if (matchedId && matchedId !== raw) {
        foundConflict = true;
      } else {
        matchedId = raw;
      }
    }
  }

  if (foundConflict) {
    return {
      status: 'conflict',
      reason: `Conflicting member IDs for "${targetLoginLower}" in resolverCommand map`,
    };
  }
  if (!matchedId) {
    return { status: 'not_in_roster' };
  }
  return {
    status: 'found',
    memberId: matchedId,
    memberIdType: matchedId.startsWith('on_') ? 'union_id' : 'open_id',
    source: 'resolver_command',
  };
}

interface CachedDocxRoster {
  roster: RosterMap;
  fetchedAtMs: number;
}

export class AuthorInviteService {
  private readonly larkCliExec: SubprocessExecFn;
  private readonly resolverExec: SubprocessExecFn;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly now: () => number;
  private readonly registry: SecretRegistry;
  private readonly docxCache = new Map<string, CachedDocxRoster>();

  constructor(opts?: AuthorInviteServiceOptions) {
    this.larkCliExec = opts?.larkCliExec ?? defaultSubprocessExec;
    this.resolverExec = opts?.resolverExec ?? defaultSubprocessExec;
    this.sleep = opts?.sleep ?? (ms => new Promise(resolve => setTimeout(resolve, ms)));
    this.now = opts?.now ?? (() => Date.now());
    this.registry = opts?.registry ?? defaultSecretRegistry;
  }

  clearCache(): void {
    this.docxCache.clear();
  }

  private async fetchLarkDocxRoster(
    docxCfg: AuthorInviteLarkDocxTableConfig,
    inviterFallback: { profile?: string; larkCliBin?: string },
    forceRefresh: boolean,
    targetLoginLower: string,
  ): Promise<RosterMap> {
    if (!DOCX_DOCUMENT_ID_RE.test(docxCfg.documentId)) {
      throw new RosterError(
        'invalid_document_id',
        `Invalid larkDocxTable documentId "${docxCfg.documentId}"`,
      );
    }

    const bin = docxCfg.larkCliBin ?? inviterFallback.larkCliBin ?? 'lark-cli';
    const profile = docxCfg.profile ?? inviterFallback.profile;
    const ttlSec = docxCfg.cacheTtlSec ?? DEFAULT_AUTHOR_INVITE_CACHE_TTL_SEC;
    const cacheKey = `${bin}|${profile ?? ''}|${docxCfg.documentId}`;
    const cached = ttlSec > 0 ? this.docxCache.get(cacheKey) : undefined;

    if (!forceRefresh && cached && this.now() - cached.fetchedAtMs < ttlSec * 1000) {
      return cached.roster;
    }

    try {
      return await this.refreshLarkDocxRoster(docxCfg, bin, profile, cacheKey, ttlSec);
    } catch (err) {
      const code =
        err instanceof RosterError
          ? err.code
          : (err as { code?: string | number } | null)?.code;
      const message =
        err instanceof RosterError ? err.message : formatSafeError(err, this.registry);
      const cacheAgeMs = cached ? this.now() - cached.fetchedAtMs : Number.POSITIVE_INFINITY;
      const cachedEntry =
        cached && Object.hasOwn(cached.roster, targetLoginLower)
          ? cached.roster[targetLoginLower]
          : undefined;
      const cachedTargetCanUseEntry = Boolean(
        cachedEntry?.openId &&
          !cachedEntry.conflict &&
          LARK_MEMBER_ID_RE.test(cachedEntry.openId),
      );
      if (
        cached &&
        ttlSec > 0 &&
        cacheAgeMs >= 0 &&
        cacheAgeMs <= DOCX_ROSTER_MAX_STALE_MS &&
        isTransientAuthorInviteError({ code, message }) &&
        cachedTargetCanUseEntry
      ) {
        // Deliberately preserve fetchedAtMs: the next call must retry the failed refresh.
        return cached.roster;
      }
      throw err;
    }
  }

  private async refreshLarkDocxRoster(
    docxCfg: AuthorInviteLarkDocxTableConfig,
    bin: string,
    profile: string | undefined,
    cacheKey: string,
    ttlSec: number,
  ): Promise<RosterMap> {
    const blocks: unknown[] = [];
    let pageToken = '';
    const seenTokens = new Set<string>();

    for (let page = 0; page < MAX_DOCX_PAGES; page++) {
      const query: Record<string, string> = { page_size: '500' };
      if (pageToken) query.page_token = pageToken;

      const resp = await callLarkCliUserApi({
        exec: this.larkCliExec,
        bin,
        profile,
        method: 'GET',
        pathname: `/docx/v1/documents/${encodeURIComponent(docxCfg.documentId)}/blocks`,
        query,
        registry: this.registry,
        sleep: this.sleep,
      });

      if (!resp.ok) {
        throw new RosterError(
          String(resp.code),
          `Failed to read roster docx blocks (${resp.code}): ${resp.msg}`,
        );
      }

      const items = resp.data?.items;
      if (Array.isArray(items)) {
        blocks.push(...items);
      }

      const nextToken =
        resp.data?.has_more === true && typeof resp.data?.page_token === 'string'
          ? resp.data.page_token.trim()
          : '';
      if (!nextToken) {
        const roster = parseLarkDocxRosterBlocks(blocks);
        if (ttlSec > 0) {
          this.docxCache.set(cacheKey, { roster, fetchedAtMs: this.now() });
        }
        return roster;
      }
      if (seenTokens.has(nextToken)) {
        throw new RosterError('pagination_loop', 'Roster docx blocks returned duplicate page_token');
      }
      seenTokens.add(nextToken);
      pageToken = nextToken;
    }

    throw new RosterError(
      'pagination_cap',
      `Roster docx blocks exceeded ${MAX_DOCX_PAGES} pages`,
    );
  }

  private async resolveViaCommand(
    cmdCfg: AuthorInviteResolverCommandConfig,
    pr: PullRequestInfo,
    chatId: string,
  ): Promise<AuthorResolveResult> {
    const timeoutMs = cmdCfg.timeoutMs ?? DEFAULT_AUTHOR_INVITE_RESOLVER_TIMEOUT_MS;
    const stdinPayload = JSON.stringify({
      repo: pr.repo,
      prNumber: pr.number,
      author: pr.author,
      chatId,
    });
    const res = await this.resolverExec(cmdCfg.command, cmdCfg.args ?? [], {
      timeoutMs,
      maxBufferBytes: 2 * 1024 * 1024,
      env: makeSanitizedChildEnv(),
      stdin: stdinPayload,
    });

    if (res.killed || res.signal) {
      return {
        status: 'error',
        code: 'resolver_timeout',
        message: `Resolver command "${cmdCfg.command}" timed out or was terminated (${res.signal ?? 'timeout'})`,
      };
    }
    if (res.errorCode === 'ENOENT') {
      return {
        status: 'error',
        code: 'resolver_not_found',
        message: `Resolver command "${cmdCfg.command}" was not found`,
      };
    }
    if (res.exitCode !== 0) {
      const diag = this.registry.redactString(
        (res.stderr.trim() || res.stdout.trim() || `exit ${res.exitCode}`).slice(-300),
      );
      return {
        status: 'error',
        code: `resolver_exit_${res.exitCode}`,
        message: `Resolver command failed (exit ${res.exitCode}): ${diag}`,
      };
    }

    const parsed = parseJsonFromStdout(res.stdout);
    if (parsed === undefined) {
      return {
        status: 'error',
        code: 'resolver_invalid_json',
        message: 'Resolver command did not output valid JSON',
      };
    }
    return parseResolverCommandPayload(parsed, pr.author.trim().toLowerCase());
  }

  async resolveAuthor(
    config: AuthorInviteConfig,
    pr: PullRequestInfo,
    chatId: string,
    opts?: { forceRefresh?: boolean },
  ): Promise<AuthorResolveResult> {
    const loginLower = pr.author.trim().toLowerCase();
    if (!loginLower || FORBIDDEN_KEYS.has(loginLower)) {
      return { status: 'not_in_roster' };
    }

    // 1. Static map (case-insensitive lookup; conflict-free by schema validation, plus defensive check)
    if (config.staticMap) {
      let matched: string | null = null;
      for (const [k, v] of Object.entries(config.staticMap)) {
        if (FORBIDDEN_KEYS.has(k)) continue;
        if (k.trim().toLowerCase() !== loginLower) continue;
        const id = v.trim();
        if (!LARK_MEMBER_ID_RE.test(id)) continue;
        if (matched && matched !== id) {
          return {
            status: 'conflict',
            reason: `Static author map has conflicting member IDs for "${loginLower}"`,
          };
        }
        matched = id;
      }
      if (matched) {
        return {
          status: 'found',
          memberId: matched,
          memberIdType: matched.startsWith('on_') ? 'union_id' : 'open_id',
          source: 'static_map',
        };
      }
    }

    // 2. Lark/Feishu Docx 2-column table
    if (config.larkDocxTable) {
      try {
        const roster = await this.fetchLarkDocxRoster(
          config.larkDocxTable,
          {
            profile: config.inviter?.profile,
            larkCliBin: config.inviter?.larkCliBin,
          },
          opts?.forceRefresh === true,
          loginLower,
        );
        const entry = Object.hasOwn(roster, loginLower) ? roster[loginLower] : undefined;
        if (entry?.conflict) {
          return {
            status: 'conflict',
            reason: `Roster table has conflicting Feishu accounts for GitHub login "${loginLower}"`,
          };
        }
        if (entry?.openId && LARK_MEMBER_ID_RE.test(entry.openId)) {
          return {
            status: 'found',
            memberId: entry.openId,
            memberIdType: entry.openId.startsWith('on_') ? 'union_id' : 'open_id',
            source: 'lark_docx_table',
          };
        }
      } catch (err) {
        if (err instanceof RosterError) {
          return { status: 'error', code: err.code, message: err.message };
        }
        return {
          status: 'error',
          code: 'roster_read_failed',
          message: formatSafeError(err, this.registry),
        };
      }
    }

    // 3. External read-only resolver command
    if (config.resolverCommand) {
      try {
        return await this.resolveViaCommand(config.resolverCommand, pr, chatId);
      } catch (err) {
        return {
          status: 'error',
          code: 'resolver_error',
          message: formatSafeError(err, this.registry),
        };
      }
    }

    return { status: 'not_in_roster' };
  }

  private async listChatMembersViaLarkCli(opts: {
    bin: string;
    profile?: string;
    chatId: string;
    memberIdType: LarkMemberIdType;
  }): Promise<LarkChatMember[]> {
    const members: LarkChatMember[] = [];
    let pageToken = '';
    const seenTokens = new Set<string>();

    for (let page = 0; page < MAX_MEMBER_PAGES; page++) {
      const query: Record<string, string> = {
        member_id_type: opts.memberIdType,
        page_size: '100',
      };
      if (pageToken) query.page_token = pageToken;

      const resp = await callLarkCliUserApi({
        exec: this.larkCliExec,
        bin: opts.bin,
        profile: opts.profile,
        method: 'GET',
        pathname: `/im/v1/chats/${encodeURIComponent(opts.chatId)}/members`,
        query,
        registry: this.registry,
        sleep: this.sleep,
      });

      if (!resp.ok) {
        throw new RosterError(
          String(resp.code),
          `Failed to list chat members for ${opts.chatId} (${resp.code}): ${resp.msg}`,
        );
      }

      const items = resp.data?.items;
      if (Array.isArray(items)) {
        for (const item of items) {
          if (!item || typeof item !== 'object') continue;
          const rec = item as { member_id?: unknown; member_id_type?: unknown; name?: unknown };
          if (typeof rec.member_id === 'string' && rec.member_id.trim()) {
            members.push({
              memberId: rec.member_id.trim(),
              ...(typeof rec.member_id_type === 'string'
                ? { memberIdType: rec.member_id_type }
                : {}),
              ...(typeof rec.name === 'string' && rec.name.trim()
                ? { name: rec.name.trim() }
                : {}),
            });
          }
        }
      }

      const nextToken =
        resp.data?.has_more === true && typeof resp.data?.page_token === 'string'
          ? resp.data.page_token.trim()
          : '';
      if (!nextToken) {
        return members;
      }
      if (seenTokens.has(nextToken)) {
        throw new RosterError('pagination_loop', 'Chat members list returned duplicate page_token');
      }
      seenTokens.add(nextToken);
      pageToken = nextToken;
    }

    throw new RosterError(
      'pagination_cap',
      `Chat members list exceeded ${MAX_MEMBER_PAGES} pages`,
    );
  }

  /**
   * Generates a chat share link via `lark-cli api POST /open-apis/im/v1/chats/:chatId/link --as user`.
   */
  async fetchChatShareLinkViaLarkCli(opts: {
    chatId: string;
    config: AuthorInviteConfig;
    validityPeriod?: 'week' | 'year' | 'permanently';
  }): Promise<string | null> {
    if (!CHAT_ID_RE.test(opts.chatId)) return null;
    const bin = opts.config.inviter?.larkCliBin ?? opts.config.larkDocxTable?.larkCliBin ?? 'lark-cli';
    const profile = opts.config.inviter?.profile ?? opts.config.larkDocxTable?.profile;
    try {
      const resp = await callLarkCliUserApi({
        exec: this.larkCliExec,
        bin,
        profile,
        method: 'POST',
        pathname: `/im/v1/chats/${encodeURIComponent(opts.chatId)}/link`,
        body: { validity_period: opts.validityPeriod ?? 'year' },
        timeoutMs: 15_000,
        registry: this.registry,
        sleep: this.sleep,
      });
      if (!resp.ok) return null;
      const rawLink = typeof resp.data?.share_link === 'string' ? resp.data.share_link : '';
      return normalizeTrustedLarkShareLink(rawLink);
    } catch {
      return null;
    }
  }

  /**
   * Resolves the PR author from configured roster source(s), checks current chat membership,
   * invites the author in an isolated single-ID call if absent, and confirms membership via
   * post-invite readback.
   */
  async inviteAuthorToGroup(opts: {
    rule: RepoRule;
    pr: PullRequestInfo;
    chatId: string;
    larkClient: LarkOpenApiClient;
    discovery?: DiscoveryOptions;
    forceRefresh?: boolean;
  }): Promise<AuthorInviteOutcome> {
    const login = opts.pr.author.trim();
    const cfg = opts.rule.authorInvite;
    if (!cfg || !cfg.enabled) {
      return { status: 'not_in_roster', login };
    }
    if (!CHAT_ID_RE.test(opts.chatId)) {
      return {
        status: 'failed',
        login,
        code: 'invalid_chat_id',
        error: `Invalid chatId "${opts.chatId}"`,
      };
    }

    const resolved = await this.resolveAuthor(cfg, opts.pr, opts.chatId, {
      forceRefresh: opts.forceRefresh,
    });
    if (resolved.status === 'conflict') {
      return { status: 'conflict', login, error: resolved.reason };
    }
    if (resolved.status === 'not_in_roster') {
      return { status: 'not_in_roster', login };
    }
    if (resolved.status === 'error') {
      return {
        status: 'failed',
        login,
        code: resolved.code,
        error: resolved.message,
      };
    }

    const { memberId, memberIdType } = resolved;
    const inviterMode = cfg.inviter?.mode ?? 'lark_cli_user';
    const readbackDelayMs = cfg.inviter?.readbackDelayMs ?? DEFAULT_AUTHOR_INVITE_READBACK_DELAY_MS;

    try {
      if (inviterMode === 'creator_bot') {
        const bots = await loadBotsConfig(opts.discovery, this.registry);
        const bot = bots.find(b => b.larkAppId === opts.rule.creatorBotAppId);
        if (!bot || !bot.larkAppSecret || bot.apiOnly) {
          return {
            status: 'failed',
            login,
            openId: memberId,
            code: 'creator_bot_secret_missing',
            error: `Creator bot ${opts.rule.creatorBotAppId} missing usable larkAppSecret in bots.json`,
          };
        }

        const before = await opts.larkClient.listChatMembers({
          appId: bot.larkAppId,
          appSecret: bot.larkAppSecret,
          brand: bot.brand,
          chatId: opts.chatId,
          memberIdType,
        });
        if (!before.ok) {
          return {
            status: 'failed',
            login,
            openId: memberId,
            code: before.code,
            error: before.error,
          };
        }
        const alreadyHit = before.members.find(m => m.memberId === memberId);
        if (alreadyHit) {
          return {
            status: 'already',
            login,
            openId: memberId,
            ...(alreadyHit.name ? { name: alreadyHit.name } : {}),
          };
        }

        // Isolated single-ID invite (never combined with bot IDs)
        const addRes = await opts.larkClient.addChatMembers({
          appId: bot.larkAppId,
          appSecret: bot.larkAppSecret,
          brand: bot.brand,
          chatId: opts.chatId,
          memberIds: [memberId],
          memberIdType,
        });

        if (readbackDelayMs > 0) {
          await this.sleep(readbackDelayMs);
        }

        const after = await opts.larkClient.listChatMembers({
          appId: bot.larkAppId,
          appSecret: bot.larkAppSecret,
          brand: bot.brand,
          chatId: opts.chatId,
          memberIdType,
        });
        if (after.ok) {
          const got = after.members.find(m => m.memberId === memberId);
          if (got) {
            return {
              status: 'invited',
              login,
              openId: memberId,
              ...(got.name ? { name: got.name } : {}),
            };
          }
        }

        const failureCode = !addRes.ok
          ? addRes.code
          : addRes.invalidIdList.length > 0
            ? 'invalid_id_list'
            : !after.ok
              ? after.code
              : 'not_confirmed_in_group';
        const failureMsg = !addRes.ok
          ? addRes.error
          : addRes.invalidIdList.length > 0
            ? `Invite rejected member ID (${addRes.invalidIdList.join(', ')})`
            : !after.ok
              ? `Post-invite member readback failed: ${after.error}`
              : 'Author was not confirmed in chat members after invite';
        return {
          status: 'failed',
          login,
          openId: memberId,
          ...(failureCode !== undefined ? { code: failureCode } : {}),
          error: failureMsg,
          ...(addRes.invalidIdList.length > 0 ? { invalidIdList: addRes.invalidIdList } : {}),
        };
      }

      // Default: inviterMode === 'lark_cli_user'
      const bin = cfg.inviter?.larkCliBin ?? cfg.larkDocxTable?.larkCliBin ?? 'lark-cli';
      const profile = cfg.inviter?.profile ?? cfg.larkDocxTable?.profile;

      const before = await this.listChatMembersViaLarkCli({
        bin,
        profile,
        chatId: opts.chatId,
        memberIdType,
      });
      const alreadyHit = before.find(m => m.memberId === memberId);
      if (alreadyHit) {
        return {
          status: 'already',
          login,
          openId: memberId,
          ...(alreadyHit.name ? { name: alreadyHit.name } : {}),
        };
      }

      // Isolated single-ID invite via user identity (never merged with bot IDs)
      const addResp = await callLarkCliUserApi({
        exec: this.larkCliExec,
        bin,
        profile,
        method: 'POST',
        pathname: `/im/v1/chats/${encodeURIComponent(opts.chatId)}/members`,
        query: { member_id_type: memberIdType },
        body: { id_list: [memberId] },
        registry: this.registry,
        sleep: this.sleep,
        beforeRetry: async () => {
          const current = await this.listChatMembersViaLarkCli({
            bin,
            profile,
            chatId: opts.chatId,
            memberIdType,
          });
          return !current.some(member => member.memberId === memberId);
        },
      });

      if (readbackDelayMs > 0) {
        await this.sleep(readbackDelayMs);
      }

      let after: LarkChatMember[] | null = null;
      let readbackErr: { code?: string | number; message: string } | null = null;
      try {
        after = await this.listChatMembersViaLarkCli({
          bin,
          profile,
          chatId: opts.chatId,
          memberIdType,
        });
      } catch (err) {
        readbackErr =
          err instanceof RosterError
            ? { code: err.code, message: err.message }
            : { code: 'readback_error', message: formatSafeError(err, this.registry) };
      }
      const got = after?.find(m => m.memberId === memberId);
      if (got) {
        return {
          status: 'invited',
          login,
          openId: memberId,
          ...(got.name ? { name: got.name } : {}),
        };
      }

      const invalidIdList = Array.isArray(addResp.data?.invalid_id_list)
        ? addResp.data.invalid_id_list.filter((x): x is string => typeof x === 'string')
        : [];
      const code = !addResp.ok
        ? addResp.code
        : invalidIdList.length > 0
          ? 'invalid_id_list'
          : readbackErr?.code ?? 'not_confirmed_in_group';
      const msg = !addResp.ok
        ? addResp.msg
        : invalidIdList.length > 0
          ? `Invite rejected member ID (${invalidIdList.join(', ')})`
          : readbackErr
            ? `Post-invite member readback failed: ${readbackErr.message}`
            : 'Author was not confirmed in chat members after invite';
      return {
        status: 'failed',
        login,
        openId: memberId,
        code,
        error: msg,
        ...(invalidIdList.length > 0 ? { invalidIdList } : {}),
      };
    } catch (err) {
      if (err instanceof RosterError) {
        return {
          status: 'failed',
          login,
          openId: memberId,
          code: err.code,
          error: err.message,
        };
      }
      return {
        status: 'failed',
        login,
        openId: memberId,
        code: 'invite_error',
        error: formatSafeError(err, this.registry),
      };
    }
  }
}
