import type { LarkBrand, ProxyConfig } from '../types.ts';
import {
  parseProxyStateFailClosed,
  secureOutboundRequest,
  isTestLoopbackApiAllowed,
  type ProxyState,
} from '../security/net.ts';
import { SecretRegistry, defaultSecretRegistry, formatSafeError } from '../security/redact.ts';

export const FEISHU_OPEN_API_BASE = 'https://open.feishu.cn';
export const LARK_OPEN_API_BASE = 'https://open.larksuite.com';

const CHAT_ID_RE = /^oc_[A-Za-z0-9_-]{1,128}$/;
const MESSAGE_ID_RE = /^om_[A-Za-z0-9_-]{1,128}$/;
const MEMBER_ID_RE = /^(?:ou|on)_[A-Za-z0-9_-]{1,128}$/;
const MAX_CHAT_MEMBER_PAGES = 100;

export type LarkMemberIdType = 'open_id' | 'union_id';

export interface LarkChatMember {
  memberId: string;
  memberIdType?: string;
  name?: string;
}

export function getLarkOpenApiOrigin(
  brand: LarkBrand,
  testOriginOverrides?: Partial<Record<LarkBrand, string>>,
): string {
  if (testOriginOverrides?.[brand] && isTestLoopbackApiAllowed(true)) {
    return testOriginOverrides[brand]!.replace(/\/+$/, '');
  }
  return brand === 'lark' ? LARK_OPEN_API_BASE : FEISHU_OPEN_API_BASE;
}

export function normalizeTrustedLarkShareLink(url: string): string | null {
  if (typeof url !== 'string') return null;
  const trimmed = url.trim();
  // Reject control chars, newlines, tabs, whitespace BEFORE new URL() (WHATWG URL strips CR/LF/TAB!)
  if (!trimmed || /[\r\n\t\x00-\x1f\x7f\s<>]/.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:') return null;
    const host = parsed.hostname.toLowerCase();
    const trusted =
      host === 'applink.feishu.cn' ||
      host === 'applink.larksuite.com' ||
      host.endsWith('.feishu.cn') ||
      host.endsWith('.larksuite.com') ||
      host.endsWith('.larkoffice.com');
    return trusted ? parsed.toString() : null;
  } catch {
    return null;
  }
}

export function isTrustedLarkShareLink(url: string): boolean {
  return normalizeTrustedLarkShareLink(url) !== null;
}

interface CachedTenantToken {
  token: string;
  expiresAtMs: number;
}

/** Authoritative chat presence result; unknown is never treated as absent. */
export type LarkChatPresence =
  | { status: 'exists'; inChat: true }
  | { status: 'dissolved' }
  | { status: 'bot_removed' }
  | { status: 'unknown'; reason: string };

/**
 * Brand-aware Feishu / Lark Open Platform client used exclusively as a fallback
 * when the Botmux daemon IPC does not yet expose POST /api/groups/:chatId/top-notice.
 * Strictly NEVER invokes `lark-cli --as user`.
 */
export class LarkOpenApiClient {
  private readonly proxyState: ProxyState;
  private readonly registry: SecretRegistry;
  private readonly testOriginOverrides?: Partial<Record<LarkBrand, string>>;
  private readonly now: () => number;
  private readonly tokenCache = new Map<string, CachedTenantToken>();

  constructor(opts?: {
    proxy?: ProxyConfig;
    registry?: SecretRegistry;
    testOriginOverrides?: Partial<Record<LarkBrand, string>>;
    now?: () => number;
  }) {
    this.registry = opts?.registry ?? defaultSecretRegistry;
    this.proxyState = parseProxyStateFailClosed(
      opts?.proxy?.url,
      { username: opts?.proxy?.username, password: opts?.proxy?.password },
      this.registry,
    );
    this.testOriginOverrides = opts?.testOriginOverrides;
    this.now = opts?.now ?? (() => Date.now());
  }

  async getTenantAccessToken(
    appId: string,
    appSecret: string,
    brand: LarkBrand,
  ): Promise<string> {
    this.registry.register(appSecret);
    const cacheKey = `${brand}:${appId}`;
    const cached = this.tokenCache.get(cacheKey);
    const marginMs = 5 * 60 * 1000;
    if (cached && this.now() + marginMs < cached.expiresAtMs) {
      return cached.token;
    }

    const origin = getLarkOpenApiOrigin(brand, this.testOriginOverrides);
    const url = new URL(`${origin}/open-apis/auth/v3/tenant_access_token/internal`);
    const isLocalTest = Boolean(this.testOriginOverrides?.[brand]);

    const res = await secureOutboundRequest({
      url,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'botmux-plugin-github',
      },
      body: Buffer.from(JSON.stringify({ app_id: appId, app_secret: appSecret }), 'utf8'),
      proxy: isLocalTest ? { kind: 'direct' } : this.proxyState,
      allowPrivateIntranet: isLocalTest,
      allowedOrigin: url.origin,
      skipIpBlockCheck: isLocalTest,
      timeoutMs: 15_000,
      maxResponseBytes: 1024 * 1024,
    });

    if (res.status < 200 || res.status >= 300) {
      throw new Error(`Lark tenant_access_token HTTP ${res.status}`);
    }

    const parsed = JSON.parse(res.body.toString('utf8')) as {
      code?: number;
      msg?: string;
      tenant_access_token?: string;
      expire?: number;
    };
    if (parsed.code !== 0 || !parsed.tenant_access_token) {
      throw new Error(
        `Lark tenant_access_token error (${parsed.code ?? 'unknown'}): ${this.registry.redactString(parsed.msg ?? 'failed')}`,
      );
    }

    this.registry.register(parsed.tenant_access_token);
    const expireSec = typeof parsed.expire === 'number' && parsed.expire > 0 ? parsed.expire : 7200;
    this.tokenCache.set(cacheKey, {
      token: parsed.tenant_access_token,
      expiresAtMs: this.now() + expireSec * 1000,
    });
    return parsed.tenant_access_token;
  }

  /**
   * Authoritative chat presence probe. Unlike the daemon's boolean membership
   * wrapper, this never collapses network/rate-limit failures into "not in chat".
   */
  async getChatPresence(opts: {
    appId: string;
    appSecret: string;
    brand: LarkBrand;
    chatId: string;
  }): Promise<LarkChatPresence> {
    if (!CHAT_ID_RE.test(opts.chatId)) {
      return { status: 'unknown', reason: 'invalid_chat_id' };
    }
    try {
      const tenantToken = await this.getTenantAccessToken(
        opts.appId,
        opts.appSecret,
        opts.brand,
      );
      const origin = getLarkOpenApiOrigin(opts.brand, this.testOriginOverrides);
      const isLocalTest = Boolean(this.testOriginOverrides?.[opts.brand]);
      const request = async (url: URL) =>
        secureOutboundRequest({
          url,
          method: 'GET',
          headers: {
            Authorization: `Bearer ${tenantToken}`,
            'User-Agent': 'botmux-plugin-github',
          },
          proxy: isLocalTest ? { kind: 'direct' } : this.proxyState,
          allowPrivateIntranet: isLocalTest,
          allowedOrigin: url.origin,
          skipIpBlockCheck: isLocalTest,
          timeoutMs: 15_000,
          maxResponseBytes: 1024 * 1024,
        });

      const chatUrl = new URL(
        `${origin}/open-apis/im/v1/chats/${encodeURIComponent(opts.chatId)}`,
      );
      const chatRes = await request(chatUrl);
      let chat: { code?: number; data?: { chat_status?: string } } = {};
      try {
        chat = JSON.parse(chatRes.body.toString('utf8')) as typeof chat;
      } catch {
        // Empty or non-JSON error bodies still carry the HTTP status below.
      }
      if (chat.code === 232009) return { status: 'dissolved' };
      if (chat.code === 230002) return { status: 'bot_removed' };
      if (chatRes.status >= 400) {
        if (chatRes.status === 404) return { status: 'dissolved' };
        return { status: 'unknown', reason: `chat_http_${chatRes.status}` };
      }
      if (chat.code !== 0) {
        return { status: 'unknown', reason: `chat_code_${chat.code ?? 'unknown'}` };
      }
      if (
        chat.data?.chat_status === 'dissolved' ||
        chat.data?.chat_status === 'dissolved_save'
      ) {
        return { status: 'dissolved' };
      }

      const membershipUrl = new URL(
        `${origin}/open-apis/im/v1/chats/${encodeURIComponent(opts.chatId)}/members/is_in_chat`,
      );
      const memberRes = await request(membershipUrl);
      let membership: { code?: number; data?: { is_in_chat?: boolean } } = {};
      try {
        membership = JSON.parse(memberRes.body.toString('utf8')) as typeof membership;
      } catch {
        // Preserve the HTTP status fallback for non-JSON error responses.
      }
      if (membership.code === 232009) return { status: 'dissolved' };
      if (membership.code === 230002) return { status: 'bot_removed' };
      if (memberRes.status >= 400) {
        return { status: 'unknown', reason: `membership_http_${memberRes.status}` };
      }
      if (membership.code !== 0 || typeof membership.data?.is_in_chat !== 'boolean') {
        return { status: 'unknown', reason: `membership_code_${membership.code ?? 'unknown'}` };
      }
      return membership.data.is_in_chat
        ? { status: 'exists', inChat: true }
        : { status: 'bot_removed' };
    } catch (err) {
      return {
        status: 'unknown',
        reason: err instanceof Error ? err.message : 'request_failed',
      };
    }
  }

  /**
   * Pins a message as the chat top notice via Feishu/Lark Open Platform API:
   * POST /open-apis/im/v1/chats/:chat_id/top_notice/put_top_notice
   * with `{ chat_top_notice: [{ action_type: "1", message_id }] }`.
   */
  async putChatTopNotice(opts: {
    appId: string;
    appSecret: string;
    brand: LarkBrand;
    chatId: string;
    messageId: string;
  }): Promise<{ ok: true } | { ok: false; error: string }> {
    if (!CHAT_ID_RE.test(opts.chatId)) {
      return { ok: false, error: `Invalid chatId for top notice: ${opts.chatId}` };
    }
    if (!MESSAGE_ID_RE.test(opts.messageId)) {
      return { ok: false, error: `Invalid messageId for top notice: ${opts.messageId}` };
    }

    try {
      const tenantToken = await this.getTenantAccessToken(
        opts.appId,
        opts.appSecret,
        opts.brand,
      );
      const origin = getLarkOpenApiOrigin(opts.brand, this.testOriginOverrides);
      const url = new URL(
        `${origin}/open-apis/im/v1/chats/${encodeURIComponent(opts.chatId)}/top_notice/put_top_notice`,
      );
      const isLocalTest = Boolean(this.testOriginOverrides?.[opts.brand]);

      const res = await secureOutboundRequest({
        url,
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tenantToken}`,
          'Content-Type': 'application/json',
          'User-Agent': 'botmux-plugin-github',
        },
        body: Buffer.from(
          JSON.stringify({
            chat_top_notice: [
              {
                action_type: '1',
                message_id: opts.messageId,
              },
            ],
          }),
          'utf8',
        ),
        proxy: isLocalTest ? { kind: 'direct' } : this.proxyState,
        allowPrivateIntranet: isLocalTest,
        allowedOrigin: url.origin,
        skipIpBlockCheck: isLocalTest,
        timeoutMs: 15_000,
        maxResponseBytes: 1024 * 1024,
      });

      if (res.status < 200 || res.status >= 300) {
        return {
          ok: false,
          error: `Lark put_top_notice HTTP ${res.status}`,
        };
      }

      const parsed = JSON.parse(res.body.toString('utf8')) as { code?: number; msg?: string };
      if (parsed.code !== 0) {
        return {
          ok: false,
          error: `Lark put_top_notice failed (${parsed.code ?? 'unknown'}): ${this.registry.redactString(parsed.msg ?? 'error')}`,
        };
      }
      return { ok: true };
    } catch (err) {
      return {
        ok: false,
        error: formatSafeError(err, this.registry),
      };
    }
  }

  /**
   * Lists chat members via Feishu/Lark Open Platform API using tenant_access_token
   * (paginated, bounded).
   */
  async listChatMembers(opts: {
    appId: string;
    appSecret: string;
    brand: LarkBrand;
    chatId: string;
    memberIdType?: LarkMemberIdType;
  }): Promise<
    | { ok: true; members: LarkChatMember[] }
    | { ok: false; code?: number | string; error: string }
  > {
    if (!CHAT_ID_RE.test(opts.chatId)) {
      return { ok: false, error: `Invalid chatId for listChatMembers: ${opts.chatId}` };
    }
    const memberIdType: LarkMemberIdType = opts.memberIdType ?? 'open_id';

    try {
      const tenantToken = await this.getTenantAccessToken(
        opts.appId,
        opts.appSecret,
        opts.brand,
      );
      const origin = getLarkOpenApiOrigin(opts.brand, this.testOriginOverrides);
      const isLocalTest = Boolean(this.testOriginOverrides?.[opts.brand]);
      const members: LarkChatMember[] = [];
      let pageToken = '';
      const seenTokens = new Set<string>();

      for (let page = 0; page < MAX_CHAT_MEMBER_PAGES; page++) {
        const qs = new URLSearchParams({
          member_id_type: memberIdType,
          page_size: '100',
        });
        if (pageToken) qs.set('page_token', pageToken);
        const url = new URL(
          `${origin}/open-apis/im/v1/chats/${encodeURIComponent(opts.chatId)}/members?${qs.toString()}`,
        );

        const res = await secureOutboundRequest({
          url,
          method: 'GET',
          headers: {
            Authorization: `Bearer ${tenantToken}`,
            'User-Agent': 'botmux-plugin-github',
          },
          proxy: isLocalTest ? { kind: 'direct' } : this.proxyState,
          allowPrivateIntranet: isLocalTest,
          allowedOrigin: url.origin,
          skipIpBlockCheck: isLocalTest,
          timeoutMs: 15_000,
          maxResponseBytes: 4 * 1024 * 1024,
        });

        if (res.status < 200 || res.status >= 300) {
          return {
            ok: false,
            code: `http_${res.status}`,
            error: `Lark listChatMembers HTTP ${res.status}`,
          };
        }

        const parsed = JSON.parse(res.body.toString('utf8')) as {
          code?: number;
          msg?: string;
          data?: {
            items?: Array<{
              member_id?: unknown;
              member_id_type?: unknown;
              name?: unknown;
            }>;
            has_more?: unknown;
            page_token?: unknown;
          };
        };
        if (parsed.code !== 0) {
          return {
            ok: false,
            code: parsed.code ?? 'unknown',
            error: `Lark listChatMembers failed (${parsed.code ?? 'unknown'}): ${this.registry.redactString(parsed.msg ?? 'error')}`,
          };
        }

        for (const item of parsed.data?.items ?? []) {
          if (item && typeof item.member_id === 'string' && item.member_id.trim()) {
            members.push({
              memberId: item.member_id.trim(),
              ...(typeof item.member_id_type === 'string'
                ? { memberIdType: item.member_id_type }
                : {}),
              ...(typeof item.name === 'string' && item.name.trim()
                ? { name: item.name.trim() }
                : {}),
            });
          }
        }

        const nextToken =
          parsed.data?.has_more === true && typeof parsed.data?.page_token === 'string'
            ? parsed.data.page_token.trim()
            : '';
        if (!nextToken) {
          return { ok: true, members };
        }
        if (seenTokens.has(nextToken)) {
          return {
            ok: false,
            code: 'pagination_loop',
            error: 'Lark listChatMembers returned a duplicate page_token',
          };
        }
        seenTokens.add(nextToken);
        pageToken = nextToken;
      }

      return {
        ok: false,
        code: 'pagination_cap',
        error: `Lark listChatMembers exceeded ${MAX_CHAT_MEMBER_PAGES} pages`,
      };
    } catch (err) {
      return {
        ok: false,
        error: formatSafeError(err, this.registry),
      };
    }
  }

  /**
   * Adds member(s) to a chat via Feishu/Lark Open Platform API using tenant_access_token.
   * Callers should pass an isolated single author ID and always confirm via readback.
   */
  async addChatMembers(opts: {
    appId: string;
    appSecret: string;
    brand: LarkBrand;
    chatId: string;
    memberIds: string[];
    memberIdType?: LarkMemberIdType;
  }): Promise<
    | { ok: true; code: 0; invalidIdList: string[] }
    | { ok: false; code?: number | string; error: string; invalidIdList: string[] }
  > {
    if (!CHAT_ID_RE.test(opts.chatId)) {
      return {
        ok: false,
        error: `Invalid chatId for addChatMembers: ${opts.chatId}`,
        invalidIdList: [],
      };
    }
    if (opts.memberIds.length === 0 || opts.memberIds.some(id => !MEMBER_ID_RE.test(id))) {
      return {
        ok: false,
        error: 'addChatMembers requires valid memberIds (ou_... or on_...)',
        invalidIdList: [],
      };
    }
    const memberIdType: LarkMemberIdType = opts.memberIdType ?? 'open_id';

    try {
      const tenantToken = await this.getTenantAccessToken(
        opts.appId,
        opts.appSecret,
        opts.brand,
      );
      const origin = getLarkOpenApiOrigin(opts.brand, this.testOriginOverrides);
      const url = new URL(
        `${origin}/open-apis/im/v1/chats/${encodeURIComponent(opts.chatId)}/members?member_id_type=${encodeURIComponent(memberIdType)}`,
      );
      const isLocalTest = Boolean(this.testOriginOverrides?.[opts.brand]);

      const res = await secureOutboundRequest({
        url,
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tenantToken}`,
          'Content-Type': 'application/json',
          'User-Agent': 'botmux-plugin-github',
        },
        body: Buffer.from(JSON.stringify({ id_list: opts.memberIds }), 'utf8'),
        proxy: isLocalTest ? { kind: 'direct' } : this.proxyState,
        allowPrivateIntranet: isLocalTest,
        allowedOrigin: url.origin,
        skipIpBlockCheck: isLocalTest,
        timeoutMs: 15_000,
        maxResponseBytes: 1024 * 1024,
      });

      if (res.status < 200 || res.status >= 300) {
        return {
          ok: false,
          code: `http_${res.status}`,
          error: `Lark addChatMembers HTTP ${res.status}`,
          invalidIdList: [],
        };
      }

      const parsed = JSON.parse(res.body.toString('utf8')) as {
        code?: number;
        msg?: string;
        data?: { invalid_id_list?: unknown };
      };
      const invalidIdList = Array.isArray(parsed.data?.invalid_id_list)
        ? parsed.data.invalid_id_list.filter((x): x is string => typeof x === 'string')
        : [];
      if (parsed.code !== 0) {
        return {
          ok: false,
          code: parsed.code ?? 'unknown',
          error: `Lark addChatMembers failed (${parsed.code ?? 'unknown'}): ${this.registry.redactString(parsed.msg ?? 'error')}`,
          invalidIdList,
        };
      }
      return { ok: true, code: 0, invalidIdList };
    } catch (err) {
      return {
        ok: false,
        error: formatSafeError(err, this.registry),
        invalidIdList: [],
      };
    }
  }

  /**
   * Generates a chat share link via Feishu/Lark Open Platform API using tenant_access_token.
   */
  async getChatShareLink(opts: {
    appId: string;
    appSecret: string;
    brand: LarkBrand;
    chatId: string;
    validityPeriod?: 'week' | 'year' | 'permanently';
  }): Promise<
    | { ok: true; shareLink: string }
    | { ok: false; code?: number | string; error: string }
  > {
    if (!CHAT_ID_RE.test(opts.chatId)) {
      return { ok: false, error: `Invalid chatId for getChatShareLink: ${opts.chatId}` };
    }
    try {
      const tenantToken = await this.getTenantAccessToken(
        opts.appId,
        opts.appSecret,
        opts.brand,
      );
      const origin = getLarkOpenApiOrigin(opts.brand, this.testOriginOverrides);
      const url = new URL(
        `${origin}/open-apis/im/v1/chats/${encodeURIComponent(opts.chatId)}/link`,
      );
      const isLocalTest = Boolean(this.testOriginOverrides?.[opts.brand]);

      const res = await secureOutboundRequest({
        url,
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tenantToken}`,
          'Content-Type': 'application/json',
          'User-Agent': 'botmux-plugin-github',
        },
        body: Buffer.from(
          JSON.stringify({ validity_period: opts.validityPeriod ?? 'year' }),
          'utf8',
        ),
        proxy: isLocalTest ? { kind: 'direct' } : this.proxyState,
        allowPrivateIntranet: isLocalTest,
        allowedOrigin: url.origin,
        skipIpBlockCheck: isLocalTest,
        timeoutMs: 15_000,
        maxResponseBytes: 1024 * 1024,
      });

      if (res.status < 200 || res.status >= 300) {
        return {
          ok: false,
          code: `http_${res.status}`,
          error: `Lark getChatShareLink HTTP ${res.status}`,
        };
      }

      const parsed = JSON.parse(res.body.toString('utf8')) as {
        code?: number;
        msg?: string;
        data?: { share_link?: unknown };
      };
      if (parsed.code !== 0) {
        return {
          ok: false,
          code: parsed.code ?? 'unknown',
          error: `Lark getChatShareLink failed (${parsed.code ?? 'unknown'}): ${this.registry.redactString(parsed.msg ?? 'error')}`,
        };
      }
      const rawLink = typeof parsed.data?.share_link === 'string' ? parsed.data.share_link : '';
      const normalized = normalizeTrustedLarkShareLink(rawLink);
      if (!normalized) {
        return {
          ok: false,
          code: 'invalid_share_link',
          error: 'Lark getChatShareLink returned an untrusted or empty share_link',
        };
      }
      return { ok: true, shareLink: normalized };
    } catch (err) {
      return {
        ok: false,
        error: formatSafeError(err, this.registry),
      };
    }
  }
}
