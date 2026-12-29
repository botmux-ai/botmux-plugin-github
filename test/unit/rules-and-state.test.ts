import { describe, it, expect } from 'bun:test';
import { promises as fsp } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { PullRequestInfo, RepoRule } from '../../src/types.ts';
import {
  applyConfigPatch,
  computeRuleFilterHash,
  ConfigValidationError,
  createDefaultConfig,
  redactConfig,
} from '../../src/config/schema.ts';
import { evaluateRepoRule } from '../../src/engine/rules.ts';
import { StateStore } from '../../src/state/store.ts';
import { SecretRegistry } from '../../src/security/redact.ts';

function makeRule(overrides: Partial<RepoRule> = {}): RepoRule {
  return {
    id: 'acme/app',
    repo: 'acme/app',
    enabled: true,
    baseBranches: ['main'],
    triggerOn: ['opened', 'ready_for_review'],
    ignoreDrafts: true,
    authorAllowlist: [],
    authorDenylist: ['dependabot[bot]'],
    labelAllowlist: [],
    labelDenylist: ['wip'],
    creatorBotAppId: 'cli_creator111',
    memberBotAppIds: ['cli_reviewer222'],
    kickoffBotAppId: 'cli_reviewer222',
    chatMode: 'group',
    groupNameTemplate: 'PR #{{prNumber}} {{repo}} - {{title}}',
    kickoffPromptTemplate: 'Review {{prKey}}.',
    setTopNotice: true,
    postShareLinkToPr: false,
    onNewCommit: false,
    onPrClosed: false,
    ...overrides,
  };
}

function makePr(overrides: Partial<PullRequestInfo> = {}): PullRequestInfo {
  return {
    repo: 'acme/app',
    number: 10,
    title: 'Feature',
    body: 'Body',
    state: 'open',
    draft: false,
    merged: false,
    htmlUrl: 'https://github.com/acme/app/pull/10',
    author: 'Octocat',
    baseBranch: 'main',
    headBranch: 'feat/a',
    headSha: 'd'.repeat(40),
    headRepoFullName: 'acme/app',
    labels: ['Backend'],
    isFork: false,
    maintainerCanModify: true,
    createdAt: '2026-11-25T00:00:00Z',
    updatedAt: '2026-11-25T00:00:00Z',
    ...overrides,
  };
}

describe('Config validation & write-only secret tri-state merging', () => {
  it('enforces creatorBotAppId !== kickoffBotAppId and valid repo slugs', () => {
    const base = createDefaultConfig();
    expect(() =>
        applyConfigPatch(base, {
          repos: [
            makeRule({
              creatorBotAppId: 'cli_samebot',
              kickoffBotAppId: 'cli_samebot',
            }),
          ],
        })).toThrow(ConfigValidationError);

    expect(() =>
        applyConfigPatch(base, {
          repos: [makeRule({ repo: '../escape/repo' })],
        })).toThrow(ConfigValidationError);
  });

  it('preserves write-only secrets on partial updates, rejects masked sentinels, clears explicitly, and drops proxy password on proxy host change', () => {
    const initial = applyConfigPatch(createDefaultConfig(), {
      github: { pat: 'github_pat_liveTokenValue1234567890abcdef' },
      proxy: { url: 'http://proxy-a.example.com:8080', username: 'alice', password: 'proxy-a-password' },
      webhook: { enabled: true, secret: 'whsec_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6' },
    });

    const redacted = redactConfig(initial);
    expect(redacted.github.hasPat).toBe(true);
    expect(redacted.proxy.hasPassword).toBe(true);
    expect(redacted.webhook.hasSecret).toBe(true);
    expect(!JSON.stringify(redacted).includes('github_pat_liveTokenValue')).toBeTruthy();
    expect(!JSON.stringify(redacted).includes('proxy-a-password')).toBeTruthy();
    expect(!JSON.stringify(redacted).includes('whsec_A1b2C3')).toBeTruthy();

    // Partial unrelated update preserves all stored secrets
    const updated = applyConfigPatch(initial, {
      service: { pollIntervalSec: 45 },
    });
    expect(updated.github.pat).toBe(initial.github.pat);
    expect(updated.proxy.password).toBe('proxy-a-password');
    expect(updated.webhook.secret).toBe(initial.webhook.secret);

    // Masked placeholder rejected
    expect(() => applyConfigPatch(updated, { github: { pat: '[REDACTED]' } })).toThrow(ConfigValidationError);

    // Proxy host change automatically drops stored proxy-a password!
    const changedProxy = applyConfigPatch(updated, {
      proxy: { url: 'http://proxy-b.example.com:8080' },
    });
    expect(changedProxy.proxy.password).toBe(undefined);
    expect(changedProxy.proxy.username).toBe(undefined);

    // Explicit clear removes PAT
    const cleared = applyConfigPatch(changedProxy, {
      github: { clearPat: true },
    });
    expect(cleared.github.pat).toBe(undefined);
    expect(redactConfig(cleared).github.hasPat).toBe(false);

    // Changing github.apiBaseUrl origin MUST automatically drop stored PAT & App private key!
    const movedOrigin = applyConfigPatch(initial, {
      github: { apiBaseUrl: 'https://ghes.other-origin.example/api/v3' },
    });
    expect(movedOrigin.github.pat, 'Stored PAT must drop on apiBaseUrl origin change').toBe(undefined);
    expect(movedOrigin.github.app.privateKeyPem).toBe(undefined);

    // Embedded credentials in malformed proxy URL must STILL fail closed (not be stripped first!)
    expect(() =>
        applyConfigPatch(createDefaultConfig(), {
          proxy: { url: 'http://user:pass@proxy.local:8080/bad-path?x=1' },
        })).toThrow(ConfigValidationError);

    // Bad percent encoding in proxy URL must return ConfigValidationError, not uncaught URIError
    expect(() =>
        applyConfigPatch(createDefaultConfig(), {
          proxy: { url: 'http://user:%ZZ@proxy.local:8080' },
        })).toThrow(ConfigValidationError);

    // IPv6 proxy URL with credentials must NOT double-bracket!
    const ipv6Proxy = applyConfigPatch(createDefaultConfig(), {
      proxy: { url: 'http://u:p@[::1]:8080' },
    });
    expect(ipv6Proxy.proxy.url).toBe('http://[::1]:8080');
    expect(redactConfig(ipv6Proxy).proxy.url).toBe('http://[::1]:8080');
  });

  it('validates new optional RepoRule fields (mentionKickoffOnNewCommit, newCommitPromptTemplate, existingGroupPrefixTemplate) with full v0.1.0 backward compatibility', () => {
    // v0.1.0 legacy rule without any new fields loads cleanly without breaking changes
    const legacy = applyConfigPatch(createDefaultConfig(), {
      repos: [makeRule()],
    });
    expect(legacy.repos[0]?.mentionKickoffOnNewCommit).toBe(undefined);
    expect(legacy.repos[0]?.newCommitPromptTemplate).toBe(undefined);
    expect(legacy.repos[0]?.existingGroupPrefixTemplate).toBe(undefined);

    // Valid new fields normalize cleanly
    const enhanced = applyConfigPatch(createDefaultConfig(), {
      repos: [
        makeRule({
          onNewCommit: true,
          mentionKickoffOnNewCommit: true,
          newCommitPromptTemplate: '  Please re-review {{repo}}#{{prNumber}} ({{shortHeadSha}})  ',
          existingGroupPrefixTemplate: '  pr {{prNumber}}  ',
        }),
      ],
    });
    expect(enhanced.repos[0]?.mentionKickoffOnNewCommit).toBe(true);
    expect(enhanced.repos[0]?.newCommitPromptTemplate).toBe('Please re-review {{repo}}#{{prNumber}} ({{shortHeadSha}})');
    expect(enhanced.repos[0]?.existingGroupPrefixTemplate).toBe('pr {{prNumber}}');

    // Blank strings & false normalize away cleanly
    const cleared = applyConfigPatch(createDefaultConfig(), {
      repos: [
        makeRule({
          mentionKickoffOnNewCommit: false,
          newCommitPromptTemplate: '   ',
          existingGroupPrefixTemplate: '   ',
        }),
      ],
    });
    expect(cleared.repos[0]?.mentionKickoffOnNewCommit).toBe(undefined);
    expect(cleared.repos[0]?.newCommitPromptTemplate).toBe(undefined);
    expect(cleared.repos[0]?.existingGroupPrefixTemplate).toBe(undefined);

    // Invalid existingGroupPrefixTemplate patterns fail closed with ConfigValidationError
    for (const badPrefix of [
      '{{prNumber}}',
      '#{{prNumber}}',
      'pr-missing-placeholder',
      'pr {{prNumber}} {{title}}',
      'pr {{prNumber}}\nmultiline',
    ]) {
      expect(() =>
          applyConfigPatch(createDefaultConfig(), {
            repos: [makeRule({ existingGroupPrefixTemplate: badPrefix })],
          }), `Expected ConfigValidationError for bad prefix "${badPrefix}"`).toThrow(ConfigValidationError);
    }

    // Wrong types fail closed
    expect(() =>
        applyConfigPatch(createDefaultConfig(), {
          repos: [makeRule({ mentionKickoffOnNewCommit: 'true' as unknown as boolean })],
        })).toThrow(ConfigValidationError);
    expect(() =>
        applyConfigPatch(createDefaultConfig(), {
          repos: [makeRule({ newCommitPromptTemplate: 'bad\0nul' })],
        })).toThrow(ConfigValidationError);
  });

  it('validates auto-dismiss defaults, bounds, and worktree cleanup policy without changing legacy behavior', () => {
    const legacy = applyConfigPatch(createDefaultConfig(), {
      repos: [makeRule()],
    }).repos[0]!;
    expect(legacy.autoDismissOnClose).toBe(false);
    expect(legacy.keepChatOnDismiss).toBe(false);
    expect(legacy.dismissDelayMinutes).toBe(0);
    expect(legacy.cleanupWorktreesOnDismiss).toBe('none');

    const configured = applyConfigPatch(createDefaultConfig(), {
      repos: [
        makeRule({
          autoDismissOnClose: true,
          keepChatOnDismiss: true,
          dismissDelayMinutes: 10,
          cleanupWorktreesOnDismiss: 'clean-only',
        }),
      ],
    }).repos[0]!;
    expect(configured.autoDismissOnClose).toBe(true);
    expect(configured.keepChatOnDismiss).toBe(true);
    expect(configured.dismissDelayMinutes).toBe(10);
    expect(configured.cleanupWorktreesOnDismiss).toBe('clean-only');

    const autoDismissOnly = applyConfigPatch(createDefaultConfig(), {
      repos: [makeRule({ autoDismissOnClose: true })],
    }).repos[0]!;
    const explicitKeepFalse = applyConfigPatch(createDefaultConfig(), {
      repos: [makeRule({ autoDismissOnClose: true, keepChatOnDismiss: false })],
    }).repos[0]!;
    // The legacy payload/hash must remain byte-for-byte unchanged when the new
    // opt-in field is absent or false, including its default value.
    expect(computeRuleFilterHash(autoDismissOnly)).toBe('daed6e2f07adc12f');
    expect(computeRuleFilterHash(explicitKeepFalse)).toBe(
      computeRuleFilterHash(autoDismissOnly),
    );

    const keepChat = applyConfigPatch(createDefaultConfig(), {
      repos: [makeRule({ autoDismissOnClose: true, keepChatOnDismiss: true })],
    }).repos[0]!;
    expect(computeRuleFilterHash(keepChat)).not.toBe(
      computeRuleFilterHash(autoDismissOnly),
    );

    const keepWithoutAutoDismiss = applyConfigPatch(createDefaultConfig(), {
      repos: [makeRule({ autoDismissOnClose: false, keepChatOnDismiss: true })],
    }).repos[0]!;
    const autoDismissDisabled = applyConfigPatch(createDefaultConfig(), {
      repos: [makeRule({ autoDismissOnClose: false })],
    }).repos[0]!;
    expect(computeRuleFilterHash(keepWithoutAutoDismiss)).toBe(
      computeRuleFilterHash(autoDismissDisabled),
    );

    expect(redactConfig(createDefaultConfig()).repos.length).toBe(0);

    for (const delay of [-1, 1.5, 1441, '5', null]) {
      expect(() =>
          applyConfigPatch(createDefaultConfig(), {
            repos: [
              makeRule({ dismissDelayMinutes: delay as unknown as number }),
            ],
          }), `invalid dismissDelayMinutes: ${String(delay)}`).toThrow(ConfigValidationError);
    }
    for (const invalid of ['true', 1, null]) {
      expect(() =>
          applyConfigPatch(createDefaultConfig(), {
            repos: [makeRule({ autoDismissOnClose: invalid as unknown as boolean })],
          })).toThrow(ConfigValidationError);
    }
    for (const invalid of ['true', 1, null]) {
      expect(() =>
          applyConfigPatch(createDefaultConfig(), {
            repos: [makeRule({ keepChatOnDismiss: invalid as unknown as boolean })],
          })).toThrow(ConfigValidationError);
    }
    for (const invalid of ['all', 'dirty', true, null]) {
      expect(() =>
          applyConfigPatch(createDefaultConfig(), {
            repos: [
              makeRule({
                cleanupWorktreesOnDismiss: invalid as unknown as 'none' | 'clean-only',
              }),
            ],
          })).toThrow(ConfigValidationError);
    }
  });

  it('validates ignoreCommitAuthors with trimmed non-empty deduplication and preserves it in redacted config', () => {
    const legacy = applyConfigPatch(createDefaultConfig(), {
      repos: [makeRule()],
    });
    expect(legacy.repos[0]?.ignoreCommitAuthors).toEqual([]);

    const configured = applyConfigPatch(createDefaultConfig(), {
      repos: [
        makeRule({
          ignoreCommitAuthors: [
            '  review-bot  ',
            'Review Bot',
            'bot@example.invalid',
            '',
            '   ',
            'review-bot',
          ],
        }),
      ],
    });
    expect(configured.repos[0]?.ignoreCommitAuthors).toEqual([
      'review-bot',
      'Review Bot',
      'bot@example.invalid',
    ]);

    const redacted = redactConfig(configured);
    expect(redacted.repos[0]?.ignoreCommitAuthors).toEqual([
      'review-bot',
      'Review Bot',
      'bot@example.invalid',
    ]);
    redacted.repos[0]?.ignoreCommitAuthors?.push('another-bot');
    expect(configured.repos[0]?.ignoreCommitAuthors).toEqual([
      'review-bot',
      'Review Bot',
      'bot@example.invalid',
    ]);

    expect(() =>
        applyConfigPatch(createDefaultConfig(), {
          repos: [
            makeRule({ ignoreCommitAuthors: 'review-bot' as unknown as string[] }),
          ],
        })).toThrow(ConfigValidationError);
    expect(() =>
        applyConfigPatch(createDefaultConfig(), {
          repos: [makeRule({ ignoreCommitAuthors: ['review-bot', 42 as unknown as string] })],
        })).toThrow(ConfigValidationError);
  });

  it('validates metadataMode ("none" | "compact" | "xml") with backward-compatible omission and preserves it in redacted config', () => {
    const legacy = applyConfigPatch(createDefaultConfig(), {
      repos: [makeRule()],
    });
    expect(legacy.repos[0]?.metadataMode).toBe(undefined);

    for (const mode of ['none', 'compact', 'xml'] as const) {
      const cfg = applyConfigPatch(createDefaultConfig(), {
        repos: [makeRule({ metadataMode: mode })],
      });
      expect(cfg.repos[0]?.metadataMode).toBe(mode);
      expect(redactConfig(cfg).repos[0]?.metadataMode).toBe(mode);
    }

    expect(() =>
        applyConfigPatch(createDefaultConfig(), {
          repos: [makeRule({ metadataMode: 'full' as unknown as 'xml' })],
        })).toThrow(ConfigValidationError);
  });
});

describe('Repository rule matcher', () => {
  it('matches case-insensitive authors and labels and honors drafts/baseBranches/triggerOn', () => {
    const rule = makeRule({
      authorAllowlist: ['octocat'],
      labelAllowlist: ['backend'],
    });
    expect(evaluateRepoRule(rule, makePr(), 'opened').matched).toBe(true);
    expect(evaluateRepoRule(rule, makePr({ draft: true }), 'opened').matched).toBe(false);
    expect(evaluateRepoRule(rule, makePr({ baseBranch: 'dev' }), 'opened').matched).toBe(false);
    expect(evaluateRepoRule(rule, makePr({ author: 'Dependabot[bot]' }), 'opened').matched).toBe(false);
    expect(evaluateRepoRule(rule, makePr({ labels: ['Backend', 'WIP'] }), 'opened').matched).toBe(false);
    expect(evaluateRepoRule(makeRule({ triggerOn: ['ready_for_review'] }), makePr(), 'opened').matched).toBe(false);
    expect(evaluateRepoRule(makeRule({ triggerOn: ['ready_for_review'] }), makePr(), 'ready_for_review').matched).toBe(true);
  });
});

describe('Atomic StateStore & redacted event log', () => {
  it('persists state atomically with 0600 permissions and redacts secrets in events.jsonl', async () => {
    const tmp = await fsp.mkdtemp(join(tmpdir(), 'botmux-gh-state-'));
    try {
      const reg = new SecretRegistry();
      const secret = 'github_pat_verySecretToken1234567890abcd';
      reg.register(secret);
      const store = new StateStore(tmp, reg);

      await store.update(s => {
        s.prGroups['acme/app#10'] = {
          status: 'active',
          repo: 'acme/app',
          prNumber: 10,
          chatId: 'oc_123456',
          groupName: 'PR #10 acme/app - Feature',
          creatorLarkAppId: 'cli_creator111',
          topNoticeSet: true,
          lastHeadSha: 'd'.repeat(40),
          createdAt: '2026-11-25T00:00:00Z',
          updatedAt: '2026-11-25T00:00:00Z',
        };
      });

      const st = await fsp.stat(store.statePath);
      expect(st.mode & 0o777).toBe(0o600);
      const loaded = await store.load();
      expect(loaded.prGroups['acme/app#10']?.chatId).toBe('oc_123456');

      await store.appendEvent({
        level: 'error',
        kind: 'test_err',
        message: `Auth error with token ${secret}`,
      });
      const eventsRaw = await fsp.readFile(store.eventLogPath, 'utf8');
      expect(!eventsRaw.includes(secret), 'events.jsonl must redact secrets').toBeTruthy();
      expect(eventsRaw.includes('[REDACTED]')).toBeTruthy();
    } finally {
      await fsp.rm(tmp, { recursive: true, force: true });
    }
  });
});
