const PLACEHOLDER_RE = /\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g;
const PR_NUMBER_TOKEN_RE = /\{\{\s*prNumber\s*\}\}/;
const ALLOWED_PREFIX_VARS = new Set(['prNumber', 'repo', 'repoName']);
const CONTROL_OR_NEWLINE_RE = /[\r\n\t\x00-\x1f\x7f]/;
const ADJACENT_PLACEHOLDERS_RE =
  /\{\{\s*(?:repo|repoName)\s*\}\}\{\{\s*prNumber\s*\}\}|\{\{\s*prNumber\s*\}\}\{\{\s*(?:repo|repoName)\s*\}\}/;
const PR_NUMBER_FOLLOWED_BY_ALNUM_RE = /\{\{\s*prNumber\s*\}\}[0-9A-Za-z]/;

export function extractRepoName(repo: string): string {
  const trimmed = repo.trim();
  const slashIdx = trimmed.lastIndexOf('/');
  return slashIdx >= 0 && slashIdx < trimmed.length - 1 ? trimmed.slice(slashIdx + 1) : trimmed;
}

export const MAX_GROUP_PREFIX_TEMPLATE_CODE_POINTS = 64;
const MAX_STATIC_PREFIX_CODE_POINTS = 40;
const MIN_STATIC_PREFIX_WITHOUT_REPO = 2;

export type PrefixTemplateValidationResult =
  | { ok: true; normalized: string }
  | { ok: false; error: string };

/**
 * Validates `existingGroupPrefixTemplate` (pure, zero Node imports so both backend
 * schema validation and browser Dashboard share identical rules):
 * - Empty / whitespace-only is allowed and normalizes to `""` (disabled).
 * - Non-empty must contain `{{prNumber}}`, use only `{{prNumber}}` / `{{repo}}`
 *   placeholders, reject control/newline characters, and enforce sufficient static
 *   specificity so overly broad prefixes (e.g. `{{prNumber}}` or `#{{prNumber}}`)
 *   cannot hijack unrelated chats.
 */
export function validateExistingGroupPrefixTemplate(raw: string): PrefixTemplateValidationResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: true, normalized: '' };
  }
  if (CONTROL_OR_NEWLINE_RE.test(trimmed)) {
    return {
      ok: false,
      error: 'existingGroupPrefixTemplate must be single-line without control characters',
    };
  }
  if (Array.from(trimmed).length > MAX_GROUP_PREFIX_TEMPLATE_CODE_POINTS) {
    return {
      ok: false,
      error: `existingGroupPrefixTemplate must be at most ${MAX_GROUP_PREFIX_TEMPLATE_CODE_POINTS} characters`,
    };
  }

  let hasPrNumber = false;
  let hasRepo = false;
  const unknownVars: string[] = [];

  for (const match of trimmed.matchAll(PLACEHOLDER_RE)) {
    const varName = match[1]!;
    if (!ALLOWED_PREFIX_VARS.has(varName)) {
      unknownVars.push(varName);
      continue;
    }
    if (varName === 'prNumber') hasPrNumber = true;
    if (varName === 'repo' || varName === 'repoName') hasRepo = true;
  }

  if (unknownVars.length > 0) {
    return {
      ok: false,
      error: `existingGroupPrefixTemplate only allows {{prNumber}}, {{repo}}, and {{repoName}} placeholders (unsupported: ${unknownVars.join(', ')})`,
    };
  }
  if (!hasPrNumber) {
    return {
      ok: false,
      error: 'existingGroupPrefixTemplate must include {{prNumber}}',
    };
  }

  const staticPart = trimmed.replace(PLACEHOLDER_RE, '');
  if (staticPart.includes('{{') || staticPart.includes('}}')) {
    return {
      ok: false,
      error: 'existingGroupPrefixTemplate contains malformed placeholder braces',
    };
  }
  if (PR_NUMBER_FOLLOWED_BY_ALNUM_RE.test(trimmed)) {
    return {
      ok: false,
      error: 'existingGroupPrefixTemplate cannot place letters or digits immediately after {{prNumber}}',
    };
  }
  if (hasRepo && ADJACENT_PLACEHOLDERS_RE.test(trimmed)) {
    return {
      ok: false,
      error: 'existingGroupPrefixTemplate must separate {{repo}} and {{prNumber}} with a delimiter',
    };
  }

  const staticTrimmed = staticPart.trim();
  const staticLen = Array.from(staticTrimmed).length;
  if (staticLen > MAX_STATIC_PREFIX_CODE_POINTS) {
    return {
      ok: false,
      error: `existingGroupPrefixTemplate static prefix must be at most ${MAX_STATIC_PREFIX_CODE_POINTS} characters`,
    };
  }
  if (!hasRepo) {
    if (staticLen < MIN_STATIC_PREFIX_WITHOUT_REPO || !/[\p{L}]/u.test(staticTrimmed)) {
      return {
        ok: false,
        error:
          'existingGroupPrefixTemplate without {{repo}} must include a descriptive static prefix of at least 2 characters with letters (e.g. "pr {{prNumber}}")',
      };
    }
  }

  return { ok: true, normalized: trimmed };
}

/**
 * Derives a strict start-anchored prefix template from `groupNameTemplate` when the
 * template begins with a fixed prefix (plus optional `{{repo}}`) followed by
 * `{{prNumber}}` and a clear delimiter (end-of-string, whitespace, `-`, `:`, `：`,
 * or closing bracket). Preserves a trailing `{{repo}}` when it immediately follows
 * `{{prNumber}}` (e.g. `PR #{{prNumber}} {{repo}} - {{title}}`) to prevent
 * cross-repository collisions.
 */
export function deriveGroupPrefixTemplateFromGroupNameTemplate(
  groupNameTemplate: string | undefined,
): string | null {
  if (!groupNameTemplate) return null;
  const trimmed = groupNameTemplate.trim();
  if (!trimmed) return null;

  const prMatch = PR_NUMBER_TOKEN_RE.exec(trimmed);
  if (!prMatch) return null;

  const before = trimmed.slice(0, prMatch.index);
  const prToken = prMatch[0];
  const after = trimmed.slice(prMatch.index + prToken.length);

  // Reject if untrusted/unsupported placeholders appear before {{prNumber}}
  const beforeWithoutRepo = before.replace(/\{\{\s*(?:repo|repoName)\s*\}\}/g, '');
  if (beforeWithoutRepo.includes('{{') || beforeWithoutRepo.includes('}}')) {
    return null;
  }

  let candidate: string | null = null;
  if (after === '') {
    candidate = `${before}${prToken}`;
  } else if (/^[)\]}】]/.test(after)) {
    const closeChar = after[0]!;
    const rest = after.slice(1);
    // Delimiter after trailing {{repo}}/{{repoName}} excludes `-` because `-` is valid inside GitHub repo names.
    const trailingRepo = /^([\s\-:：]+\{\{\s*(?:repo|repoName)\s*\}\})(?:$|[\s:：)\]}】])/.exec(rest);
    candidate = trailingRepo
      ? `${before}${prToken}${closeChar}${trailingRepo[1]}`
      : `${before}${prToken}${closeChar}`;
  } else if (/^[\s\-:：]/.test(after)) {
    const trailingRepo = /^([\s\-:：]+\{\{\s*(?:repo|repoName)\s*\}\})(?:$|[\s:：)\]}】])/.exec(after);
    candidate = trailingRepo ? `${before}${prToken}${trailingRepo[1]}` : `${before}${prToken}`;
  } else {
    // No delimiter after {{prNumber}} (e.g. `pr {{prNumber}}x {{title}}`) -> refuse to derive
    return null;
  }

  const check = validateExistingGroupPrefixTemplate(candidate);
  return check.ok && check.normalized ? check.normalized : null;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Compiles a validated prefix template into a strictly start-anchored RegExp with
 * an unambiguous trailing boundary so e.g. `pr 91` can NEVER match `pr 919`,
 * `acme/botmux` can NEVER match `acme/botmux-plugin-github`, and body/title mentions
 * can NEVER hijack matching.
 */
export function buildStrictPrefixRegex(
  prefixTemplate: string,
  repo: string,
  prNumber: number,
): RegExp | null {
  const check = validateExistingGroupPrefixTemplate(prefixTemplate);
  if (!check.ok || !check.normalized) return null;

  const endsWithRepoPlaceholder = /\{\{\s*(?:repo|repoName)\s*\}\}$/.test(check.normalized);
  const repoName = extractRepoName(repo);
  const rendered = check.normalized
    .replace(PLACEHOLDER_RE, (_m, key: string) =>
      key === 'repo' ? repo : key === 'repoName' ? repoName : String(prNumber),
    )
    .trim();
  if (!rendered) return null;

  const escaped = rendered
    .split(/\s+/)
    .map(part => escapeRegExp(part))
    .join('\\s+');

  if (/[)\]}】]$/.test(rendered)) {
    return new RegExp(`^${escaped}`, 'i');
  }
  // When the prefix ends with {{repo}}, exclude `-` from the trailing boundary because
  // `-` is a valid GitHub repository name character (e.g. `acme/botmux` vs `acme/botmux-plugin-github`).
  if (endsWithRepoPlaceholder) {
    return new RegExp(`^${escaped}(?=$|[\\s:：])`, 'i');
  }
  return new RegExp(`^${escaped}(?=$|[\\s\\-:：])`, 'i');
}
