import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { promisify } from 'node:util';
import type { DismissWorktreeCleanupPreview } from '../types.ts';

const execFileAsync = promisify(execFile);

export type WorktreePreviewGitExec = (args: string[], cwd: string) => Promise<string>;

async function defaultGitExec(args: string[], cwd: string): Promise<string> {
  const { stdout } = await execFileAsync('git', args, {
    cwd,
    timeout: 10_000,
    maxBuffer: 4 * 1024 * 1024,
    encoding: 'utf8',
    windowsHide: true,
    env: { ...process.env, GIT_OPTIONAL_LOCKS: '0' },
  });
  return stdout.trim();
}

function errorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return raw.slice(0, 300);
}

/**
 * Read-only, conservative counterpart of Botmux clean-only deletion guards.
 * Any missing or failed probe preserves the path in the preview. Actual deletion
 * still revalidates everything under Botmux's authoritative target lock.
 */
export async function previewCleanOnlyWorktrees(
  workingDirs: readonly string[],
  opts: {
    getActiveCount(worktreeRoot: string): number;
    gitExec?: WorktreePreviewGitExec;
    exists?: (path: string) => boolean;
  },
): Promise<Pick<DismissWorktreeCleanupPreview, 'worktreesToClean' | 'worktreesSkipped'>> {
  const gitExec = opts.gitExec ?? defaultGitExec;
  const exists = opts.exists ?? existsSync;
  const worktreesToClean: string[] = [];
  const worktreesSkipped: DismissWorktreeCleanupPreview['worktreesSkipped'] = [];
  const seenRoots = new Set<string>();
  const git = (args: string[], cwd: string) => gitExec(['--no-optional-locks', ...args], cwd);
  const tryGit = async (args: string[], cwd: string): Promise<string | null> => {
    try {
      return await git(args, cwd);
    } catch {
      return null;
    }
  };

  for (const rawDir of workingDirs) {
    const input = resolve(rawDir);
    if (!exists(input)) {
      worktreesSkipped.push({ dir: input, reason: 'not_found' });
      continue;
    }
    const rootRaw = await tryGit(['rev-parse', '--show-toplevel'], input);
    if (!rootRaw) {
      worktreesSkipped.push({ dir: input, reason: 'not_a_worktree' });
      continue;
    }
    const root = resolve(rootRaw);
    if (seenRoots.has(root)) continue;
    seenRoots.add(root);
    const listing = await tryGit(['worktree', 'list', '--porcelain'], root);
    const first = listing?.split('\n').find(line => line.startsWith('worktree '));
    const main = first ? resolve(first.slice('worktree '.length)) : root;
    if (main === root) {
      worktreesSkipped.push({ dir: root, reason: 'main_worktree' });
      continue;
    }
    const activeCount = opts.getActiveCount(root);
    if (activeCount > 0) {
      worktreesSkipped.push({ dir: root, reason: 'busy', activeCount });
      continue;
    }

    let status: string;
    try {
      status = await git([
        'status',
        '--porcelain=v1',
        '-z',
        '--ignored=matching',
        '--untracked-files=normal',
      ], root);
    } catch (err) {
      worktreesSkipped.push({ dir: root, reason: 'failed', error: errorMessage(err) });
      continue;
    }

    // The authoritative core inspects submodule worktrees recursively. Keep the
    // preview conservative rather than ever calling an uninspected submodule clean.
    const submodules = await tryGit([
      'submodule',
      'foreach',
      '--quiet',
      '--recursive',
      'printf "%s\\0" "$displaypath"',
    ], root);
    if (submodules === null || submodules.length > 0) {
      worktreesSkipped.push({
        dir: root,
        reason: 'failed',
        error: submodules === null ? 'submodule safety probe failed' : 'submodule safety requires host revalidation',
      });
      continue;
    }

    let ahead = 0;
    let aheadKnown = false;
    const head = await tryGit(['rev-parse', '--verify', 'HEAD'], root);
    const upstream = await tryGit([
      'rev-parse',
      '--abbrev-ref',
      '--symbolic-full-name',
      '@{u}',
    ], root);
    const readAhead = async (range: string): Promise<number | undefined> => {
      const count = await tryGit(['rev-list', '--count', range], root);
      return count !== null && /^\d+$/.test(count) ? Number.parseInt(count, 10) : undefined;
    };
    if (upstream) {
      const count = await readAhead(`${upstream}..HEAD`);
      if (count !== undefined) {
        ahead = count;
        aheadKnown = true;
      }
    } else {
      const base =
        (await tryGit(['merge-base', 'HEAD', 'origin/HEAD'], root)) ??
        (await tryGit(['merge-base', 'HEAD', 'origin/main'], root)) ??
        (await tryGit(['merge-base', 'HEAD', 'origin/master'], root));
      if (head && base) {
        if (head === base) {
          aheadKnown = true;
        } else {
          const count = await readAhead(`${base}..HEAD`);
          if (count !== undefined) {
            ahead = count;
            aheadKnown = true;
          }
        }
      }
    }

    const dirty = status.length > 0;
    if (dirty && ahead > 0) {
      worktreesSkipped.push({ dir: root, reason: 'dirty_and_unpushed' });
    } else if (dirty) {
      worktreesSkipped.push({ dir: root, reason: 'dirty' });
    } else if (ahead > 0) {
      worktreesSkipped.push({ dir: root, reason: 'unpushed' });
    } else if (!aheadKnown) {
      worktreesSkipped.push({ dir: root, reason: 'unpushed_unknown' });
    } else {
      worktreesToClean.push(root);
    }
  }

  return { worktreesToClean, worktreesSkipped };
}
