import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { previewCleanOnlyWorktrees, type WorktreePreviewGitExec } from '../../src/host/worktree-preview.ts';

function makeGitExec(): WorktreePreviewGitExec {
  return async (rawArgs, cwd) => {
    assert.equal(rawArgs[0], '--no-optional-locks');
    const args = rawArgs.slice(1);
    const command = args.join(' ');
    if (args[0] === 'rev-parse' && args.includes('--show-toplevel')) {
      if (cwd === '/wt/plain') throw new Error('not a git repository');
      return cwd;
    }
    if (args[0] === 'worktree') {
      return `worktree /repo/main\nworktree ${cwd}`;
    }
    if (args[0] === 'status') {
      if (cwd === '/wt/failed') throw new Error('status failed');
      if (cwd === '/wt/dirty' || cwd === '/wt/dirty-unpushed') return '?? file.txt';
      return '';
    }
    if (args[0] === 'submodule') {
      return cwd === '/wt/submodule' ? 'nested\0' : '';
    }
    if (args[0] === 'rev-parse' && args.includes('@{u}')) {
      if (cwd === '/wt/unknown' || cwd === '/wt/no-upstream') throw new Error('no upstream');
      return 'origin/main';
    }
    if (args[0] === 'rev-parse' && args.includes('--verify')) return 'abc123';
    if (args[0] === 'merge-base') {
      if (cwd === '/wt/no-upstream' && args.at(-1) === 'origin/HEAD') return 'abc123';
      throw new Error('no base');
    }
    if (args[0] === 'rev-list') {
      if (cwd === '/wt/unpushed' || cwd === '/wt/dirty-unpushed') return '2';
      return '0';
    }
    throw new Error(`Unexpected git command at ${cwd}: ${command}`);
  };
}

describe('read-only clean-only worktree preview', () => {
  it('classifies clean and every conservative skip reason without calling a mutating git command', async () => {
    const dirs = [
      '/wt/clean',
      '/wt/dirty',
      '/wt/busy',
      '/repo/main',
      '/wt/unpushed',
      '/wt/dirty-unpushed',
      '/wt/unknown',
      '/wt/missing',
      '/wt/plain',
      '/wt/failed',
      '/wt/submodule',
      '/wt/no-upstream',
    ];
    const result = await previewCleanOnlyWorktrees(dirs, {
      gitExec: makeGitExec(),
      exists: path => path !== '/wt/missing',
      getActiveCount: root => root === '/wt/busy' ? 2 : 0,
    });
    assert.deepEqual(result.worktreesToClean, ['/wt/clean', '/wt/no-upstream']);
    assert.deepEqual(
      Object.fromEntries(result.worktreesSkipped.map(item => [item.dir, item.reason])),
      {
        '/wt/dirty': 'dirty',
        '/wt/busy': 'busy',
        '/repo/main': 'main_worktree',
        '/wt/unpushed': 'unpushed',
        '/wt/dirty-unpushed': 'dirty_and_unpushed',
        '/wt/unknown': 'unpushed_unknown',
        '/wt/missing': 'not_found',
        '/wt/plain': 'not_a_worktree',
        '/wt/failed': 'failed',
        '/wt/submodule': 'failed',
      },
    );
    assert.equal(result.worktreesSkipped.find(item => item.dir === '/wt/busy')?.activeCount, 2);
  });

  it('fails closed when the upstream ahead-count cannot be determined', async () => {
    const gitExec = makeGitExec();
    const result = await previewCleanOnlyWorktrees(['/wt/count-error'], {
      exists: () => true,
      getActiveCount: () => 0,
      gitExec: async (args, cwd) => {
        if (args.slice(1)[0] === 'rev-list') throw new Error('rev-list failed');
        return gitExec(args, cwd);
      },
    });
    assert.deepEqual(result.worktreesToClean, []);
    assert.deepEqual(result.worktreesSkipped, [
      { dir: '/wt/count-error', reason: 'unpushed_unknown' },
    ]);
  });
});
