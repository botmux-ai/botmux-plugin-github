import { describe, it, expect } from 'bun:test';
import { comparePrCreationOrder } from '../../src/engine/watcher.ts';
import type { PullRequestInfo } from '../../src/types.ts';

function pr(number: number, createdAt: string): PullRequestInfo {
  return {
    repo: 'acme/fifo',
    number,
    title: `PR #${number}`,
    body: '',
    state: 'open',
    draft: false,
    merged: false,
    htmlUrl: `https://github.com/acme/fifo/pull/${number}`,
    author: 'alice',
    baseBranch: 'main',
    headBranch: `feat/${number}`,
    headSha: 'a'.repeat(40),
    headRepoFullName: 'acme/fifo',
    labels: [],
    isFork: false,
    maintainerCanModify: true,
    createdAt,
    updatedAt: createdAt,
  };
}

describe('comparePrCreationOrder (FIFO creation quota ordering)', () => {
  it('orders by createdAt ascending regardless of input order', () => {
    const oldest = pr(10, '2026-12-01T00:00:00Z');
    const middle = pr(2, '2026-12-02T00:00:00Z');
    const newest = pr(3, '2026-12-03T00:00:00Z');

    const ordered = [newest, oldest, middle].sort(comparePrCreationOrder);
    expect(ordered.map(p => p.number)).toEqual([10, 2, 3]);
  });

  it('breaks equal createdAt ties by PR number ascending', () => {
    const a = pr(7, '2026-12-01T00:00:00Z');
    const b = pr(2, '2026-12-01T00:00:00Z');
    const c = pr(15, '2026-12-01T00:00:00Z');

    const ordered = [c, a, b].sort(comparePrCreationOrder);
    expect(ordered.map(p => p.number)).toEqual([2, 7, 15]);
  });

  it('treats a missing createdAt as oldest and still ties by number', () => {
    const missing = pr(9, '');
    const dated = pr(1, '2026-12-01T00:00:00Z');

    expect([dated, missing].sort(comparePrCreationOrder).map(p => p.number)).toEqual([9, 1]);
    expect([pr(4, ''), pr(2, '')].sort(comparePrCreationOrder).map(p => p.number)).toEqual([2, 4]);
  });
});
