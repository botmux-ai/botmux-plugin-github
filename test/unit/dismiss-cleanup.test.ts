import { describe, expect, it } from 'bun:test';
import type { PrGroupRecord } from '../../src/types.ts';
import { clearPendingDismissFields } from '../../src/engine/watcher.ts';

describe('clearPendingDismissFields', () => {
  it('removes lifecycle-bound dismiss target snapshots', () => {
    const group = {
      pendingDismissAt: '2026-01-01T00:00:00Z',
      pendingDismissGeneration: 1,
      dismissNextAttemptAt: '2026-01-01T00:01:00Z',
      dismissTargetSessionIds: ['session-a', 'session-b'],
    } as PrGroupRecord;

    clearPendingDismissFields(group);

    expect(group.pendingDismissAt).toBeUndefined();
    expect(group.pendingDismissGeneration).toBeUndefined();
    expect(group.dismissNextAttemptAt).toBeUndefined();
    expect(group.dismissTargetSessionIds).toBeUndefined();
  });
});
