import { expect } from 'bun:test';

/**
 * Assert that an async thunk rejects. Captures the error exactly once (so the
 * thunk is never invoked twice) and optionally runs an additional predicate
 * against it. Returns the captured error for further assertions.
 */
export async function expectRejectsError<T = unknown>(
  fn: () => Promise<unknown>,
  predicate?: (err: unknown) => void,
): Promise<unknown> {
  let caught: unknown;
  try {
    await fn();
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeTruthy();
  predicate?.(caught);
  return caught;
}

/**
 * Assert that a sync thunk throws. Captures the error exactly once and
 * optionally runs an additional predicate against it.
 */
export function expectThrowsError(
  fn: () => unknown,
  predicate?: (err: unknown) => void,
): unknown {
  let caught: unknown;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeTruthy();
  predicate?.(caught);
  return caught;
}
