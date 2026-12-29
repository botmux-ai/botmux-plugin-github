import { describe, expect, it } from 'bun:test';
import { createHmac } from 'node:crypto';
import http from 'node:http';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { HostBridge } from '../../src/host/bridge.ts';
import { StateStore } from '../../src/state/store.ts';
import { verifyDaemonIpcHeaders } from '../../src/host/discovery.ts';
import { expectRejectsError } from '../helpers/expect-error.ts';

const CREATOR_APP_ID = 'cli_creator_test';
const DASHBOARD_SECRET = 'test-dashboard-secret-0123456789abcdef';
const DEFAULT_RESPONSE_LIMIT = 4 * 1024 * 1024;
const LARGE_GROUP_NAME_BYTES = 5 * 1024 * 1024;

interface RecordedRequest {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
}

interface DaemonHarness {
  bridge: HostBridge;
  port: number;
  requests: RecordedRequest[];
  close: () => Promise<void>;
}

type DaemonRequestOptions = {
  ipcPort: number;
  secret: string;
  method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  path: string;
  body?: unknown;
  timeoutMs?: number;
  maxResponseBytes?: number;
};

type DaemonRequestFn = (
  opts: DaemonRequestOptions,
) => Promise<{ status: number; json: unknown; rawText: string }>;

async function createDaemonHarness(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
): Promise<DaemonHarness> {
  const tmp = await mkdtemp(join(tmpdir(), 'botmux-creator-groups-'));
  const botmuxHome = join(tmp, 'botmux-home');
  const dataDir = join(tmp, 'data');
  const daemonsDir = join(dataDir, 'dashboard-daemons');
  await mkdir(daemonsDir, { recursive: true, mode: 0o700 });
  await mkdir(botmuxHome, { recursive: true, mode: 0o700 });
  await writeFile(join(botmuxHome, '.dashboard-secret'), `${DASHBOARD_SECRET}\n`, {
    mode: 0o600,
  });

  const requests: RecordedRequest[] = [];
  const seenNonces = new Map<string, number>();
  let port = 0;

  const server = http.createServer((req, res) => {
    const method = req.method ?? 'GET';
    const url = req.url ?? '/';
    requests.push({ method, url, headers: req.headers });

    const authenticated = verifyDaemonIpcHeaders(
      req.headers,
      DASHBOARD_SECRET,
      method,
      url,
      port,
      seenNonces,
    );
    if (!authenticated) {
      res.writeHead(401, { 'Content-Type': 'text/plain' });
      res.end('invalid daemon IPC signature');
      return;
    }

    handler(req, res);
  });

  await new Promise<void>((resolve, reject) => {
    server.listen(0, '127.0.0.1', () => resolve());
    server.once('error', reject);
  });
  port = (server.address() as { port: number }).port;

  await writeFile(
    join(daemonsDir, `${CREATOR_APP_ID}.json`),
    JSON.stringify({
      larkAppId: CREATOR_APP_ID,
      ipcPort: port,
      lastHeartbeat: Date.now(),
      resolvedAllowedUsers: [],
    }),
    { mode: 0o600 },
  );

  const bridge = new HostBridge({
    stateStore: new StateStore(join(tmp, 'plugin-state')),
    discovery: { botmuxHome, dataDir },
  });

  return {
    bridge,
    port,
    requests,
    close: async () => {
      await new Promise<void>(resolve => server.close(() => resolve()));
      await rm(tmp, { recursive: true, force: true });
    },
  };
}

function expectedIpcSignature(
  port: number,
  request: RecordedRequest,
  secret = DASHBOARD_SECRET,
): string {
  const timestamp = String(request.headers['x-botmux-cli-ts']);
  const nonce = String(request.headers['x-botmux-cli-nonce']);
  const pathname = new URL(request.url, `http://127.0.0.1:${port}`).pathname;
  const bind = `${request.method} ${pathname} ${port}`;
  return createHmac('sha256', secret)
    .update(`${timestamp}:${nonce}:${bind}`)
    .digest('base64url');
}

function getDaemonRequest(bridge: HostBridge): DaemonRequestFn {
  return (
    bridge as unknown as { daemonRequest: DaemonRequestFn }
  ).daemonRequest.bind(bridge);
}

describe('HostBridge creator group listing IPC limits', () => {
  it('requests the compact groups endpoint and signs only the pathname', async () => {
    const harness = await createDaemonHarness((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          chats: [{ chatId: 'oc_pr_1', name: 'PR #1', chatStatus: 'normal' }],
        }),
      );
    });

    try {
      const result = await harness.bridge.listCreatorGroups(CREATOR_APP_ID);

      expect(result).not.toBeNull();
      expect(result?.groups.map(group => group.chatId)).toEqual(['oc_pr_1']);
      expect(harness.requests).toHaveLength(1);

      const request = harness.requests[0]!;
      expect(request.method).toBe('GET');
      expect(request.url).toBe('/api/groups?compact=1');
      expect(request.headers['x-botmux-cli-auth']).toBe(
        expectedIpcSignature(harness.port, request),
      );
    } finally {
      await harness.close();
    }
  });

  it('accepts a legacy full groups response larger than 4 MiB from loopback', async () => {
    let responseBytes = 0;
    const harness = await createDaemonHarness((_req, res) => {
      const payload = JSON.stringify({
        ok: true,
        chats: [
          {
            chatId: 'oc_pr_large',
            name: 'x'.repeat(LARGE_GROUP_NAME_BYTES),
            chatStatus: 'normal',
          },
        ],
      });
      responseBytes = Buffer.byteLength(payload, 'utf8');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(payload);
    });

    try {
      const result = await harness.bridge.listCreatorGroups(CREATOR_APP_ID);

      expect(responseBytes).toBeGreaterThan(DEFAULT_RESPONSE_LIMIT);
      expect(result?.groups).toHaveLength(1);
      expect(result?.groups[0]?.chatId).toBe('oc_pr_large');
      expect(result?.groups[0]?.name).toHaveLength(LARGE_GROUP_NAME_BYTES);
      expect(harness.requests[0]?.url).toBe('/api/groups?compact=1');
    } finally {
      await harness.close();
    }
  });

  it('keeps the fail-closed 4 MiB default for ordinary daemonRequest calls', async () => {
    const payload = JSON.stringify({
      ok: true,
      padding: 'y'.repeat(LARGE_GROUP_NAME_BYTES),
    });
    const harness = await createDaemonHarness((req, res) => {
      if (req.url !== '/api/ordinary') {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'not found' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(payload);
    });

    try {
      const daemonRequest = getDaemonRequest(harness.bridge);
      const error = await expectRejectsError(
        () =>
          daemonRequest({
            ipcPort: harness.port,
            secret: DASHBOARD_SECRET,
            method: 'GET',
            path: '/api/ordinary',
          }),
        err => {
          expect(err).toBeInstanceOf(Error);
          expect((err as { code?: string }).code).toBe('RESPONSE_TOO_LARGE');
          expect((err as Error).message).toContain(String(DEFAULT_RESPONSE_LIMIT));
        },
      );

      expect((error as Error).message).toContain('HTTP response exceeded');
    } finally {
      await harness.close();
    }
  });
});
