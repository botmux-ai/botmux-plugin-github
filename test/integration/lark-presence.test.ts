import { describe, expect, it } from 'bun:test';
import http from 'node:http';
import { LarkOpenApiClient } from '../../src/host/lark.ts';

describe('Lark chat presence business-code handling', () => {
  it('classifies explicit business codes even when HTTP status is 400', async () => {
    const server = http.createServer((req, res) => {
      const url = req.url ?? '';
      if (url === '/open-apis/auth/v3/tenant_access_token/internal') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ code: 0, tenant_access_token: 'test-token' }));
        return;
      }
      if (url.startsWith('/open-apis/im/v1/chats/oc_dissolved')) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ code: 232009, msg: 'chat not found' }));
        return;
      }
      if (url.startsWith('/open-apis/im/v1/chats/oc_removed')) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ code: 230002, msg: 'bot not in chat' }));
        return;
      }
      if (url.startsWith('/open-apis/im/v1/chats/oc_empty')) {
        res.writeHead(404);
        res.end();
        return;
      }
      if (url.startsWith('/open-apis/im/v1/chats/oc_text')) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('not found');
        return;
      }
      res.writeHead(404);
      res.end('{}');
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as { port: number }).port;
    const client = new LarkOpenApiClient({
      testOriginOverrides: { feishu: `http://127.0.0.1:${port}` },
    });
    try {
      const dissolved = await client.getChatPresence({
        appId: 'cli_test',
        appSecret: 'test-secret',
        brand: 'feishu',
        chatId: 'oc_dissolved',
      });
      expect(dissolved).toEqual({ status: 'dissolved' });

      const removed = await client.getChatPresence({
        appId: 'cli_test',
        appSecret: 'test-secret',
        brand: 'feishu',
        chatId: 'oc_removed',
      });
      expect(removed).toEqual({ status: 'bot_removed' });

      for (const chatId of ['oc_empty', 'oc_text']) {
        const missing = await client.getChatPresence({
          appId: 'cli_test',
          appSecret: 'test-secret',
          brand: 'feishu',
          chatId,
        });
        expect(missing).toEqual({ status: 'dissolved' });
      }
    } finally {
      await new Promise<void>(resolve => server.close(() => resolve()));
    }
  });
});
