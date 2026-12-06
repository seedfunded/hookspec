import http from 'node:http';
import { createNodeWebhookHandler } from 'hookspec';

/**
 * Node.js HTTP / Express / Fastify raw-body webhook handler example.
 * `createNodeWebhookHandler` handles bounded raw-body reading (413), POST-only (405),
 * constant-time signature verification (400), two-phase idempotency, and event routing.
 */
export const handleGitHubWebhook = createNodeWebhookHandler<{
  ref?: string;
  repository?: { full_name?: string };
}>({
  provider: 'github',
  secret: process.env.GITHUB_WEBHOOK_SECRET ?? '',
  idempotency: true,
  on: {
    push: async ({ payload }) => {
      return Response.json({
        ok: true,
        repo: payload.repository?.full_name,
        ref: payload.ref,
      });
    },
    '*': async ({ eventName }) => Response.json({ ok: true, ignored: eventName }),
  },
});

// Mount directly on node:http (or pass to Express/Fastify route before JSON body parsers):
if (process.env.START_EXAMPLE_SERVER === '1') {
  http
    .createServer((req, res) => {
      if (req.url === '/webhooks/github') return void handleGitHubWebhook(req, res);
      res.writeHead(404).end();
    })
    .listen(3000, '127.0.0.1');
}
