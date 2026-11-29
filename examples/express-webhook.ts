import type { IncomingMessage, ServerResponse } from 'node:http';
import { verifyNodeRequest } from 'hookspec';

/**
 * Node.js HTTP / Express raw-body webhook handler example.
 * Important: always pass the unmodified raw request bytes (Buffer or utf8 string),
 * never a re-serialized JSON.stringify(req.body).
 */
export async function handleGitHubWebhook(
  req: IncomingMessage,
  res: ServerResponse,
  rawBody: Buffer
): Promise<void> {
  const result = await verifyNodeRequest('github', req, rawBody, {
    secret: process.env.GITHUB_WEBHOOK_SECRET ?? '',
  });

  if (!result.valid) {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: result.code }));
    return;
  }

  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ ok: true }));
}
