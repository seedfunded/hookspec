import { performance } from 'node:perf_hooks';
import { createWebhookFixture, signWebhook, verifyWebhook } from '../dist/esm/index.js';

const ITERATIONS = 2000;

async function benchProvider(provider, event, secret) {
  const fixture = createWebhookFixture(provider, event, { timestamp: 1700000000 });
  const signed = await signWebhook(provider, fixture.body, {
    secret,
    event,
    timestamp: 1700000000,
    url: 'https://example.com/webhooks',
  });

  const t0 = performance.now();
  for (let i = 0; i < ITERATIONS; i++) {
    const res = await verifyWebhook(provider, signed.body, signed.headers, {
      secret,
      now: 1700000010,
      url: 'https://example.com/webhooks',
    });
    if (!res.valid) throw new Error(`Benchmark verification failed for ${provider}`);
  }
  const elapsedMs = performance.now() - t0;
  const opsPerSec = Math.round((ITERATIONS / elapsedMs) * 1000);
  console.log(
    `${provider.padEnd(14)} ${ITERATIONS} verifications in ${elapsedMs.toFixed(1)}ms (${opsPerSec.toLocaleString()} ops/sec)`
  );
}

async function main() {
  console.log(`hookspec v1.1.0 benchmark (${ITERATIONS} iterations per provider, Node ${process.version})\n`);
  await benchProvider('stripe', 'payment_intent.succeeded', 'bench_stripe_key');
  await benchProvider('paddle', 'transaction.completed', 'bench_paddle_key');
  await benchProvider('lemonsqueezy', 'order_created', 'bench_ls_key');
  await benchProvider('github', 'push', 'bench_github_key');
  await benchProvider('gitlab', 'Push Hook', 'bench_gitlab_token');
  await benchProvider('shopify', 'orders/create', 'bench_shopify_key');
  await benchProvider('slack', 'app_mention', 'bench_slack_key');
  await benchProvider('svix', 'user.created', 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw');
  await benchProvider('linear', 'Issue.create', 'bench_linear_key');
  await benchProvider('vercel', 'deployment.succeeded', 'bench_vercel_key');
  await benchProvider('twilio', 'message.received', 'bench_twilio_key');
}

main();
