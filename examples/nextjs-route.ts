import { createWebhookHandler } from 'hookspec';

/**
 * Drop-in Next.js App Router (or Hono / Cloudflare Workers) webhook handler.
 * Works on both Node.js and Edge runtimes with zero dependencies, secret rotation,
 * declarative event routing, and two-phase lease idempotency.
 */
export const POST = createWebhookHandler<{ id: string; type: string }>({
  provider: 'stripe',
  secret: [
    process.env.STRIPE_WEBHOOK_SECRET,
    process.env.STRIPE_WEBHOOK_SECRET_PREV,
  ].filter((v): v is string => Boolean(v)),
  toleranceSeconds: 300,
  idempotency: true,
  on: {
    'payment_intent.succeeded': async ({ payload }) => {
      return Response.json({ received: true, id: payload.id, type: payload.type });
    },
    '*': async ({ eventName }) => {
      return Response.json({ received: true, ignored: eventName });
    },
  },
});
