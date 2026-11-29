import { verifyWebRequest } from 'hookspec';

/**
 * Drop-in Next.js App Router (or Hono / Cloudflare Workers) webhook handler.
 * Works on both Node.js and Edge runtimes with zero dependencies.
 */
export async function POST(request: Request): Promise<Response> {
  const secrets = [
    process.env.STRIPE_WEBHOOK_SECRET,
    process.env.STRIPE_WEBHOOK_SECRET_PREV,
  ].filter((v): v is string => Boolean(v));

  const result = await verifyWebRequest('stripe', request, {
    secret: secrets,
    toleranceSeconds: 300,
  });

  if (!result.valid) {
    return Response.json(
      { error: result.code, reason: result.reason },
      { status: 400 }
    );
  }

  const event = JSON.parse(result.rawBody) as { id: string; type: string };
  return Response.json({ received: true, id: event.id, type: event.type });
}
