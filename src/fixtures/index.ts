import { nowUnixSeconds, randomId } from '../crypto.js';
import type { BuiltInProviderId, CanonicalProviderId, FixtureFactory, ProviderId } from '../types.js';
import { getProvider } from '../providers/index.js';

export interface FixtureResult {
  provider: CanonicalProviderId;
  event: string;
  body: string;
  contentType: string;
  id: string;
}

export interface FixtureOptions {
  timestamp?: number;
  id?: string;
  overrides?: Record<string, unknown>;
}

function jsonBody(obj: Record<string, unknown>, overrides?: Record<string, unknown>): string {
  return JSON.stringify(overrides ? { ...obj, ...overrides } : obj);
}

const FIXTURES: Record<BuiltInProviderId, Record<string, FixtureFactory>> = {
  stripe: {
    'payment_intent.succeeded': ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        id: `evt_${id}`,
        object: 'event',
        api_version: '2026-08-24',
        created: timestamp,
        type: 'payment_intent.succeeded',
        livemode: false,
        data: {
          object: {
            id: `pi_${id}`,
            object: 'payment_intent',
            amount: 4900,
            currency: 'usd',
            status: 'succeeded',
            customer: `cus_${id.slice(0, 12)}`,
          },
        },
      }),
    }),
    'checkout.session.completed': ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        id: `evt_${id}`,
        object: 'event',
        api_version: '2026-08-24',
        created: timestamp,
        type: 'checkout.session.completed',
        livemode: false,
        data: {
          object: {
            id: `cs_test_${id}`,
            object: 'checkout.session',
            amount_total: 9900,
            currency: 'usd',
            payment_status: 'paid',
            mode: 'subscription',
          },
        },
      }),
    }),
    'invoice.payment_failed': ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        id: `evt_${id}`,
        object: 'event',
        api_version: '2026-08-24',
        created: timestamp,
        type: 'invoice.payment_failed',
        livemode: false,
        data: {
          object: {
            id: `in_${id}`,
            object: 'invoice',
            amount_due: 2900,
            currency: 'usd',
            attempt_count: 1,
            paid: false,
          },
        },
      }),
    }),
  },
  github: {
    push: ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        ref: 'refs/heads/main',
        before: '0000000000000000000000000000000000000000',
        after: id.padEnd(40, 'a').slice(0, 40),
        repository: {
          id: 987654321,
          full_name: 'acme/webhook-demo',
          private: false,
        },
        pusher: { name: 'octocat', email: 'octocat@example.com' },
        head_commit: {
          id: id.padEnd(40, 'a').slice(0, 40),
          message: 'feat: verify webhook signatures',
          timestamp: new Date(timestamp * 1000).toISOString(),
        },
      }),
    }),
    'pull_request.opened': ({ id }) => ({
      contentType: 'application/json',
      body: jsonBody({
        action: 'opened',
        number: 42,
        pull_request: {
          id: Number.parseInt(id.slice(0, 6), 16) || 1001,
          title: 'Add webhook idempotency guard',
          state: 'open',
          draft: false,
        },
        repository: {
          id: 987654321,
          full_name: 'acme/webhook-demo',
        },
      }),
    }),
  },
  shopify: {
    'orders/create': ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        id: Number.parseInt(id.slice(0, 8), 16) || 55001122,
        name: `#${id.slice(0, 4).toUpperCase()}`,
        email: 'buyer@example.com',
        created_at: new Date(timestamp * 1000).toISOString(),
        currency: 'USD',
        total_price: '129.00',
        financial_status: 'paid',
      }),
    }),
    'products/update': ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        id: Number.parseInt(id.slice(0, 8), 16) || 77001122,
        title: 'Developer Hoodie',
        vendor: 'Acme Supply',
        updated_at: new Date(timestamp * 1000).toISOString(),
      }),
    }),
  },
  slack: {
    app_mention: ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        token: 'verification_token_placeholder',
        team_id: 'T01234567',
        api_app_id: 'A01234567',
        type: 'event_callback',
        event_id: `Ev${id.slice(0, 10).toUpperCase()}`,
        event_time: timestamp,
        event: {
          type: 'app_mention',
          user: 'U01234567',
          text: '<@U0BOT1234> deploy status',
          ts: `${timestamp}.000100`,
          channel: 'C01234567',
        },
      }),
    }),
    url_verification: ({ id }) => ({
      contentType: 'application/json',
      body: jsonBody({
        type: 'url_verification',
        challenge: `challenge_${id}`,
      }),
    }),
  },
  svix: {
    'user.created': ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        type: 'user.created',
        timestamp: timestamp * 1000,
        data: {
          id: `user_${id}`,
          email_addresses: [{ email_address: 'dev@example.com' }],
          created_at: timestamp * 1000,
        },
      }),
    }),
    'email.delivered': ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        type: 'email.delivered',
        created_at: new Date(timestamp * 1000).toISOString(),
        data: {
          email_id: `re_${id}`,
          from: 'alerts@example.com',
          to: ['user@example.com'],
          subject: 'Deployment succeeded',
        },
      }),
    }),
  },
  standard: {
    'response.completed': ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        id: `evt_${id}`,
        object: 'event',
        created_at: timestamp,
        type: 'response.completed',
        data: { id: `resp_${id}` },
      }),
    }),
    'batch.completed': ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        id: `evt_${id}`,
        object: 'event',
        created_at: timestamp,
        type: 'batch.completed',
        data: { id: `batch_${id}` },
      }),
    }),
    'supabase.insert': ({ id }) => ({
      contentType: 'application/json',
      body: jsonBody({
        type: 'INSERT',
        table: 'orders',
        schema: 'public',
        record: { id: `ord_${id}`, status: 'paid' },
      }),
    }),
  },
  linear: {
    'Issue.create': ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        action: 'create',
        type: 'Issue',
        createdAt: new Date(timestamp * 1000).toISOString(),
        webhookTimestamp: timestamp * 1000,
        data: {
          id: `iss_${id}`,
          identifier: 'ENG-104',
          title: 'Fix webhook retry handling',
          priority: 2,
        },
      }),
    }),
  },
  twilio: {
    'message.received': ({ id }) => ({
      contentType: 'application/x-www-form-urlencoded',
      body: new URLSearchParams({
        AccountSid: 'AC00000000000000000000000000000000',
        Body: 'Hello from hookspec',
        From: '+15551234567',
        MessageSid: `SM${id.padEnd(32, '0').slice(0, 32)}`,
        To: '+15557654321',
      }).toString(),
    }),
  },
  discord: {
    PING: ({ id }) => ({
      contentType: 'application/json',
      body: jsonBody({
        id: `1234567890${id.slice(0, 6)}`,
        application_id: '111111111111111111',
        type: 1,
        version: 1,
      }),
    }),
    APPLICATION_COMMAND: ({ id }) => ({
      contentType: 'application/json',
      body: jsonBody({
        id: `1234567890${id.slice(0, 6)}`,
        application_id: '111111111111111111',
        type: 2,
        data: { id: '222222222222222222', name: 'status', type: 1 },
        version: 1,
      }),
    }),
  },
  paddle: {
    'transaction.completed': ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        event_id: `evt_${id}`,
        event_type: 'transaction.completed',
        occurred_at: new Date(timestamp * 1000).toISOString(),
        notification_id: `ntf_${id}`,
        data: {
          id: `txn_${id}`,
          status: 'completed',
          currency_code: 'USD',
          details: { totals: { total: '4900' } },
        },
      }),
    }),
    'subscription.activated': ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        event_id: `evt_${id}`,
        event_type: 'subscription.activated',
        occurred_at: new Date(timestamp * 1000).toISOString(),
        notification_id: `ntf_${id}`,
        data: {
          id: `sub_${id}`,
          status: 'active',
          currency_code: 'USD',
        },
      }),
    }),
  },
  lemonsqueezy: {
    order_created: ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        meta: { event_name: 'order_created', test_mode: true },
        data: {
          type: 'orders',
          id: id.slice(0, 8),
          attributes: {
            status: 'paid',
            total: 2900,
            currency: 'USD',
            created_at: new Date(timestamp * 1000).toISOString(),
          },
        },
      }),
    }),
    subscription_created: ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        meta: { event_name: 'subscription_created', test_mode: true },
        data: {
          type: 'subscriptions',
          id: id.slice(0, 8),
          attributes: {
            status: 'active',
            created_at: new Date(timestamp * 1000).toISOString(),
          },
        },
      }),
    }),
  },
  vercel: {
    'deployment.succeeded': ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        id: `uev_${id}`,
        type: 'deployment.succeeded',
        createdAt: timestamp * 1000,
        payload: {
          deployment: { id: `dpl_${id}`, url: 'demo-app.vercel.app' },
          target: 'production',
        },
      }),
    }),
    'deployment.error': ({ id, timestamp }) => ({
      contentType: 'application/json',
      body: jsonBody({
        id: `uev_${id}`,
        type: 'deployment.error',
        createdAt: timestamp * 1000,
        payload: {
          deployment: { id: `dpl_${id}`, url: 'demo-app.vercel.app' },
          target: 'preview',
          errorMessage: 'Build exited with code 1',
        },
      }),
    }),
  },
  gitlab: {
    'Push Hook': ({ id }) => ({
      contentType: 'application/json',
      body: jsonBody({
        object_kind: 'push',
        event_name: 'push',
        ref: 'refs/heads/main',
        checkout_sha: id.padEnd(40, 'b').slice(0, 40),
        project: { id: 101, path_with_namespace: 'acme/webhook-demo' },
      }),
    }),
    'Merge Request Hook': ({ id }) => ({
      contentType: 'application/json',
      body: jsonBody({
        object_kind: 'merge_request',
        event_type: 'merge_request',
        object_attributes: {
          id: Number.parseInt(id.slice(0, 5), 16) || 77,
          state: 'opened',
          action: 'open',
        },
      }),
    }),
  },
};

export function listEvents(provider: ProviderId | string): string[] {
  const adapter = getProvider(provider);
  if (adapter.fixtures && Object.keys(adapter.fixtures).length > 0) {
    return Object.keys(adapter.fixtures);
  }
  const catalog = FIXTURES[adapter.id as BuiltInProviderId];
  return catalog ? Object.keys(catalog) : ['webhook.event'];
}

export function createWebhookFixture(
  provider: ProviderId | string,
  event?: string,
  options: FixtureOptions = {}
): FixtureResult {
  const adapter = getProvider(provider);
  const catalog =
    adapter.fixtures && Object.keys(adapter.fixtures).length > 0
      ? adapter.fixtures
      : FIXTURES[adapter.id as BuiltInProviderId];

  const id = options.id ?? randomId();
  const timestamp = nowUnixSeconds(options.timestamp);

  if (!catalog) {
    const chosenEvent = event ?? 'webhook.event';
    return {
      provider: adapter.id,
      event: chosenEvent,
      body: jsonBody({ id: `evt_${id}`, type: chosenEvent, timestamp }, options.overrides),
      contentType: 'application/json',
      id,
    };
  }

  const eventNames = Object.keys(catalog);
  const chosenEvent = event ?? eventNames[0]!;
  const factory = catalog[chosenEvent];

  if (!factory) {
    throw new Error(
      `Unknown event "${chosenEvent}" for provider "${adapter.id}". Available events: ${eventNames.join(', ')}`
    );
  }

  const generated = factory({ id, timestamp });

  let body = generated.body;
  if (options.overrides && generated.contentType === 'application/json') {
    const parsed = JSON.parse(body) as Record<string, unknown>;
    body = JSON.stringify({ ...parsed, ...options.overrides });
  }

  return {
    provider: adapter.id,
    event: chosenEvent,
    body,
    contentType: generated.contentType,
    id,
  };
}
