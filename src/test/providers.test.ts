import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  createWebhookFixture,
  generateEd25519KeyPair,
  listEvents,
  listProviders,
  signWebhook,
  timingSafeEqualStrings,
  verifyNodeRequest,
  verifyWebhook,
  verifyWebRequest,
} from '../index.js';

describe('hookspec — multi-provider signing & verification', () => {
  it('lists all 12 canonical providers and their built-in events', () => {
    const providers = listProviders();
    assert.equal(providers.length, 12);
    for (const p of providers) {
      const events = listEvents(p.id);
      assert.ok(events.length >= 1, `Expected at least 1 fixture event for ${p.id}`);
    }
  });

  it('Stripe: signs, verifies, enforces replay window, and supports secret rotation', async () => {
    const secretOld = 'whsec_old_secret_123';
    const secretNew = 'whsec_new_secret_456';
    const fixture = createWebhookFixture('stripe', 'payment_intent.succeeded', { timestamp: 1700000000 });

    const signed = await signWebhook('stripe', fixture.body, {
      secret: secretOld,
      additionalSecrets: [secretNew],
      timestamp: 1700000000,
    });

    assert.match(signed.headers['Stripe-Signature']!, /^t=1700000000,v1=[0-9a-f]{64},v1=[0-9a-f]{64}$/);

    const okNew = await verifyWebhook('stripe', signed.body, signed.headers, {
      secret: secretNew,
      now: 1700000050,
    });
    assert.equal(okNew.valid, true);
    assert.equal(okNew.timestamp, 1700000000);

    const okRotation = await verifyWebhook('stripe', signed.body, signed.headers, {
      secret: ['whsec_wrong', secretOld],
      now: 1700000050,
    });
    assert.equal(okRotation.valid, true);
    assert.equal(okRotation.matchedSecretIndex, 1);

    const expired = await verifyWebhook('stripe', signed.body, signed.headers, {
      secret: secretOld,
      now: 1700000500,
      toleranceSeconds: 300,
    });
    assert.equal(expired.valid, false);
    assert.equal(expired.code, 'TIMESTAMP_EXPIRED');

    const tampered = await verifyWebhook('stripe', signed.body + ' ', signed.headers, {
      secret: secretOld,
      now: 1700000010,
    });
    assert.equal(tampered.valid, false);
    assert.equal(tampered.code, 'SIGNATURE_MISMATCH');
  });

  it('GitHub: matches official HMAC-SHA256 test vector', async () => {
    // Official GitHub webhook docs test vector
    const secret = 'It\'s a Secret to Everybody';
    const payload = 'Hello, World!';
    const expectedHeader = 'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17';

    const signed = await signWebhook('github', payload, { secret, event: 'ping' });
    assert.equal(signed.headers['X-Hub-Signature-256'], expectedHeader);

    const verified = await verifyWebhook('github', payload, signed.headers, { secret });
    assert.equal(verified.valid, true);

    const wrongFormat = await verifyWebhook(
      'github',
      payload,
      { 'X-Hub-Signature-256': 'md5=deadbeef' },
      { secret }
    );
    assert.equal(wrongFormat.valid, false);
    assert.equal(wrongFormat.code, 'INVALID_SIGNATURE_FORMAT');
  });

  it('Shopify: signs and verifies Base64 HMAC-SHA256', async () => {
    const secret = 'shpss_test_shopify_secret';
    const fixture = createWebhookFixture('shopify', 'orders/create');
    const signed = await signWebhook('shopify', fixture.body, {
      secret,
      event: 'orders/create',
      shopDomain: 'my-shop.myshopify.com',
    });

    assert.equal(signed.headers['X-Shopify-Shop-Domain'], 'my-shop.myshopify.com');
    const verified = await verifyWebhook('shopify', signed.body, signed.headers, { secret });
    assert.equal(verified.valid, true);

    const wrong = await verifyWebhook('shopify', signed.body, signed.headers, { secret: 'wrong' });
    assert.equal(wrong.valid, false);
    assert.equal(wrong.code, 'SIGNATURE_MISMATCH');
  });

  it('Slack: matches official Slack v0 signing vector and enforces replay tolerance', async () => {
    // Official Slack Events API verification vector
    const secret = '8f742231b10e8888abcd99yyyzzz85a5';
    const timestamp = 1531420618;
    const body =
      'token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c';
    const expectedSig = 'v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503';

    const signed = await signWebhook('slack', body, { secret, timestamp });
    assert.equal(signed.headers['X-Slack-Signature'], expectedSig);

    const verified = await verifyWebhook('slack', body, signed.headers, {
      secret,
      now: timestamp + 60,
    });
    assert.equal(verified.valid, true);

    const future = await verifyWebhook('slack', body, signed.headers, {
      secret,
      now: timestamp - 600,
    });
    assert.equal(future.valid, false);
    assert.equal(future.code, 'TIMESTAMP_FUTURE');
  });

  it('Svix / Clerk / Resend: decodes whsec_ Base64 keys and supports Standard Webhooks headers', async () => {
    const secret = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw';
    const fixture = createWebhookFixture('clerk', 'user.created', { timestamp: 1700001000 });
    const signed = await signWebhook('clerk', fixture.body, {
      secret,
      id: 'msg_2abc123',
      timestamp: 1700001000,
    });

    assert.ok(signed.headers['svix-signature']!.startsWith('v1,'));

    const okSvix = await verifyWebhook('svix', signed.body, signed.headers, {
      secret,
      now: 1700001010,
    });
    assert.equal(okSvix.valid, true);

    // Also verify via Standard Webhooks header aliases (webhook-id, webhook-timestamp, webhook-signature)
    const okStandard = await verifyWebhook(
      'resend',
      signed.body,
      {
        'webhook-id': signed.headers['svix-id']!,
        'webhook-timestamp': signed.headers['svix-timestamp']!,
        'webhook-signature': signed.headers['svix-signature']!,
      },
      { secret, now: 1700001010 }
    );
    assert.equal(okStandard.valid, true);
  });

  it('Linear: verifies raw HMAC-SHA256 and optional webhookTimestamp replay window', async () => {
    const secret = 'lin_wh_secret_999';
    const ts = 1700002000;
    const fixture = createWebhookFixture('linear', 'Issue.create', { timestamp: ts });
    const signed = await signWebhook('linear', fixture.body, { secret, timestamp: ts });

    const ok = await verifyWebhook('linear', signed.body, signed.headers, {
      secret,
      toleranceSeconds: 60,
      now: ts + 15,
    });
    assert.equal(ok.valid, true);

    const expired = await verifyWebhook('linear', signed.body, signed.headers, {
      secret,
      toleranceSeconds: 60,
      now: ts + 600,
    });
    assert.equal(expired.valid, false);
    assert.equal(expired.code, 'TIMESTAMP_EXPIRED');
  });

  it('Twilio: matches HMAC-SHA1 form-encoded signature against node:crypto OpenSSL', async () => {
    const { createHmac } = await import('node:crypto');
    const authToken = '12345';
    const url = 'https://mycompany.com/myapp.php?foo=1&bar=2';
    const params: Record<string, string> = {
      CallSid: 'CA1234567890ABCDE',
      Caller: '+12349013030',
      Digits: '1234',
      From: '+12349013030',
      To: '+18005551212',
    };
    const formBody = new URLSearchParams(params).toString();
    const expectedData =
      url +
      Object.keys(params)
        .sort()
        .map((k) => k + params[k])
        .join('');
    const expectedSig = createHmac('sha1', authToken).update(expectedData).digest('base64');

    const signed = await signWebhook('twilio', formBody, { secret: authToken, url });
    assert.equal(signed.headers['X-Twilio-Signature'], expectedSig);

    const ok = await verifyWebhook('twilio', formBody, signed.headers, { secret: authToken, url });
    assert.equal(ok.valid, true);

    const missingUrl = await verifyWebhook('twilio', formBody, signed.headers, { secret: authToken });
    assert.equal(missingUrl.valid, false);
    assert.equal(missingUrl.code, 'MISSING_URL');
  });

  it('Discord: generates Ed25519 keypair, signs, and verifies asymmetric signatures', async () => {
    const { publicKeyHex, privateKeyHex } = await generateEd25519KeyPair();
    assert.equal(publicKeyHex.length, 64);
    assert.equal(privateKeyHex.length, 64);

    const fixture = createWebhookFixture('discord', 'PING');
    const signed = await signWebhook('discord', fixture.body, {
      secret: privateKeyHex,
      timestamp: 1700003000,
    });

    const ok = await verifyWebhook('discord', signed.body, signed.headers, {
      secret: publicKeyHex,
    });
    assert.equal(ok.valid, true);

    const tampered = await verifyWebhook('discord', fixture.body + 'x', signed.headers, {
      secret: publicKeyHex,
    });
    assert.equal(tampered.valid, false);
    assert.equal(tampered.code, 'SIGNATURE_MISMATCH');
  });

  it('Web Request and Node request adapters verify cleanly without consuming caller body', async () => {
    const secret = 'whsec_adapter_test';
    const fixture = createWebhookFixture('stripe', 'checkout.session.completed', { timestamp: 1700004000 });
    const signed = await signWebhook('stripe', fixture.body, { secret, timestamp: 1700004000 });

    const req = new Request('https://app.example.com/api/webhooks/stripe', {
      method: 'POST',
      headers: signed.headers,
      body: signed.body,
    });

    const webResult = await verifyWebRequest('stripe', req, { secret, now: 1700004010 });
    assert.equal(webResult.valid, true);
    assert.equal(webResult.rawBody, signed.body);
    // Original request body is still readable because verifyWebRequest clones it
    assert.equal(await req.text(), signed.body);

    const nodeResult = await verifyNodeRequest(
      'stripe',
      { headers: signed.headers },
      Buffer.from(signed.body, 'utf8'),
      { secret, now: 1700004010 }
    );
    assert.equal(nodeResult.valid, true);
  });

  it('timingSafeEqualStrings compares equal and unequal strings accurately', () => {
    assert.equal(timingSafeEqualStrings('abc123', 'abc123'), true);
    assert.equal(timingSafeEqualStrings('abc123', 'abc124'), false);
    assert.equal(timingSafeEqualStrings('short', 'much-longer-string'), false);
  });
});
