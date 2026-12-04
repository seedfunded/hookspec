import { defineHmacProvider } from './factory.js';

export const lemonSqueezyProvider = defineHmacProvider({
  id: 'lemonsqueezy',
  displayName: 'Lemon Squeezy',
  signatureHeader: 'X-Signature',
  algorithm: 'SHA-256',
  encoding: 'hex',
  extraHeaders: ({ options }) => ({
    'X-Event-Name': options.event ?? 'order_created',
  }),
});
