import { defineHmacProvider } from './factory.js';

export const shopifyProvider = defineHmacProvider({
  id: 'shopify',
  displayName: 'Shopify',
  signatureHeader: 'X-Shopify-Hmac-Sha256',
  algorithm: 'SHA-256',
  encoding: 'base64',
  idPrefix: 'sh_',
  extraHeaders: ({ options, id }) => ({
    'X-Shopify-Topic': options.event ?? 'orders/create',
    'X-Shopify-Shop-Domain': options.shopDomain ?? 'example-store.myshopify.com',
    'X-Shopify-Webhook-Id': id!,
    'X-Shopify-API-Version': '2026-10',
  }),
});
