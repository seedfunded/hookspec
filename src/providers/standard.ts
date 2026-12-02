import { createStandardWebhookAdapter } from './standard-base.js';

/**
 * Standard Webhooks specification adapter (OpenAI, Supabase, Polar, etc.).
 * Emits `webhook-id`, `webhook-timestamp`, and `webhook-signature` headers.
 */
export const standardProvider = createStandardWebhookAdapter({
  id: 'standard',
  aliases: ['standard', 'openai', 'supabase', 'polar'],
  displayName: 'Standard Webhooks (OpenAI, Supabase, Polar)',
  primaryPrefix: 'webhook',
  fallbackPrefix: 'svix',
  idPrefix: 'wh_',
});
