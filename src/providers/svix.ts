import { createStandardWebhookAdapter } from './standard-base.js';

export const svixProvider = createStandardWebhookAdapter({
  id: 'svix',
  aliases: ['svix', 'clerk', 'resend'],
  displayName: 'Svix (Clerk, Resend)',
  primaryPrefix: 'svix',
  fallbackPrefix: 'webhook',
  idPrefix: 'msg_',
});
