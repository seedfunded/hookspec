import { getHeader, normalizeHeaders } from '../crypto.js';
import { discordProvider } from './discord.js';
import { githubProvider } from './github.js';
import { gitlabProvider } from './gitlab.js';
import { lemonSqueezyProvider } from './lemonsqueezy.js';
import { linearProvider } from './linear.js';
import { paddleProvider } from './paddle.js';
import { shopifyProvider } from './shopify.js';
import { slackProvider } from './slack.js';
import { standardProvider } from './standard.js';
import { stripeProvider } from './stripe.js';
import { svixProvider } from './svix.js';
import { twilioProvider } from './twilio.js';
import { vercelProvider } from './vercel.js';
import type {
  BuiltInProviderId,
  CanonicalProviderId,
  HeaderInput,
  ProviderAdapter,
  ProviderId,
} from '../types.js';

export const BUILTIN_PROVIDERS: Record<BuiltInProviderId, ProviderAdapter> = {
  stripe: stripeProvider,
  github: githubProvider,
  shopify: shopifyProvider,
  slack: slackProvider,
  svix: svixProvider,
  standard: standardProvider,
  linear: linearProvider,
  twilio: twilioProvider,
  discord: discordProvider,
  paddle: paddleProvider,
  lemonsqueezy: lemonSqueezyProvider,
  vercel: vercelProvider,
  gitlab: gitlabProvider,
};

/** Backward-compatible map of built-in providers. */
export const PROVIDERS = BUILTIN_PROVIDERS;

export interface ProviderRegistry {
  register(adapter: ProviderAdapter): void;
  unregister(id: string): boolean;
  get(id: ProviderId | string): ProviderAdapter;
  has(id: ProviderId | string): boolean;
  list(): ProviderAdapter[];
  detect(headers: HeaderInput): CanonicalProviderId | null;
}

const BUILTIN_DETECTION_ORDER: ReadonlyArray<{
  header: string;
  provider: BuiltInProviderId;
}> = [
  { header: 'stripe-signature', provider: 'stripe' },
  { header: 'paddle-signature', provider: 'paddle' },
  { header: 'x-hub-signature-256', provider: 'github' },
  { header: 'x-shopify-hmac-sha256', provider: 'shopify' },
  { header: 'x-slack-signature', provider: 'slack' },
  { header: 'webhook-signature', provider: 'standard' },
  { header: 'svix-signature', provider: 'svix' },
  { header: 'linear-signature', provider: 'linear' },
  { header: 'x-twilio-signature', provider: 'twilio' },
  { header: 'x-signature-ed25519', provider: 'discord' },
  { header: 'x-vercel-signature', provider: 'vercel' },
  { header: 'x-gitlab-token', provider: 'gitlab' },
  { header: 'x-signature', provider: 'lemonsqueezy' },
];

/**
 * Creates an isolated provider registry (useful for multi-tenant apps or custom provider tests).
 * Pre-populated with all 13 built-in providers unless `initial` is supplied.
 */
export function createRegistry(
  initial: Iterable<ProviderAdapter> = Object.values(BUILTIN_PROVIDERS)
): ProviderRegistry {
  const byId = new Map<string, ProviderAdapter>();
  const byAlias = new Map<string, ProviderAdapter>();
  const customIds = new Set<string>();

  const registerInternal = (adapter: ProviderAdapter, isCustom: boolean): void => {
    const idLower = adapter.id.toLowerCase();
    // Clean up old aliases if overwriting an existing provider ID
    const existing = byId.get(idLower);
    if (existing) {
      for (const alias of existing.aliases) {
        byAlias.delete(alias.toLowerCase());
      }
      byAlias.delete(existing.id.toLowerCase());
    }
    byId.set(idLower, adapter);
    byAlias.set(idLower, adapter);
    for (const alias of adapter.aliases) {
      byAlias.set(alias.toLowerCase(), adapter);
    }
    if (isCustom) {
      customIds.add(idLower);
    }
  };

  for (const adapter of initial) {
    registerInternal(adapter, false);
  }

  return {
    register(adapter: ProviderAdapter): void {
      if (!adapter.id || adapter.id.trim().length === 0) {
        throw new Error('Provider adapter must define a non-empty id.');
      }
      registerInternal(adapter, true);
    },

    unregister(id: string): boolean {
      const idLower = id.toLowerCase();
      const adapter = byId.get(idLower);
      if (!adapter) return false;
      byId.delete(idLower);
      customIds.delete(idLower);
      byAlias.delete(idLower);
      for (const alias of adapter.aliases) {
        if (byAlias.get(alias.toLowerCase()) === adapter) {
          byAlias.delete(alias.toLowerCase());
        }
      }
      return true;
    },

    get(id: ProviderId | string): ProviderAdapter {
      const adapter = byAlias.get(id.toLowerCase());
      if (!adapter) {
        const supported = Array.from(byAlias.keys()).join(', ');
        throw new Error(`Unsupported webhook provider "${id}". Supported providers: ${supported}`);
      }
      return adapter;
    },

    has(id: ProviderId | string): boolean {
      return byAlias.has(id.toLowerCase());
    },

    list(): ProviderAdapter[] {
      return Array.from(byId.values());
    },

    detect(headers: HeaderInput): CanonicalProviderId | null {
      const map = normalizeHeaders(headers);

      // 1. Check custom registered providers first (custom detect() or signatureHeader)
      for (const id of customIds) {
        const adapter = byId.get(id);
        if (!adapter) continue;
        if (adapter.detect ? adapter.detect(map) : Boolean(getHeader(map, adapter.signatureHeader))) {
          return adapter.id;
        }
      }

      // 2. Check built-in providers in deterministic specificity order
      for (const rule of BUILTIN_DETECTION_ORDER) {
        if (byId.has(rule.provider) && getHeader(map, rule.header)) {
          return rule.provider;
        }
      }

      return null;
    },
  };
}

export const defaultRegistry = createRegistry();

export function registerProvider(adapter: ProviderAdapter): void {
  defaultRegistry.register(adapter);
}

export function unregisterProvider(id: string): boolean {
  return defaultRegistry.unregister(id);
}

export function getProvider(id: ProviderId | string): ProviderAdapter {
  return defaultRegistry.get(id);
}

export function listProviders(): ProviderAdapter[] {
  return defaultRegistry.list();
}

/**
 * Automatically detects the canonical webhook provider from raw HTTP headers,
 * including custom providers registered via `registerProvider()`.
 */
export function detectProvider(headers: HeaderInput): CanonicalProviderId | null {
  return defaultRegistry.detect(headers);
}

export { defineHmacProvider } from './factory.js';
export type { HmacProviderSpec } from './factory.js';
export {
  stripeProvider,
  githubProvider,
  shopifyProvider,
  slackProvider,
  svixProvider,
  standardProvider,
  linearProvider,
  twilioProvider,
  discordProvider,
  paddleProvider,
  lemonSqueezyProvider,
  vercelProvider,
  gitlabProvider,
};
