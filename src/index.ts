import { getProvider } from './providers/index.js';
import type {
  HeaderInput,
  ProviderId,
  SignedWebhook,
  SignOptions,
  VerifyOptions,
  VerifyResult,
} from './types.js';

export async function signWebhook(
  provider: ProviderId | string,
  payload: string | Uint8Array,
  options: SignOptions
): Promise<SignedWebhook> {
  return getProvider(provider).sign(payload, options);
}

export async function verifyWebhook(
  provider: ProviderId | string,
  payload: string | Uint8Array,
  headers: HeaderInput,
  options: VerifyOptions
): Promise<VerifyResult> {
  return getProvider(provider).verify(payload, headers, options);
}

export {
  detectProvider,
  getProvider,
  listProviders,
  stripeProvider,
  githubProvider,
  shopifyProvider,
  slackProvider,
  svixProvider,
  linearProvider,
  twilioProvider,
  discordProvider,
  paddleProvider,
  lemonSqueezyProvider,
  vercelProvider,
  gitlabProvider,
} from './providers/index.js';
export { createWebhookFixture, listEvents } from './fixtures/index.js';
export type { FixtureOptions, FixtureResult } from './fixtures/index.js';
export { verifyWebRequest, verifyNodeRequest } from './adapters/index.js';
export type { NodeLikeRequest, VerifiedWebRequest } from './adapters/index.js';
export {
  createIdempotencyGuard,
  MemoryIdempotencyStore,
} from './idempotency/index.js';
export type {
  IdempotencyGuard,
  IdempotencyGuardOptions,
  IdempotencyRunResult,
  IdempotencyStore,
} from './idempotency/index.js';
export {
  generateEd25519KeyPair,
  timingSafeEqual,
  timingSafeEqualStrings,
  normalizeHeaders,
} from './crypto.js';
export { runChaosSuite, formatChaosReport, formatChaosJUnitXml } from './chaos/index.js';
export type {
  ChaosConfig,
  ChaosScenario,
  ChaosScenarioResult,
  ChaosSuiteReport,
} from './chaos/index.js';
export type {
  CanonicalProviderId,
  HeaderInput,
  ProviderAdapter,
  ProviderId,
  SignedWebhook,
  SignOptions,
  VerifyFailureCode,
  VerifyOptions,
  VerifyResult,
} from './types.js';
