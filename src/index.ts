import { assertValidSignSecret, normalizeSecrets } from './crypto.js';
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
  assertValidSignSecret(options.secret);
  return getProvider(provider).sign(payload, options);
}

export async function verifyWebhook(
  provider: ProviderId | string,
  payload: string | Uint8Array,
  headers: HeaderInput,
  options: VerifyOptions
): Promise<VerifyResult> {
  const adapter = getProvider(provider);
  const validSecrets = normalizeSecrets(options.secret);
  if (validSecrets.length === 0) {
    return {
      valid: false,
      provider: adapter.id,
      code: 'INVALID_KEY',
      reason: 'Verification secret is empty or missing. Failing closed.',
    };
  }
  return adapter.verify(payload, headers, {
    ...options,
    secret: validSecrets,
  });
}

export {
  BUILTIN_PROVIDERS,
  PROVIDERS,
  createRegistry,
  defaultRegistry,
  defineHmacProvider,
  detectProvider,
  getProvider,
  listProviders,
  registerProvider,
  unregisterProvider,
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
} from './providers/index.js';
export type { HmacProviderSpec, ProviderRegistry } from './providers/index.js';
export { createWebhookFixture, listEvents } from './fixtures/index.js';
export type { FixtureOptions, FixtureResult } from './fixtures/index.js';
export {
  DEFAULT_MAX_BODY_BYTES,
  PayloadTooLargeError,
  readRawBody,
  verifyWebRequest,
  verifyNodeRequest,
} from './adapters/index.js';
export type { NodeLikeRequest, VerifiedWebRequest } from './adapters/index.js';
export {
  createNodeWebhookHandler,
  createWebhookHandler,
  extractEventName,
} from './handler/index.js';
export type {
  CreateNodeWebhookHandlerOptions,
  CreateWebhookHandlerOptions,
  WebhookEventCallback,
  WebhookHandlerContext,
} from './handler/index.js';
export {
  interpolateEnv,
  loadHookspecConfig,
  runConfigTests,
} from './config/index.js';
export type {
  ConfigRunOptions,
  ConfigRunReport,
  EndpointConfig,
  HookspecConfig,
} from './config/index.js';
export {
  createIdempotencyGuard,
  MemoryIdempotencyStore,
} from './idempotency/index.js';
export type {
  IdempotencyGuard,
  IdempotencyGuardOptions,
  IdempotencyRunResult,
  IdempotencyStatus,
  IdempotencyStore,
  MemoryIdempotencyStoreOptions,
} from './idempotency/index.js';
export {
  generateEd25519KeyPair,
  normalizeHeaders,
  timingSafeEqual,
  timingSafeEqualStrings,
  validateTimestamp,
} from './crypto.js';
export type { TimestampCheckResult } from './crypto.js';
export {
  ALL_CHAOS_SCENARIOS,
  DEFAULT_CHAOS_SCENARIOS,
  diagnoseChaosReport,
  formatChaosJUnitXml,
  formatChaosReport,
  isValidChaosScenario,
  runChaosSuite,
  testWebhookHandler,
} from './chaos/index.js';
export type {
  ChaosConfig,
  ChaosScenario,
  ChaosScenarioResult,
  ChaosSuiteReport,
  DiagnosticAdvice,
  WebFetchHandler,
} from './chaos/index.js';
export type {
  BuiltInProviderId,
  CanonicalProviderId,
  FixtureContext,
  FixtureFactory,
  GeneratedFixturePayload,
  HeaderInput,
  ProviderAdapter,
  ProviderId,
  SignedWebhook,
  SignOptions,
  VerifyFailureCode,
  VerifyOptions,
  VerifyResult,
} from './types.js';
