import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  ALL_CHAOS_SCENARIOS,
  isValidChaosScenario,
  runChaosSuite,
  type ChaosScenario,
  type ChaosSuiteReport,
} from '../chaos/index.js';
import { getProvider } from '../providers/index.js';
import type { ProviderId } from '../types.js';

export interface EndpointConfig {
  name?: string;
  provider: ProviderId | string;
  url: string;
  secret: string;
  event?: string;
  scenarios?: ChaosScenario[];
  maxLatencyMs?: number;
  timeoutMs?: number;
  concurrency?: number;
  headers?: Record<string, string>;
}

export interface HookspecConfig {
  endpoints: EndpointConfig[];
}

export interface ConfigRunOptions {
  fetchFn?: typeof fetch;
  /** Optional case-insensitive substring filter matching endpoint name, provider, or URL. */
  filter?: string;
}

export interface ConfigRunReport {
  passed: boolean;
  totalEndpoints: number;
  passedEndpoints: number;
  failedEndpoints: number;
  durationMs: number;
  reports: Array<{ name: string; report: ChaosSuiteReport }>;
}

/**
 * Expands `${ENV_VAR}` placeholders using `env` (defaults to `process.env`).
 * Throws if a referenced variable is missing or empty so CI never runs with blank secrets.
 */
export function interpolateEnv(
  value: string,
  env: Record<string, string | undefined> = process.env
): string {
  return value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_match, name: string) => {
    const resolved = env[name];
    if (!resolved || resolved.trim().length === 0) {
      throw new Error(`Environment variable "${name}" referenced in hookspec config is not set or empty.`);
    }
    return resolved;
  });
}

export function loadHookspecConfig(
  configPath = 'hookspec.config.json',
  env: Record<string, string | undefined> = process.env
): HookspecConfig {
  const fullPath = resolve(configPath);
  if (!existsSync(fullPath)) {
    throw new Error(`Config file not found: ${fullPath}. Run "hookspec init" to generate one.`);
  }
  let raw: HookspecConfig;
  try {
    raw = JSON.parse(readFileSync(fullPath, 'utf8')) as HookspecConfig;
  } catch (err) {
    throw new Error(
      `Invalid JSON in config file "${fullPath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }
  if (!raw || !Array.isArray(raw.endpoints) || raw.endpoints.length === 0) {
    throw new Error(`Config file "${fullPath}" must define a non-empty "endpoints" array.`);
  }

  return {
    endpoints: raw.endpoints.map((ep, idx) => {
      if (!ep.provider || !ep.url || !ep.secret) {
        throw new Error(`Endpoint #${idx + 1} in "${fullPath}" requires provider, url, and secret.`);
      }
      // Fail fast on unknown provider IDs or unknown chaos scenario names
      getProvider(ep.provider);
      if (ep.scenarios !== undefined) {
        if (!Array.isArray(ep.scenarios) || ep.scenarios.length === 0) {
          throw new Error(`Endpoint #${idx + 1} in "${fullPath}" has an empty or invalid "scenarios" array.`);
        }
        const unknown = ep.scenarios.filter((s) => !isValidChaosScenario(s));
        if (unknown.length > 0) {
          throw new Error(
            `Endpoint #${idx + 1} in "${fullPath}" has unknown scenario(s): ${unknown.join(', ')}. Valid scenarios: ${ALL_CHAOS_SCENARIOS.join(', ')}.`
          );
        }
      }
      const headers: Record<string, string> | undefined = ep.headers
        ? Object.fromEntries(
            Object.entries(ep.headers).map(([k, v]) => [k, interpolateEnv(v, env)])
          )
        : undefined;
      return {
        ...ep,
        url: interpolateEnv(ep.url, env),
        secret: interpolateEnv(ep.secret, env),
        headers,
      };
    }),
  };
}

export async function runConfigTests(
  config: HookspecConfig,
  fetchFnOrOptions?: typeof fetch | ConfigRunOptions
): Promise<ConfigRunReport> {
  const opts: ConfigRunOptions =
    typeof fetchFnOrOptions === 'function'
      ? { fetchFn: fetchFnOrOptions }
      : (fetchFnOrOptions ?? {});

  const needle = opts.filter?.trim().toLowerCase();
  const selected = needle
    ? config.endpoints.filter((ep) => {
        const hay = `${ep.name ?? ''} ${ep.provider} ${ep.url}`.toLowerCase();
        return hay.includes(needle);
      })
    : config.endpoints;

  if (needle && selected.length === 0) {
    throw new Error(`No endpoints in hookspec config matched --filter "${opts.filter}".`);
  }

  const start = Date.now();
  const reports: Array<{ name: string; report: ChaosSuiteReport }> = [];

  for (const ep of selected) {
    const report = await runChaosSuite({
      provider: ep.provider,
      url: ep.url,
      secret: ep.secret,
      event: ep.event,
      scenarios: ep.scenarios,
      maxLatencyMs: ep.maxLatencyMs,
      timeoutMs: ep.timeoutMs,
      concurrency: ep.concurrency,
      headers: ep.headers,
      fetchFn: opts.fetchFn,
    });
    reports.push({
      name: ep.name ?? `${ep.provider} (${ep.url})`,
      report,
    });
  }

  const failedEndpoints = reports.filter((r) => !r.report.passed).length;
  return {
    passed: failedEndpoints === 0,
    totalEndpoints: reports.length,
    passedEndpoints: reports.length - failedEndpoints,
    failedEndpoints,
    durationMs: Date.now() - start,
    reports,
  };
}
