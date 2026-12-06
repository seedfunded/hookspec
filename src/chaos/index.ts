import { createWebhookFixture } from '../fixtures/index.js';
import { getProvider } from '../providers/index.js';
import { nowUnixSeconds, randomId } from '../crypto.js';
import type { CanonicalProviderId, ProviderId } from '../types.js';

export type ChaosScenario =
  | 'valid'
  | 'raw-body-whitespace'
  | 'invalid-signature'
  | 'wrong-secret'
  | 'tampered-body'
  | 'missing-signature'
  | 'expired-timestamp'
  | 'duplicate'
  | 'concurrent-duplicate'
  | 'out-of-order'
  | 'retry-backoff';

export const DEFAULT_CHAOS_SCENARIOS: readonly ChaosScenario[] = [
  'valid',
  'raw-body-whitespace',
  'invalid-signature',
  'wrong-secret',
  'tampered-body',
  'missing-signature',
  'expired-timestamp',
  'duplicate',
  'concurrent-duplicate',
  'out-of-order',
];

export const ALL_CHAOS_SCENARIOS: readonly ChaosScenario[] = [
  ...DEFAULT_CHAOS_SCENARIOS,
  'retry-backoff',
];

const VALID_SCENARIO_SET = new Set<string>(ALL_CHAOS_SCENARIOS);

export function isValidChaosScenario(name: string): name is ChaosScenario {
  return VALID_SCENARIO_SET.has(name);
}

export interface ChaosConfig {
  provider: ProviderId | string;
  url: string;
  secret: string;
  event?: string;
  body?: string;
  headers?: Record<string, string>;
  scenarios?: ChaosScenario[];
  /** Milliseconds before an individual HTTP request times out (default: 10000). */
  timeoutMs?: number;
  /** Optional latency SLA ceiling in ms for valid deliveries (e.g. 3000 for Slack/Discord). */
  maxLatencyMs?: number;
  /** Seconds in the past for expired-timestamp scenario (default: 3600). */
  expiredAgeSeconds?: number;
  /** Number of simultaneous deliveries for concurrent-duplicate scenario (default: 3). */
  concurrency?: number;
  /** Custom fetch implementation for testing. */
  fetchFn?: typeof fetch;
}

export interface ChaosScenarioResult {
  scenario: ChaosScenario;
  passed: boolean;
  skipped?: boolean;
  statusCode?: number;
  expected: string;
  actual: string;
  durationMs: number;
  attempts?: number;
  error?: string;
}

export interface ChaosSuiteReport {
  provider: CanonicalProviderId;
  url: string;
  passed: boolean;
  total: number;
  passedCount: number;
  failedCount: number;
  skippedCount: number;
  durationMs: number;
  results: ChaosScenarioResult[];
}

function is2xx(status: number): boolean {
  return status >= 200 && status < 300;
}

function is4xxRejection(status: number): boolean {
  return status >= 400 && status < 500;
}

function mutateSignatureHeader(value: string): string {
  if (value.length === 0) return 'invalid';
  const last = value[value.length - 1]!;
  const flipped = last === '0' ? '1' : '0';
  return value.slice(0, -1) + flipped;
}

function tamperBody(body: string): string {
  try {
    const parsed = JSON.parse(body) as Record<string, unknown>;
    return JSON.stringify({ ...parsed, __hookspec_tampered: true });
  } catch {
    return `${body}&__hookspec_tampered=1`;
  }
}

async function sendHttp(
  fetchFn: typeof fetch,
  url: string,
  headers: Record<string, string>,
  body: string,
  timeoutMs: number
): Promise<{ status: number; responseText: string }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(url, {
      method: 'POST',
      headers,
      body,
      redirect: 'manual',
      signal: controller.signal,
    });
    const responseText = await res.text();
    return { status: res.status, responseText };
  } finally {
    clearTimeout(timer);
  }
}

function findHeaderKey(headers: Record<string, string>, targetLower: string): string | undefined {
  return Object.keys(headers).find((k) => k.toLowerCase() === targetLower);
}

export async function runChaosSuite(config: ChaosConfig): Promise<ChaosSuiteReport> {
  const adapter = getProvider(config.provider);
  const fetchFn = config.fetchFn ?? globalThis.fetch;
  const timeoutMs = config.timeoutMs ?? 10_000;
  const expiredAge = config.expiredAgeSeconds ?? 3600;
  const concurrency = Math.max(2, config.concurrency ?? 3);
  const scenarios = config.scenarios ?? [...DEFAULT_CHAOS_SCENARIOS];
  const unknownScenarios = scenarios.filter((s) => !isValidChaosScenario(s));
  if (unknownScenarios.length > 0) {
    throw new Error(
      `Unknown chaos scenario(s): ${unknownScenarios.join(', ')}. Valid scenarios: ${ALL_CHAOS_SCENARIOS.join(', ')}.`
    );
  }
  const suiteStart = Date.now();
  const results: ChaosScenarioResult[] = [];

  const makePayload = (ts?: number, id?: string): { body: string; event: string; id: string } => {
    if (config.body !== undefined) {
      return {
        body: config.body,
        event: config.event ?? 'custom',
        id: id ?? randomId('evt_'),
      };
    }
    const fixture = createWebhookFixture(adapter.id, config.event, {
      timestamp: ts,
      id,
    });
    return { body: fixture.body, event: fixture.event, id: fixture.id };
  };

  for (const scenario of scenarios) {
    const start = Date.now();
    try {
      if (scenario === 'expired-timestamp' && !adapter.supportsTimestamp) {
        results.push({
          scenario,
          passed: true,
          skipped: true,
          expected: 'Skipped (provider does not use timestamp headers)',
          actual: 'Skipped',
          durationMs: Date.now() - start,
        });
        continue;
      }

      if (scenario === 'tampered-body' && adapter.id === 'gitlab') {
        results.push({
          scenario,
          passed: true,
          skipped: true,
          expected: 'Skipped (GitLab uses static X-Gitlab-Token, not body HMAC)',
          actual: 'Skipped',
          durationMs: Date.now() - start,
        });
        continue;
      }

      if (scenario === 'valid') {
        const { body, event, id } = makePayload();
        const signed = await adapter.sign(body, {
          secret: config.secret,
          event,
          id,
          url: config.url,
        });
        const mergedHeaders = { ...signed.headers, ...config.headers };
        const { status } = await sendHttp(fetchFn, signed.url ?? config.url, mergedHeaders, signed.body, timeoutMs);
        const elapsed = Date.now() - start;
        const latencyOk = config.maxLatencyMs === undefined || elapsed <= config.maxLatencyMs;
        results.push({
          scenario,
          passed: is2xx(status) && latencyOk,
          statusCode: status,
          expected:
            config.maxLatencyMs !== undefined
              ? `HTTP 2xx within ${config.maxLatencyMs}ms`
              : 'HTTP 2xx',
          actual: `HTTP ${status} (${elapsed}ms)`,
          durationMs: elapsed,
        });
      } else if (scenario === 'raw-body-whitespace') {
        const { body, event, id } = makePayload();
        let nonCanonicalBody = body;
        try {
          nonCanonicalBody = JSON.stringify(JSON.parse(body), null, 2) + '\n';
        } catch {
          results.push({
            scenario,
            passed: true,
            skipped: true,
            expected: 'Skipped (non-JSON payload)',
            actual: 'Skipped',
            durationMs: Date.now() - start,
          });
          continue;
        }
        const signed = await adapter.sign(nonCanonicalBody, {
          secret: config.secret,
          event,
          id,
          url: config.url,
        });
        const mergedHeaders = { ...signed.headers, ...config.headers };
        const { status } = await sendHttp(fetchFn, signed.url ?? config.url, mergedHeaders, signed.body, timeoutMs);
        results.push({
          scenario,
          passed: is2xx(status),
          statusCode: status,
          expected: 'HTTP 2xx (verifies raw bytes, not re-serialized JSON)',
          actual: `HTTP ${status}`,
          durationMs: Date.now() - start,
        });
      } else if (scenario === 'invalid-signature') {
        const { body, event, id } = makePayload();
        const signed = await adapter.sign(body, {
          secret: config.secret,
          event,
          id,
          url: config.url,
        });
        const mergedHeaders: Record<string, string> = { ...signed.headers, ...config.headers };
        const sigKey = findHeaderKey(mergedHeaders, adapter.signatureHeader);
        if (sigKey) {
          mergedHeaders[sigKey] = mutateSignatureHeader(mergedHeaders[sigKey]!);
        }
        const { status } = await sendHttp(fetchFn, signed.url ?? config.url, mergedHeaders, signed.body, timeoutMs);
        results.push({
          scenario,
          passed: is4xxRejection(status),
          statusCode: status,
          expected: 'HTTP 4xx rejection',
          actual: `HTTP ${status}`,
          durationMs: Date.now() - start,
        });
      } else if (scenario === 'wrong-secret') {
        const { body, event, id } = makePayload();
        const wrongSecret =
          adapter.id === 'discord'
            ? '00'.repeat(32)
            : `wrong_${randomId('sec_')}`;
        const signed = await adapter.sign(body, {
          secret: wrongSecret,
          event,
          id,
          url: config.url,
        });
        const mergedHeaders = { ...signed.headers, ...config.headers };
        const { status } = await sendHttp(fetchFn, signed.url ?? config.url, mergedHeaders, signed.body, timeoutMs);
        results.push({
          scenario,
          passed: is4xxRejection(status),
          statusCode: status,
          expected: 'HTTP 4xx rejection',
          actual: `HTTP ${status}`,
          durationMs: Date.now() - start,
        });
      } else if (scenario === 'tampered-body') {
        const { body, event, id } = makePayload();
        const signed = await adapter.sign(body, {
          secret: config.secret,
          event,
          id,
          url: config.url,
        });
        const mergedHeaders = { ...signed.headers, ...config.headers };
        const mutated = tamperBody(signed.body);
        const { status } = await sendHttp(fetchFn, config.url, mergedHeaders, mutated, timeoutMs);
        results.push({
          scenario,
          passed: is4xxRejection(status),
          statusCode: status,
          expected: 'HTTP 4xx rejection',
          actual: `HTTP ${status}`,
          durationMs: Date.now() - start,
        });
      } else if (scenario === 'missing-signature') {
        const { body, event, id } = makePayload();
        const signed = await adapter.sign(body, {
          secret: config.secret,
          event,
          id,
          url: config.url,
        });
        const mergedHeaders: Record<string, string> = { ...signed.headers, ...config.headers };
        const sigKey = findHeaderKey(mergedHeaders, adapter.signatureHeader);
        if (sigKey) {
          delete mergedHeaders[sigKey];
        }
        const { status } = await sendHttp(fetchFn, signed.url ?? config.url, mergedHeaders, signed.body, timeoutMs);
        results.push({
          scenario,
          passed: is4xxRejection(status),
          statusCode: status,
          expected: 'HTTP 4xx rejection',
          actual: `HTTP ${status}`,
          durationMs: Date.now() - start,
        });
      } else if (scenario === 'expired-timestamp') {
        const expiredTs = nowUnixSeconds() - expiredAge;
        const { body, event, id } = makePayload(expiredTs);
        const signed = await adapter.sign(body, {
          secret: config.secret,
          event,
          id,
          timestamp: expiredTs,
          url: config.url,
        });
        const mergedHeaders = { ...signed.headers, ...config.headers };
        const { status } = await sendHttp(fetchFn, signed.url ?? config.url, mergedHeaders, signed.body, timeoutMs);
        results.push({
          scenario,
          passed: is4xxRejection(status),
          statusCode: status,
          expected: `HTTP 4xx rejection (timestamp -${expiredAge}s)`,
          actual: `HTTP ${status}`,
          durationMs: Date.now() - start,
        });
      } else if (scenario === 'duplicate') {
        const { body, event, id } = makePayload();
        const signed = await adapter.sign(body, {
          secret: config.secret,
          event,
          id,
          url: config.url,
        });
        const mergedHeaders = { ...signed.headers, ...config.headers };
        const first = await sendHttp(fetchFn, signed.url ?? config.url, mergedHeaders, signed.body, timeoutMs);
        const second = await sendHttp(fetchFn, signed.url ?? config.url, mergedHeaders, signed.body, timeoutMs);
        const ok = is2xx(first.status) && is2xx(second.status);
        results.push({
          scenario,
          passed: ok,
          statusCode: second.status,
          attempts: 2,
          expected: 'HTTP 2xx on both sequential deliveries (idempotent)',
          actual: `1st: HTTP ${first.status}, 2nd: HTTP ${second.status}`,
          durationMs: Date.now() - start,
        });
      } else if (scenario === 'concurrent-duplicate') {
        const { body, event, id } = makePayload();
        const signed = await adapter.sign(body, {
          secret: config.secret,
          event,
          id,
          url: config.url,
        });
        const mergedHeaders = { ...signed.headers, ...config.headers };
        const responses = await Promise.all(
          Array.from({ length: concurrency }, () =>
            sendHttp(fetchFn, signed.url ?? config.url, mergedHeaders, signed.body, timeoutMs)
          )
        );
        const statuses = responses.map((r) => r.status);
        const ok = statuses.every(is2xx);
        results.push({
          scenario,
          passed: ok,
          statusCode: statuses[statuses.length - 1],
          attempts: concurrency,
          expected: `HTTP 2xx on all ${concurrency} simultaneous deliveries (race-safe)`,
          actual: statuses.map((s) => `HTTP ${s}`).join(', '),
          durationMs: Date.now() - start,
        });
      } else if (scenario === 'out-of-order') {
        const now = nowUnixSeconds();
        const newer = makePayload(now);
        const older = makePayload(now - 30);
        const signedNewer = await adapter.sign(newer.body, {
          secret: config.secret,
          event: newer.event,
          id: newer.id,
          timestamp: now,
          url: config.url,
        });
        const signedOlder = await adapter.sign(older.body, {
          secret: config.secret,
          event: older.event,
          id: older.id,
          timestamp: now - 30,
          url: config.url,
        });
        const first = await sendHttp(
          fetchFn,
          signedNewer.url ?? config.url,
          { ...signedNewer.headers, ...config.headers },
          signedNewer.body,
          timeoutMs
        );
        const second = await sendHttp(
          fetchFn,
          signedOlder.url ?? config.url,
          { ...signedOlder.headers, ...config.headers },
          signedOlder.body,
          timeoutMs
        );
        const ok = is2xx(first.status) && is2xx(second.status);
        results.push({
          scenario,
          passed: ok,
          statusCode: second.status,
          attempts: 2,
          expected: 'HTTP 2xx for newer-then-older delivery without 5xx crash',
          actual: `newer: HTTP ${first.status}, older: HTTP ${second.status}`,
          durationMs: Date.now() - start,
        });
      } else if (scenario === 'retry-backoff') {
        const { body, event, id } = makePayload();
        const signed = await adapter.sign(body, {
          secret: config.secret,
          event,
          id,
          url: config.url,
        });
        const mergedHeaders = { ...signed.headers, ...config.headers };
        let lastStatus = 0;
        let attempts = 0;
        for (let i = 0; i < 3; i++) {
          attempts++;
          const res = await sendHttp(fetchFn, signed.url ?? config.url, mergedHeaders, signed.body, timeoutMs);
          lastStatus = res.status;
          if (is2xx(lastStatus)) break;
          await new Promise((r) => setTimeout(r, 50 * (i + 1)));
        }
        results.push({
          scenario,
          passed: is2xx(lastStatus),
          statusCode: lastStatus,
          attempts,
          expected: 'HTTP 2xx within 3 retry attempts',
          actual: `HTTP ${lastStatus} after ${attempts} attempt(s)`,
          durationMs: Date.now() - start,
        });
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      results.push({
        scenario,
        passed: false,
        expected: 'Reachable HTTP response',
        actual: `Network/Timeout error: ${msg}`,
        durationMs: Date.now() - start,
        error: msg,
      });
    }
  }

  const skippedCount = results.filter((r) => r.skipped).length;
  const failedCount = results.filter((r) => !r.passed && !r.skipped).length;
  const passedCount = results.filter((r) => r.passed && !r.skipped).length;

  return {
    provider: adapter.id,
    url: config.url,
    passed: failedCount === 0,
    total: results.length,
    passedCount,
    failedCount,
    skippedCount,
    durationMs: Date.now() - suiteStart,
    results,
  };
}

export type WebFetchHandler = (request: Request) => Promise<Response> | Response;

export interface InProcessChaosConfig extends Omit<ChaosConfig, 'url' | 'fetchFn'> {
  /** Virtual URL passed to Request and URL-bound signers like Twilio (default: http://hookspec.local/webhook). */
  url?: string;
}

/**
 * Runs the full chaos & security test suite directly against a Web Fetch handler in-process,
 * without binding a TCP port or spinning up an HTTP server. Ideal for fast Vitest/Jest/node:test CI.
 */
export async function testWebhookHandler(
  handler: WebFetchHandler,
  config: InProcessChaosConfig
): Promise<ChaosSuiteReport> {
  const { url = 'http://hookspec.local/webhook', ...rest } = config;
  const inProcessFetch: typeof fetch = async (input, init) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    return await handler(req);
  };
  return runChaosSuite({
    ...rest,
    url,
    fetchFn: inProcessFetch,
  });
}

export function formatChaosReport(report: ChaosSuiteReport, useColor = true): string {
  const green = useColor ? '\x1b[32m' : '';
  const red = useColor ? '\x1b[31m' : '';
  const yellow = useColor ? '\x1b[33m' : '';
  const dim = useColor ? '\x1b[2m' : '';
  const bold = useColor ? '\x1b[1m' : '';
  const reset = useColor ? '\x1b[0m' : '';

  const lines: string[] = [
    `${bold}hookspec chaos${reset} ${dim}(${report.provider} → ${report.url})${reset}`,
    '',
  ];

  for (const r of report.results) {
    const badge = r.skipped
      ? `${yellow}SKIP${reset}`
      : r.passed
        ? `${green}PASS${reset}`
        : `${red}FAIL${reset}`;
    const name = r.scenario.padEnd(21, ' ');
    const timing = `${dim}${r.durationMs}ms${reset}`;
    lines.push(`  ${badge}  ${name} ${r.actual} ${dim}(expected: ${r.expected})${reset} ${timing}`);
  }

  lines.push('');
  const summaryColor = report.passed ? green : red;
  lines.push(
    `${summaryColor}${bold}${report.passed ? 'PASSED' : 'FAILED'}${reset} ` +
      `${report.passedCount} passed, ${report.failedCount} failed, ${report.skippedCount} skipped ` +
      `${dim}(${report.durationMs}ms)${reset}`
  );

  return lines.join('\n');
}

function escapeXml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function formatChaosJUnitXml(report: ChaosSuiteReport): string {
  const cases = report.results
    .map((r) => {
      const secs = (r.durationMs / 1000).toFixed(3);
      if (r.skipped) {
        return `  <testcase classname="hookspec.${escapeXml(report.provider)}" name="${escapeXml(r.scenario)}" time="${secs}"><skipped message="${escapeXml(r.expected)}"/></testcase>`;
      }
      if (!r.passed) {
        return `  <testcase classname="hookspec.${escapeXml(report.provider)}" name="${escapeXml(r.scenario)}" time="${secs}"><failure message="${escapeXml(`Expected ${r.expected}, got ${r.actual}`)}"/></testcase>`;
      }
      return `  <testcase classname="hookspec.${escapeXml(report.provider)}" name="${escapeXml(r.scenario)}" time="${secs}"/>`;
    })
    .join('\n');

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuite name="hookspec.${escapeXml(report.provider)}" tests="${report.total}" failures="${report.failedCount}" skipped="${report.skippedCount}" time="${(report.durationMs / 1000).toFixed(3)}">`,
    cases,
    '</testsuite>',
  ].join('\n');
}

export interface DiagnosticAdvice {
  scenario: ChaosScenario;
  problem: string;
  remediation: string;
}

/**
 * Produces human-readable, actionable root-cause remediation advice for every failed
 * scenario in a chaos report (used by `hookspec doctor`).
 */
export function diagnoseChaosReport(report: ChaosSuiteReport): DiagnosticAdvice[] {
  const advice: DiagnosticAdvice[] = [];

  for (const r of report.results) {
    if (r.passed || r.skipped) continue;

    if (r.error) {
      advice.push({
        scenario: r.scenario,
        problem: `Could not reach ${report.url}: ${r.error}`,
        remediation:
          'Verify your local server is running, listening on the expected port/path, and responds within the timeout window.',
      });
      continue;
    }

    switch (r.scenario) {
      case 'valid':
        advice.push({
          scenario: r.scenario,
          problem: `Valid signed ${report.provider} webhook failed (${r.actual}; expected ${r.expected}).`,
          remediation:
            r.statusCode && r.statusCode >= 200 && r.statusCode < 300
              ? 'Your endpoint exceeded the latency SLA. Offload slow database/email/API work to a background queue and return HTTP 200 immediately.'
              : 'Double-check that your endpoint secret matches `--secret` and that your handler verifies the raw request bytes (not parsed JSON).',
        });
        break;
      case 'raw-body-whitespace':
        advice.push({
          scenario: r.scenario,
          problem: `Non-canonical whitespace JSON failed (${r.actual}) even though the signature was valid.`,
          remediation:
            'Your handler is likely verifying `JSON.stringify(req.body)` instead of raw bytes. Use `express.raw({ type: "application/json" })`, `readRawBody(req)`, or `verifyWebRequest()` before parsing JSON.',
        });
        break;
      case 'invalid-signature':
      case 'wrong-secret':
      case 'tampered-body':
      case 'missing-signature':
        advice.push({
          scenario: r.scenario,
          problem: `Forged/invalid webhook was accepted (${r.actual}) instead of rejected with HTTP 4xx.`,
          remediation:
            'Your endpoint is missing signature verification or failing open. Wrap the route with `createWebhookHandler()` or `verifyWebRequest()`/`verifyNodeRequest()` and return HTTP 400/401 on `!result.valid`.',
        });
        break;
      case 'expired-timestamp':
        advice.push({
          scenario: r.scenario,
          problem: `Stale webhook (outside replay window) was accepted (${r.actual}).`,
          remediation:
            'Enable timestamp tolerance enforcement (e.g., `toleranceSeconds: 300`) so captured webhooks cannot be replayed indefinitely.',
        });
        break;
      case 'duplicate':
        advice.push({
          scenario: r.scenario,
          problem: `Sequential duplicate delivery returned a non-2xx error (${r.actual}).`,
          remediation:
            'Webhook providers retry on timeouts/5xx. Deduplicate by event/delivery ID (e.g., `createIdempotencyGuard()`) and return HTTP 200 for already-processed events.',
        });
        break;
      case 'concurrent-duplicate':
        advice.push({
          scenario: r.scenario,
          problem: `Simultaneous duplicate deliveries triggered a race condition (${r.actual}).`,
          remediation:
            'Your handler likely uses a non-atomic check-then-insert pattern. Use an atomic unique-key lock (`createIdempotencyGuard()` with Redis `SET NX` or Postgres `ON CONFLICT DO NOTHING`) and return HTTP 200 for duplicates.',
        });
        break;
      case 'out-of-order':
        advice.push({
          scenario: r.scenario,
          problem: `Out-of-order delivery (newer then older timestamp) caused an error (${r.actual}).`,
          remediation:
            'Avoid assuming strictly monotonic event timestamps; compare entity version/updated_at before mutating state and return HTTP 200 for stale updates.',
        });
        break;
      case 'retry-backoff':
        advice.push({
          scenario: r.scenario,
          problem: `Endpoint did not recover within 3 retry attempts (${r.actual}).`,
          remediation: 'Inspect server logs for unhandled exceptions during webhook processing.',
        });
        break;
    }
  }

  return advice;
}
