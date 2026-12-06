import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import {
  createWebhookFixture,
  detectProvider,
  diagnoseChaosReport,
  formatChaosJUnitXml,
  formatChaosReport,
  generateEd25519KeyPair,
  getProvider,
  listEvents,
  listProviders,
  loadHookspecConfig,
  runChaosSuite,
  runConfigTests,
  signWebhook,
  verifyWebhook,
} from './index.js';
import type { ChaosScenario } from './chaos/index.js';
import { replayFixtures, startRecorder } from './recorder/index.js';

const VERSION = '1.5.0';

function printHelp(): void {
  console.log([
    `hookspec v${VERSION} — Offline multi-provider webhook signer, verifier & chaos harness`,
    '',
    'Usage:',
    '  hookspec init [--force]',
    '  hookspec test [--config hookspec.config.json] [--filter <name>] [--json] [--junit <file>]',
    '  hookspec doctor <provider> --url <url> [--secret <key>] [--max-latency <ms>]',
    '  hookspec send <provider> [event] --url <url> [--secret <key>] [--data <json|@file|->] [--header "K: V"]',
    '  hookspec chaos <provider> --url <url> [--secret <key>] [--event <name>] [--scenarios a,b] [--max-latency <ms>] [--json] [--junit <file>]',
    '  hookspec sign <provider> [--secret <key>] [--event <name>] [--data <json|@file|->] [--url <url>] [--curl]',
    '  hookspec verify <provider|auto> [--secret <key>] --data <json|@file|-> --header "K: V" [--url <url>] [--tolerance <sec>]',
    '  hookspec record [--port 4040] [--out ./fixtures] [--forward <url>]',
    '  hookspec replay <file-or-dir> --url <url> [--resign <provider> [--secret <key>]]',
    '  hookspec list',
    '  hookspec keygen',
    '',
    'Environment:',
    '  HOOKSPEC_SECRET   Default signing/verification secret when --secret is omitted',
    '',
    'Providers:',
    '  stripe, paddle, lemonsqueezy, github, gitlab, shopify, slack, svix (clerk, resend), standard (openai, supabase, polar), linear, vercel, twilio, discord',
  ].join('\n'));
}

function parseFlags(argv: string[]) {
  const positionals: string[] = [];
  const flags = new Map<string, string[]>();
  const booleans = new Set<string>();
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq !== -1) {
        const k = arg.slice(2, eq);
        flags.set(k, [...(flags.get(k) ?? []), arg.slice(eq + 1)]);
      } else {
        const k = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          flags.set(k, [...(flags.get(k) ?? []), next]);
          i++;
        } else {
          booleans.add(k);
        }
      }
    } else if (arg === '-h') booleans.add('help');
    else if (arg === '-v') booleans.add('version');
    else positionals.push(arg);
  }
  return { positionals, flags, booleans };
}

function flag(flags: Map<string, string[]>, name: string): string | undefined {
  const vals = flags.get(name);
  return vals?.[vals.length - 1];
}

function resolveSecret(flags: Map<string, string[]>): string | undefined {
  const cliVal = flag(flags, 'secret');
  if (cliVal !== undefined && cliVal.trim().length > 0) return cliVal;
  const envVal = process.env.HOOKSPEC_SECRET;
  return envVal !== undefined && envVal.trim().length > 0 ? envVal : undefined;
}

function headersFromFlags(flags: Map<string, string[]>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const raw of flags.get('header') ?? []) {
    const idx = raw.indexOf(':');
    if (idx === -1) throw new Error(`Invalid --header "${raw}". Use "Key: Value".`);
    out[raw.slice(0, idx).trim()] = raw.slice(idx + 1).trim();
  }
  return out;
}

function loadBody(raw?: string): string | undefined {
  if (!raw) return undefined;
  if (raw === '-') return readFileSync(0, 'utf8');
  return raw.startsWith('@') ? readFileSync(raw.slice(1), 'utf8') : raw;
}

export async function runCli(argv: string[] = process.argv.slice(2)): Promise<void> {
  const { positionals, flags, booleans } = parseFlags(argv);
  const cmd = positionals[0];

  if (booleans.has('version')) { console.log(VERSION); return; }
  if (!cmd || booleans.has('help') || cmd === 'help') { printHelp(); return; }

  if (cmd === 'list') {
    for (const p of listProviders()) {
      const aliases = p.aliases.length > 1 ? ` (aliases: ${p.aliases.slice(1).join(', ')})` : '';
      console.log(`${p.id.padEnd(13)} ${p.displayName}${aliases}`);
      console.log(`              events: ${listEvents(p.id).join(', ')}`);
    }
    return;
  }

  if (cmd === 'keygen') {
    console.log(JSON.stringify(await generateEd25519KeyPair(), null, 2));
    return;
  }

  if (cmd === 'init') {
    const target = flag(flags, 'config') ?? 'hookspec.config.json';
    if (existsSync(target) && !booleans.has('force')) {
      throw new Error(`${target} already exists. Pass --force to overwrite.`);
    }
    const envVar = (name: string) => ['$', '{', name, '}'].join('');
    const sample = {
      endpoints: [
        {
          name: 'Stripe billing webhook',
          provider: 'stripe',
          url: 'http://127.0.0.1:3000/api/webhooks/stripe',
          secret: envVar('MY_STRIPE_SIGNING_KEY'),
          maxLatencyMs: 3000,
        },
        {
          name: 'OpenAI / Standard Webhooks endpoint',
          provider: 'openai',
          url: 'http://127.0.0.1:3000/api/webhooks/openai',
          secret: envVar('MY_OPENAI_SIGNING_KEY'),
        },
      ],
    };
    writeFileSync(target, JSON.stringify(sample, null, 2) + '\n', 'utf8');
    console.log(`Created ${target}`);
    return;
  }

  if (cmd === 'test') {
    const configPath = flag(flags, 'config') ?? 'hookspec.config.json';
    const config = loadHookspecConfig(configPath);
    const runReport = await runConfigTests(config, { filter: flag(flags, 'filter') });

    const junit = flag(flags, 'junit');
    if (junit && runReport.reports.length > 0) {
      const suites = runReport.reports
        .map((r) => formatChaosJUnitXml(r.report).replace(/^<\?xml[^>]*>\n?/, ''))
        .join('\n');
      writeFileSync(
        junit,
        `<?xml version="1.0" encoding="UTF-8"?>\n<testsuites>\n${suites}\n</testsuites>\n`,
        'utf8'
      );
    }

    if (booleans.has('json')) {
      console.log(JSON.stringify(runReport, null, 2));
    } else {
      for (const entry of runReport.reports) {
        console.log(`=== ${entry.name} ===`);
        console.log(formatChaosReport(entry.report, Boolean(process.stdout.isTTY) && !process.env.NO_COLOR));
        console.log('');
      }
      console.log(
        `Summary: ${runReport.passedEndpoints}/${runReport.totalEndpoints} endpoints passed (${runReport.durationMs}ms)`
      );
    }
    if (!runReport.passed) process.exitCode = 1;
    return;
  }

  if (cmd === 'sign') {
    const provider = positionals[1];
    const secret = resolveSecret(flags);
    if (!provider || !secret) throw new Error('Usage: hookspec sign <provider> --secret <key> (or set HOOKSPEC_SECRET)');
    const event = flag(flags, 'event') ?? positionals[2];
    const url = flag(flags, 'url');
    const tsRaw = flag(flags, 'timestamp');
    const timestamp = tsRaw ? Number(tsRaw) : undefined;
    const body = loadBody(flag(flags, 'data')) ?? createWebhookFixture(provider, event, { timestamp }).body;
    const signed = await signWebhook(provider, body, { secret, event, url, timestamp });
    if (booleans.has('curl')) {
      const headerFlags = Object.entries(signed.headers).map(([k, v]) => `-H '${k}: ${v}'`).join(' \\\n  ');
      console.log(`curl -X POST '${signed.url ?? url ?? 'http://localhost:3000/webhooks'}' \\\n  ${headerFlags} \\\n  -d '${signed.body.replace(/'/g, "'\\''")}'`);
      return;
    }
    console.log(JSON.stringify(signed, null, 2));
    return;
  }

  if (cmd === 'verify') {
    const providerArg = positionals[1];
    const secret = resolveSecret(flags);
    const body = loadBody(flag(flags, 'data'));
    if (!providerArg || !secret || body === undefined) {
      throw new Error('Usage: hookspec verify <provider|auto> --secret <key> --data <json|@file|-> --header "K: V"');
    }
    const hdrs = headersFromFlags(flags);
    const resolvedProvider = providerArg === 'auto' ? detectProvider(hdrs) : providerArg;
    if (!resolvedProvider) {
      throw new Error('Could not auto-detect webhook provider from the supplied --header values.');
    }
    const res = await verifyWebhook(resolvedProvider, body, hdrs, {
      secret,
      url: flag(flags, 'url'),
      toleranceSeconds: flag(flags, 'tolerance') ? Number(flag(flags, 'tolerance')) : undefined,
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.valid) process.exitCode = 1;
    return;
  }

  if (cmd === 'send') {
    const provider = positionals[1];
    const eventArg = positionals[2] ?? flag(flags, 'event');
    const url = flag(flags, 'url');
    const secret = resolveSecret(flags);
    if (!provider || !url || !secret) {
      throw new Error('Usage: hookspec send <provider> [event] --url <url> --secret <key> (or set HOOKSPEC_SECRET)');
    }
    const customBody = loadBody(flag(flags, 'data'));
    const fixture = customBody
      ? { body: customBody, event: eventArg ?? 'custom', id: undefined }
      : createWebhookFixture(provider, eventArg);
    const signed = await signWebhook(provider, fixture.body, {
      secret, event: fixture.event, id: fixture.id, url,
    });
    const start = Date.now();
    const res = await fetch(signed.url ?? url, {
      method: 'POST',
      headers: { ...signed.headers, ...headersFromFlags(flags) },
      redirect: 'manual',
      body: signed.body,
    });
    const text = await res.text();
    console.log(`[${getProvider(provider).id}] ${fixture.event} -> HTTP ${res.status} (${Date.now() - start}ms)`);
    if (text.trim().length > 0) console.log(text);
    if (res.status < 200 || res.status >= 300) process.exitCode = 1;
    return;
  }

  if (cmd === 'chaos' || cmd === 'doctor') {
    const provider = positionals[1];
    const url = flag(flags, 'url');
    const secret = resolveSecret(flags);
    if (!provider || !url || !secret) {
      throw new Error(`Usage: hookspec ${cmd} <provider> --url <url> --secret <key>`);
    }
    const scenariosRaw = flag(flags, 'scenarios');
    const maxLatencyRaw = flag(flags, 'max-latency');
    const concurrencyRaw = flag(flags, 'concurrency');
    const report = await runChaosSuite({
      provider,
      url,
      secret,
      event: flag(flags, 'event'),
      body: loadBody(flag(flags, 'data')),
      headers: headersFromFlags(flags),
      scenarios: scenariosRaw ? (scenariosRaw.split(',').map((s) => s.trim()) as ChaosScenario[]) : undefined,
      maxLatencyMs: maxLatencyRaw !== undefined ? Number(maxLatencyRaw) : undefined,
      concurrency: concurrencyRaw !== undefined ? Number(concurrencyRaw) : undefined,
    });
    const junit = flag(flags, 'junit');
    if (junit) writeFileSync(junit, formatChaosJUnitXml(report) + '\n', 'utf8');
    if (booleans.has('json')) {
      console.log(JSON.stringify(cmd === 'doctor' ? { report, diagnostics: diagnoseChaosReport(report) } : report, null, 2));
    } else {
      console.log(formatChaosReport(report, Boolean(process.stdout.isTTY) && !process.env.NO_COLOR));
      if (cmd === 'doctor') {
        const advice = diagnoseChaosReport(report);
        if (advice.length === 0) {
          console.log('\nDoctor: All checks passed — your webhook endpoint looks hardened and race-safe.');
        } else {
          console.log('\nDoctor Remediation Plan:');
          for (const item of advice) {
            console.log(`  - [${item.scenario}] ${item.problem}`);
            console.log(`    Fix: ${item.remediation}`);
          }
        }
      }
    }
    if (!report.passed) process.exitCode = 1;
    return;
  }

  if (cmd === 'record') {
    const port = Number(flag(flags, 'port') ?? '4040');
    const outDir = flag(flags, 'out') ?? './fixtures-recorded';
    const forwardUrl = flag(flags, 'forward');
    const handle = await startRecorder({
      port, outDir, forwardUrl,
      onRecord(filePath, item) { console.log(`Recorded ${item.method} ${item.path} -> ${filePath}`); },
    });
    console.log(`hookspec recorder listening on http://127.0.0.1:${handle.port}${forwardUrl ? ` (forwarding to ${forwardUrl})` : ''}`);
    console.log(`Saving fixtures to ${outDir}. Press Ctrl+C to stop.`);
    await new Promise(() => {});
  }

  if (cmd === 'replay') {
    const targetPath = positionals[1];
    const url = flag(flags, 'url');
    if (!targetPath || !url) {
      throw new Error('Usage: hookspec replay <file-or-dir> --url <url> [--resign <provider> --secret <key>]');
    }
    const results = await replayFixtures({
      targetPath, url, resignProvider: flag(flags, 'resign'), secret: resolveSecret(flags),
    });
    for (const r of results) {
      console.log(`${r.ok ? 'OK  ' : 'FAIL'} HTTP ${r.statusCode} (${r.durationMs}ms) ${r.file}`);
    }
    if (results.some((r) => !r.ok)) process.exitCode = 1;
    return;
  }

  throw new Error(`Unknown command "${cmd}". Run "hookspec --help" for usage.`);
}

runCli().catch((err: unknown) => {
  console.error(`hookspec error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
