import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const root = process.cwd();
const errors = [];

// 1. Zero runtime dependencies invariant
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const runtimeDeps = Object.keys(pkg.dependencies ?? {});
if (runtimeDeps.length > 0) {
  errors.push(`package.json must have zero runtime dependencies, found: ${runtimeDeps.join(', ')}`);
}

// 2. CLI version matches package.json version
const cliSource = readFileSync(join(root, 'src', 'cli.ts'), 'utf8');
const versionMatch = cliSource.match(/const VERSION = ['"]([^'"]+)['"]/);
if (!versionMatch) {
  errors.push('Could not find `const VERSION = ...` in src/cli.ts');
} else if (versionMatch[1] !== pkg.version) {
  errors.push(`Version mismatch: package.json is ${pkg.version}, src/cli.ts is ${versionMatch[1]}`);
}

// 3. ESM exports & built-in provider fixture coverage
const esmEntry = await import(pathToFileURL(join(root, 'dist', 'esm', 'index.js')).href);
const esmChaos = await import(pathToFileURL(join(root, 'dist', 'esm', 'chaos', 'index.js')).href);
const esmFixtures = await import(pathToFileURL(join(root, 'dist', 'esm', 'fixtures', 'index.js')).href);

if (typeof esmEntry.verifyWebhook !== 'function' || typeof esmEntry.createNodeWebhookHandler !== 'function') {
  errors.push('ESM main export missing core functions');
}
if (typeof esmChaos.runChaosSuite !== 'function' || typeof esmChaos.testWebhookHandler !== 'function') {
  errors.push('ESM ./chaos export missing core functions');
}
if (typeof esmFixtures.createWebhookFixture !== 'function') {
  errors.push('ESM ./fixtures export missing createWebhookFixture');
}

for (const provider of esmEntry.listProviders()) {
  const events = esmFixtures.listEvents(provider.id);
  if (!Array.isArray(events) || events.length === 0) {
    errors.push(`Built-in provider "${provider.id}" has no registered event fixtures`);
  }
}

// 4. CommonJS exports resolution
const require = createRequire(import.meta.url);
const cjsEntry = require(join(root, 'dist', 'cjs', 'index.cjs'));
const cjsChaos = require(join(root, 'dist', 'cjs', 'chaos', 'index.cjs'));
const cjsFixtures = require(join(root, 'dist', 'cjs', 'fixtures', 'index.cjs'));

if (typeof cjsEntry.verifyWebhook !== 'function' || typeof cjsEntry.createNodeWebhookHandler !== 'function') {
  errors.push('CJS main export missing core functions');
}
if (typeof cjsChaos.runChaosSuite !== 'function' || typeof cjsChaos.testWebhookHandler !== 'function') {
  errors.push('CJS ./chaos export missing core functions');
}
if (typeof cjsFixtures.createWebhookFixture !== 'function') {
  errors.push('CJS ./fixtures export missing createWebhookFixture');
}

if (errors.length > 0) {
  console.error('hookspec integrity check FAILED:');
  for (const err of errors) console.error(`  - ${err}`);
  process.exit(1);
}

console.log(
  `hookspec integrity check PASSED (v${pkg.version}, 0 runtime deps, ${esmEntry.listProviders().length} built-in providers, ESM + CJS verified)`
);
