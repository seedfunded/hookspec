import type { HeaderInput } from './types.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** PKCS#8 DER prefix for a 32-byte raw Ed25519 private key (RFC 8410). */
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

export function toBytes(input: string | Uint8Array): Uint8Array {
  return typeof input === 'string' ? encoder.encode(input) : input;
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return decoder.decode(bytes);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array | null {
  const clean = hex.trim();
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    return null;
  }
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array | null {
  const clean = b64.trim();
  if (clean.length === 0) return null;
  try {
    if (typeof Buffer !== 'undefined') {
      const normalized = clean.replace(/-/g, '+').replace(/_/g, '/');
      const buf = Buffer.from(normalized, 'base64');
      // Reject non-base64 garbage
      if (buf.length === 0 && clean.length > 0) return null;
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    }
    const binary = atob(clean);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto API (globalThis.crypto.subtle) is not available in this runtime.');
  }
  return subtle;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export async function hmacSign(
  algorithm: 'SHA-256' | 'SHA-1',
  key: string | Uint8Array,
  message: string | Uint8Array
): Promise<Uint8Array> {
  const subtle = getSubtle();
  const keyBytes = toBytes(key);
  const msgBytes = toBytes(message);
  const cryptoKey = await subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'HMAC', hash: algorithm },
    false,
    ['sign']
  );
  const sig = await subtle.sign('HMAC', cryptoKey, toArrayBuffer(msgBytes));
  return new Uint8Array(sig);
}

export async function sha256Hex(message: string | Uint8Array): Promise<string> {
  const subtle = getSubtle();
  const digest = await subtle.digest('SHA-256', toArrayBuffer(toBytes(message)));
  return bytesToHex(new Uint8Array(digest));
}

export async function signEd25519(
  privateKeyHexOrBytes: string | Uint8Array,
  message: string | Uint8Array
): Promise<Uint8Array> {
  const subtle = getSubtle();
  const raw =
    typeof privateKeyHexOrBytes === 'string'
      ? hexToBytes(privateKeyHexOrBytes)
      : privateKeyHexOrBytes;
  if (!raw || (raw.length !== 32 && raw.length !== 48)) {
    throw new Error('Discord Ed25519 private key must be a 32-byte raw seed (64 hex chars) or 48-byte PKCS#8 DER.');
  }
  const pkcs8 =
    raw.length === 32
      ? new Uint8Array([...ED25519_PKCS8_PREFIX, ...raw])
      : raw;
  const key = await subtle.importKey(
    'pkcs8',
    toArrayBuffer(pkcs8),
    { name: 'Ed25519' },
    false,
    ['sign']
  );
  const sig = await subtle.sign('Ed25519', key, toArrayBuffer(toBytes(message)));
  return new Uint8Array(sig);
}

export async function verifyEd25519(
  publicKeyHexOrBytes: string | Uint8Array,
  signatureHexOrBytes: string | Uint8Array,
  message: string | Uint8Array
): Promise<boolean> {
  const subtle = getSubtle();
  const pubBytes =
    typeof publicKeyHexOrBytes === 'string'
      ? hexToBytes(publicKeyHexOrBytes)
      : publicKeyHexOrBytes;
  const sigBytes =
    typeof signatureHexOrBytes === 'string'
      ? hexToBytes(signatureHexOrBytes)
      : signatureHexOrBytes;

  if (!pubBytes || pubBytes.length !== 32 || !sigBytes || sigBytes.length !== 64) {
    return false;
  }

  try {
    const key = await subtle.importKey(
      'raw',
      toArrayBuffer(pubBytes),
      { name: 'Ed25519' },
      false,
      ['verify']
    );
    return await subtle.verify(
      'Ed25519',
      key,
      toArrayBuffer(sigBytes),
      toArrayBuffer(toBytes(message))
    );
  } catch {
    return false;
  }
}

export async function generateEd25519KeyPair(): Promise<{
  publicKeyHex: string;
  privateKeyHex: string;
}> {
  const subtle = getSubtle();
  const pair = (await subtle.generateKey({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const pubRaw = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
  const privPkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey));
  // Last 32 bytes of PKCS#8 Ed25519 DER are the raw seed
  const privRaw = privPkcs8.slice(privPkcs8.length - 32);
  return {
    publicKeyHex: bytesToHex(pubRaw),
    privateKeyHex: bytesToHex(privRaw),
  };
}

/**
 * Constant-time byte array comparison to prevent timing side-channel attacks.
 */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i++) {
    const x = i < a.length ? a[i]! : 0;
    const y = i < b.length ? b[i]! : 0;
    diff |= x ^ y;
  }
  return diff === 0;
}

export function timingSafeEqualStrings(a: string, b: string): boolean {
  return timingSafeEqual(toBytes(a), toBytes(b));
}

export function normalizeHeaders(headers: HeaderInput): Map<string, string> {
  const map = new Map<string, string>();
  if (typeof Headers !== 'undefined' && headers instanceof Headers) {
    headers.forEach((value, key) => {
      map.set(key.toLowerCase(), value);
    });
    return map;
  }
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined) continue;
    map.set(key.toLowerCase(), Array.isArray(value) ? value.join(', ') : value);
  }
  return map;
}

export function getHeader(headers: Map<string, string>, name: string): string | undefined {
  const val = headers.get(name.toLowerCase());
  return val !== undefined && val.trim().length > 0 ? val.trim() : undefined;
}

export function nowUnixSeconds(override?: number): number {
  return override !== undefined ? Math.floor(override) : Math.floor(Date.now() / 1000);
}

export function randomId(prefix = ''): string {
  const bytes = new Uint8Array(12);
  globalThis.crypto.getRandomValues(bytes);
  return `${prefix}${bytesToHex(bytes)}`;
}

/**
 * Filters out empty or whitespace-only secrets so verification never fails open
 * when an environment variable is unset (e.g. `process.env.WEBHOOK_SECRET ?? ""`).
 */
export function normalizeSecrets(secret: string | string[]): string[] {
  const list = Array.isArray(secret) ? secret : [secret];
  return list.filter((s) => typeof s === 'string' && s.trim().length > 0);
}

export function assertValidSignSecret(secret: string): void {
  if (typeof secret !== 'string' || secret.trim().length === 0) {
    throw new Error('Signing secret must be a non-empty string.');
  }
}

export interface TimestampCheckResult {
  ok: boolean;
  timestamp?: number;
  code?: 'INVALID_TIMESTAMP' | 'TIMESTAMP_EXPIRED' | 'TIMESTAMP_FUTURE';
  reason?: string;
}

/**
 * Shared replay-window validator used across all timestamped providers.
 * Detects malformed values, millisecond-vs-second mismatches, expired timestamps, and future skew.
 */
export function validateTimestamp(
  rawTs: string,
  options: { toleranceSeconds: number; now?: number; label?: string }
): TimestampCheckResult {
  const label = options.label ?? 'Webhook';
  const trimmed = rawTs.trim();
  if (!/^\d+$/.test(trimmed)) {
    return {
      ok: false,
      code: 'INVALID_TIMESTAMP',
      reason: `Invalid ${label} timestamp value: "${rawTs}".`,
    };
  }

  const timestamp = Number(trimmed);
  if (!Number.isSafeInteger(timestamp)) {
    return {
      ok: false,
      code: 'INVALID_TIMESTAMP',
      reason: `${label} timestamp is out of safe integer range.`,
    };
  }

  if (options.toleranceSeconds > 0) {
    const now = nowUnixSeconds(options.now);
    const age = now - timestamp;
    if (age > options.toleranceSeconds) {
      return {
        ok: false,
        timestamp,
        code: 'TIMESTAMP_EXPIRED',
        reason: `${label} timestamp is ${age}s old (tolerance: ${options.toleranceSeconds}s).`,
      };
    }
    if (age < -options.toleranceSeconds) {
      const msHint =
        timestamp > 1e12
          ? ' (looks like Unix milliseconds instead of seconds)'
          : '';
      return {
        ok: false,
        timestamp,
        code: 'TIMESTAMP_FUTURE',
        reason: `${label} timestamp is ${-age}s in the future (tolerance: ${options.toleranceSeconds}s)${msHint}.`,
      };
    }
  }

  return { ok: true, timestamp };
}
