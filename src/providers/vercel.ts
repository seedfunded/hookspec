import { defineHmacProvider } from './factory.js';

export const vercelProvider = defineHmacProvider({
  id: 'vercel',
  displayName: 'Vercel',
  signatureHeader: 'x-vercel-signature',
  algorithm: 'SHA-1',
  encoding: 'hex',
});
