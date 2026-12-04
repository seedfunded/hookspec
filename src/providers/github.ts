import { defineHmacProvider } from './factory.js';

export const githubProvider = defineHmacProvider({
  id: 'github',
  displayName: 'GitHub',
  signatureHeader: 'X-Hub-Signature-256',
  algorithm: 'SHA-256',
  encoding: 'hex',
  signaturePrefix: 'sha256=',
  idPrefix: 'gh_',
  extraHeaders: ({ options, id }) => ({
    'X-GitHub-Event': options.event ?? 'push',
    'X-GitHub-Delivery': id!,
    'User-Agent': 'GitHub-Hookshot/hookspec',
  }),
});
