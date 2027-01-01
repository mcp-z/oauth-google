#!/usr/bin/env node

/**
 * Minimal OAuth token setup for oauth-google library tests
 *
 * Self-contained test utility with minimal dependencies.
 * Just pure OAuth flow → Keyv/KeyvFile for validating googleapis integration.
 *
 * Usage:
 *   node test/lib/setup-token.ts
 */

import './env-loader.ts';
import Keyv from 'keyv';
import { KeyvFile } from 'keyv-file';
import * as path from 'path';
import { fileURLToPath } from 'url';
import { LoopbackOAuthProvider } from '../../src/providers/loopback-oauth.ts';
import { createConfig } from './config.ts';
import { GOOGLE_SCOPE } from './constants.ts';
import { logger } from './test-utils.ts';

const config = createConfig();

async function setupToken(): Promise<void> {
  console.log('🔐 Google OAuth Test Token Setup');
  console.log('This script will generate tokens for BOTH loopback and DCR flows.');
  console.log('');

  // Use package-local .tokens directory (standardized path)
  const tokenStorePath = path.join(process.cwd(), '.tokens/test/store.json');
  const tokenStore = new Keyv({
    store: new KeyvFile({ filename: tokenStorePath }),
  });

  // Step 1: Generate loopback token
  console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
  console.log('Step 1/2: Loopback OAuth Flow');
  console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
  console.log('');

  const auth = new LoopbackOAuthProvider({
    service: 'gmail',
    clientId: config.clientId,
    clientSecret: config.clientSecret || undefined,
    scope: GOOGLE_SCOPE,
    headless: false,
    logger,
    tokenStore,
  });

  console.log('Starting loopback OAuth flow...');
  console.log('');

  // Trigger OAuth flow via middleware (handles auth_url by opening browser + polling)
  const middleware = auth.authMiddleware();
  const setupTool = middleware.withToolAuth({
    name: 'test-setup',
    config: {},
    handler: async () => {
      return { ok: true };
    },
  });
  await (setupTool.handler as (args: unknown, extra: unknown) => Promise<unknown>)({}, {});

  // Get user email for confirmation
  const email = await auth.getUserEmail();

  console.log('');
  console.log('✅ Loopback token generated successfully!');
  console.log(`📧 Authenticated as: ${email}`);
  console.log(`📁 Token saved to: ${tokenStorePath}`);
  console.log('');
}

// Run if executed directly
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  setupToken()
    .then(() => {
      process.exit(0);
    })
    .catch((error) => {
      console.error('\n❌ Token setup failed:', error.message);
      process.exit(1);
    });
}
