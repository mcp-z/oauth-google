/**
 * Google OAuth test configuration imports from source config.
 * Re-exports OAuth parsing functions for consistent test patterns.
 *
 * This ensures tests use the same config parsing as production code.
 */

import { createConfig as createConfigFromProcess, type OAuthConfig, parseConfig } from '../../src/setup/config.ts';

export type LocalOAuthConfig = Extract<OAuthConfig, { auth: 'loopback-oauth' | 'service-account' }>;

/** The configuration of the tests that sign in with a Google client of their own (loopback or service account). */
export function createConfig(): LocalOAuthConfig {
  const config = createConfigFromProcess();
  if (config.auth === 'authorization-server') throw new Error('The test environment selects --auth=authorization-server; these tests need a Google client of their own');
  return config;
}

export { type OAuthConfig, parseConfig };
