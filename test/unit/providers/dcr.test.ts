/**
 * DcrOAuthProvider Tests
 *
 * Tests for the DcrOAuthProvider class which implements stateless OAuth 2.0 for
 * Dynamic Client Registration scenarios. authMiddleware() is covered, against the
 * saved test account, in test/integration/dcr-middleware.test.ts.
 *
 * Security Model: Stateless provider receives tokens from context (HTTP bearer auth):
 * - Receives bearer tokens from HTTP Authorization header
 * - Validates tokens via /oauth/verify endpoint
 * - Enriches extra with auth context from provider tokens
 */

import '../../lib/env-loader.ts';
import type { ProviderTokens } from '@mcp-z/oauth';
import { DcrOAuthProvider } from '@mcp-z/oauth-google';
import assert from 'assert';
import Keyv from 'keyv';
import { KeyvFile } from 'keyv-file';
import * as path from 'path';
import { requiredEnv } from 'portable-env';
import { createConfig } from '../../lib/config.ts';
import { GOOGLE_SCOPE } from '../../lib/constants.ts';
import { logger } from '../../lib/test-utils.ts';

const config = createConfig();

// Mock provider tokens for testing
const createMockTokens = (): ProviderTokens => ({
  accessToken: 'mock_access_token_12345',
  refreshToken: 'mock_refresh_token_67890',
  expiresAt: Date.now() + 3600000, // 1 hour from now
  scope: GOOGLE_SCOPE,
});

const _VERIFY_ENDPOINT = '';

it('DcrOAuthProvider - toAuthProvider creates a provider that mints the supplied token', async () => {
  const provider = new DcrOAuthProvider({
    clientId: config.clientId,
    ...(config.clientSecret && { clientSecret: config.clientSecret }),
    scope: GOOGLE_SCOPE,
    verifyEndpoint: 'http://test.invalid/oauth/verify', // Not used in these tests
    logger,
  });

  const tokens = createMockTokens();
  const auth = provider.toAuthProvider(tokens);

  assert.ok(auth, 'A token provider should be created');
  assert.strictEqual(await auth.getAccessToken(), tokens.accessToken, 'Access token should match');
});

it('DcrOAuthProvider - toAuthProvider handles tokens without expiry', async () => {
  const provider = new DcrOAuthProvider({
    clientId: config.clientId,
    ...(config.clientSecret && { clientSecret: config.clientSecret }),
    scope: GOOGLE_SCOPE,
    verifyEndpoint: 'http://test.invalid/oauth/verify', // Not used in these tests
    logger,
  });

  const tokensWithoutExpiry: ProviderTokens = {
    accessToken: 'mock_access_token',
    refreshToken: 'mock_refresh_token',
    scope: GOOGLE_SCOPE,
  };

  const auth = provider.toAuthProvider(tokensWithoutExpiry);

  // No expiry means nothing to refresh against, so the token is handed back as-is.
  assert.strictEqual(await auth.getAccessToken(), tokensWithoutExpiry.accessToken);
});

it('DcrOAuthProvider - toAuthProvider handles tokens without refresh token', async () => {
  const provider = new DcrOAuthProvider({
    clientId: config.clientId,
    ...(config.clientSecret && { clientSecret: config.clientSecret }),
    scope: GOOGLE_SCOPE,
    verifyEndpoint: 'http://test.invalid/oauth/verify', // Not used in these tests
    logger,
  });

  // Unexpired, so nothing to refresh: the token is handed straight back.
  const unexpired: ProviderTokens = {
    accessToken: 'mock_access_token',
    expiresAt: Date.now() + 3600000,
    scope: GOOGLE_SCOPE,
  };

  assert.strictEqual(await provider.toAuthProvider(unexpired).getAccessToken(), unexpired.accessToken);

  // Expired with no way to refresh must fail here and say so, rather than hand back a
  // token we know is dead and let it surface as a 401 from Google. Matches
  // @mcp-z/oauth-microsoft's DCR provider.
  const expired: ProviderTokens = {
    accessToken: 'mock_access_token',
    expiresAt: Date.now() - 1000,
    scope: GOOGLE_SCOPE,
  };

  await assert.rejects(() => provider.toAuthProvider(expired).getAccessToken(), /expired and no refresh token/);
});

// Integration tests with real Google endpoints (require tokens from test-setup)
describe('DcrOAuthProvider - Integration with Google APIs', () => {
  it('should refresh provider tokens with real Google endpoint', async () => {
    // Load stored DCR tokens from test-setup
    const dcrTokenPath = path.join(process.cwd(), '.tokens/dcr.json');
    const dcrStore = new Keyv({
      store: new KeyvFile({ filename: dcrTokenPath }),
    });

    interface DcrTokenData {
      clientId: string;
      clientSecret: string;
      providerRefreshToken: string;
      providerAccessToken: string;
      providerExpiresAt: number;
    }

    let storedTokens: DcrTokenData | undefined;
    try {
      storedTokens = (await dcrStore.get('google')) as DcrTokenData | undefined;
    } finally {
      await dcrStore.disconnect();
    }
    if (!storedTokens || !storedTokens.providerRefreshToken) {
      throw new Error('No stored DCR tokens found. Run npm run test:setup first to create test tokens.');
    }

    // Use DCR test credentials (these match the tokens in .tokens/dcr.json)
    // DCR uses a separate Web app client, NOT the loopback Desktop app client
    const dcrClientId = requiredEnv('GOOGLE_TEST_DCR_CLIENT_ID');
    const dcrClientSecret = requiredEnv('GOOGLE_TEST_DCR_CLIENT_SECRET');

    const provider = new DcrOAuthProvider({
      clientId: dcrClientId,
      clientSecret: dcrClientSecret,
      scope: GOOGLE_SCOPE,
      verifyEndpoint: 'http://test.invalid/oauth/verify',
      logger,
    });

    // Test refresh with real Google endpoint
    console.log('🔄 Refreshing tokens with real Google endpoint...');
    const refreshedTokens = await provider.refreshAccessToken(storedTokens.providerRefreshToken);

    const updatedDcrStore = new Keyv({ store: new KeyvFile({ filename: path.join(process.cwd(), '.tokens/dcr.json') }) });
    try {
      const latest = (await updatedDcrStore.get('google')) as DcrTokenData | undefined;
      if (!latest) throw new Error('Stored Google DCR credentials disappeared during refresh');
      await updatedDcrStore.set('google', {
        ...latest,
        providerAccessToken: refreshedTokens.accessToken,
        providerRefreshToken: refreshedTokens.refreshToken ?? latest.providerRefreshToken,
        providerExpiresAt: refreshedTokens.expiresAt ?? latest.providerExpiresAt,
      });
    } finally {
      await updatedDcrStore.disconnect();
    }

    assert.ok(refreshedTokens.accessToken, 'Should return new access token');
    assert.ok(refreshedTokens.accessToken !== storedTokens.providerAccessToken || refreshedTokens.expiresAt, 'Should have new token or fresh expiry');
    console.log('✅ Refreshed token received');

    // Verify the refreshed token works by calling getUserEmail
    console.log('🔍 Verifying refreshed token with Google userinfo API...');
    const email = await provider.getUserEmail(refreshedTokens);
    assert.ok(email, 'Should get user email with refreshed token');
    assert.ok(email.includes('@'), 'Email should be valid format');
    console.log('✅ Verified user email');

    // The toAuthProvider() renewal path: expired tokens carrying the real saved refresh token get a new access token.
    // Google keeps the refresh token valid across access renewals, so the one saved above stays current.
    const expired = { accessToken: 'expired-access-token', refreshToken: refreshedTokens.refreshToken ?? storedTokens.providerRefreshToken, expiresAt: Date.now() - 1000 };
    const renewed = await provider.toAuthProvider(expired).getAccessToken();
    assert.ok(renewed && renewed !== expired.accessToken, 'toAuthProvider should renew an expired token with the real refresh token');
  });

  it('should fail refresh with invalid token', async () => {
    // Use DCR test credentials
    const dcrClientId = requiredEnv('GOOGLE_TEST_DCR_CLIENT_ID');
    const dcrClientSecret = requiredEnv('GOOGLE_TEST_DCR_CLIENT_SECRET');

    const provider = new DcrOAuthProvider({
      clientId: dcrClientId,
      clientSecret: dcrClientSecret,
      scope: GOOGLE_SCOPE,
      verifyEndpoint: 'http://test.invalid/oauth/verify',
      logger,
    });

    // Test refresh with invalid token
    await assert.rejects(
      async () => {
        await provider.refreshAccessToken('invalid_refresh_token_12345');
      },
      /Token refresh failed/,
      'Should throw error for invalid refresh token'
    );
    console.log('✅ Invalid refresh token correctly rejected by Google');
  });
});
