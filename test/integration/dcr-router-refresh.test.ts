/**
 * DCR router refresh refusals against the real Google token endpoint (live).
 *
 * A refresh token Google does not know is refused by Google itself with invalid_grant; a client id
 * Google does not know is refused with invalid_client. No fake token server and no redirected fetch.
 */
import '../lib/env-loader.ts';
import { dcrUtils } from '@mcp-z/oauth';
import { createDcrRouter } from '@mcp-z/oauth-google';
import { OAuthError as ClientOAuthError, OAuthErrorCode as ClientOAuthErrorCode, refreshAuthorization } from '@modelcontextprotocol/client';
import assert from 'assert';
import express from 'express';
import Keyv from 'keyv';
import { requiredEnv } from 'portable-env';
import { listenOnFreePort } from '../lib/listen-on-free-port.ts';

describe('integration/dcr-router-refresh', () => {
  const setup = async (clientConfig: { clientId: string; clientSecret?: string }) => {
    const store = new Keyv();
    const app = express();
    const { server, port } = await listenOnFreePort(app, '127.0.0.1');
    const baseUrl = `http://127.0.0.1:${port}`;
    app.use('/', createDcrRouter({ store, issuerUrl: baseUrl, baseUrl, scopesSupported: ['read'], clientConfig }));
    const client = await dcrUtils.registerClient(store, { redirect_uris: ['http://localhost/cb'], token_endpoint_auth_method: 'client_secret_post' });
    await dcrUtils.setRefreshToken(store, 'refresh-1', {
      access_token: 'access-1',
      token_type: 'Bearer',
      expires_in: 3600,
      refresh_token: 'refresh-1',
      scope: 'read',
      client_id: client.client_id,
      providerTokens: { accessToken: 'provider-access', refreshToken: 'bogus-provider-refresh-token' },
      created_at: Date.now(),
    });
    return { baseUrl, server, client };
  };
  const refreshRequest = (baseUrl: string, client: { client_id: string; client_secret?: string }) =>
    fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'refresh-1', client_id: client.client_id, client_secret: client.client_secret ?? '' }),
    });

  it('answers 400 invalid_grant for a refresh token Google refuses, which the SDK client raises as its InvalidGrant error', async () => {
    const { baseUrl, server, client } = await setup({ clientId: requiredEnv('GOOGLE_TEST_DCR_CLIENT_ID'), clientSecret: requiredEnv('GOOGLE_TEST_DCR_CLIENT_SECRET') });
    try {
      const response = await refreshRequest(baseUrl, client);
      assert.strictEqual(response.status, 400);
      assert.strictEqual(response.headers.get('www-authenticate'), null);
      assert.strictEqual(((await response.json()) as { error?: string }).error, 'invalid_grant');

      await assert.rejects(
        refreshAuthorization(baseUrl, {
          metadata: { issuer: baseUrl, authorization_endpoint: `${baseUrl}/oauth/authorize`, token_endpoint: `${baseUrl}/oauth/token`, response_types_supported: ['code'] },
          clientInformation: client,
          refreshToken: 'refresh-1',
        }),
        (error: unknown) => error instanceof ClientOAuthError && error.code === ClientOAuthErrorCode.InvalidGrant
      );
    } finally {
      server.close();
    }
  });

  it('keeps 502 for a refusal that is not invalid_grant (Google answers invalid_client for an unknown client id)', async () => {
    const { baseUrl, server, client } = await setup({ clientId: 'test-client-id' });
    try {
      assert.strictEqual((await refreshRequest(baseUrl, client)).status, 502);
    } finally {
      server.close();
    }
  });
});
