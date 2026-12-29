/**
 * Loopback callbacks whose code exchange is answered by the real Google (live).
 *
 * A bogus code with the real client id is refused by Google itself with invalid_grant; the waiting
 * sign-in must get that answer, no success page may be shown, and the code must not leak into the message.
 */
import '../lib/env-loader.ts';
import { createLoopbackCallbackRouter, LoopbackOAuthProvider } from '@mcp-z/oauth-google';
import assert from 'assert';
import express from 'express';
import Keyv from 'keyv';
import { createConfig } from '../lib/config.ts';
import { listenOnFreePort } from '../lib/listen-on-free-port.ts';
import { assertRejected, waitOn } from '../lib/oauth-callback-helpers.ts';
import { logger } from '../lib/test-utils.ts';

const config = createConfig();
const baseConfig = { service: 'gmail' as const, clientId: config.clientId, ...(config.clientSecret && { clientSecret: config.clientSecret }), scope: 'openid', headless: false };
const GOOGLE_ANSWER = /Token exchange failed: 400[\s\S]*invalid_grant/;

async function descriptorUrl(provider: LoopbackOAuthProvider): Promise<URL> {
  let url = '';
  await provider.getAccessToken().catch((error: unknown) => {
    url = (error as { descriptor: { url: string } }).descriptor.url;
  });
  return new URL(url);
}

describe('integration/loopback-callback-exchange', () => {
  it('rejects the waiting call with the real provider answer when the loopback code exchange fails', async () => {
    const provider = new LoopbackOAuthProvider({ ...baseConfig, logger, tokenStore: new Keyv() });
    const authUrl = await descriptorUrl(provider);
    const state = authUrl.searchParams.get('state') as string;
    const outcome = waitOn(provider, state);
    const callback = new URL(authUrl.searchParams.get('redirect_uri') as string);
    callback.searchParams.set('state', state);
    callback.searchParams.set('code', 'rejected-code');

    const response = await fetch(callback);
    const page = await response.text();

    assert.strictEqual(response.status, 500);
    assert.ok(!page.includes('Authentication successful'), 'the tab must not show success');
    assertRejected(outcome, GOOGLE_ANSWER);
    assert.ok(!(outcome.error as Error).message.includes('rejected-code'), 'the code must not appear in the message');
  });

  it('rejects the waiting call with the real provider answer when the persistent code exchange fails', async () => {
    const provider = new LoopbackOAuthProvider({ ...baseConfig, logger, tokenStore: new Keyv(), redirectUri: 'https://example.com/oauth/callback' });
    const app = express();
    app.use(createLoopbackCallbackRouter(provider));
    const { server, port } = await listenOnFreePort(app, '127.0.0.1');
    try {
      const state = (await descriptorUrl(provider)).searchParams.get('state') as string;
      const outcome = waitOn(provider, state);

      const response = await fetch(`http://127.0.0.1:${port}/oauth/callback?code=rejected-code&state=${state}`);
      await response.text();

      assert.strictEqual(response.status, 500);
      assertRejected(outcome, GOOGLE_ANSWER);
      assert.ok(!(outcome.error as Error).message.includes('rejected-code'), 'the code must not appear in the message');
    } finally {
      server.close();
    }
  });
});
