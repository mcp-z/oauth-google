import '../../lib/env-loader.ts';
import { createLoopbackCallbackRouter, LoopbackOAuthProvider } from '@mcp-z/oauth-google';
import assert from 'assert';
import express from 'express';
import type { Server } from 'http';
import { request as httpRequest } from 'http';
import Keyv from 'keyv';
import type { AddressInfo } from 'net';
import { createConfig } from '../../lib/config.ts';
import { assertRejected, waitOn } from '../../lib/oauth-callback-helpers.ts';
import { logger } from '../../lib/test-utils.ts';
import waitFor from '../../lib/wait-for.ts';

const config = createConfig();
const baseConfig = { service: 'gmail' as const, clientId: config.clientId, ...(config.clientSecret && { clientSecret: config.clientSecret }), scope: 'openid', headless: false };

describe('unit/loopback-oauth-callbacks', () => {
  describe('failed loopback callback', () => {
    // Starts a real sign-in and waits on it the way the middleware does, without opening a browser.
    async function startSignIn(provider: LoopbackOAuthProvider) {
      let descriptorUrl = '';
      await provider.getAccessToken().catch((error: unknown) => {
        descriptorUrl = (error as { descriptor: { url: string } }).descriptor.url;
      });
      const authUrl = new URL(descriptorUrl);
      const state = authUrl.searchParams.get('state') as string;
      const callback = new URL(authUrl.searchParams.get('redirect_uri') as string);
      callback.searchParams.set('state', state);
      return { callback, state, outcome: waitOn(provider, state) };
    }

    it('rejects the waiting call with the provider error when consent is cancelled', async () => {
      const store = new Keyv();
      const provider = new LoopbackOAuthProvider({ ...baseConfig, logger, tokenStore: store });
      const { callback, outcome } = await startSignIn(provider);
      callback.searchParams.set('error', 'access_denied');
      callback.searchParams.set('error_description', 'The user denied access');

      const response = await fetch(callback);
      await response.text();

      assert.strictEqual(response.status, 400);
      assertRejected(outcome, /access_denied.*The user denied access/);
    });

    it('rejects the waiting call when the callback carries no code', async () => {
      const store = new Keyv();
      const provider = new LoopbackOAuthProvider({ ...baseConfig, logger, tokenStore: store });
      const { callback, outcome } = await startSignIn(provider);

      const response = await fetch(callback);
      await response.text();

      assert.strictEqual(response.status, 400);
      assertRejected(outcome, /No authorization code received/);
    });

    it('returns 400 and keeps listening when the callback has no state', async () => {
      const store = new Keyv();
      const provider = new LoopbackOAuthProvider({ ...baseConfig, logger, tokenStore: store });
      const { callback, state, outcome } = await startSignIn(provider);
      const missingState = new URL(callback.toString());
      missingState.searchParams.delete('state');
      missingState.searchParams.set('code', 'some-code');

      const response = await fetch(missingState);
      await response.text();

      assert.strictEqual(response.status, 400);
      assert.ok(!outcome.settled, 'a callback with no state must not abort the waiting flow');

      // Prove the server stayed alive for the real state.
      const realCancel = new URL(callback.toString());
      realCancel.searchParams.set('state', state);
      realCancel.searchParams.set('error', 'access_denied');
      const followUp = await fetch(realCancel);
      await followUp.text();
      assert.strictEqual(followUp.status, 400);
      await waitFor('the loopback outcome to settle', () => (outcome.settled ? true : undefined));
      assertRejected(outcome, /access_denied/);
    });

    it('returns 400 and keeps listening when the callback state is not the flow state', async () => {
      const store = new Keyv();
      const provider = new LoopbackOAuthProvider({ ...baseConfig, logger, tokenStore: store });
      const { callback, state, outcome } = await startSignIn(provider);
      const wrongState = new URL(callback.toString());
      wrongState.searchParams.set('state', 'some-other-state');
      wrongState.searchParams.set('code', 'some-code');

      const response = await fetch(wrongState);
      await response.text();

      assert.strictEqual(response.status, 400);
      assert.ok(!outcome.settled, 'a callback with a wrong state must not abort the waiting flow');

      // Prove the server stayed alive for the real state.
      const realCancel = new URL(callback.toString());
      realCancel.searchParams.set('state', state);
      realCancel.searchParams.set('error', 'access_denied');
      const followUp = await fetch(realCancel);
      await followUp.text();
      assert.strictEqual(followUp.status, 400);
      await waitFor('the loopback outcome to settle', () => (outcome.settled ? true : undefined));
      assertRejected(outcome, /access_denied/);
      assert.strictEqual((provider as unknown as { callbackFailures: Map<string, Error> }).callbackFailures.size, 0, 'the failure is consumed by the waiter');
    });

    it('rejects the waiting call when the callback request cannot be parsed', async () => {
      const store = new Keyv();
      const provider = new LoopbackOAuthProvider({ ...baseConfig, logger, tokenStore: store });
      const { callback, outcome } = await startSignIn(provider);

      // `//` is not a URL once resolved against the loopback base.
      const status = await new Promise<number>((resolve, reject) => {
        const request = httpRequest({ host: callback.hostname, port: callback.port, path: '//' }, (response) => {
          response.resume();
          response.on('end', () => resolve(response.statusCode as number));
        });
        request.on('error', reject);
        request.end();
      });

      assert.strictEqual(status, 500);
      assertRejected(outcome, /Invalid URL/);
    });
  });

  describe('failed persistent callback', () => {
    let callbackServer: Server;
    let callbackBase: string;
    let provider: LoopbackOAuthProvider;

    beforeEach(async () => {
      provider = new LoopbackOAuthProvider({ ...baseConfig, logger, tokenStore: new Keyv(), redirectUri: 'https://example.com/oauth/callback' });
      const app = express();
      app.use(createLoopbackCallbackRouter(provider));
      callbackServer = app.listen(0, '127.0.0.1');
      await new Promise<void>((resolve) => callbackServer.once('listening', resolve));
      callbackBase = `http://127.0.0.1:${(callbackServer.address() as AddressInfo).port}`;
    });

    afterEach(() => {
      callbackServer.close();
    });

    async function startPersistentSignIn() {
      let descriptorUrl = '';
      await provider.getAccessToken().catch((error: unknown) => {
        descriptorUrl = (error as { descriptor: { url: string } }).descriptor.url;
      });
      const state = new URL(descriptorUrl).searchParams.get('state') as string;
      return { state, outcome: waitOn(provider, state) };
    }

    it('rejects the waiting call at once when consent is cancelled', async () => {
      const { state, outcome } = await startPersistentSignIn();

      const response = await fetch(`${callbackBase}/oauth/callback?error=access_denied&error_description=${encodeURIComponent('The user denied access')}&state=${state}`);
      await response.text();

      assert.strictEqual(response.status, 400);
      assertRejected(outcome, /^OAuth error: access_denied: The user denied access$/);
    });

    it('rejects the waiting call at once when the callback carries no code', async () => {
      const { state, outcome } = await startPersistentSignIn();

      const response = await fetch(`${callbackBase}/oauth/callback?state=${state}`);
      await response.text();

      assert.strictEqual(response.status, 400);
      assertRejected(outcome, /^No authorization code received$/);
    });

    // A failed callback that names no open sign-in fails nothing: the waiter is still open, which a cancelled
    // callback carrying the right state then proves by reaching it. No provider is involved.
    async function assertStillWaiting(state: string, outcome: { settled: boolean; value?: unknown; error?: unknown }) {
      assert.ok(!outcome.settled, 'a callback that names no open sign-in must not settle the waiting call');
      const cancelled = await fetch(`${callbackBase}/oauth/callback?error=access_denied&state=${state}`);
      await cancelled.text();
      assert.strictEqual(cancelled.status, 400);
      await waitFor('the loopback outcome to settle', () => (outcome.settled ? true : undefined));
      assertRejected(outcome, /^OAuth error: access_denied$/);
    }

    it('fails nothing when a cancelled consent callback has no state', async () => {
      const { state, outcome } = await startPersistentSignIn();

      const response = await fetch(`${callbackBase}/oauth/callback?error=access_denied`);
      await response.text();

      assert.strictEqual(response.status, 400);
      await assertStillWaiting(state, outcome);
    });

    it('fails nothing when a cancelled consent callback has a state that is not open', async () => {
      const { state, outcome } = await startPersistentSignIn();

      const response = await fetch(`${callbackBase}/oauth/callback?error=access_denied&state=unknown-state`);
      await response.text();

      assert.strictEqual(response.status, 400);
      await assertStillWaiting(state, outcome);
    });

    describe('failOAuthCallback', () => {
      // No response is read here, so each spec waits for the waiter to settle before asserting on it.
      it('rejects the waiting call for an open state', async () => {
        const { state, outcome } = await startPersistentSignIn();

        provider.failOAuthCallback({ state, error: 'access_denied', errorDescription: 'The user denied access' });
        await waitFor('the loopback outcome to settle', () => (outcome.settled ? true : undefined));

        assertRejected(outcome, /^OAuth error: access_denied: The user denied access$/);
      });

      it('records the provider error without a description', async () => {
        const { state, outcome } = await startPersistentSignIn();

        provider.failOAuthCallback({ state, error: 'access_denied' });
        await waitFor('the loopback outcome to settle', () => (outcome.settled ? true : undefined));

        assertRejected(outcome, /^OAuth error: access_denied$/);
      });

      it('records a missing code when no error is given', async () => {
        const { state, outcome } = await startPersistentSignIn();

        provider.failOAuthCallback({ state });
        await waitFor('the loopback outcome to settle', () => (outcome.settled ? true : undefined));

        assertRejected(outcome, /^No authorization code received$/);
      });

      it('does nothing without a state', async () => {
        const { state, outcome } = await startPersistentSignIn();

        provider.failOAuthCallback({ error: 'access_denied' });

        await assertStillWaiting(state, outcome);
      });

      it('does nothing for a state that is not open', async () => {
        const { state, outcome } = await startPersistentSignIn();

        provider.failOAuthCallback({ state: 'unknown-state', error: 'access_denied' });

        await assertStillWaiting(state, outcome);
      });
    });
  });
});
