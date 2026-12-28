import '../lib/env-loader.ts';
import { createLoopback, getActiveAccount } from '@mcp-z/oauth';
import { LoopbackOAuthProvider } from '@mcp-z/oauth-google';
import type { CallToolResult } from '@modelcontextprotocol/server';
import assert from 'assert';
import Keyv from 'keyv';
import { requiredEnv } from 'portable-env';
import { GOOGLE_SCOPE } from '../lib/constants.ts';
import { logger } from '../lib/test-utils.ts';

const MANUAL_MODE = process.env.TEST_INCLUDE_MANUAL === 'true';

type SwitchResult = { type: string; email: string; isNew: boolean; totalAccounts: number };

describe('Account switch Integration Test (Google)', () => {
  it('adds two accounts through real sign-ins', async function () {
    if (!MANUAL_MODE) {
      console.log('\n⚠️  Skipped: Set TEST_INCLUDE_MANUAL=true to run Google two-account sign-in test\n');
      this.skip();
    }

    const clientId = requiredEnv('GOOGLE_CLIENT_ID');
    const clientSecret = process.env.GOOGLE_CLIENT_SECRET || undefined;

    const store = new Keyv();
    const auth = new LoopbackOAuthProvider({ service: 'gmail', clientId, clientSecret, scope: GOOGLE_SCOPE, headless: false, logger, tokenStore: store });
    const { tools } = createLoopback({ service: 'gmail', store, logger, auth });
    const switchTool = tools.find((t) => t.name === 'account-switch');
    assert.ok(switchTool);
    const signIn = async (): Promise<SwitchResult> => (((await switchTool.handler({})) as CallToolResult).structuredContent as { result: SwitchResult }).result;

    console.log('\n🔐 Sign in as account A\n');
    const first = await signIn();
    assert.strictEqual(first.type, 'success');
    assert.strictEqual(first.isNew, true);
    assert.strictEqual(first.totalAccounts, 1);

    console.log('\n🔐 Sign in as a DIFFERENT account (B)\n');
    const second = await signIn();
    assert.notStrictEqual(second.email, first.email, `The provider returned the same account twice: ${second.email}`);
    assert.strictEqual(second.type, 'success');
    assert.strictEqual(second.isNew, true);
    assert.strictEqual(second.totalAccounts, 2);
    assert.strictEqual(await getActiveAccount(store, { service: 'gmail' }), second.email);

    // A real API call with each account's own token.
    assert.strictEqual(await auth.getUserEmail(first.email), first.email);
    assert.strictEqual(await auth.getUserEmail(second.email), second.email);
  });
});
