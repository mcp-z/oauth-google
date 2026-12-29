// The saved loopback test account's real, fresh token, for tests that reach Google.
// A renewed credential is saved back to the store by getRefreshedToken.
import '../lib/env-loader.ts';
import { getActiveAccount, listAccountIds } from '@mcp-z/oauth';
import assert from 'assert';
import Keyv from 'keyv';
import { KeyvFile } from 'keyv-file';
import path from 'path';
import { createConfig } from './config.ts';
import { getRefreshedToken } from './token-refresh.ts';

const SERVICE = 'gmail';

export interface TestAccountToken {
  accountId: string;
  accessToken: string;
}

export async function getTestAccountToken(): Promise<TestAccountToken> {
  const config = createConfig();
  const store = new Keyv({ store: new KeyvFile({ filename: path.resolve('.tokens/test/store.json') }) });
  try {
    const accounts = await listAccountIds(store, SERVICE);
    const configured = process.env.TEST_ACCOUNT_ID;
    let accountId: string | undefined;
    if (configured) {
      assert.ok(accounts.includes(configured), 'TEST_ACCOUNT_ID has no gmail token in .tokens/test/store.json; run npm run test:setup');
      accountId = configured;
    } else {
      accountId = (await getActiveAccount(store, { service: SERVICE })) ?? (accounts.length === 1 ? accounts[0] : undefined);
    }
    assert.ok(accountId, `Found ${accounts.length} gmail test accounts and no active account; set TEST_ACCOUNT_ID or run npm run test:setup`);
    const accessToken = await getRefreshedToken(store, accountId, SERVICE, config.clientId, config.clientSecret);
    return { accountId, accessToken };
  } finally {
    await store.disconnect();
  }
}
