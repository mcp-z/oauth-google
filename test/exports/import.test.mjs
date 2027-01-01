import { AuthorizationServerProvider, createConfig, createLoopbackCallbackRouter, parseConfig } from '@mcp-z/oauth-google';
import assert from 'assert';

describe('exports .mjs', () => {
  it('named exports resolve', () => {
    for (const fn of [AuthorizationServerProvider, createLoopbackCallbackRouter, createConfig, parseConfig]) assert.equal(typeof fn, 'function');
  });
});
