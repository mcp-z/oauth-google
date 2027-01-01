const assert = require('assert');
const { AuthorizationServerProvider, createConfig, createLoopbackCallbackRouter, parseConfig } = require('@mcp-z/oauth-google');

describe('exports .cjs', () => {
  it('named exports resolve', () => {
    for (const fn of [AuthorizationServerProvider, createLoopbackCallbackRouter, createConfig, parseConfig]) assert.equal(typeof fn, 'function');
  });
});
