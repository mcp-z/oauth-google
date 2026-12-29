import assert from 'assert';

/**
 * Assert a tool result is the real provider's headless `auth_required` descriptor:
 * the provider's own authorization host, the configured client id, and a sign-in state.
 * Failure messages never include the URL, which carries the state.
 */
export function assertAuthRequired(result: unknown, expected: { service: string; clientId: string }): void {
  const structured = (result as { structuredContent?: { result?: { type?: string; provider?: string; url?: string } } }).structuredContent;
  const descriptor = structured?.result;
  assert.ok(descriptor, 'Should return structuredContent with a result');
  assert.strictEqual(descriptor.type, 'auth_required', 'Should return auth_required');
  assert.strictEqual(descriptor.provider, expected.service);
  assert.ok(descriptor.url, 'auth_required must carry the authorization url');
  const url = new URL(descriptor.url);
  assert.strictEqual(url.origin, 'https://accounts.google.com', 'Authorization host must be the provider host');
  assert.strictEqual(url.pathname, '/o/oauth2/v2/auth');
  assert.strictEqual(url.searchParams.get('client_id'), expected.clientId, 'Authorization url must carry the configured client id');
  assert.ok(url.searchParams.get('state'), 'Authorization url must carry a sign-in state');
}
