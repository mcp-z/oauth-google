/**
 * @mcp-z/oauth-google - Shared Google OAuth implementation
 *
 * Provides OAuth authentication:
 * - Loopback OAuth (RFC 8252) - Server-managed, file-based tokens
 * - Service Account authentication for server-to-server scenarios
 * - Sign-in by an authorization server (`AuthorizationServerProvider`)
 */

export { attachTokenProvider, type RefreshHandlerClient } from './lib/attach-token-provider.ts';
export { createLoopbackCallbackRouter } from './lib/loopback-router.ts';
export { AuthorizationServerProvider, type AuthorizationServerProviderConfig } from './providers/authorization-server.ts';
export { LoopbackOAuthProvider } from './providers/loopback-oauth.ts';
export { type ServiceAccountConfig, ServiceAccountProvider } from './providers/service-account.ts';
export * as schemas from './schemas/index.ts';
export { createConfig, parseConfig, type TransportType } from './setup/config.ts';
export * from './types.ts';
