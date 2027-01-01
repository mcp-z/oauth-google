/**
 * Standalone types for Google OAuth
 * No dependencies on other @mcp-z packages except @mcp-z/oauth
 */

// Shared types from base @mcp-z/oauth package
import type { AuthFlowDescriptor, AuthorizationServerBearerAuth, AuthorizationServerConfig, CachedToken, Logger, OAuth2TokenStorageProvider, ProviderAccess, TokenExchangeSettings, ToolHandler, ToolModule, VerifiedToken } from '@mcp-z/oauth';
import type { ServerContext } from '@modelcontextprotocol/server';
import type { Keyv } from 'keyv';

// Re-export error class
export { AuthRequiredError } from '@mcp-z/oauth';
// Re-export only essential shared types for public API
// Re-export additional types for internal package use
export type { AuthFlowDescriptor, AuthorizationServerBearerAuth, AuthorizationServerConfig, CachedToken, Logger, OAuth2TokenStorageProvider, ProviderAccess, ServerContext, TokenExchangeSettings, ToolHandler, ToolModule, VerifiedToken };

/**
 * Google service types that support OAuth
 * OAuth clients support all Google services provided by googleapis
 * @public
 */
export type GoogleService = string;

// =============================================================================
// Configuration Types
// =============================================================================

/**
 * Google OAuth configuration, as `parseConfig` reads it: the sign-in method and what that method needs.
 * @public
 */
export type OAuthConfig =
  | {
      auth: 'loopback-oauth' | 'service-account';
      clientId: string;
      /** Optional for public clients */
      clientSecret?: string;
      /** No browser interaction when true */
      headless: boolean;
      /** Defaults to ephemeral loopback */
      redirectUri?: string;
      /** Required when auth === 'service-account' */
      serviceAccountKeyFile?: string;
    }
  | {
      /** An authorization server signs people in; no Google client of this server's own is involved. */
      auth: 'authorization-server';
      authorizationServer: AuthorizationServerConfig;
    };

/**
 * Configuration for loopback OAuth client
 * @public
 */
export interface LoopbackOAuthConfig {
  service: GoogleService;
  clientId: string;
  /** Optional for public clients */
  clientSecret?: string | undefined;
  scope: string;
  /** No browser interaction when true */
  headless: boolean;
  logger: Logger;
  tokenStore: Keyv<unknown>;
  /** Defaults to ephemeral loopback */
  redirectUri?: string;
}

// =============================================================================
// Middleware Types
// =============================================================================

/**
 * Supplies Google access tokens on demand.
 *
 * The whole contract between this package and a Google API client. It mirrors
 * `@mcp-z/oauth-microsoft`, whose providers satisfy Graph's
 * `AuthenticationProvider` with the same single method, and it is why this
 * package needs no Google SDK of its own.
 *
 * @public
 */
export interface GoogleAuthProvider {
  /** Resolves a currently-valid access token, refreshing if the provider needs to. */
  getAccessToken: () => Promise<string>;
}

/**
 * Auth context injected into extra by middleware
 * @public
 */
export interface AuthContext {
  /**
   * Mints access tokens for this account. Pass it to a Google API client with
   * `attachTokenProvider`; this package does not build the client itself.
   * GUARANTEED to exist when handler runs
   */
  auth: GoogleAuthProvider;

  /**
   * Account being used (for logging, debugging)
   */
  accountId: string;

  /**
   * Additional metadata (e.g., service account email)
   */
  metadata?: {
    serviceEmail?: string;
    [key: string]: unknown;
  };
}

/**
 * Enriched extra with guaranteed auth context and logger
 * Handlers receive this type - never plain ServerContext
 *
 * Extending `ServerContext` is deliberate: this is middleware, so it adds to the
 * SDK's request context rather than replacing it. A handler is still an SDK
 * handler and may need what the SDK put there - `signal` to honour cancellation,
 * `mcpReq._meta.progressToken` and notifications to report progress, `mcpReq.id`
 * to correlate logs. Narrowing this to `{ authContext, logger }` would read as a
 * simplification, because the servers in this workspace happen to use none of it,
 * and would silently remove those capabilities from every other consumer.
 *
 * @public
 */
export interface EnrichedExtra extends ServerContext {
  /**
   * Auth context injected by middleware
   * GUARANTEED to exist (middleware catches auth failures)
   */
  authContext: AuthContext;

  /**
   * Logger injected by middleware
   * GUARANTEED to exist
   */
  logger: Logger;

  // Preserve backchannel support
  _meta?: {
    accountId?: string;
    [key: string]: unknown;
  };
}

// =============================================================================
// Schema Types
// =============================================================================

/**
 * Authentication required response type
 * Re-exported from @mcp-z/oauth for consistency
 * @public
 */
export type { AuthRequired, AuthRequiredBranch } from './schemas/index.ts';
