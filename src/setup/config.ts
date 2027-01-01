/**
 * Google OAuth configuration parsing from CLI arguments and environment variables.
 *
 * This module provides utilities to parse Google OAuth configuration from
 * CLI arguments and environment variables, following the same pattern as @mcp-z/server's
 * parseConfig().
 */

import { parseAuthorizationServerConfig } from '@mcp-z/oauth';
import { resolve } from 'path';
import { parseArgs } from 'util';
import type { OAuthConfig } from '../types.ts';

// Re-export for direct imports from config.ts
export type { OAuthConfig };

/**
 * auth mode type (from OAuthConfig)
 */
type AuthMode = 'loopback-oauth' | 'service-account' | 'authorization-server';

/**
 * Parse auth mode string into auth mode.
 *
 * @param value - Auth mode string ('loopback-oauth', 'service-account', or 'authorization-server')
 * @returns Parsed auth mode
 * @throws Error if value is invalid
 *
 * @example Valid formats
 * ```typescript
 * parseAuthMode('loopback-oauth')   // { auth: 'loopback-oauth' }
 * parseAuthMode('service-account')  // { auth: 'service-account' }
 * parseAuthMode('authorization-server') // { auth: 'authorization-server' }
 * ```
 */
function parseAuthMode(value: string): {
  auth: AuthMode;
} {
  if (value === 'dcr') {
    throw new Error('--auth=dcr is no longer supported: use --auth=authorization-server to let an authorization server sign people in (see the README)');
  }
  if (value !== 'loopback-oauth' && value !== 'service-account' && value !== 'authorization-server') {
    throw new Error(`Invalid --auth value: "${value}". Valid values: loopback-oauth, service-account, authorization-server`);
  }

  return {
    auth: value as AuthMode,
  };
}

/**
 * Transport type for MCP servers
 *
 * @typedef {('stdio' | 'http')} TransportType
 * @property {'stdio'} stdio - Standard input/output transport for CLI applications
 * @property {'http'} http - HTTP transport for web-based applications
 */
export type TransportType = 'stdio' | 'http';

/**
 * Parse Google OAuth configuration from CLI arguments and environment variables.
 *
 * CLI Arguments:
 * - --auth: Auth mode ('loopback-oauth' | 'service-account' | 'authorization-server')
 *   - Default: 'loopback-oauth' (if flag is omitted)
 * - --headless: Disable browser opening for OAuth flow (default: false, true in test env)
 * - --redirect-uri: Override OAuth redirect URI (default: ephemeral loopback)
 * - --service-account-key-file: Service account key file path (required for service-account mode)
 * - --authorization-server-url, --authorization-server-client-id, --authorization-server-audience,
 *   --token-exchange-url, --token-exchange-params, --token-exchange-token-field (and AUTHORIZATION_SERVER_CLIENT_SECRET in the
 *   environment): with --auth=authorization-server, see `parseAuthorizationServerConfig` in @mcp-z/oauth
 *
 * Required environment variables (not in authorization-server mode, where no Google client of this server's own is involved):
 * - GOOGLE_CLIENT_ID: OAuth 2.0 client ID from Google Cloud Console
 *
 * Optional environment variables:
 * - GOOGLE_CLIENT_SECRET: OAuth 2.0 client secret (optional for public clients)
 * - AUTH_MODE: Auth mode (same format as --auth flag)
 * - HEADLESS: Headless mode flag ('true' to enable)
 * - REDIRECT_URI: OAuth redirect URI (overridden by --redirect-uri CLI flag)
 * - GOOGLE_SERVICE_ACCOUNT_KEY_FILE: Service account key file (for service-account mode)
 *
 * @param args - CLI arguments array (typically process.argv)
 * @param env - Environment variables object (typically process.env)
 * @param transport - The transport, as `@mcp-z/server`'s `parseConfig` gives it. Needed for --auth=authorization-server (HTTP and a port) and to refuse a redirect URI over stdio.
 * @returns Parsed Google OAuth configuration
 * @throws Error that names the setting and what to do, when required values are missing, values are invalid or a setting does not fit the mode
 *
 * @example Default mode (no flags)
 * ```typescript
 * const config = parseConfig(process.argv, process.env);
 * // { auth: 'loopback-oauth', ... }
 * ```
 *
 * @example An authorization server signs people in
 * ```typescript
 * parseConfig(['--auth=authorization-server', '--authorization-server-url=https://auth.example.com', '--authorization-server-client-id=mcp'], { AUTHORIZATION_SERVER_CLIENT_SECRET: '...' }, { type: 'http', port: 3000 });
 * // { auth: 'authorization-server', authorizationServer: { issuer, resource: 'http://localhost:3000/mcp', clientId, clientSecret } }
 * ```
 */
export function parseConfig(args: string[], env: Record<string, string | undefined>, transport?: { type: TransportType; port?: number | undefined }): OAuthConfig {
  if (transport !== undefined && (typeof transport !== 'object' || transport === null || (transport.type !== 'stdio' && transport.type !== 'http'))) {
    throw new Error(`Invalid transport: expected { type: 'stdio' | 'http', port?: number }, got ${JSON.stringify(transport)}`);
  }

  function requiredEnv(key: string): string {
    const value = env[key];
    if (!value) {
      throw new Error(`Environment variable ${key} is required for Google OAuth`);
    }
    return value;
  }

  // The authorization server settings are read (and refused when they do not fit) in one place, for every mode.
  const authorizationServer = parseAuthorizationServerConfig(args, env, transport ?? { type: 'stdio' });
  if (authorizationServer) return { auth: 'authorization-server', authorizationServer };

  // Parse CLI arguments
  const { values } = parseArgs({
    args,
    options: {
      auth: { type: 'string' },
      headless: { type: 'boolean' },
      'redirect-uri': { type: 'string' },
      'service-account-key-file': { type: 'string' },
    },
    strict: false, // Allow other arguments
    allowPositionals: true,
  });

  for (const name of ['redirect-uri', 'service-account-key-file'] as const) {
    const value = values[name];
    // parseArgs gives true for a last argument without a value, and takes a following option as the value.
    if (value !== undefined && (typeof value !== 'string' || value.trim() === '' || value.startsWith('--'))) throw new Error(`--${name} is empty or has no value: give it a value (--${name}=<value>) or remove it`);
  }

  const authArg = typeof values.auth === 'string' ? values.auth : undefined;
  const envAuthMode = env.AUTH_MODE;
  const mode = authArg || envAuthMode;

  // DEFAULT: No flags provided, use loopback-oauth
  const auth = mode ? parseAuthMode(mode).auth : 'loopback-oauth';
  if (auth === 'authorization-server') throw new Error('unreachable: authorization-server is read above');

  const cliRedirectUri = typeof values['redirect-uri'] === 'string' ? values['redirect-uri'] : undefined;
  const envRedirectUri = env.REDIRECT_URI || undefined;
  const redirectUri = cliRedirectUri ?? envRedirectUri;
  if (redirectUri && transport?.type === 'stdio') {
    throw new Error('REDIRECT_URI requires HTTP transport. The OAuth callback must be served over HTTP.');
  }

  if (typeof values.headless === 'string' || typeof values['no-headless'] === 'string') throw new Error('Use --headless or --no-headless (do not pass a value)');
  const cliHeadless = values['no-headless'] ? false : values.headless === true ? true : undefined;
  const envHeadless = env.HEADLESS === 'true' ? true : env.HEADLESS === 'false' ? false : undefined;
  const headless = cliHeadless ?? envHeadless ?? redirectUri !== undefined;

  const clientId = requiredEnv('GOOGLE_CLIENT_ID');
  const clientSecret = env.GOOGLE_CLIENT_SECRET;

  let serviceAccountKeyFile: string | undefined;
  if (auth === 'service-account') {
    const cliKeyFile = typeof values['service-account-key-file'] === 'string' ? values['service-account-key-file'] : undefined;
    serviceAccountKeyFile = cliKeyFile ?? env.GOOGLE_SERVICE_ACCOUNT_KEY_FILE;

    if (!serviceAccountKeyFile) {
      throw new Error('GOOGLE_SERVICE_ACCOUNT_KEY_FILE environment variable is required when using service account authentication. ' + 'Example: export GOOGLE_SERVICE_ACCOUNT_KEY_FILE=./service-account.json');
    }

    // Resolve relative paths now since cwd can change during execution
    serviceAccountKeyFile = resolve(serviceAccountKeyFile);
  }

  return {
    clientId,
    ...(clientSecret && { clientSecret }),
    auth,
    headless,
    ...(redirectUri && { redirectUri }),
    ...(serviceAccountKeyFile && { serviceAccountKeyFile }),
  };
}

/**
 * Build production configuration from process globals.
 * Entry point for production server.
 */
export function createConfig(transport?: { type: TransportType; port?: number | undefined }): OAuthConfig {
  return parseConfig(process.argv, process.env, transport);
}
