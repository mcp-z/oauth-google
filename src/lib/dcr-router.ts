/**
 * DCR Router - OAuth 2.0 Authorization Server
 *
 * Implements OAuth 2.0 Dynamic Client Registration Protocol (RFC 7591)
 * and OAuth 2.0 Authorization Server endpoints (RFC 6749, RFC 8414, RFC 9728).
 *
 * Endpoints:
 * - GET /.well-known/oauth-authorization-server (RFC 8414 metadata)
 * - GET /.well-known/oauth-protected-resource (RFC 9728 metadata - root)
 * - GET /.well-known/oauth-protected-resource/mcp (RFC 9728 metadata - sub-path)
 * - POST /oauth/register (RFC 7591 client registration)
 * - GET /oauth/authorize (RFC 6749 authorization endpoint)
 * - POST /oauth/token (RFC 6749 token endpoint)
 * - POST /oauth/revoke (RFC 7009 token revocation)
 * - GET /oauth/verify (token verification for Resource Server)
 */

import { type CimdClientMetadataDocument, type CimdResolver, createCimdResolver, dcrUtils, type ProviderTokens, type RFC8414Metadata, type RFC9728Metadata } from '@mcp-z/oauth';
import { createHash, randomUUID } from 'crypto';
import type { Request, Response } from 'express';
import express from 'express';
import type { Keyv } from 'keyv';
import { DcrOAuthProvider } from '../providers/dcr.ts';
import type { AccessToken, AuthorizationCode, OAuthClientConfig } from '../types.ts';
import { isRevokedRefreshToken } from './provider-refresh-error.ts';

function isCimdClientId(clientId: unknown): clientId is string {
  if (typeof clientId !== 'string') return false;
  try {
    const url = new URL(clientId);
    return (url.protocol === 'https:' || url.protocol === 'http:') && url.hostname !== '' && url.username === '' && url.password === '' && url.hash === '';
  } catch {
    return false;
  }
}

// stdout carries MCP JSON-RPC over stdio, so nothing here writes to it.
const logger = {
  info: console.error,
  error: console.error,
  warn: console.warn,
  debug: () => {},
};

/** RFC 6750 §3.1 invalid_token challenge: the client must obtain a new token by signing in again. */
function sendInvalidToken(res: Response, description: string) {
  return res.status(401).set('WWW-Authenticate', `Bearer error="invalid_token", error_description="${description}"`).json({ error: 'invalid_token', error_description: description });
}

/**
 * Configuration for DCR Router (self-hosted mode only)
 */
export interface DcrRouterConfig {
  /** Single Keyv store for all DCR data */
  store: Keyv;

  /** Authorization Server issuer URL */
  issuerUrl: string;

  /** Base URL for OAuth endpoints */
  baseUrl: string;

  /** Supported OAuth scopes */
  scopesSupported: string[];

  /** OAuth client configuration for upstream provider */
  clientConfig: OAuthClientConfig;

  /** Optional CIMD resolver; the default is the secure shared resolver. */
  cimdResolver?: CimdResolver;
}

/**
 * Create DCR Router with OAuth 2.0 endpoints (self-hosted mode)
 *
 * For external mode (Auth0/Stitch), don't call this function - no router needed.
 * The server code should check DcrConfig.mode and only call this for 'self-hosted'.
 *
 * @param config - Router configuration
 * @returns Express router with OAuth endpoints
 */
export function createDcrRouter(config: DcrRouterConfig): express.Router {
  const router = express.Router();
  const { store, issuerUrl, baseUrl, scopesSupported, clientConfig } = config;
  const cimdResolver = config.cimdResolver ?? createCimdResolver();
  const createProvider = (scope: string) =>
    new DcrOAuthProvider({
      ...clientConfig,
      scope,
      verifyEndpoint: `${baseUrl}/oauth/verify`,
      logger,
    });

  // @deprecated Never runs behind `connectHttp`, which mounts `/mcp` ahead of this router and ends the response.
  // It runs only when a caller mounts this router before its own `/mcp` handler, and checks that a bearer header is present
  // without verifying it. Pass `bearerAuth` to `createHttpMcpRouter` instead. It is removed at the next major.
  router.use('/mcp', (req: Request, res: Response, next) => {
    const authHeader = req.headers.authorization || req.headers.Authorization;
    const headerValue = Array.isArray(authHeader) ? authHeader[0] : authHeader;

    if (!headerValue || !headerValue.toLowerCase().startsWith('bearer ')) {
      return res
        .status(401)
        .set('WWW-Authenticate', `Bearer resource_metadata="${baseUrl}/.well-known/oauth-protected-resource"`)
        .json({
          jsonrpc: '2.0',
          error: {
            code: -32600,
            message: 'Missing Authorization header. DCR mode requires bearer token.',
          },
          id: null,
        });
    }

    return next();
  });

  router.use(express.json());
  router.use(express.urlencoded({ extended: true }));

  /**
   * OAuth Authorization Server Metadata (RFC 8414)
   * GET /.well-known/oauth-authorization-server
   */
  router.get('/.well-known/oauth-authorization-server', (_req: Request, res: Response) => {
    const metadata: RFC8414Metadata = {
      issuer: issuerUrl,
      authorization_endpoint: `${baseUrl}/oauth/authorize`,
      token_endpoint: `${baseUrl}/oauth/token`,
      registration_endpoint: `${baseUrl}/oauth/register`,
      revocation_endpoint: `${baseUrl}/oauth/revoke`,
      scopes_supported: scopesSupported,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      client_id_metadata_document_supported: true,
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
      code_challenge_methods_supported: ['S256'],
      // RFC 9207: a client that sees this flag must treat an authorization response
      // without `iss` as a failure, so the callback redirect below always carries it.
      // Advertising and emitting must move together.
      authorization_response_iss_parameter_supported: true,
      service_documentation: `${baseUrl}/docs`,
    };
    res.json(metadata);
  });

  /**
   * OAuth Protected Resource Metadata (RFC 9728 - Root)
   * GET /.well-known/oauth-protected-resource
   */
  router.get('/.well-known/oauth-protected-resource', (_req: Request, res: Response) => {
    const metadata: RFC9728Metadata = {
      // The protected resource is the MCP endpoint, so both documents name it.
      // They disagreed once - this one answered `baseUrl` - and a client that
      // read this one came away with an identifier for something that is not a
      // protected resource. RFC 8707 audience-binds a token to whatever this
      // says, so the two must agree or a token is bound to the wrong thing.
      resource: `${baseUrl}/mcp`,
      authorization_servers: [baseUrl],
      scopes_supported: scopesSupported,
      bearer_methods_supported: ['header'],
    };
    res.json(metadata);
  });

  /**
   * OAuth Protected Resource Metadata (RFC 9728 - Sub-path /mcp)
   * GET /.well-known/oauth-protected-resource/mcp
   */
  router.get('/.well-known/oauth-protected-resource/mcp', (_req: Request, res: Response) => {
    const metadata: RFC9728Metadata = {
      resource: `${baseUrl}/mcp`,
      authorization_servers: [baseUrl],
      scopes_supported: scopesSupported,
      bearer_methods_supported: ['header'],
    };
    res.json(metadata);
  });

  /**
   * Dynamic Client Registration (RFC 7591)
   * POST /oauth/register
   */
  router.post('/oauth/register', async (req: Request, res: Response) => {
    // registerClient validates the metadata, then writes the client to the store.
    // Mark the write so a store failure is not reported as the client's fault.
    let storeFailed = false;
    const trackedStore = new Proxy(store, {
      get(target, prop) {
        if (prop !== 'set') return Reflect.get(target, prop, target);
        return async (...args: Parameters<Keyv['set']>) => {
          try {
            return await target.set(...args);
          } catch (storeError) {
            storeFailed = true;
            throw storeError;
          }
        };
      },
    });
    try {
      const client = await dcrUtils.registerClient(trackedStore, req.body);
      res.status(201).json(client);
    } catch (error) {
      if (storeFailed) {
        logger.error('Failed to store registered client', { error: error instanceof Error ? error.message : String(error) });
        res.status(500).json({ error: 'server_error', error_description: 'Failed to store registered client' });
        return;
      }
      res.status(400).json({
        error: 'invalid_client_metadata',
        error_description: error instanceof Error ? error.message : 'Invalid registration request',
      });
    }
  });

  /**
   * OAuth Authorization Endpoint (RFC 6749 Section 3.1)
   * GET /oauth/authorize
   *
   * Initiates Google OAuth flow, then generates DCR authorization code
   */
  router.get('/oauth/authorize', async (req: Request, res: Response) => {
    const { response_type, client_id, redirect_uri, scope = '', state = '', code_challenge, code_challenge_method } = req.query;

    if (response_type !== 'code') {
      return res.status(400).json({
        error: 'unsupported_response_type',
        error_description: 'Only response_type=code is supported',
      });
    }

    // PKCE is required (RFC 7636). A code minted without a code_challenge has no
    // proof-of-possession binding, so the challenge is mandatory rather than
    // validated only when present. 'plain' sends the verifier in the clear, and
    // RFC 7636 s4.3 makes 'plain' the default when the method is omitted, so an
    // absent method is the same downgrade spelled differently - all are refused
    // here rather than at the token endpoint, so the client fails before the
    // browser round trip instead of after it.
    if (typeof code_challenge !== 'string') {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'code_challenge is required',
      });
    }
    if (code_challenge_method !== 'S256') {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'Only code_challenge_method=S256 is supported',
      });
    }

    if (!client_id || typeof client_id !== 'string') {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'client_id is required',
      });
    }

    if (!redirect_uri || typeof redirect_uri !== 'string') {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'redirect_uri is required',
      });
    }

    let client: { redirect_uris?: string[] } | undefined = await dcrUtils.getClient(store, client_id);
    const clientIdIsUrl = /^https?:\/\//i.test(client_id);
    let isCimdClient = false;
    if (!client && clientIdIsUrl) {
      if (!isCimdClientId(client_id)) {
        return res.status(400).json({ error: 'invalid_client', error_description: 'Unknown client_id' });
      }
      try {
        const resolvedClient: CimdClientMetadataDocument = await cimdResolver.resolve(client_id);
        if (resolvedClient.client_id !== client_id || (resolvedClient.token_endpoint_auth_method !== undefined && resolvedClient.token_endpoint_auth_method !== 'none')) throw new Error('Unsupported client authentication method');
        client = resolvedClient;
        isCimdClient = true;
      } catch {
        // Resolution failures are deliberately indistinguishable from unknown clients.
        return res.status(400).json({ error: 'invalid_client', error_description: 'Unknown client_id' });
      }
    }
    if (!client) {
      return res.status(400).json({
        error: 'invalid_client',
        error_description: 'Unknown client_id',
      });
    }

    const isValidRedirect = isCimdClient ? (client.redirect_uris?.some((registered) => dcrUtils.redirectUriMatches(registered, redirect_uri)) ?? false) : await dcrUtils.validateRedirectUri(store, client_id, redirect_uri);
    if (!isValidRedirect) {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'Invalid redirect_uri',
      });
    }

    // Use client-provided scope or fall back to server's supported scopes
    const effectiveScope = typeof scope === 'string' && scope.trim() !== '' ? scope : scopesSupported.join(' ');

    const googleState = randomUUID();
    const dcrRequestState = {
      client_id,
      redirect_uri,
      scope: effectiveScope,
      state: typeof state === 'string' ? state : undefined,
      ...(isCimdClient && { client_type: 'cimd' as const }),
      code_challenge: typeof code_challenge === 'string' ? code_challenge : undefined,
      code_challenge_method: typeof code_challenge_method === 'string' ? code_challenge_method : undefined,
      created_at: Date.now(),
      expires_at: Date.now() + 600000, // 10 minutes
    };

    await store.set(`dcr:google-state:${googleState}`, dcrRequestState, 600000);

    const googleAuthUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth');
    googleAuthUrl.searchParams.set('client_id', clientConfig.clientId);
    googleAuthUrl.searchParams.set('redirect_uri', `${baseUrl}/oauth/callback`);
    googleAuthUrl.searchParams.set('response_type', 'code');
    googleAuthUrl.searchParams.set('scope', effectiveScope);
    googleAuthUrl.searchParams.set('state', googleState);
    googleAuthUrl.searchParams.set('access_type', 'offline');
    googleAuthUrl.searchParams.set('prompt', 'consent');

    return res.redirect(googleAuthUrl.toString());
  });

  /**
   * OAuth Callback Handler
   * GET /oauth/callback
   *
   * Handles OAuth callback from Google, exchanges authorization code for tokens,
   * and redirects back to client with DCR authorization code.
   */
  router.get('/oauth/callback', async (req: Request, res: Response) => {
    const { code: googleCode, state: googleState, error } = req.query;

    if (error) {
      return res.status(400).json({
        error: typeof error === 'string' ? error : 'access_denied',
        error_description: 'Google OAuth authorization failed',
      });
    }

    if (!googleCode || typeof googleCode !== 'string') {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'Missing authorization code from Google',
      });
    }

    if (!googleState || typeof googleState !== 'string') {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'Missing state parameter',
      });
    }

    const dcrRequestState = await store.get(`dcr:google-state:${googleState}`);

    if (!dcrRequestState) {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'Invalid or expired state parameter',
      });
    }

    await store.delete(`dcr:google-state:${googleState}`);

    if (Date.now() > dcrRequestState.expires_at) {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'DCR request state expired',
      });
    }

    const tokenUrl = 'https://oauth2.googleapis.com/token';
    // Build token params - only include client_secret for confidential clients
    // Public clients (Desktop apps) should NOT send client_secret at all
    const tokenParamsObj: Record<string, string> = {
      code: googleCode,
      client_id: clientConfig.clientId,
      redirect_uri: `${baseUrl}/oauth/callback`,
      grant_type: 'authorization_code',
    };
    if (clientConfig.clientSecret) {
      tokenParamsObj.client_secret = clientConfig.clientSecret;
    }
    const tokenParams = new URLSearchParams(tokenParamsObj);

    const tokenResponse = await fetch(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: tokenParams.toString(),
    });

    if (!tokenResponse.ok) {
      const errorText = await tokenResponse.text();
      return res.status(400).json({
        error: 'server_error',
        error_description: `Failed to exchange Google authorization code: ${errorText}`,
      });
    }

    const tokenData = (await tokenResponse.json()) as {
      access_token: string;
      refresh_token?: string;
      expires_in: number;
      scope: string;
    };

    // Create provider tokens from Google response
    const providerTokens: ProviderTokens = {
      accessToken: tokenData.access_token,
      ...(tokenData.refresh_token && { refreshToken: tokenData.refresh_token }),
      expiresAt: Date.now() + tokenData.expires_in * 1000,
      scope: tokenData.scope,
    };

    const dcrCode = randomUUID();
    const authCode: AuthorizationCode = {
      code: dcrCode,
      client_id: dcrRequestState.client_id,
      redirect_uri: dcrRequestState.redirect_uri,
      scope: dcrRequestState.scope,
      ...(dcrRequestState.code_challenge && { code_challenge: dcrRequestState.code_challenge }),
      ...(dcrRequestState.code_challenge_method && { code_challenge_method: dcrRequestState.code_challenge_method }),
      ...(dcrRequestState.client_type && { client_type: dcrRequestState.client_type }),
      providerTokens,
      created_at: Date.now(),
      expires_at: Date.now() + 600000, // 10 minutes
    };

    await dcrUtils.setAuthCode(store, dcrCode, authCode);

    const clientRedirectUrl = new URL(dcrRequestState.redirect_uri);
    clientRedirectUrl.searchParams.set('code', dcrCode);
    // RFC 9207: the client compares this against the `issuer` in the discovered
    // metadata, so it must be the issuer the metadata advertises, not baseUrl,
    // if the two ever differ.
    clientRedirectUrl.searchParams.set('iss', issuerUrl);
    if (dcrRequestState.state) {
      clientRedirectUrl.searchParams.set('state', dcrRequestState.state);
    }

    return res.redirect(clientRedirectUrl.toString());
  });

  /**
   * OAuth Token Endpoint (RFC 6749 Section 3.2)
   * POST /oauth/token
   */
  router.post('/oauth/token', async (req: Request, res: Response) => {
    let client_id = req.body.client_id;
    let client_secret = req.body.client_secret;

    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Basic ')) {
      const base64Credentials = authHeader.substring(6);
      const credentials = Buffer.from(base64Credentials, 'base64').toString('utf-8');
      const [id, secret] = credentials.split(':');
      client_id = id;
      client_secret = secret;
    }

    const { grant_type, code, redirect_uri, refresh_token, code_verifier } = req.body;

    if (!grant_type) {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'grant_type is required',
      });
    }

    if (grant_type === 'authorization_code') {
      if (!code || !client_id || !redirect_uri) {
        return res.status(400).json({
          error: 'invalid_request',
          error_description: 'code, client_id, and redirect_uri are required',
        });
      }

      const authCode = await dcrUtils.getAuthCode(store, code);
      if (authCode?.client_type !== 'cimd') {
        const isValidClient = await dcrUtils.validateClient(store, client_id, client_secret ?? '');
        if (!isValidClient) {
          return res.status(401).json({
            error: 'invalid_client',
            error_description: 'Invalid client credentials',
          });
        }
      } else if (client_secret !== undefined) {
        return res.status(401).json({ error: 'invalid_client', error_description: 'Invalid client credentials' });
      }
      if (!authCode) {
        return res.status(400).json({
          error: 'invalid_grant',
          error_description: 'Invalid or expired authorization code',
        });
      }

      if (authCode.client_id !== client_id || authCode.redirect_uri !== redirect_uri) {
        return res.status(400).json({
          error: 'invalid_grant',
          error_description: 'Authorization code mismatch',
        });
      }

      if (Date.now() > authCode.expires_at) {
        await dcrUtils.deleteAuthCode(store, code);
        return res.status(400).json({
          error: 'invalid_grant',
          error_description: 'Authorization code expired',
        });
      }

      // PKCE is required, so verification is unconditional. The authorize endpoint
      // refuses to mint a code without a challenge, so a stored code that lacks one
      // predates that guard and carries no proof-of-possession binding - it must not
      // be redeemable.
      if (!authCode.code_challenge) {
        return res.status(400).json({
          error: 'invalid_grant',
          error_description: 'Authorization code was not issued with a code_challenge',
        });
      }

      if (!code_verifier) {
        return res.status(400).json({
          error: 'invalid_request',
          error_description: 'code_verifier is required',
        });
      }

      // S256 only - the authorize endpoint refuses anything else, so a stored challenge
      // with another method predates that guard and must not be honored.
      if (authCode.code_challenge_method !== 'S256') {
        return res.status(400).json({
          error: 'invalid_grant',
          error_description: 'Only code_challenge_method=S256 is supported',
        });
      }

      const computedChallenge = createHash('sha256').update(code_verifier).digest('base64url');

      if (computedChallenge !== authCode.code_challenge) {
        return res.status(400).json({
          error: 'invalid_grant',
          error_description: 'Invalid code_verifier',
        });
      }

      await dcrUtils.deleteAuthCode(store, code);

      const accessToken = randomUUID();
      const refreshTokenValue = randomUUID();

      const tokenData: AccessToken = {
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: 3600,
        refresh_token: refreshTokenValue,
        scope: authCode.scope,
        client_id,
        ...(authCode.client_type && { client_type: authCode.client_type }),
        providerTokens: authCode.providerTokens,
        created_at: Date.now(),
      };

      await dcrUtils.setAccessToken(store, accessToken, tokenData);
      await dcrUtils.setRefreshToken(store, refreshTokenValue, tokenData);
      await dcrUtils.setProviderTokens(store, accessToken, authCode.providerTokens);

      return res.json({
        access_token: tokenData.access_token,
        token_type: tokenData.token_type,
        expires_in: tokenData.expires_in,
        refresh_token: tokenData.refresh_token,
        scope: tokenData.scope,
      });
    }
    if (grant_type === 'refresh_token') {
      if (!refresh_token || !client_id) {
        return res.status(400).json({
          error: 'invalid_request',
          error_description: 'refresh_token and client_id are required',
        });
      }

      const tokenData = await dcrUtils.getRefreshToken(store, refresh_token);
      if (tokenData?.client_type !== 'cimd') {
        const isValidClient = await dcrUtils.validateClient(store, client_id, client_secret ?? '');
        if (!isValidClient) {
          return res.status(401).json({
            error: 'invalid_client',
            error_description: 'Invalid client credentials',
          });
        }
      } else if (client_secret !== undefined) {
        return res.status(401).json({ error: 'invalid_client', error_description: 'Invalid client credentials' });
      }
      if (!tokenData || tokenData.client_id !== client_id) {
        return res.status(400).json({
          error: 'invalid_grant',
          error_description: 'Invalid refresh token',
        });
      }

      let refreshedProviderTokens = tokenData.providerTokens;
      if (tokenData.providerTokens.refreshToken) {
        try {
          const provider = createProvider(tokenData.scope);

          // Refresh the Google access token
          refreshedProviderTokens = await provider.refreshAccessToken(tokenData.providerTokens.refreshToken);
        } catch (error) {
          if (isRevokedRefreshToken(error)) {
            // RFC 6749 section 5.2: a rejected refresh token is invalid_grant, which makes a client discard its tokens and sign in again.
            return res.status(400).json({ error: 'invalid_grant', error_description: 'Provider refresh token is revoked or expired; sign in again' });
          }
          return res.status(502).json({
            error: 'server_error',
            error_description: `Google token refresh failed: ${error instanceof Error ? error.message : String(error)}`,
          });
        }
      }

      const newAccessToken = randomUUID();
      const newTokenData: AccessToken = {
        ...tokenData,
        access_token: newAccessToken,
        providerTokens: refreshedProviderTokens,
        created_at: Date.now(),
      };

      await dcrUtils.setRefreshToken(store, refresh_token, newTokenData);
      await dcrUtils.setAccessToken(store, newAccessToken, newTokenData);
      await dcrUtils.setProviderTokens(store, newAccessToken, refreshedProviderTokens);

      return res.json({
        access_token: newTokenData.access_token,
        token_type: newTokenData.token_type,
        expires_in: newTokenData.expires_in,
        scope: newTokenData.scope,
      });
    }
    return res.status(400).json({
      error: 'unsupported_grant_type',
      error_description: 'Only authorization_code and refresh_token grants are supported',
    });
  });

  /**
   * OAuth Token Revocation (RFC 7009)
   * POST /oauth/revoke
   */
  router.post('/oauth/revoke', async (req: Request, res: Response) => {
    const { token, token_type_hint, client_id, client_secret } = req.body;

    if (!token) {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'token is required',
      });
    }

    if (client_id && client_secret) {
      const isValidClient = await dcrUtils.validateClient(store, client_id, client_secret);
      if (!isValidClient) {
        return res.status(401).json({
          error: 'invalid_client',
          error_description: 'Invalid client credentials',
        });
      }
    }

    if (token_type_hint === 'refresh_token') {
      await dcrUtils.deleteRefreshToken(store, token);
    } else if (token_type_hint === 'access_token') {
      await dcrUtils.deleteAccessToken(store, token);
      await dcrUtils.deleteProviderTokens(store, token);
    } else {
      // No hint - try both
      await dcrUtils.deleteRefreshToken(store, token);
      await dcrUtils.deleteAccessToken(store, token);
      await dcrUtils.deleteProviderTokens(store, token);
    }

    return res.status(200).send();
  });

  /**
   * Token Verification Endpoint
   * GET /oauth/verify
   *
   * Validates bearer tokens for Resource Server.
   * Returns AuthInfo with provider tokens for stateless DCR pattern.
   */
  router.get('/oauth/verify', async (req: Request, res: Response) => {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({
        error: 'invalid_request',
        error_description: 'Missing or invalid Authorization header',
      });
    }

    const token = authHeader.substring(7);
    let tokenData = await dcrUtils.getAccessToken(store, token);

    if (!tokenData) {
      return res.status(401).json({
        error: 'invalid_token',
        error_description: 'Unknown or expired access token',
      });
    }

    const now = Date.now();
    const expiresAt = tokenData.created_at + tokenData.expires_in * 1000;

    if (now > expiresAt) {
      await dcrUtils.deleteAccessToken(store, token);
      await dcrUtils.deleteProviderTokens(store, token);
      return res.status(401).json({
        error: 'invalid_token',
        error_description: 'Access token has expired',
      });
    }

    let providerTokens = tokenData.providerTokens;
    if (providerTokens.expiresAt && Date.now() >= providerTokens.expiresAt - 60000 && providerTokens.refreshToken) {
      try {
        providerTokens = await createProvider(tokenData.scope).refreshAccessToken(providerTokens.refreshToken);
      } catch (error) {
        if (isRevokedRefreshToken(error)) return sendInvalidToken(res, 'Provider refresh token is revoked or expired; sign in again');
        logger.error('Failed to refresh provider tokens', { error: error instanceof Error ? error.message : String(error) });
        return res.status(502).json({ error: 'server_error', error_description: 'Failed to refresh provider tokens' });
      }
    }
    if (providerTokens !== tokenData.providerTokens) {
      tokenData = { ...tokenData, providerTokens };
      try {
        await dcrUtils.persistProviderTokenRefresh(store, tokenData);
      } catch (error) {
        logger.error('Failed to persist refreshed provider tokens', { error: error instanceof Error ? error.message : String(error) });
        return res.status(500).json({
          error: 'server_error',
          error_description: 'Failed to persist refreshed provider tokens',
        });
      }
    }

    const authInfo = {
      token,
      clientId: tokenData.client_id,
      scopes: tokenData.scope ? tokenData.scope.split(' ') : [],
      expiresAt,
      providerTokens: tokenData.providerTokens,
    };

    return res.json(authInfo);
  });

  return router;
}
