# Changelog

## [3.0.1] - 2026-12-31

### Fixed

- Prompts that take arguments were always refused as not authenticated with `--auth=authorization-server`. In the other modes their handlers got `authContext` and `logger` on the arguments instead of on the request context. They now get both on the context, as tools do.
- An empty `REDIRECT_URI` is taken as not set. Before, it turned headless mode on.
- `--redirect-uri` and `--service-account-key-file` without a value are refused. Before, a following option could be taken as the value.
- A value for `--no-headless` is refused, as it already was for `--headless`.

## [3.0.0] - 2026-12-31

Requires `@mcp-z/oauth` `^3.0.0`. MCP HTTP servers using external sign-in now delegate to any RFC 8414 authorization server through `AuthorizationServerProvider` instead of the removed `/oauth/verify` and embedded DCR flows.

### Added

- `AuthorizationServerProvider` (with `AuthorizationServerProviderConfig` and re-exported `AuthorizationServerConfig`, `AuthorizationServerBearerAuth`, `VerifiedToken`, `ProviderAccess`, `TokenExchangeSettings`): wraps `@mcp-z/oauth`'s `AuthorizationServer` for Google MCP HTTP servers. Exposes `start()`, `bearerAuth()`, `protectedResourceMetadata()`, `verifiedToken()`, `toAuthProvider()`, `getUserEmail()`, and `authMiddleware()` (refuses any call not verified by this instance's `bearerAuth()`).
- `--auth=authorization-server` (`AUTH_MODE=authorization-server`) in `parseConfig()`, delegating to `@mcp-z/oauth`'s `parseAuthorizationServerConfig` for `--authorization-server-url`, `--authorization-server-client-id`, `AUTHORIZATION_SERVER_CLIENT_SECRET`, `--authorization-server-audience`, `--token-exchange-url`, `--token-exchange-params`, and `--token-exchange-token-field`. `GOOGLE_CLIENT_ID` is not required in this mode.

### Changed

- `parseConfig(args, env, transport?)` and `createConfig(transport?)` now take `transport?: { type: TransportType; port?: number | undefined }` (matching `@mcp-z/server`'s `parseConfig`) instead of `transport?: TransportType`; passing a string such as `'stdio'` or `'http'` now throws a clear error.
- `OAuthConfig` is now a discriminated union: `{ auth: 'loopback-oauth' | 'service-account'; clientId: string; ... } | { auth: 'authorization-server'; authorizationServer: AuthorizationServerConfig }`.

### Removed

- `createDcrRouter` / `DcrRouterConfig` (embedded Authorization Server) and self-hosted DCR settings (`--auth=dcr`, `--dcr-mode`, `DCR_MODE`, `--dcr-store-uri`, `DCR_STORE_URI`, `--dcr-verify-url`, `DCR_VERIFY_URL`): use `--auth=authorization-server` with `AuthorizationServerProvider`.
- `DcrOAuthProvider` / `DcrOAuthProviderConfig`, `DcrTokenVerifier`, `verifyBearerToken` / `VerificationResult`, `AuthInfo`, `parseDcrConfig`, and `DcrConfig`: replaced by `AuthorizationServerProvider` and `parseConfig()` with `--auth=authorization-server`.
- Unused and removed-DCR types from `src/types.ts`: `AccessToken`, `AuthorizationCode`, `DcrClientInformation`, `DcrClientMetadata`, `RegisteredClient`, `ProviderTokens`, `OAuthClientConfig`, and `UserAuthProvider`.
- `cimd` and `client-id-metadata` package keywords (CIMD is handled by the authorization server).

### Fixed

- `LoopbackOAuthProvider`'s ephemeral callback server now returns `400` and keeps listening when a callback arrives with a missing or mismatched `state`, instead of aborting the active sign-in flow.
- Removed the unreachable `REQUIRES_AUTHENTICATION` / `AccountManagerError` catch in `LoopbackOAuthProvider.authMiddleware()`.

## [2.6.5] - 2026-12-30

### Fixed

- A client registration that fails because the token store cannot be written now logs the store's error; the response is still `500 server_error`.

## [2.6.3] - 2026-12-29

### Fixed

- When the browser cannot be opened during sign-in (`login()` and the middleware), a warning gives the authorization URL to open. The call still waits for the callback.

## [2.6.2] - 2026-12-29

### Fixed

- The DCR router writes its provider log messages to stderr instead of stdout, and logs the cause when `/oauth/verify` cannot refresh or save provider tokens.

## [2.6.0] - 2026-12-28

### Added

- `LoopbackOAuthProvider.login()` signs in and resolves to the email that signed in, so `@mcp-z/oauth`'s `account-switch` can add another account. With `headless: true` it throws `AuthRequiredError` with an `auth_url` descriptor and opens no browser; otherwise it opens the browser once and waits for the callback. Requires `@mcp-z/oauth` 2.4.0 or later for `AccountAuthProvider.login()`.

## [2.5.0] - 2026-11-21

### Added

- `LoopbackOAuthProvider.failOAuthCallback({ state, error, errorDescription })` records a failed callback for a sign-in this process started, so an application with its own callback route can fail the waiting call at once. It does nothing for a missing or unknown state.

### Fixed

- With a configured `redirectUri`, a cancelled consent or a callback without a code now fails the waiting tool call at once with the provider's `error` and `error_description`, instead of timing out after 5 minutes. A callback without a state, or with a state this process did not start, fails nothing and the sign-in keeps waiting.

## [2.4.5] - 2026-11-20

### Fixed

- A failed loopback sign-in now fails the waiting tool call at once with the real cause, instead of timing out after 5 minutes with "OAuth flow timed out". Without a configured `redirectUri` this covers a cancelled consent (the provider's `error` and `error_description`), a callback without a code, a callback without a state or with one that is not the sign-in's, a rejected code exchange, and a token store that cannot be written. With a configured `redirectUri` it covers only a rejected code exchange and a store failure; a cancelled consent, a callback without a code, and a callback without a state or with an unknown or mismatched state still wait the full 5 minutes.

## [2.4.4] - 2026-11-20

### Fixed

- `DcrTokenVerifier.verifyAccessToken` and `verifyBearerToken` keep their 30 second bound while reading the response, so a verify endpoint that sends headers and then stalls fails with `Request timeout after 30000ms` instead of holding the request open.

### Deprecated

- `DcrConfig.mode` and `DcrConfig.verifyUrl` are marked `@deprecated`: no mcp-z server reads them. They still parse and type-check as before.

## [2.4.3] - 2026-11-19

### Fixed

- A CIMD client that registers a loopback redirect such as `http://127.0.0.1/callback` can authorize with any port on it (RFC 8252 section 7.3), as registered clients already could. Other paths, hosts and `https` are still refused. Requires `@mcp-z/oauth` `^2.3.0`.
- `DcrTokenVerifier.verifyAccessToken` gives up after 30 seconds. A verify endpoint that never answers now fails the request (500 from the bearer gate) instead of holding it open. `verifyBearerToken` keeps its existing 30 s bound.
- A verify timeout or network failure in `authMiddleware()` is answered as a `ProtocolError` (`InvalidRequest`) instead of escaping as a raw error.
- Verification failures from `verifyBearerToken` and `authMiddleware()` carry the authorization server's error description instead of the HTTP status. A verify response without provider tokens fails `authMiddleware()` with "Verification response missing required provider tokens" instead of a later "Failed to get user email" error.
- `DcrOAuthProvider.authMiddleware()` uses the provider tokens the bearer gate already verified and makes no second `/oauth/verify` request; without a gate it verifies through `DcrTokenVerifier`.

### Deprecated

- The `/mcp` presence check in `createDcrRouter` never runs in servers that mount `/mcp` before this router (all mcp-z servers) and verifies nothing. It is removed at the next major; use `bearerAuth` on `createHttpMcpRouter` or the SDK's `requireBearerAuth`.

## [2.4.2]

### Security

- The DCR router no longer serves `GET /debug/clients`, which returned every registered client with its secret to any caller. Anyone who ran a server with `--auth=dcr` reachable by others should treat registered client secrets as exposed.

## [2.4.1]

### Fixed

- The DCR token endpoint answers 400 `invalid_grant` (RFC 6749 section 5.2) when Google rejects a stored refresh token as `invalid_grant`, so an MCP client discards its tokens and signs in again. Other refresh failures still answer 502.
- `DcrTokenVerifier.verifyAccessToken` and `verifyBearerToken` throw the MCP SDK's `OAuthError` (`invalid_token`) when `/oauth/verify` answers 401, so the SDK bearer middleware answers an expired or unknown token with 401 and a `WWW-Authenticate` challenge instead of 500. A verification outage still throws a plain `Error` (500).
- A store failure while saving a registered client answers 500 `server_error` instead of 400 `invalid_client_metadata`. Invalid metadata still answers 400.
- A failure to delete an abandoned sign-in's pending state no longer crashes the server with an unhandled rejection; it is logged as a warning.
- When a token refresh succeeds but saving the refreshed token fails, the storage error is thrown as itself instead of being reported as "Token refresh failed, starting new OAuth flow".

## [2.4.0]

### Changed

- Requires `@mcp-z/oauth` `^2.2.0`. The DCR storage helpers (`dcrUtils`) and the `RegisteredClient`, `AuthorizationCode` and `AccessToken` types now come from `@mcp-z/oauth`; this package re-exports the three types from `src/types.ts`.
- The `keyv` peer range is `^5.5.5 || ^6.1.0`: Keyv instances from either major work, and keys are not migrated between the two majors.

### Fixed

- DCR `listClients` (now in `@mcp-z/oauth`) returns only `dcr:client:` entries under every keyv version.

## [2.2.2] - 2026-09-20

### Fixed

- Refresh flows now retain replacement provider refresh tokens and persist updated DCR credentials. Failed refreshes surface to callers instead of reusing stale tokens or starting an interactive flow in headless mode.

## [2.2.0] - 2026-09-07

### Added

- Authorization servers now accept Client ID Metadata Documents alongside dynamic client registration. Public-client authorization-code exchanges require PKCE, and refresh-token exchanges are bound to the CIMD client ID.

## [2.1.0] - 2026-09-07

### Added

- The authorization response now carries `iss` alongside `code` and `state` (RFC 9207), and `/.well-known/oauth-authorization-server` advertises `authorization_response_iss_parameter_supported: true`. A client that validates the issuer can now reject an authorization response minted by a different server.

### Changed

- PKCE is now required. `/oauth/authorize` rejects a request without `code_challenge` and `code_challenge_method=S256` with `invalid_request`, and the token endpoint verifies `code_verifier` unconditionally. Clients that omitted PKCE will fail to authorize from now on and must send an S256 challenge — a code minted without one has no proof of possession, so it is no longer issued or redeemable. The DCR flow in `@mcp-z/client` always sent S256 and is unaffected.

## [2.0.3] - 2026-09-07

### Fixed

- The RFC 9728 protected-resource metadata at `/.well-known/oauth-protected-resource` named `baseUrl` as the `resource`, while the document at `/.well-known/oauth-protected-resource/mcp` named `${baseUrl}/mcp`. Two documents describing one protected resource gave it two different identifiers, and the root one named the deployment root — which is not a protected resource. A client that read it would audience-bind its token (RFC 8707) to the wrong identifier. Both documents now name the MCP endpoint.

## [2.0.2] - 2026-09-06

### Fixed

- An abandoned OAuth flow no longer keeps the host process alive. `startEphemeralOAuthFlow` starts an HTTP server for the callback and arms a 5-minute safety-net timer; neither was `unref`'d, so a flow that never completed — a headless caller, or a user who closes the browser — held an open socket and a live timer for up to five minutes. Both are `unref`'d now. A running server stays alive on its own transport as before.

## [2.0.1] - 2026-09-06

### Changed

- `toAuth()` is now `toAuthProvider()` and returns a `GoogleAuthProvider` — one `getAccessToken()` method — instead of a `google-auth-library` `OAuth2Client`. `AuthContext.auth` is that provider. Build your API client in your own package and bind it with `attachTokenProvider(new google.auth.OAuth2(), auth)`; this matches `@mcp-z/oauth-microsoft`, whose providers have always had this shape.
- This package no longer depends on `google-auth-library` or `googleapis`. Its public contract names no third-party class, so it can never drift out of type identity with the `googleapis` a consumer installs.

### Added

- `GoogleAuthProvider`, `attachTokenProvider`, `RefreshHandlerClient`.

### Fixed

- The DCR provider now fails with `Access token expired and no refresh token available` instead of handing back a token it knows is dead, which surfaced as an unexplained 401 from Google.

## [2.0.0] - 2026-09-06

### Changed

- Migrated to the v2 MCP SDK. `McpError`/`ErrorCode` are `ProtocolError`/`ProtocolErrorCode`, reached through `@mcp-z/server`; wire codes are unchanged.
- The 1.x line is maintained on `support/1.x` and published under the `support-1` dist-tag.

## [1.2.2] - 2026-09-05

### Fixed

- Rejects PKCE `plain`; only `S256` is accepted. CORS moved to an explicit allow-list.

## [1.2.0] - 2026-08-29

### Changed

- Dependency refresh; exports smoke tests added for the `.mjs`, `.cjs` and `.ts` entry points.

## [1.1.0] - 2026-08-09

### Changed

- `google-auth-library` and `googleapis` pinned exactly, so the copy this package resolved stayed type-identical to a consumer's.

## [1.0.0] - 2025-12-28

Initial release.
