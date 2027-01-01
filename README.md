# @mcp-z/oauth-google

OAuth 2.0 client for Google APIs with multi-account support, PKCE security, and swappable storage backends

## Common uses

- Gmail/Drive/Sheets OAuth in MCP servers
- CLI and desktop OAuth flows
- Service account auth for server-to-server access
- Resource Server bearer verification and RFC 9728 metadata for shared HTTP servers with an external Authorization Server

## Install

```bash
npm install @mcp-z/oauth-google keyv keyv-file
```

`keyv` and `keyv-file` are only needed for loopback file storage.

## Create a Google Cloud app

1. Go to [Google Cloud Console](https://console.cloud.google.com/).
2. Create or select a project.
3. Enable the API you need (Gmail, Drive, or Sheets).
4. Create OAuth 2.0 credentials (Desktop app).
5. Copy the Client ID and Client Secret.
6. Select the credential type that matches your deployment:
   - For a local stdio client, create a "Desktop app" OAuth client.
   - For an HTTP server, create a "Web application" client and add its public `/oauth/callback` URL. Local HTTP uses the port configured by the server.
   - For local hosting, add `http://127.0.0.1` for the [ephemeral redirect URL](https://en.wikipedia.org/wiki/Ephemeral_port).

## OAuth modes

### Redirect URI modes (loopback)
- No REDIRECT_URI: ephemeral loopback (random port), works for stdio and http.
- REDIRECT_URI set: persistent callback /oauth/callback (HTTP only).
  If you mount your own callback route instead of `createLoopbackCallbackRouter`, pass a successful callback to `handleOAuthCallback` and a failed one (the provider's `error`, or no code) to `failOAuthCallback`, so the waiting call fails at once.

### Loopback OAuth (interactive)

```ts
import { LoopbackOAuthProvider } from '@mcp-z/oauth-google';
import Keyv from 'keyv';
import { KeyvFile } from 'keyv-file';

const provider = new LoopbackOAuthProvider({
  service: 'gmail',
  clientId: process.env.GOOGLE_CLIENT_ID!,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
  scope: 'https://www.googleapis.com/auth/gmail.modify',
  headless: false,
  logger,
  tokenStore: new Keyv({ store: new KeyvFile({ filename: '.tokens/google.json' }) }),
});

const accessToken = await provider.getAccessToken();
// Opens the browser for consent when no valid token is stored, then returns a token.
```

### Service account

```ts
import { ServiceAccountProvider } from '@mcp-z/oauth-google';

const provider = new ServiceAccountProvider({
  keyFilePath: '/path/to/service-account.json',
  scopes: ['https://www.googleapis.com/auth/drive'],
  logger,
});

const accessToken = await provider.getAccessToken();
```

The service-account key file must exist and be readable by the process, and the APIs in `scopes` must be enabled for the Google Cloud project. Loopback OAuth opens a browser for consent (or returns an authorization URL in headless mode) and stores the resulting token.

### Authorization Server (`--auth=authorization-server`)

Use `AuthorizationServerProvider` when an MCP HTTP server delegates sign-in to a separate authorization server (any service that publishes RFC 8414 metadata). MCP clients discover that service from the server's RFC 9728 metadata and sign in with CIMD or DCR. No `GOOGLE_CLIENT_ID` or `GOOGLE_CLIENT_SECRET` is needed on the MCP server in this mode.

```ts
import { AuthorizationServerProvider } from '@mcp-z/oauth-google';
import { createHttpMcpRouter } from '@mcp-z/server';

const provider = new AuthorizationServerProvider({
  authorizationServer: {
    issuer: 'https://auth.example.com/api/auth',
    resource: 'https://mcp.example.com/mcp',
    clientId: process.env.AUTHORIZATION_SERVER_CLIENT_ID!,
    clientSecret: process.env.AUTHORIZATION_SERVER_CLIENT_SECRET!,
    tokenExchange: { endpoint: 'https://auth.example.com/exchange' },
  },
  logger,
});

await provider.start();
const { paths, document } = provider.protectedResourceMetadata(); // serve `document` at each of `paths`
createHttpMcpRouter({ mcpServer, logger, port, bearerAuth: provider.bearerAuth() });
const { withToolAuth } = provider.authMiddleware();
```

`AuthorizationServerProvider` wraps `@mcp-z/oauth`'s `AuthorizationServer` and asks Google's userinfo endpoint for the signed-in person's email. When the service has no token exchange endpoint, pass `getProviderAccess(verifiedToken)` in `authorizationServer` instead. A revoked sign-in is noticed at once with RFC 7662 introspection (Better Auth, Keycloak) and only when the token expires with JWT verification (Auth0).

#### CLI and environment settings

`parseConfig(args, env, transport)` reads these settings when `--auth=authorization-server` (or `AUTH_MODE=authorization-server`) is selected over HTTP transport. This server's own resource address comes from `--base-url` / `BASE_URL` plus `/mcp` (or `http://localhost:<port>/mcp` on localhost).

| Argument | Environment | Notes |
| --- | --- | --- |
| `--auth=authorization-server` | `AUTH_MODE=authorization-server` | Selects authorization-server mode; requires HTTP transport |
| `--authorization-server-url` | `AUTHORIZATION_SERVER_URL` | Required; the service's RFC 8414 issuer URL |
| `--authorization-server-client-id` | `AUTHORIZATION_SERVER_CLIENT_ID` | Required; this MCP server's client ID at the service |
| *(none — env only)* | `AUTHORIZATION_SERVER_CLIENT_SECRET` | Required; refused as a CLI argument |
| `--authorization-server-audience` | `AUTHORIZATION_SERVER_AUDIENCE` | Optional; exact `aud` claim when the service uses its own identifier instead of this server's address. Replaces the resource check (never switches it off; empty is refused). Better Auth and most services do not need it. |
| `--token-exchange-url` | `TOKEN_EXCHANGE_URL` | Optional; defaults to the service's `token_endpoint` |
| `--token-exchange-params` | `TOKEN_EXCHANGE_PARAMS` | Optional; form-encoded (`a=b&c=d`); may override `grant_type`, `subject_token_type`, `requested_token_type` (empty value omits the field) |
| `--token-exchange-token-field` | `TOKEN_EXCHANGE_TOKEN_FIELD` | Optional; form field carrying the person's MCP token (default `subject_token`) |

#### Examples

**Better Auth** (tested by this package against real Google; see `@mcp-z/oauth` README for the example service):

```bash
AUTHORIZATION_SERVER_CLIENT_SECRET=... \
  node server.js --port=3000 --base-url=https://mcp.example.com \
  --auth=authorization-server \
  --authorization-server-url=https://auth.example.com/api/auth \
  --authorization-server-client-id=mcp-google \
  --token-exchange-url=https://auth.example.com/exchange
```

**Auth0 Token Vault** (from Auth0 documentation; not run against Auth0, please report issues). Set `--authorization-server-audience` only when your Auth0 API identifier differs from this server's `--base-url` + `/mcp`:

```bash
AUTHORIZATION_SERVER_CLIENT_SECRET=... \
  node server.js --port=3000 --base-url=https://mcp.example.com \
  --auth=authorization-server \
  --authorization-server-url=https://YOUR_TENANT.auth0.com/ \
  --authorization-server-client-id=YOUR_CUSTOM_API_CLIENT_ID \
  --authorization-server-audience=https://api.example.com \
  --token-exchange-url=https://YOUR_TENANT.auth0.com/oauth/token \
  --token-exchange-params="grant_type=urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token&requested_token_type=http://auth0.com/oauth/token-type/federated-connection-access-token&connection=google-oauth2"
```

**Keycloak Identity Brokering API V2** (from Keycloak documentation; not run against Keycloak, please report issues):

```bash
AUTHORIZATION_SERVER_CLIENT_SECRET=... \
  node server.js --port=3000 --base-url=https://mcp.example.com \
  --auth=authorization-server \
  --authorization-server-url=https://keycloak.example.com/realms/YOUR_REALM \
  --authorization-server-client-id=mcp-google \
  --token-exchange-url=https://keycloak.example.com/realms/YOUR_REALM/broker/google/token \
  --token-exchange-token-field=token \
  --token-exchange-params="grant_type=&subject_token_type=&requested_token_type="
```

## Config helpers

Use `parseConfig()` and `createConfig()` to load CLI + env settings for servers, passing the transport object from `@mcp-z/server`:

```ts
import { parseConfig } from '@mcp-z/oauth-google';

const config = parseConfig(process.argv, process.env, { type: 'http', port: 3000 });
```

## Schemas and handler types

- `schemas` - Shared Zod schemas used by tools
- `EnrichedExtra` - Handler extra type with auth context

## Requirements

- Node.js >= 18

## Documentation

[API Docs](https://mcp-z.github.io/oauth-google)
