import '../../lib/env-loader.ts';
import { type OAuthConfig, parseConfig, ServiceAccountProvider } from '@mcp-z/oauth-google';
import assert from 'assert';
import * as fs from 'fs';
import * as path from 'path';
import type { LocalOAuthConfig } from '../../lib/config.ts';

/** The configuration of the modes with a Google client of their own. */
const local = (config: OAuthConfig): LocalOAuthConfig => {
  assert.notStrictEqual(config.auth, 'authorization-server');
  return config as LocalOAuthConfig;
};

describe('parseConfig', () => {
  describe('Environment variables', () => {
    it('parses config with all environment variables', () => {
      const env = {
        GOOGLE_CLIENT_ID: 'test-client-id.apps.googleusercontent.com',
        GOOGLE_CLIENT_SECRET: 'test-client-secret',
      };

      const config = local(parseConfig([], env));

      assert.strictEqual(config.clientId, 'test-client-id.apps.googleusercontent.com');
      assert.strictEqual(config.clientSecret, 'test-client-secret');
    });

    it('parses config with optional client secret omitted', () => {
      const env = {
        GOOGLE_CLIENT_ID: 'test-client-id.apps.googleusercontent.com',
      };

      const config = local(parseConfig([], env));

      assert.strictEqual(config.clientId, 'test-client-id.apps.googleusercontent.com');
      assert.strictEqual(config.clientSecret, undefined);
    });

    it('throws error when GOOGLE_CLIENT_ID is missing', () => {
      const env = {
        GOOGLE_CLIENT_SECRET: 'test-client-secret',
      };

      assert.throws(() => parseConfig([], env), {
        name: 'Error',
        message: 'Environment variable GOOGLE_CLIENT_ID is required for Google OAuth',
      });
    });

    it('throws error when GOOGLE_CLIENT_ID is empty string', () => {
      const env = {
        GOOGLE_CLIENT_ID: '',
        GOOGLE_CLIENT_SECRET: 'test-client-secret',
      };

      assert.throws(() => parseConfig([], env), {
        name: 'Error',
        message: 'Environment variable GOOGLE_CLIENT_ID is required for Google OAuth',
      });
    });

    it('handles undefined environment variables correctly', () => {
      const env = {
        GOOGLE_CLIENT_ID: 'test-client-id.apps.googleusercontent.com',
        GOOGLE_CLIENT_SECRET: undefined,
      };

      const config = local(parseConfig([], env));

      assert.strictEqual(config.clientId, 'test-client-id.apps.googleusercontent.com');
      assert.strictEqual(config.clientSecret, undefined);
    });
  });

  describe('Default values', () => {
    it('defaults to loopback-oauth auth mode', () => {
      const env = { GOOGLE_CLIENT_ID: 'test-id' };
      const config = local(parseConfig([], env));

      assert.strictEqual(config.auth, 'loopback-oauth');
    });

    it('defaults headless to false when not specified', () => {
      const env = { GOOGLE_CLIENT_ID: 'test-id' };
      const config = local(parseConfig([], env));

      assert.strictEqual(config.headless, false);
    });
  });

  describe('CLI arguments', () => {
    it('parses --headless flag', () => {
      const env = { GOOGLE_CLIENT_ID: 'test-id' };
      const config = local(parseConfig(['--headless'], env));

      assert.strictEqual(config.headless, true);
    });

    it('parses --redirect-uri', () => {
      const env = { GOOGLE_CLIENT_ID: 'test-id' };
      const config = local(parseConfig(['--redirect-uri=https://api.example.com/callback'], env));

      assert.strictEqual(config.redirectUri, 'https://api.example.com/callback');
    });

    it('CLI --headless overrides env HEADLESS', () => {
      const env = { GOOGLE_CLIENT_ID: 'test-id', HEADLESS: 'false' };
      const config = local(parseConfig(['--headless'], env));

      assert.strictEqual(config.headless, true);
    });

    it('CLI --redirect-uri overrides env REDIRECT_URI', () => {
      const env = { GOOGLE_CLIENT_ID: 'test-id', REDIRECT_URI: 'http://localhost:3000/old' };
      const config = local(parseConfig(['--redirect-uri=http://localhost:8080/oauth/callback'], env));

      assert.strictEqual(config.redirectUri, 'http://localhost:8080/oauth/callback');
    });
  });

  describe('Environment variable fallbacks', () => {
    it('uses HEADLESS env var', () => {
      const env = { GOOGLE_CLIENT_ID: 'test-id', HEADLESS: 'true' };
      const config = local(parseConfig([], env));

      assert.strictEqual(config.headless, true);
    });

    it('refuses an argument without a value', () => {
      for (const name of ['redirect-uri', 'service-account-key-file']) {
        for (const args of [[`--${name}=`], [`--${name}`], [`--${name}`, '--headless']]) assert.throws(() => parseConfig(args, { GOOGLE_CLIENT_ID: 'test-id' }), new RegExp(`--${name} is empty or has no value`));
      }
    });

    it('refuses a value for --headless and --no-headless', () => {
      for (const arg of ['--headless=', '--headless=true', '--no-headless=', '--no-headless=true']) assert.throws(() => parseConfig([arg], { GOOGLE_CLIENT_ID: 'test-id' }), /do not pass a value/);
    });

    it('takes an empty REDIRECT_URI as not set', () => {
      const env = { GOOGLE_CLIENT_ID: 'test-id' };
      assert.deepStrictEqual(parseConfig([], { ...env, REDIRECT_URI: '' }), parseConfig([], env));
    });

    it('uses REDIRECT_URI env var', () => {
      const env = { GOOGLE_CLIENT_ID: 'test-id', REDIRECT_URI: 'http://localhost:8080/oauth/callback' };
      const config = local(parseConfig([], env));

      assert.strictEqual(config.redirectUri, 'http://localhost:8080/oauth/callback');
    });
  });

  describe('--auth argument', () => {
    describe('Valid modes', () => {
      it('parses --auth=loopback-oauth', () => {
        const env = { GOOGLE_CLIENT_ID: 'test-id' };
        const config = local(parseConfig(['--auth=loopback-oauth'], env));

        assert.strictEqual(config.auth, 'loopback-oauth');
      });

      it('parses --auth=service-account', () => {
        const env = { GOOGLE_CLIENT_ID: 'test-id', GOOGLE_SERVICE_ACCOUNT_KEY_FILE: '/path/to/key.json' };
        const config = local(parseConfig(['--auth=service-account'], env));

        assert.strictEqual(config.auth, 'service-account');
      });
    });

    describe('Invalid modes', () => {
      it('throws error for invalid auth mode', () => {
        const env = { GOOGLE_CLIENT_ID: 'test-id' };

        assert.throws(() => parseConfig(['--auth=invalid'], env), {
          message: /Invalid --auth value: "invalid"/,
        });
      });
    });

    describe('AUTH_MODE environment variable', () => {
      it('uses AUTH_MODE env var', () => {
        const env = { GOOGLE_CLIENT_ID: 'test-id', AUTH_MODE: 'loopback-oauth' };
        const config = local(parseConfig([], env));

        assert.strictEqual(config.auth, 'loopback-oauth');
      });

      it('CLI --auth overrides AUTH_MODE env var', () => {
        const env = { GOOGLE_CLIENT_ID: 'test-id', AUTH_MODE: 'loopback-oauth', GOOGLE_SERVICE_ACCOUNT_KEY_FILE: '/path/to/key.json' };
        const config = local(parseConfig(['--auth=service-account'], env));

        assert.strictEqual(config.auth, 'service-account');
      });
    });
  });

  describe('Type structure', () => {
    it('returns correct type structure', () => {
      const env = {
        GOOGLE_CLIENT_ID: 'test-client-id',
        GOOGLE_CLIENT_SECRET: 'test-secret',
      };

      const config = local(parseConfig([], env));

      // Type assertions - should compile without errors
      assert.ok(typeof config.clientId === 'string');
      assert.ok(typeof config.clientSecret === 'string' || config.clientSecret === undefined);
      assert.ok(config.auth === 'loopback-oauth' || config.auth === 'service-account');
      assert.ok(typeof config.headless === 'boolean');
      assert.ok(typeof config.redirectUri === 'string' || config.redirectUri === undefined);
    });
  });

  describe('Transport validation', () => {
    it('allows loopback-oauth mode with stdio transport', () => {
      const env = { GOOGLE_CLIENT_ID: 'test-id' };
      const config = local(parseConfig(['--auth=loopback-oauth'], env, { type: 'stdio' }));

      assert.strictEqual(config.auth, 'loopback-oauth');
    });

    it('allows service-account mode with stdio transport', () => {
      const env = { GOOGLE_CLIENT_ID: 'test-id', GOOGLE_SERVICE_ACCOUNT_KEY_FILE: '/path/to/key.json' };
      const config = local(parseConfig(['--auth=service-account'], env, { type: 'stdio' }));

      assert.strictEqual(config.auth, 'service-account');
    });
  });

  describe('Service account key file path resolution', () => {
    it('resolves relative service account key file paths at config parse time', async () => {
      // Store original cwd
      const originalCwd = process.cwd();

      // Create temp directory structure (using absolute paths)
      const tempRoot = path.resolve('.tmp', `test-config-${Date.now()}`);
      const configDir = path.join(tempRoot, 'config');
      const keyFileDir = path.join(tempRoot, 'keys');

      await fs.promises.mkdir(configDir, { recursive: true });
      await fs.promises.mkdir(keyFileDir, { recursive: true });

      // Create a minimal service account key file
      const keyFilePath = path.join(keyFileDir, 'service-account.json');
      const serviceAccountKey = {
        type: 'service_account',
        project_id: 'test-project',
        private_key_id: 'test-key-id',
        private_key: '-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----',
        client_email: 'test@test-project.iam.gserviceaccount.com',
        client_id: '123456789',
        auth_uri: 'https://accounts.google.com/o/oauth2/auth',
        token_uri: 'https://oauth2.googleapis.com/token',
      };
      await fs.promises.writeFile(keyFilePath, JSON.stringify(serviceAccountKey), 'utf-8');

      try {
        // Parse config from keys directory with relative path
        process.chdir(keyFileDir);
        const env = {
          GOOGLE_CLIENT_ID: 'test-client-id',
          GOOGLE_SERVICE_ACCOUNT_KEY_FILE: './service-account.json',
        };
        const config = local(parseConfig(['--auth=service-account'], env));

        // Config should have the key file path
        assert.ok(config.serviceAccountKeyFile, 'serviceAccountKeyFile should be present');

        // Store the key file path before changing directory
        const resolvedKeyFilePath = config.serviceAccountKeyFile;

        // Now change to a different directory
        process.chdir(configDir);

        // Try to use the service account provider
        // The relative path should have been resolved at parse time,
        // so this should still work even though we changed directories
        const provider = new ServiceAccountProvider({
          keyFilePath: resolvedKeyFilePath,
          scopes: ['https://www.googleapis.com/auth/drive.readonly'],
          logger: console,
        });

        // This should succeed if the path was resolved at config parse time
        // It will fail if the path is still relative
        const email = await provider.getUserEmail();
        assert.strictEqual(email, 'test@test-project.iam.gserviceaccount.com');
      } finally {
        // Always restore cwd and close, regardless of test outcome
        process.chdir(originalCwd);
        await fs.promises.rm(tempRoot, { recursive: true, force: true });
      }
    });
  });
});

describe('parseConfig: --auth=authorization-server', () => {
  const HTTP = { type: 'http' as const, port: 3000 };
  const args = ['--auth=authorization-server', '--authorization-server-url=https://auth.example.com', '--authorization-server-client-id=mcp-google'];
  const env = { AUTHORIZATION_SERVER_CLIENT_SECRET: 'the-secret-value' };

  it('returns the authorization server settings and needs no Google client id or secret', () => {
    const config = parseConfig(args, env, HTTP);
    assert.strictEqual(config.auth, 'authorization-server');
    assert.ok(config.auth === 'authorization-server');
    assert.deepStrictEqual(config.authorizationServer, { issuer: 'https://auth.example.com', resource: 'http://localhost:3000/mcp', clientId: 'mcp-google', clientSecret: 'the-secret-value' });
    assert.ok(!('clientId' in config), "no Google client of this server's own");
  });

  it('reads the mode from AUTH_MODE, the address from BASE_URL, and the optional settings', () => {
    const config = parseConfig(
      ['--authorization-server-audience=api://the-api', '--token-exchange-url=https://auth.example.com/exchange', '--token-exchange-params=connection=google-oauth2&grant_type=urn:example:exchange', '--token-exchange-token-field=assertion'],
      { ...env, AUTH_MODE: 'authorization-server', AUTHORIZATION_SERVER_URL: 'https://auth.example.com', AUTHORIZATION_SERVER_CLIENT_ID: 'c', BASE_URL: 'https://mcp.example.com' },
      HTTP
    );
    assert.ok(config.auth === 'authorization-server');
    assert.strictEqual(config.authorizationServer.resource, 'https://mcp.example.com/mcp');
    assert.strictEqual(config.authorizationServer.audience, 'api://the-api');
    assert.deepStrictEqual(config.authorizationServer.tokenExchange, {
      endpoint: 'https://auth.example.com/exchange',
      grantType: 'urn:example:exchange',
      subjectTokenField: 'assertion',
      parameters: { connection: 'google-oauth2' },
    });
  });

  it('refuses to start, naming the setting, when one is missing, empty, secret as CLI arg, non-HTTP, or --auth=dcr or a removed setting is used', () => {
    assert.throws(() => parseConfig(args.slice(0, 2), env, HTTP), /--authorization-server-client-id/);
    assert.throws(() => parseConfig(args, {}, HTTP), /AUTHORIZATION_SERVER_CLIENT_SECRET/);
    assert.throws(() => parseConfig([...args, '--authorization-server-client-secret=nope'], env, HTTP), /AUTHORIZATION_SERVER_CLIENT_SECRET/);
    assert.throws(() => parseConfig([...args, '--authorization-server-audience='], env, HTTP), /--authorization-server-audience/);
    assert.throws(() => parseConfig([...args, '--authorization-server-audience'], env, HTTP), /--authorization-server-audience/);
    assert.throws(() => parseConfig([...args, '--authorization-server-audience='], env, HTTP), /--authorization-server-audience is empty or has no value/);
    assert.deepStrictEqual(parseConfig(args, { ...env, AUTHORIZATION_SERVER_AUDIENCE: '' }, HTTP), parseConfig(args, env, HTTP));
    assert.throws(() => parseConfig(args, env, { type: 'stdio' }), /HTTP transport/);
    assert.throws(() => parseConfig(args, env), /HTTP transport/);
    assert.throws(() => parseConfig(['--auth=dcr'], { GOOGLE_CLIENT_ID: 'id' }, HTTP), /--auth=dcr.*--auth=authorization-server/);
    assert.throws(() => parseConfig([], { GOOGLE_CLIENT_ID: 'id', AUTH_MODE: 'dcr' }, HTTP), /--auth=dcr.*--auth=authorization-server/);
    assert.throws(() => parseConfig([], { GOOGLE_CLIENT_ID: 'id', DCR_MODE: 'external' }, HTTP), /DCR_MODE.*--auth=authorization-server/);
    assert.throws(() => parseConfig([], { GOOGLE_CLIENT_ID: 'id', DCR_STORE_URI: 'file:///x' }, HTTP), /DCR_STORE_URI.*--auth=authorization-server/);
    assert.throws(() => parseConfig([], { GOOGLE_CLIENT_ID: 'id', DCR_VERIFY_URL: 'https://x.example.com' }, HTTP), /DCR_VERIFY_URL.*--auth=authorization-server/);
    assert.throws(() => parseConfig(['--dcr-mode=external'], { GOOGLE_CLIENT_ID: 'id' }), /--dcr-mode.*--auth=authorization-server/);
    assert.throws(() => parseConfig(['--dcr-store-uri=file:///x'], { GOOGLE_CLIENT_ID: 'id' }), /--dcr-store-uri.*--auth=authorization-server/);
    assert.throws(() => parseConfig(['--dcr-verify-url=https://x.example.com'], { GOOGLE_CLIENT_ID: 'id' }), /--dcr-verify-url.*--auth=authorization-server/);
  });

  it('refuses the settings in any other mode, including the default, by argument or environment, and never shows the secret', () => {
    assert.throws(() => parseConfig(['--authorization-server-url=https://auth.example.com'], { GOOGLE_CLIENT_ID: 'id' }, HTTP), /only used with --auth=authorization-server/);
    assert.throws(() => parseConfig(['--auth=loopback-oauth'], { GOOGLE_CLIENT_ID: 'id', TOKEN_EXCHANGE_URL: 'https://auth.example.com/t' }, HTTP), /TOKEN_EXCHANGE_URL is only used with --auth=authorization-server/);
    assert.throws(
      () => parseConfig([], { GOOGLE_CLIENT_ID: 'id', AUTHORIZATION_SERVER_CLIENT_SECRET: 'the-secret-value' }, HTTP),
      (error: unknown) => error instanceof Error && /AUTHORIZATION_SERVER_CLIENT_SECRET/.test(error.message) && !error.message.includes('the-secret-value')
    );
  });

  it('refuses --auth given without a value, and an invalid --auth value', () => {
    assert.throws(() => parseConfig(['--auth'], { GOOGLE_CLIENT_ID: 'id' }, HTTP), /--auth is empty or has no value/);
    assert.throws(() => parseConfig(['--auth=external'], { GOOGLE_CLIENT_ID: 'id' }, HTTP), /Invalid --auth value: "external".*authorization-server/);
  });

  it("does not look at other programs' variables", () => {
    assert.strictEqual(parseConfig([], { GOOGLE_CLIENT_ID: 'id', TOKEN_EXCHANGE_SECRET: 'x', AUTHORIZATION_SERVER_PORT: '1' }, HTTP).auth, 'loopback-oauth');
  });

  it('rejects a non-object transport (such as a v2.6.5 string) with a clear error naming the expected shape', () => {
    for (const bad of ['stdio', 'http', null, { type: 'ws' }] as unknown[]) {
      assert.throws(() => parseConfig([], { GOOGLE_CLIENT_ID: 'id' }, bad as never), /Invalid transport: expected \{ type: 'stdio' \| 'http', port\?: number \}/);
    }
  });
});
