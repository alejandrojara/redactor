/**
 * Declarative rule registry for Homelab Redactor.
 *
 * Organized by detection layer:
 *   - Layer 1: Key-name classification (sensitive keys, safe exclusions, secret file paths)
 *   - Layer 2: Value signatures & inline context (URLs, HTTP headers, cookies, CLI flags, tokens, PEM, hashes)
 *   - Layer 3: Non-destructive entropy & hex candidate heuristics
 */

export const PLACEHOLDER_RULES = Object.freeze({
  tokenSplit: /(<REDACTED(?:_[A-Z0-9-]+)*>|\[REDACTED(?:_[A-Z0-9-]+)*\])/gi,
  alreadyRedacted: /^(?:<REDACTED(?:_[A-Z0-9-]+)*>|\[REDACTED(?:_[A-Z0-9-]+)*\]|\*{2,3}REDACTED(?:_[A-Z0-9-]+)*\*{2,3}|REDACTED|CHANGEME|YOUR_[A-Z0-9_]+|TU_[A-Z0-9_]+|xxx+)$/i,
  envRef: /^\$\{?[A-Za-z_][A-Za-z0-9_]*(?::?[-+?][^}]*)?\}?$/,
  safeLiterals: /^(?:true|false|yes|no|on|off|null|none|enabled|disabled|auto|default|production|development|localhost|\d{1,6})$/i
});

export const SAFE_KEY_RULES = Object.freeze({
  id: 'safe_key_names',
  description: 'Non-secret configuration keys containing substrings like auth, api, key, pass, tls, or cookie.',
  exactSafe: /^(?:NEXTAUTH_URL(?:_INTERNAL)?|AUTH_URL|AUTH_MODE|AUTH_TYPE|AUTH_METHOD|AUTH_ENABLED|AUTH_PROVIDER|AUTH_HEADER|DISABLE_AUTH|ENABLE_AUTH|NO_AUTH|ENABLE_API|DISABLE_API|ALLOW_API|USE_API|EXPOSE_API|PUBLIC_API|LOCAL_API|REST_API|GRAPHQL_API|SWAGGER_API|DEBUG_API|KEY_TYPE|KEY_SIZE|KEY_ALGO|KEY_FORMAT|KEY_LENGTH|TOKEN_TTL|TOKEN_EXPIR[A-Z_]*|TOKEN_TYPE|PASSWORD_MIN_LENGTH|PASSWORD_HASH[A-Z_]*|PASSWORDAUTH|PREFETCHKEY|AUTHTOTLS|TLSDNSPROPAGATIONTIMEOUT|TLS_ENABLED|TLS_VERIFY|TLS_MODE|TLS_VERSION|SSL_MODE|USE_TLS|FORCE_TLS|COOKIE_DOMAIN|COOKIE_SECURE|COOKIE_SAMESITE|COOKIE_PATH|PUBLIC_KEY|SSH_PUBLIC_KEY|PGID|PUID|PORT|TZ|HOSTNAME|NODE_ENV|PATH|HOME|TERM|PS1|VIRTUAL_ENV|SERVER_VERSION|NODE_VERSION|YARN_VERSION|S6_[A-Z0-9_]+)$/i,
  secretFileKey: /(?:^FILE__|_(?:SECRETFILE|KEYFILE|PASSFILE|PASSWORD_FILE|TOKEN_FILE|SECRET_FILE|CREDENTIAL_FILE|FILE|PATH|DIR)$)/i,
  filePathValue: /^(?:\/(?:run\/secrets|etc|var|opt|srv|config|data|secrets|home|mnt|root)\/|\.\.?\/.*(?:secret|key|pass|cred))/i
});

export const SENSITIVE_KEY_RULES = Object.freeze({
  id: 'sensitive_key_names',
  layer: 1,
  description: 'Key names indicating secrets across Docker Compose, Cosmos Cloud, .env, OPNsense XML, and HTTP configs.',
  exact: /^(?:prv|tls|key|pass|pwd|pw|salt|pepper|community|shadow|crypt|auth|cookie|set-cookie|authorization|proxy-authorization)$/i,
  pattern: /(?:password|passwd|passphrase|secret|token|apikey|api_key|api-key|apikeys|access_key|access-key|private_key|private-key|privkey|priv_key|preshared_key|preshared-key|preshared|psk|master_key|master-key|signing_key|encryption_key|encrypt_key|client_secret|webhook_secret|session_secret|cookie_secret|jwt_secret|auth_key|authkey|preauthkey|preauth_key|enroll_key|lapi_key|bouncer_key|app_key|license_key|licence_key|bot_token|webhook_url|webhook|credential|credentials|otp_seed|totp_secret|mfa_secret|recovery_code|hmac|bearer|dsn|connection_string|conn_str|db_pwd|smtp_pwd|mail_pwd|mysql_pwd|pgpassword|wg_private|wireguard_private|wireguard_preshared|ts_authkey|cf_api|cf_dns_api|aws_secret|openai_api|anthropic_api|gemini_api|grocy_api|ha_token|hass_token|long_lived_token|ddnsdomainkey|authorizedkeys|authorized_keys|shared_key|gdrivepassword|admin_password|mon_password|restic_password|borg_passphrase|htpasswd|basicauth|basic_auth|csrf|xsrf)/i,
  trailingSuffix: /(?:^|[_-])(?:pwd|pw|pass|key|api|pat|prv|salt|pepper|creds?)$/i,
  apiSuffix: /(?:^|[_-])api$/i,
  safeTrailingExclusions: /^(?:public_key|ssh_public_key|key_id|primary_key|foreign_key|sort_key|group_key|bypass|compass|prefetchkey|hotkey|shortcut_key|cache_key|partition_key|routing_key)$/i,
  falsePositives: [
    'NEXTAUTH_URL=https://app.example.com',
    'ENABLE_AUTH=true',
    'GROCY_API=https://grocy.example.com/api (handled as endpoint URL, not opaque token)',
    'WIREGUARD_PRIVATE_KEY_SECRETFILE=/run/secrets/wg_private_key',
    '<passwordauth>1</passwordauth>',
    '<prefetchkey>1</prefetchkey>'
  ]
});

export const HEADER_RULES = Object.freeze({
  sensitiveHeaderLine: /^(\s*)(Authorization|Proxy-Authorization|X-API-Key|Api-Key|X-Auth-Token|X-CSRF-Token|X-XSRF-Token|CSRF-Token|X-Access-Token)(\s*:\s*)(.+)$/i,
  cookieHeaderLine: /^(\s*)(Cookie|Set-Cookie)(\s*:\s*)(.+)$/i,
  cookieKey: /^(?:cookie|set-cookie)$/i,
  authHeaderKey: /^(?:authorization|proxy-authorization)$/i,
  cookieAttribute: /^(?:path|domain|expires|max-age|secure|httponly|samesite|priority|partitioned)$/i,
  authSchemePrefix: /^((?:Bearer|Basic|Token|Digest|ApiKey)\s+)(.+)$/i,
  authSchemeInline: /(\b(?:Bearer|Basic)\s+)([A-Za-z0-9._~+/=-]{12,})/g
});

export const CLI_FLAG_RULES = Object.freeze({
  sensitiveFlagName: /^--(?:password|passwd|pass|token|api-key|apikey|secret|master-key|auth-token|authkey|preauthkey|private-key|client-secret|webhook-secret|license-key|access-key|secret-key|signing-key|encryption-key|passphrase)$/i,
  inlineFlag: /(--(?:password|passwd|pass|token|api-key|apikey|secret|master-key|auth-token|authkey|preauthkey|private-key|client-secret|webhook-secret|license-key|access-key|secret-key|signing-key|encryption-key|passphrase)(?:=|\s+))(?:"([^"]+)"|'([^']+)'|([^\s"',\]]+))/gi
});

export const QUERY_PARAM_RULES = Object.freeze({
  sensitiveParam: /^(?:api[_-]?key|apikey|token|access[_-]?token|refresh[_-]?token|id[_-]?token|auth|auth[_-]?token|authkey|secret|client[_-]?secret|key|license[_-]?key|licence[_-]?key|password|passwd|pwd|pass|sig|signature|x-api-key|csrf|xsrf|csrf[_-]?token|session|sid|jwt|webhook[_-]?secret|code)$/i
});

export const PEM_RULES = Object.freeze({
  beginLine: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/,
  endLine: /-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/,
  inlineBlock: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/g
});

export const VALUE_SIGNATURE_RULES = Object.freeze([
  {
    id: 'pem_private_key',
    name: 'PEM Private Key',
    category: 'PRIVATE_KEY',
    layer: 2,
    priority: 10,
    pattern: PEM_RULES.inlineBlock,
    description: 'Matches PEM and PGP private key blocks without matching public certificates or public keys.',
    falsePositives: ['-----BEGIN CERTIFICATE-----', '-----BEGIN PUBLIC KEY-----']
  },
  {
    id: 'openai_anthropic_token',
    name: 'OpenAI / Anthropic Token',
    category: 'SECRET',
    layer: 2,
    priority: 20,
    pattern: /\bsk-(?:proj-|svcacct-|ant-[a-z0-9]+-)?[A-Za-z0-9_-]{20,}\b/g,
    description: 'Matches OpenAI and Anthropic secret API keys.',
    falsePositives: ['sk-short']
  },
  {
    id: 'github_token',
    name: 'GitHub Token',
    category: 'SECRET',
    layer: 2,
    priority: 30,
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    description: 'Matches classic and fine-grained GitHub personal access and OAuth tokens.',
    falsePositives: ['ghp_short']
  },
  {
    id: 'google_api_key',
    name: 'Google API Key',
    category: 'SECRET',
    layer: 2,
    priority: 40,
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    description: 'Matches Google Cloud / Maps / Firebase API keys.',
    falsePositives: []
  },
  {
    id: 'aws_access_key',
    name: 'AWS Access Key',
    category: 'SECRET',
    layer: 2,
    priority: 50,
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    description: 'Matches AWS IAM access key IDs.',
    falsePositives: []
  },
  {
    id: 'tailscale_auth_key',
    name: 'Tailscale Auth Key',
    category: 'SECRET',
    layer: 2,
    priority: 60,
    pattern: /\btskey-[a-z]+-[A-Za-z0-9_-]{10,}\b/g,
    description: 'Matches Tailscale pre-auth and API keys.',
    falsePositives: []
  },
  {
    id: 'stripe_key',
    name: 'Stripe Key',
    category: 'SECRET',
    layer: 2,
    priority: 70,
    pattern: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/g,
    description: 'Matches Stripe secret and restricted keys.',
    falsePositives: ['pk_live_... (publishable keys are ignored)']
  },
  {
    id: 'slack_token',
    name: 'Slack Token',
    category: 'SECRET',
    layer: 2,
    priority: 80,
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    description: 'Matches Slack bot, user, and app tokens.',
    falsePositives: []
  },
  {
    id: 'sendgrid_key',
    name: 'SendGrid Key',
    category: 'SECRET',
    layer: 2,
    priority: 90,
    pattern: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g,
    description: 'Matches SendGrid API keys.',
    falsePositives: []
  },
  {
    id: 'discord_webhook',
    name: 'Discord Webhook',
    category: 'WEBHOOK',
    layer: 2,
    priority: 100,
    pattern: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+/g,
    description: 'Matches Discord webhook URLs including token segment.',
    falsePositives: []
  },
  {
    id: 'telegram_bot_token',
    name: 'Telegram Bot Token',
    category: 'SECRET',
    layer: 2,
    priority: 110,
    pattern: /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g,
    description: 'Matches Telegram Bot API tokens.',
    falsePositives: []
  },
  {
    id: 'jwt_token',
    name: 'JWT Token',
    category: 'JWT',
    layer: 2,
    priority: 120,
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    description: 'Matches three-segment JSON Web Tokens.',
    falsePositives: []
  },
  {
    id: 'password_hash',
    name: 'Password Hash (bcrypt / apr1 / argon2 / crypt)',
    category: 'HASH',
    layer: 2,
    priority: 130,
    pattern: /(?:\$\$?2[aby]\$\$?\d{2}\$\$?[./A-Za-z0-9]{53}|\$\$?apr1\$\$?[./A-Za-z0-9$]{20,}|\$\$?argon2(?:id|i|d)\$\$?v=\d+\$\$?m=\d+,t=\d+,p=\d+\$\$?[A-Za-z0-9+/=]+\$\$?[A-Za-z0-9+/=]+|\$\$?[56]\$\$?(?:rounds=\d+\$\$?)?[./A-Za-z0-9]{8,16}\$\$?[./A-Za-z0-9]{43,86})/g,
    description: 'Matches bcrypt, Apache apr1, Argon2, and SHA-256/SHA-512 crypt hashes (including Traefik $$ escaping).',
    falsePositives: []
  }
].sort((a, b) => a.priority - b.priority));

export const NETWORK_IDENTITY_RULES = Object.freeze({
  urlCredTest: /[a-z][a-z0-9+.-]*:\/\/[^\/\s:@]*:[^\/\s@]+@/i,
  urlCred: /([a-z][a-z0-9+.-]*:\/\/)([^\/\s:@]*):([^\/\s@]+)@/gi,
  urlWithQuery: /\b[a-z][a-z0-9+.-]*:\/\/(?:<REDACTED[^>]*>|\[REDACTED[^\]]*\]|[^\s"'<>])+?\?(?:<REDACTED[^>]*>|\[REDACTED[^\]]*\]|[^\s"'<>)\]},])+/gi,
  email: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  ipv4: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g,
  ipv6Candidate: /(^|[^0-9A-Fa-f:])([0-9A-Fa-f:]{4,39})(?![0-9A-Fa-f:])/g
});

export const ENTROPY_RULES = Object.freeze({
  minLength: 20,
  maxLength: 256,
  genericThreshold: 3.9,
  hexThreshold: 3.25,
  pureHexPattern: /^[0-9a-f]{32,128}$/i,
  nonSecretHashLocation: /(?:sha256|sha512|sha1|md5|checksum|digest|revision|ref\.name|commit|etag|fingerprint|build_id|image_id|partuuid)/i,
  ignoredValuePrefixes: /^(?:https?:\/\/|\/|\.\/|ghcr\.io|lscr\.io|docker\.io|gcr\.io|quay\.io|sha256:)/i,
  uuidPattern: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
});
