/**
 * Built-in anonymized samples using strictly documentation/fake data:
 *   - RFC 2606 domains (example.com)
 *   - RFC 3849 IPv6 documentation prefix (2001:db8:85a3::1)
 *   - RFC 5737 IPv4 documentation prefix (203.0.113.42)
 *   - Neutral UTC timezone
 */

export const SAMPLES = Object.freeze({
  json: {
    baseName: 'cosmos-sample',
    content: '\uFEFF' + JSON.stringify({
      auths: {
        'https://index.docker.io/v1/': {
          auth: 'ZHVtbXk6c2VjcmV0'
        }
      },
      services: {
        'karakeep-karakeep': {
          container_name: 'karakeep-karakeep',
          image: 'ghcr.io/karakeep-app/karakeep:release',
          environment: [
            'MEILI_ADDR=http://meilisearch:7700',
            'NEXTAUTH_URL=https://karakeep.example.com',
            'NEXTAUTH_SECRET=9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e',
            'OPENAI_API_KEY=sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz',
            'MEILI_MASTER_KEY=superMasterKey2026!',
            'DATABASE_URL=postgresql://admin:superMasterKey2026!@db:5432/karakeep?sslmode=disable&token=abc987654321',
            'TMDB_API=0123456789abcdef9876543210fedcba',
            'TRAKT_API=a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00',
            'HARDCOVER_API=Bearer fakeHardcoverToken998877665544',
            'GROCY_API=https://grocy.example.com/api',
            'AUTH_SETUP_PW=FakeInitialPass2026!',
            'PYTHON_SHA256=fb85a13414b028c49ba18bbd523c2d055a30b56b18b92ce454ea2c51edc656c4',
            'DISABLE_SIGNUPS=true',
            'EMBEDDED_CONFIG={"api_key":"embeddedSecret9988","host":"redis"}',
            'CUSTOM_HEX_UNEXPECTED=9f8e7d6c5b4a39281726354453627180',
            'CUSTOM_MYSTERY_FIELD=Xq9Lm2Kp8Vw4Zr7Tn1Yb5Hc3Jf6Ds0Qa'
          ],
          command: ['--api-key', 'cmdTokenSecret998877', '--port=3000'],
          labels: {
            'org.opencontainers.image.revision': '5123102982a76c3da150c731e62a67c8f4eccb8c'
          },
          ports: ['0.0.0.0:3000:3000/tcp', ':::3000:3000/tcp'],
          restart: 'unless-stopped'
        }
      }
    }, null, 2)
  },
  yaml: {
    baseName: 'docker-compose',
    content: [
      'services:',
      '  gluetun:',
      '    image: qmcgaw/gluetun:latest',
      '    ports:',
      '      - 8081:8081/tcp',
      '    environment:',
      '      - VPN_SERVICE_PROVIDER=windscribe',
      '      - WIREGUARD_PRIVATE_KEY=aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefg=',
      '      - WIREGUARD_PRIVATE_KEY_SECRETFILE=/run/secrets/wg_private_key',
      '      - FILE__PASSWORD=/run/secrets/my_db_pass',
      '      - ALREADY_SAFE=${MY_ENV_SECRET}',
      '      # - PASSWORD=FakeCommentedPass2026',
      '      ### token: 1a2b3c4d5e6f708192a3b4c5d6e7f809',
      '  app:',
      '    image: ghcr.io/example/app:latest',
      '    environment:',
      '      POSTGRES_PASSWORD: "SuperSecretPassword!2026" # note with "quotes"',
      '      DB_URL: "postgres://user:SuperSecretPassword!2026@192.168.1.101:5432/app"',
      '      ENABLE_AUTH: true',
      '      INLINE_FLOW: { DB_PASS: "flowSecret999", PORT: 5432 }',
      '      TLS_BUNDLE: |',
      '        -----BEGIN RSA PRIVATE KEY-----',
      '        MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M',
      '        -----END RSA PRIVATE KEY-----',
      '    labels:',
      '      - "traefik.http.middlewares.auth.basicauth.users=admin:$$2y$$10$$abcdefghijklmnopqrstuv1234567890123456789012345678901"',
      '    command:',
      '      - --password="secret with spaces"',
      '      - --token',
      '      - nextLineSecret123'
    ].join('\n')
  },
  env: {
    baseName: 'stack',
    content: [
      '# Sample environment variables',
      'TZ=UTC',
      'PUID=1000',
      'POSTGRES_PASSWORD="MySecure#Password2026"',
      'export MEILI_MASTER_KEY=masterKey998877',
      'RESTIC_PASSWORD=ultraSecretBackup!',
      'GEOIP_UPDATE_URL=https://download.maxmind.com/app/geoip_download?license_key=XYZ998877&edition=GeoLite2',
      'APP_CONFIG=\'{"api_key":"envJsonSecret11","retries":3}\''
    ].join('\n')
  },
  xml: {
    baseName: 'opnsense-config',
    content: [
      '<?xml version="1.0"?>',
      '<opnsense>',
      '  <!-- Maintenance note: smtp_pass=CommentPass123 from 203.0.113.42 -->',
      '  <system>',
      '    <ssh><passwordauth>1</passwordauth></ssh>',
      '    <user>',
      '      <name>admin</name>',
      '      <password name="root_hash">$2y$10$abcdefghijklmnopqrstuv1234567890123456789012345678901</password>',
      '      <otp_seed>JBSWY3DPEHPK3PXP</otp_seed>',
      '      <apikeys><item><key>apiKey123456</key><secret>apiSecret987654</secret></item></apikeys>',
      '    </user>',
      '  </system>',
      '  <unboundplus><advanced><prefetchkey>1</prefetchkey></advanced></unboundplus>',
      '  <cert><prv><![CDATA[LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t]]></prv></cert>',
      '  <OPNsense>',
      '    <tailscale><preAuthKey>tskey-auth-k1234567890abcdef</preAuthKey></tailscale>',
      '    <geoip><url>https://123456:FakeMaxMindPass@download.maxmind.com/app/geoip_download?license_key=MAXMIND999</url></geoip>',
      '    <custom><item name="smtp_pass">SmtpSecretPass!</item></custom>',
      '    <wan_ipv6>2001:db8:85a3::1</wan_ipv6>',
      '    <lan_ipv6>fe80::1</lan_ipv6>',
      '  </OPNsense>',
      '</opnsense>'
    ].join('\n')
  },
  http: {
    baseName: 'http-trace',
    content: [
      'POST /api/v1/sync?api_key=relQuerySecret123&page=2 HTTP/1.1',
      'Host: homelab.example.com',
      'Authorization: Basic YTpibA==',
      'X-CSRF-Token: csrfVal990011',
      'Cookie: session_id=cookieSecretAAA; prefs=dark; Path=/; HttpOnly; Secure',
      'Set-Cookie: sid=setCookieSecretBBB; Max-Age=3600; SameSite=Strict; HttpOnly',
      'X-Forwarded-For: 203.0.113.55',
      'Content-Type: application/json',
      '',
      '{"service":"sync-agent","webhook_secret":"bodyWebhookSecret44","retries":3}'
    ].join('\n')
  }
});
