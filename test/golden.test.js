import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { redactContent } from '../src/engine/index.js';
import { nodeXmlImpl } from './helpers/node-xml-dom.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixturesDir = path.join(__dirname, 'fixtures');
const xmlDeps = { xmlImpl: nodeXmlImpl };

function readFixture(name) {
  return fs.readFileSync(path.join(fixturesDir, name), 'utf8');
}

describe('Golden Fixture Regression Suite', () => {
  const cases = [
    {
      file: 'cosmos.json',
      expectedFormat: 'json',
      prependBom: true,
      opts: { emails: true, publicIps: true },
      mustRedact: [
        'ZHVtbXk6c2VjcmV0',
        '9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e',
        'sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz',
        'superMasterKey2026!',
        'abc987654321',
        '0123456789abcdef9876543210fedcba',
        'a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00',
        'fakeHardcoverToken998877665544',
        'FakeInitialPass2026!',
        'embeddedJsonSecret99',
        'cmdTokenSecret998877',
        'jsonCookieVal9988',
        'YTpibA=='
      ],
      mustPreserve: [
        'ghcr.io/karakeep-app/karakeep:release',
        'https://karakeep.example.com',
        'https://grocy.example.com/api',
        'fb85a13414b028c49ba18bbd523c2d055a30b56b18b92ce454ea2c51edc656c4',
        '5123102982a76c3da150c731e62a67c8f4eccb8c',
        '0.0.0.0:3000:3000/tcp',
        ':::3000:3000/tcp',
        'DISABLE_SIGNUPS=true',
        'ENABLE_AUTH=true',
        '--port=3000',
        'Bearer <REDACTED'
      ],
      expectedSuspicious: [
        '9f8e7d6c5b4a39281726354453627180',
        'Xq9Lm2Kp8Vw4Zr7Tn1Yb5Hc3Jf6Ds0Qa'
      ]
    },
    {
      file: 'docker-compose.yml',
      expectedFormat: 'yaml',
      opts: { emails: true, publicIps: true },
      mustRedact: [
        'aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefg=',
        'CommentedSecret2026',
        '1a2b3c4d5e6f708192a3b4c5d6e7f809',
        'SuperSecretPassword!2026',
        'yamlEmbeddedSecret42',
        'flowSecret999',
        'flowBareSecret88',
        'MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn',
        'multilineSecretValueLine1',
        'abcdefghijklmnopqrstuv1234567890123456789012345678901',
        'secret with spaces',
        'nextLineSecret123',
        'flowSeqSecret777'
      ],
      mustPreserve: [
        'qmcgaw/gluetun:latest',
        '8081:8081/tcp',
        '/run/secrets/wg_private_key',
        '/run/secrets/my_db_pass',
        '${MY_ENV_SECRET}',
        '192.168.1.101:5432/app',
        'ENABLE_AUTH: true',
        'AUTH_MODE: "local"',
        'PORT: 5432',
        '# note with "quotes"',
        '# flow comment',
        '--port=8080'
      ],
      expectedSuspicious: []
    },
    {
      file: 'stack.env',
      expectedFormat: 'env',
      opts: { emails: true, publicIps: true },
      mustRedact: [
        'MySecure#Password2026',
        'masterKey998877',
        'ultraSecretBackup!',
        'XYZ998877',
        'envJsonSecret11',
        'envEscapedSecret22',
        'commentedEnvToken555',
        'MHcCAQEEIJ2K3L4M5N6O7P8Q9R0S1T2U3V4W5X6Y7Z8A9B0C'
      ],
      mustPreserve: [
        'TZ=UTC',
        'PUID=1000',
        'PGID=1000',
        'ENABLE_API=true',
        'edition=GeoLite2',
        '"retries":3',
        '\\"host\\":\\"db\\"'
      ],
      expectedSuspicious: []
    },
    {
      file: 'opnsense-config.xml',
      expectedFormat: 'xml',
      opts: { emails: true, publicIps: true },
      mustRedact: [
        'RootCommentSecret1',
        '203.0.113.42',
        'admin@example.com',
        'CommentPass99',
        'CommentTok88',
        '$2y$10$abcdefghijklmnopqrstuv1234567890123456789012345678901',
        'JBSWY3DPEHPK3PXP',
        'apiKey123456',
        'apiSecret987654',
        'LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t',
        'tskey-auth-k1234567890abcdef',
        'MaxMindFakePass',
        'MAXMIND999',
        'SmtpSecretPass!',
        '2001:db8:85a3::1'
      ],
      mustPreserve: [
        '<passwordauth>1</passwordauth>',
        '<prefetchkey>1</prefetchkey>',
        '<name>admin</name>',
        '<OPNsense>',
        '<lan_ipv6>fe80::1</lan_ipv6>',
        '[REDACTED]'
      ],
      expectedSuspicious: []
    },
    {
      file: 'http-trace.txt',
      expectedFormat: 'text',
      opts: { emails: true, publicIps: true },
      mustRedact: [
        'relQuerySecret123',
        'YTpibA==',
        'eyJhbGciOiJIUzI1NiJ9',
        'headerApiKey7788',
        'csrfVal990011',
        'cookieSecretAAA',
        'setCookieSecretBBB',
        '203.0.113.55',
        'bodyWebhookSecret44'
      ],
      mustPreserve: [
        'POST /api/v1/sync?api_key=<REDACTED',
        '&page=2 HTTP/1.1',
        'Host: homelab.example.com',
        'Authorization: Basic <REDACTED',
        'Path=/; HttpOnly; Secure',
        'Max-Age=3600; SameSite=Strict; HttpOnly',
        '"service": "sync-agent"',
        '"retries": 3'
      ],
      expectedSuspicious: []
    }
  ];

  for (const tc of cases) {
    it(`${tc.file}: zero secret leaks, zero false positives, and strict idempotency (normal + correlated)`, () => {
      const raw = (tc.prependBom ? '\uFEFF' : '') + readFixture(tc.file);

      // 1. Normal mode
      const pass1 = redactContent(raw, { ...tc.opts, correlated: false }, xmlDeps);
      assert.equal(pass1.formatCode, tc.expectedFormat);
      assert.equal(pass1.warnings.length, 0);

      for (const secret of tc.mustRedact) {
        assert.ok(
          !pass1.output.includes(secret),
          `[${tc.file}] Secret leaked in normal mode: "${secret}"`
        );
      }

      for (const safe of tc.mustPreserve) {
        assert.ok(
          pass1.output.includes(safe),
          `[${tc.file}] Technical config was unexpectedly altered (missing "${safe}")`
        );
      }

      for (const susp of tc.expectedSuspicious) {
        assert.ok(
          pass1.suspicious.some((s) => s.rawValue === susp),
          `[${tc.file}] Expected entropy alert for "${susp}"`
        );
      }

      // Ensure PYTHON_SHA256 and org.opencontainers.image.revision are NOT flagged as suspicious
      assert.ok(
        !pass1.suspicious.some((s) => /PYTHON_SHA256|image\.revision/i.test(s.location)),
        `[${tc.file}] Known non-secret hash was falsely flagged as suspicious`
      );

      // Strict idempotency (normal mode): redact(redact(x)) === redact(x)
      const pass2 = redactContent(pass1.output, { ...tc.opts, correlated: false }, xmlDeps);
      assert.equal(pass2.output, pass1.output, `[${tc.file}] Normal mode is not idempotent!`);
      assert.equal(pass2.audit.length, 0, `[${tc.file}] Second pass should perform 0 additional redactions`);

      // 2. Correlated mode
      const corr1 = redactContent(raw, { ...tc.opts, correlated: true }, xmlDeps);
      for (const secret of tc.mustRedact) {
        assert.ok(
          !corr1.output.includes(secret),
          `[${tc.file}] Secret leaked in correlated mode: "${secret}"`
        );
      }

      // Strict idempotency (correlated mode): redact(redact(x)) === redact(x)
      const corr2 = redactContent(corr1.output, { ...tc.opts, correlated: true }, xmlDeps);
      assert.equal(corr2.output, corr1.output, `[${tc.file}] Correlated mode is not idempotent!`);
      assert.equal(corr2.audit.length, 0, `[${tc.file}] Correlated second pass should perform 0 additional redactions`);
    });
  }

  it('contains zero personal ISP prefixes or personal timezone strings in fixtures', () => {
    for (const file of fs.readdirSync(fixturesDir)) {
      const content = readFixture(file);
      assert.ok(!content.includes('2a02:9141:'), `Personal IPv6 ISP prefix found in ${file}`);
      assert.ok(!content.includes('Atlantic/Canary'), `Personal timezone found in ${file}`);
    }
  });
});
