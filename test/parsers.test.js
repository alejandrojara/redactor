import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { redactContent, detectFormat } from '../src/engine/index.js';
import { nodeXmlImpl } from './helpers/node-xml-dom.js';

const xmlDeps = { xmlImpl: nodeXmlImpl };

describe('Format Detection & Parser Edge Cases', () => {
  it('strips UTF-8 BOM before detecting and parsing JSON', () => {
    const raw = '\uFEFF{"password":"secretValue123","port":8080}';
    const res = redactContent(raw);
    assert.equal(res.formatCode, 'json');
    assert.equal(res.warnings.length, 0);
    assert.ok(!res.output.includes('secretValue123'));
    assert.ok(res.output.includes('"port": 8080'));
  });

  it('redacts short Base64 values under exact "auth" key (e.g. ~/.docker/config.json) without touching AUTH_MODE', () => {
    const raw = JSON.stringify({
      auths: { 'ghcr.io': { auth: 'dXNlcjpwdw==' } },
      AUTH_MODE: 'local',
      ENABLE_AUTH: 'true'
    });
    const res = redactContent(raw);
    assert.ok(!res.output.includes('dXNlcjpwdw=='));
    assert.ok(res.output.includes('"auth": "<REDACTED>"'));
    assert.ok(res.output.includes('"AUTH_MODE": "local"'));
    assert.ok(res.output.includes('"ENABLE_AUTH": "true"'));
  });

  it('redacts multiline PEM private keys under non-sensitive keys in YAML and preserves public certs', () => {
    const yaml = [
      'services:',
      '  proxy:',
      '    data_blob: |',
      '      -----BEGIN RSA PRIVATE KEY-----',
      '      MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M',
      '      SecondLineOfSecretPrivateKeyMaterial1234567890==',
      '      -----END RSA PRIVATE KEY-----',
      '    public_cert: |',
      '      -----BEGIN CERTIFICATE-----',
      '      MIIDPublicCertDataThatShouldStayIntact123456==',
      '      -----END CERTIFICATE-----',
      '    port: 443'
    ].join('\n');

    const res = redactContent(yaml);
    assert.ok(!res.output.includes('MIIEowIBAAKCAQEA'));
    assert.ok(!res.output.includes('SecondLineOfSecretPrivateKeyMaterial'));
    assert.ok(res.output.includes('      <REDACTED_PRIVATE_KEY>'));
    assert.ok(res.output.includes('-----BEGIN CERTIFICATE-----'));
    assert.ok(res.output.includes('port: 443'));
  });

  it('redacts multiline PEM private keys inside .env files even under non-sensitive keys', () => {
    const env = [
      'APP_NAME=homelab',
      'CUSTOM_BLOB="-----BEGIN OPENSSH PRIVATE KEY-----',
      'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAlw',
      '-----END OPENSSH PRIVATE KEY-----"',
      'PORT=8080'
    ].join('\n');

    const res = redactContent(env);
    assert.equal(res.formatCode, 'env');
    assert.ok(!res.output.includes('b3BlbnNzaC1rZXktdjE'));
    assert.ok(res.output.includes('CUSTOM_BLOB="<REDACTED_PRIVATE_KEY>"'));
    assert.ok(res.output.includes('PORT=8080'));
  });

  it('correlates identical YAML multiline sensitive blocks properly in correlated mode', () => {
    const yaml = [
      'secret_a: |',
      '  sharedLineOne',
      '  sharedLineTwo',
      'secret_b: |',
      '  sharedLineOne',
      '  sharedLineTwo',
      'secret_c: |',
      '  differentLine'
    ].join('\n');

    const res = redactContent(yaml, { correlated: true });
    assert.ok(res.output.includes('secret_a: |\n  <REDACTED_1>'));
    assert.ok(res.output.includes('secret_b: |\n  <REDACTED_1>'));
    assert.ok(res.output.includes('secret_c: |\n  <REDACTED_2>'));
  });

  it('redacts YAML flow mappings and flow sequences while preserving non-secret keys and comments', () => {
    const yaml = [
      'services:',
      '  app:',
      '    environment: { DB_PASS: "flowPass#123", NODE_ENV: "production", NESTED: { api_key: nestedSecret99 } } # keep note',
      '    command: ["--api-key", "seqSecret456", "--port=3000"]'
    ].join('\n');

    const res = redactContent(yaml);
    assert.ok(!res.output.includes('flowPass#123'));
    assert.ok(!res.output.includes('nestedSecret99'));
    assert.ok(!res.output.includes('seqSecret456'));
    assert.ok(res.output.includes('DB_PASS: "<REDACTED>"'));
    assert.ok(res.output.includes('NODE_ENV: "production"'));
    assert.ok(res.output.includes('api_key: <REDACTED>'));
    assert.ok(res.output.includes('"--api-key", "<REDACTED>", "--port=3000"'));
    assert.ok(res.output.includes('# keep note'));
  });

  it('redacts JSON objects embedded inside string values across .env, YAML, and JSON', () => {
    const env = [
      `CONFIG_SINGLE='{"api_key":"secretSingle1","port":8080}'`,
      `CONFIG_DOUBLE="{\\"db_password\\":\\"secretDouble2\\",\\"host\\":\\"db\\"}"`
    ].join('\n');

    const envRes = redactContent(env);
    assert.ok(!envRes.output.includes('secretSingle1'));
    assert.ok(!envRes.output.includes('secretDouble2'));
    assert.ok(envRes.output.includes(`CONFIG_SINGLE='{"api_key":"<REDACTED>","port":8080}'`));
    assert.ok(envRes.output.includes(`CONFIG_DOUBLE="{\\"db_password\\":\\"<REDACTED>\\",\\"host\\":\\"db\\"}"`));

    // Verify idempotency on double-quoted escaped JSON
    const secondPass = redactContent(envRes.output);
    assert.equal(secondPass.output, envRes.output);
  });

  it('redacts XML comments (nodeType === 8) both inside elements and at document root level using [REDACTED]', () => {
    const xml = [
      '<?xml version="1.0"?>',
      '<!-- Root note: smtp_pass=RootPass123 email admin@example.com -->',
      '<opnsense>',
      '  <!-- Inner note: https://u:InnerPass456@gw.example.com/hook?api_key=InnerKey789 IP 203.0.113.10 -->',
      '  <system><hostname>fw01</hostname></system>',
      '</opnsense>'
    ].join('\n');

    const res = redactContent(xml, { emails: true, publicIps: true }, xmlDeps);
    assert.equal(res.formatCode, 'xml');
    assert.ok(!res.output.includes('RootPass123'));
    assert.ok(!res.output.includes('admin@example.com'));
    assert.ok(!res.output.includes('InnerPass456'));
    assert.ok(!res.output.includes('InnerKey789'));
    assert.ok(!res.output.includes('203.0.113.10'));
    assert.ok(res.output.includes('[REDACTED]'));
    assert.ok(res.output.includes('[REDACTED_EMAIL]'));
    assert.ok(res.output.includes('[REDACTED_IP]'));
    assert.ok(!res.output.includes('&lt;REDACTED'));
    assert.ok(res.output.includes('<hostname>fw01</hostname>'));
  });

  it('never degrades malformed XML to text/html and preserves tag case on fallback', () => {
    const brokenXml = '<OPNsense><preAuthKey>tskey-auth-k1234567890abcdef</preAuthKey><unclosed></OPNsense>';
    const res = redactContent(brokenXml, {}, xmlDeps);
    assert.equal(res.formatCode, 'xml-fallback');
    assert.equal(res.warnings.length, 1);
    assert.ok(!res.output.includes('tskey-auth-k1234567890abcdef'));
    assert.ok(res.output.includes('<OPNsense>'));
  });

  it('redacts HTTP Cookie, Set-Cookie, short Basic Authorization, and relative query strings', () => {
    const http = [
      'GET /api/v1/export?token=queryTok999&format=json HTTP/1.1',
      'Host: app.example.com',
      'Authorization: Basic YTpibA==',
      'Cookie: session=sessSecret11; csrftoken=csrfSecret22; Path=/; HttpOnly',
      'Set-Cookie: auth_sid=setSecret33; Max-Age=3600; Secure; SameSite=Lax'
    ].join('\n');

    assert.equal(detectFormat(http), 'text');
    const res = redactContent(http);
    assert.ok(!res.output.includes('queryTok999'));
    assert.ok(!res.output.includes('YTpibA=='));
    assert.ok(!res.output.includes('sessSecret11'));
    assert.ok(!res.output.includes('csrfSecret22'));
    assert.ok(!res.output.includes('setSecret33'));
    assert.ok(res.output.includes('GET /api/v1/export?token=<REDACTED>&format=json HTTP/1.1'));
    assert.ok(res.output.includes('Authorization: Basic <REDACTED>'));
    assert.ok(res.output.includes('Cookie: session=<REDACTED_COOKIE>; csrftoken=<REDACTED_COOKIE>; Path=/; HttpOnly'));
    assert.ok(res.output.includes('Set-Cookie: auth_sid=<REDACTED_COOKIE>; Max-Age=3600; Secure; SameSite=Lax'));
  });

  it('does not falsely redact plain prose like "Basic authentication" in comments', () => {
    const yaml = '# Basic authentication enabled for local dashboard\nENABLE_AUTH: true';
    const res = redactContent(yaml);
    assert.equal(res.output, yaml);
    assert.equal(res.audit.length, 0);
  });

  it('respects protectedFields (case/separator insensitive) and ignoredWords', () => {
    const env = [
      'API_KEY=keep_me_because_protected',
      'DB_PASSWORD=dummy_local_password',
      'REAL_SECRET=must_be_redacted'
    ].join('\n');

    const res = redactContent(env, {
      protectedFields: ['apiKey'],
      ignoredWords: ['dummy_local_password']
    });

    assert.ok(res.output.includes('API_KEY=keep_me_because_protected'));
    assert.ok(res.output.includes('DB_PASSWORD=dummy_local_password'));
    assert.ok(res.output.includes('REAL_SECRET=<REDACTED>'));
    assert.ok(!res.output.includes('must_be_redacted'));
  });
});
