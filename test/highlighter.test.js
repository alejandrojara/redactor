import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { tokenizeHighlightLine, computeLineDiff } from '../src/ui/highlighter.js';

describe('Visual Highlight Tokenizer & Diff Engine', () => {
  it('tokenizes redacted placeholders (<REDACTED>, [REDACTED_1]) and suspicious values cleanly', () => {
    const line = 'PASS=<REDACTED_1> XML=[REDACTED_COOKIE] MYSTERY=Xq9Lm2Kp8Vw4Zr7Tn1Yb5Hc3Jf6Ds0Qa';
    const tokens = tokenizeHighlightLine(line, ['Xq9Lm2Kp8Vw4Zr7Tn1Yb5Hc3Jf6Ds0Qa']);

    assert.deepEqual(tokens, [
      { type: 'text', value: 'PASS=' },
      { type: 'redacted', value: '<REDACTED_1>' },
      { type: 'text', value: ' XML=' },
      { type: 'redacted', value: '[REDACTED_COOKIE]' },
      { type: 'text', value: ' MYSTERY=' },
      { type: 'suspicious', value: 'Xq9Lm2Kp8Vw4Zr7Tn1Yb5Hc3Jf6Ds0Qa' }
    ]);
  });

  it('never splits redacted placeholders even if a suspicious value is a substring of REDACTED', () => {
    const line = 'SECRET=<REDACTED_1> OTHER=REDACTED_CUSTOM_LITERAL';
    const tokens = tokenizeHighlightLine(line, ['RED']);
    const redactedTokens = tokens.filter((t) => t.type === 'redacted');
    assert.equal(redactedTokens.length, 1);
    assert.equal(redactedTokens[0].value, '<REDACTED_1>');
  });

  it('computes accurate line diffs including collapsed multiline PEM blocks', () => {
    const before = [
      'services:',
      '  app:',
      '    tls_blob: |',
      '      -----BEGIN RSA PRIVATE KEY-----',
      '      SECRET_LINE_1',
      '      SECRET_LINE_2',
      '      -----END RSA PRIVATE KEY-----',
      '    port: 443'
    ].join('\n');

    const after = [
      'services:',
      '  app:',
      '    tls_blob: |',
      '      <REDACTED_PRIVATE_KEY>',
      '    port: 443'
    ].join('\n');

    const diff = computeLineDiff(before, after);
    assert.equal(diff.filter((r) => r.type === 'same').length, 4);
    assert.equal(diff.filter((r) => r.type === 'removed').length, 4);
    assert.equal(diff.filter((r) => r.type === 'added').length, 1);
    assert.equal(diff.find((r) => r.type === 'added').text, '      <REDACTED_PRIVATE_KEY>');
  });

  it('reports zero changed lines when input and output are identical', () => {
    const text = 'TZ=UTC\nPUID=1000';
    const diff = computeLineDiff(text, text);
    assert.equal(diff.length, 2);
    assert.ok(diff.every((r) => r.type === 'same'));
  });
});
