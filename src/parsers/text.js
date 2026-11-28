import { HEADER_RULES } from '../rules/registry.js';
import { isProtectedKey, shouldSkipSecretValue, makePlaceholder, applyCustomTermsSafe } from '../rules/helpers.js';
import { redactInlineText, redactQueryStringInUrl, redactCookiePairs } from '../engine/inline.js';
import { processJsonNode } from './json.js';
import { splitValueAndComment, redactQuotedKeyValue } from './quotes.js';
import { createPemTracker, processPemLine, flushPemTracker } from './pem.js';

const HTTP_REQUEST_LINE_RE = /^((?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)\s+)(\S+)(\s+HTTP\/[12](?:\.\d)?.*)$/i;
const HTTP_RESPONSE_LINE_RE = /^HTTP\/[12](?:\.\d)?\s+\d{3}\b/i;

/**
 * Dedicated HTTP / plain-text processor.
 * Properly handles HTTP request-line relative query strings, Cookie / Set-Cookie / Authorization
 * headers (without mis-parsing them as YAML keys), JSON HTTP bodies, multiline PEM keys,
 * and ad-hoc KEY=VALUE / CLI snippets.
 */
export function processHttpOrPlainText(text, opts, ctx) {
  const lines = text.split(/\r?\n/);
  const result = [];
  const pemTracker = createPemTracker();
  let inHttpMessage = false;
  let seenHeaderLine = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNo = i + 1;

    if (processPemLine(line, lineNo, pemTracker, opts, ctx, result)) {
      continue;
    }

    // Blank line separating HTTP headers from body: check if the remaining body is valid JSON
    if (line.trim() === '' && (inHttpMessage || seenHeaderLine)) {
      result.push(line);
      const restBody = lines.slice(i + 1).join('\n');
      const trimmedBody = restBody.trim();
      if (trimmedBody && ((trimmedBody.startsWith('{') && trimmedBody.endsWith('}')) || (trimmedBody.startsWith('[') && trimmedBody.endsWith(']')))) {
        try {
          const parsedBody = JSON.parse(trimmedBody);
          if (parsedBody !== null && typeof parsedBody === 'object') {
            const sanitized = processJsonNode(parsedBody, 'body', opts, ctx);
            const pretty = trimmedBody.includes('\n');
            result.push(pretty ? JSON.stringify(sanitized, null, 2) : JSON.stringify(sanitized));
            return result.join('\n');
          }
        } catch {
          // Not valid JSON; continue line-by-line processing of the body
        }
      }
      inHttpMessage = false;
      seenHeaderLine = false;
      continue;
    }

    // HTTP Request line: redact query params even on relative targets (/api/items?api_key=...)
    const reqMatch = line.match(HTTP_REQUEST_LINE_RE);
    if (reqMatch) {
      inHttpMessage = true;
      const [, methodPart, target, protoPart] = reqMatch;
      let cleanTarget = target;
      if (opts.urls && target.includes('?')) {
        cleanTarget = redactQueryStringInUrl(target, `L${lineNo}`, opts, ctx);
      }
      cleanTarget = redactInlineText(cleanTarget, `L${lineNo}`, opts, ctx);
      result.push(`${methodPart}${cleanTarget}${protoPart}`);
      continue;
    }

    if (HTTP_RESPONSE_LINE_RE.test(line)) {
      inHttpMessage = true;
      result.push(redactInlineText(line, `L${lineNo}`, opts, ctx));
      continue;
    }

    // Cookie / Set-Cookie headers
    const cookieMatch = line.match(HEADER_RULES.cookieHeaderLine);
    if (cookieMatch) {
      seenHeaderLine = true;
      const [, lead, hName, sep, hVal] = cookieMatch;
      if (!isProtectedKey(hName, opts) && (opts.tokens || opts.keys)) {
        let redactedVal = redactCookiePairs(hVal, `L${lineNo}:${hName}`, opts, ctx);
        redactedVal = applyCustomTermsSafe(redactedVal, `L${lineNo}:${hName}`, opts, ctx);
        result.push(`${lead}${hName}${sep}${redactedVal}`);
      } else {
        result.push(redactInlineText(line, `L${lineNo}`, opts, ctx));
      }
      continue;
    }

    // Authorization / Proxy-Authorization / X-API-Key / X-CSRF-Token / etc.
    const headerMatch = line.match(HEADER_RULES.sensitiveHeaderLine);
    if (headerMatch) {
      seenHeaderLine = true;
      const [, lead, hName, sep, hVal] = headerMatch;
      if (!isProtectedKey(hName, opts) && (opts.tokens || opts.keys)) {
        const authScheme = hVal.match(HEADER_RULES.authSchemePrefix);
        if (authScheme) {
          const [, scheme, cred] = authScheme;
          if (!shouldSkipSecretValue(cred, opts)) {
            const ph = makePlaceholder('SECRET', cred.trim(), opts, ctx);
            ctx.audit.push({
              location: `L${lineNo}:${hName}`,
              rule: `Header ${hName}`,
              detail: `${cred.trim().length} chars → ${ph}`
            });
            result.push(`${lead}${hName}${sep}${scheme}${ph}`);
            continue;
          }
        } else if (!shouldSkipSecretValue(hVal, opts)) {
          const ph = makePlaceholder('SECRET', hVal.trim(), opts, ctx);
          ctx.audit.push({
            location: `L${lineNo}:${hName}`,
            rule: `Header ${hName}`,
            detail: `${hVal.trim().length} chars → ${ph}`
          });
          result.push(`${lead}${hName}${sep}${ph}`);
          continue;
        }
      }
      result.push(redactInlineText(line, `L${lineNo}`, opts, ctx));
      continue;
    }

    // Track generic HTTP header lines (e.g. Host:, Content-Type:, X-Forwarded-For:)
    if (/^[A-Za-z][A-Za-z0-9-]*\s*:\s*/.test(line)) {
      seenHeaderLine = true;
      result.push(redactInlineText(line, `L${lineNo}`, opts, ctx));
      continue;
    }

    // Ad-hoc KEY=VAL lines pasted inside plain text / logs
    const envMatch = line.match(/^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_.-]*)(\s*=\s*)(.*)$/);
    if (envMatch) {
      const [, prefix, key, eqSep, rest] = envMatch;
      const { valPart, trailingComment } = splitValueAndComment(rest);
      const renderedVal = redactQuotedKeyValue(key, valPart, `L${lineNo}:${key}`, opts, ctx);
      const safeComment = trailingComment ? redactInlineText(trailingComment, `L${lineNo} (comment)`, opts, ctx) : '';
      result.push(`${prefix}${key}${eqSep}${renderedVal}${safeComment}`);
      continue;
    }

    result.push(redactInlineText(line, `L${lineNo}`, opts, ctx));
  }

  flushPemTracker(pemTracker, lines.length, opts, ctx, result);
  return result.join('\n');
}
