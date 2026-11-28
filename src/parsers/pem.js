import { PEM_RULES } from '../rules/registry.js';
import { isProtectedKey, makePlaceholder } from '../rules/helpers.js';
import { redactInlineText } from '../engine/inline.js';

const PEM_META_HEADER_RE = /^(?:Proc-Type|DEK-Info|Version|Comment|Charset|Hash|MessageID)\s*:/i;
// Strict Base64 line (padding = only at end) or OpenPGP CRC24 (=xxxx)
const PEM_BASE64_BODY_RE = /^(?:[A-Za-z0-9+/]+={0,2}|=[A-Za-z0-9+/]{4})$/;

export function createPemTracker() {
  return {
    active: false,
    startLineNo: 0,
    prefixBeforeBegin: '',
    originalBeginLine: '',
    rawLines: [],
    hasBodyContent: false,
    isCommented: false
  };
}

function resetTracker(tracker) {
  tracker.active = false;
  tracker.startLineNo = 0;
  tracker.prefixBeforeBegin = '';
  tracker.originalBeginLine = '';
  tracker.rawLines = [];
  tracker.hasBodyContent = false;
  tracker.isCommented = false;
}

function classifyPemBodyLine(line, isCommented) {
  const stripped = (isCommented ? line.replace(/^\s*(?:#+\s*|;+\s*)?/, '') : line).trim();
  if (!stripped) return 'empty';
  if (PEM_META_HEADER_RE.test(stripped)) return 'header';
  if (PEM_BASE64_BODY_RE.test(stripped)) return 'base64';
  return 'other';
}

function flushActiveTracker(tracker, endLineNo, opts, ctx, result) {
  if (!tracker.hasBodyContent) {
    // Lone BEGIN marker (e.g. a prose comment mentioning -----BEGIN RSA PRIVATE KEY-----)
    result.push(redactInlineText(tracker.originalBeginLine, `L${tracker.startLineNo}`, opts, ctx));
    resetTracker(tracker);
    return;
  }

  const fullPem = tracker.rawLines.join('\n').trim();
  const ph = makePlaceholder('PRIVATE_KEY', fullPem, opts, ctx);
  ctx.audit.push({
    location: `L${tracker.startLineNo}-L${endLineNo}${tracker.isCommented ? ' (comment)' : ''}`,
    rule: 'PEM Private Key (unterminated)',
    detail: `${fullPem.length} chars → ${ph}`
  });
  result.push(`${tracker.prefixBeforeBegin}${ph}`);
  resetTracker(tracker);
}

/**
 * Stateful multiline PEM private-key detector for line-oriented formats (YAML, .env, HTTP/text).
 * Catches PEM private keys even under non-sensitive keys or inside commented blocks, while
 * safely aborting if a lone BEGIN marker appears in a comment without PEM body lines.
 * Returns true if the current line was consumed by the PEM state machine.
 */
export function processPemLine(line, lineNo, tracker, opts, ctx, result) {
  if (tracker.active) {
    const endMatch = PEM_RULES.endLine.exec(line);
    if (endMatch) {
      const endAfter = endMatch.index + endMatch[0].length;
      tracker.rawLines.push(line.slice(0, endAfter).replace(/^\s*(?:#+\s*|;+\s*)?/, ''));
      const suffixAfterEnd = line.slice(endAfter);
      const fullPem = tracker.rawLines.join('\n').trim();
      const ph = makePlaceholder('PRIVATE_KEY', fullPem, opts, ctx);
      ctx.audit.push({
        location: `L${tracker.startLineNo}-L${lineNo}${tracker.isCommented ? ' (comment)' : ''}`,
        rule: 'PEM Private Key',
        detail: `${fullPem.length} chars → ${ph}`
      });
      const safeSuffix = suffixAfterEnd ? redactInlineText(suffixAfterEnd, `L${lineNo}`, opts, ctx) : '';
      result.push(`${tracker.prefixBeforeBegin}${ph}${safeSuffix}`);
      resetTracker(tracker);
      return true;
    }

    const kind = classifyPemBodyLine(line, tracker.isCommented);
    if (kind === 'other') {
      // Structural boundary reached without an END line: flush safely and let caller process this line
      flushActiveTracker(tracker, lineNo - 1, opts, ctx, result);
      return false;
    }

    if (kind === 'base64') {
      tracker.hasBodyContent = true;
    }
    tracker.rawLines.push(line.replace(/^\s*(?:#+\s*|;+\s*)?/, ''));
    return true;
  }

  if (!opts.tokens || !line.includes('PRIVATE KEY')) return false;

  const beginMatch = PEM_RULES.beginLine.exec(line);
  if (!beginMatch) return false;

  // Single-line PEM blocks (BEGIN...END on same line) are handled by redactInlineText
  if (PEM_RULES.endLine.test(line.slice(beginMatch.index))) {
    return false;
  }

  const prefixBeforeBegin = line.slice(0, beginMatch.index);
  const keyPrefixMatch = prefixBeforeBegin.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[:=]/);
  if (keyPrefixMatch && isProtectedKey(keyPrefixMatch[1], opts)) {
    return false;
  }

  tracker.active = true;
  tracker.startLineNo = lineNo;
  tracker.prefixBeforeBegin = prefixBeforeBegin;
  tracker.originalBeginLine = line;
  tracker.isCommented = /^\s*(?:#|;)/.test(line);
  tracker.hasBodyContent = false;
  tracker.rawLines = [line.slice(beginMatch.index)];
  return true;
}

/**
 * Flushes any active PEM private key block at EOF.
 */
export function flushPemTracker(tracker, lastLineNo, opts, ctx, result) {
  if (!tracker.active) return;
  flushActiveTracker(tracker, lastLineNo, opts, ctx, result);
}
