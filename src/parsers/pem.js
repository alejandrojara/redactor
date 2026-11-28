import { PEM_RULES } from '../rules/registry.js';
import { isProtectedKey, makePlaceholder } from '../rules/helpers.js';
import { redactInlineText } from '../engine/inline.js';

export function createPemTracker() {
  return {
    active: false,
    startLineNo: 0,
    prefixBeforeBegin: '',
    rawLines: [],
    isCommented: false
  };
}

function resetTracker(tracker) {
  tracker.active = false;
  tracker.startLineNo = 0;
  tracker.prefixBeforeBegin = '';
  tracker.rawLines = [];
  tracker.isCommented = false;
}

/**
 * Stateful multiline PEM private-key detector for line-oriented formats (YAML, .env, HTTP/text).
 * Catches PEM private keys even under non-sensitive keys or inside commented blocks.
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

    tracker.rawLines.push(line.replace(/^\s*(?:#+\s*|;+\s*)?/, ''));
    return true;
  }

  if (!opts.tokens) return false;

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
  tracker.isCommented = /^\s*(?:#|;)/.test(line);
  tracker.rawLines = [line.slice(beginMatch.index)];
  return true;
}

/**
 * Flushes an unterminated PEM private key block at EOF so truncated private keys never leak.
 */
export function flushPemTracker(tracker, lastLineNo, opts, ctx, result) {
  if (!tracker.active) return;
  const fullPem = tracker.rawLines.join('\n').trim();
  const ph = makePlaceholder('PRIVATE_KEY', fullPem, opts, ctx);
  ctx.audit.push({
    location: `L${tracker.startLineNo}-L${lastLineNo}${tracker.isCommented ? ' (comment)' : ''}`,
    rule: 'PEM Private Key (unterminated)',
    detail: `${fullPem.length} chars → ${ph}`
  });
  result.push(`${tracker.prefixBeforeBegin}${ph}`);
  resetTracker(tracker);
}
