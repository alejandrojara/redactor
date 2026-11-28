import { PLACEHOLDER_RULES } from '../rules/registry.js';
import { escapeRegex } from '../rules/helpers.js';

/**
 * Precompiles a single longest-first RegExp for highlighting suspicious high-entropy values
 * so multi-thousand-line views compile the matcher once per render instead of once per line.
 */
export function compileSuspiciousRegex(suspiciousValues = []) {
  if (suspiciousValues instanceof RegExp) return suspiciousValues;
  const uniqueSusp = Array.from(new Set((suspiciousValues || []).filter(Boolean)))
    .sort((a, b) => b.length - a.length);
  return uniqueSusp.length > 0
    ? new RegExp(`(${uniqueSusp.map(escapeRegex).join('|')})`, 'g')
    : null;
}

/**
 * Tokenizes a single line of redacted output into plain text, green redacted placeholders,
 * and amber suspicious high-entropy candidates without ever using innerHTML.
 */
export function tokenizeHighlightLine(line, suspiciousValuesOrRegex = null) {
  if (!line) return [{ type: 'text', value: '' }];

  const suspRe = suspiciousValuesOrRegex instanceof RegExp
    ? suspiciousValuesOrRegex
    : compileSuspiciousRegex(suspiciousValuesOrRegex);

  const placeholderParts = line.split(PLACEHOLDER_RULES.tokenSplit);
  const tokens = [];

  for (const part of placeholderParts) {
    if (!part) continue;
    if (PLACEHOLDER_RULES.alreadyRedacted.test(part) && (part.startsWith('<REDACTED') || part.startsWith('[REDACTED'))) {
      tokens.push({ type: 'redacted', value: part });
      continue;
    }

    if (!suspRe) {
      tokens.push({ type: 'text', value: part });
      continue;
    }

    suspRe.lastIndex = 0;
    const subParts = part.split(suspRe);
    for (let i = 0; i < subParts.length; i++) {
      const sub = subParts[i];
      if (!sub) continue;
      if (i % 2 === 1) {
        tokens.push({ type: 'suspicious', value: sub });
      } else {
        tokens.push({ type: 'text', value: sub });
      }
    }
  }

  return tokens.length > 0 ? tokens : [{ type: 'text', value: '' }];
}

/**
 * Computes a clean, bounded line diff between original input and redacted output.
 * Uses prefix/suffix trimming + exact LCS DP for changed middle regions up to 250k cells,
 * falling back gracefully to positional diff on very large files.
 */
export function computeLineDiff(inputText, outputText) {
  const cleanIn = (inputText || '').replace(/^\uFEFF+/, '');
  const cleanOut = outputText || '';
  if (!cleanIn && !cleanOut) return [];

  const a = cleanIn.split(/\r?\n/);
  const b = cleanOut.split(/\r?\n/);

  let start = 0;
  const minLen = Math.min(a.length, b.length);
  while (start < minLen && a[start] === b[start]) start++;

  let endA = a.length - 1;
  let endB = b.length - 1;
  while (endA >= start && endB >= start && a[endA] === b[endB]) {
    endA--;
    endB--;
  }

  const rows = [];
  for (let i = 0; i < start; i++) {
    rows.push({ type: 'same', lineNoIn: i + 1, lineNoOut: i + 1, text: b[i] });
  }

  const midA = a.slice(start, endA + 1);
  const midB = b.slice(start, endB + 1);
  const m = midA.length;
  const n = midB.length;

  if (m === 0 && n === 0) {
    // Only identical lines
  } else if (m * n <= 250000) {
    const stride = n + 1;
    const dp = new Int32Array((m + 1) * stride);

    for (let i = m - 1; i >= 0; i--) {
      const rowOff = i * stride;
      const nextRowOff = (i + 1) * stride;
      for (let j = n - 1; j >= 0; j--) {
        if (midA[i] === midB[j]) {
          dp[rowOff + j] = dp[nextRowOff + j + 1] + 1;
        } else {
          const down = dp[nextRowOff + j];
          const right = dp[rowOff + j + 1];
          dp[rowOff + j] = down >= right ? down : right;
        }
      }
    }

    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (midA[i] === midB[j]) {
        rows.push({ type: 'same', lineNoIn: start + i + 1, lineNoOut: start + j + 1, text: midB[j] });
        i++;
        j++;
      } else if (dp[(i + 1) * stride + j] >= dp[i * stride + j + 1]) {
        rows.push({ type: 'removed', lineNoIn: start + i + 1, lineNoOut: null, text: midA[i] });
        i++;
      } else {
        rows.push({ type: 'added', lineNoIn: null, lineNoOut: start + j + 1, text: midB[j] });
        j++;
      }
    }
    while (i < m) {
      rows.push({ type: 'removed', lineNoIn: start + i + 1, lineNoOut: null, text: midA[i] });
      i++;
    }
    while (j < n) {
      rows.push({ type: 'added', lineNoIn: null, lineNoOut: start + j + 1, text: midB[j] });
      j++;
    }
  } else {
    // Bounded positional fallback for massive diffs
    const maxMid = Math.max(m, n);
    for (let k = 0; k < maxMid; k++) {
      if (k < m && k < n && midA[k] === midB[k]) {
        rows.push({ type: 'same', lineNoIn: start + k + 1, lineNoOut: start + k + 1, text: midB[k] });
      } else {
        if (k < m) rows.push({ type: 'removed', lineNoIn: start + k + 1, lineNoOut: null, text: midA[k] });
        if (k < n) rows.push({ type: 'added', lineNoIn: null, lineNoOut: start + k + 1, text: midB[k] });
      }
    }
  }

  for (let i = endA + 1, j = endB + 1; i < a.length; i++, j++) {
    rows.push({ type: 'same', lineNoIn: i + 1, lineNoOut: j + 1, text: b[j] });
  }

  return rows;
}
