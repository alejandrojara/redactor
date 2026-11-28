/**
 * Auto-detects configuration format among JSON, XML, .env/INI, YAML, and HTTP/plain text.
 */
export function detectFormat(cleanInput) {
  const trimmed = cleanInput.trim();
  if (!trimmed) return 'empty';

  const firstLine = trimmed.split(/\r?\n/)[0].trim();
  if (/^(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)\s+\S+\s+HTTP\/[12](?:\.\d)?$/i.test(firstLine) ||
      /^HTTP\/[12](?:\.\d)?\s+\d{3}\b/i.test(firstLine)) {
    return 'text';
  }

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return 'json';
  }

  if (
    trimmed.startsWith('<?xml') ||
    /^<!DOCTYPE\b/i.test(trimmed) ||
    /^<[A-Za-z_][\w:.-]*[\s>/]/.test(trimmed) ||
    (trimmed.startsWith('<!--') && /<[A-Za-z_][\w:.-]*[\s>/]/.test(trimmed))
  ) {
    return 'xml';
  }

  const nonEmptyLines = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#') && !l.startsWith(';'));

  if (nonEmptyLines.length > 0) {
    // Check if the input looks like raw HTTP headers (e.g., pasted headers without request line)
    const httpHeaderRe = /^(?:Host|User-Agent|Accept|Content-Type|Content-Length|Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-API-Key|X-Auth-Token|X-CSRF-Token|X-Forwarded-For|Cache-Control|Origin|Referer)\s*:/i;
    let httpHeaderCount = 0;
    let envCount = 0;
    let yamlCount = 0;

    for (const l of nonEmptyLines) {
      if (httpHeaderRe.test(l)) httpHeaderCount++;
      if (/^(?:export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*=/.test(l) || /^\[[^\]]+\]$/.test(l)) {
        envCount++;
      } else if (/^(?:-\s+|[A-Za-z0-9_.-]+\s*:(?:\s|$))/.test(l)) {
        yamlCount++;
      }
    }

    if (
      (httpHeaderCount >= 2 && httpHeaderCount >= yamlCount / 2 && envCount === 0) ||
      (httpHeaderCount === nonEmptyLines.length && httpHeaderCount >= 1)
    ) {
      return 'text';
    }
    if (envCount > 0 && yamlCount === 0) return 'env';
    if (yamlCount > 0) return 'yaml';
  }

  return 'text';
}
