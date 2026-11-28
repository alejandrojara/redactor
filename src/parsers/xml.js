import { isProtectedKey, isSensitiveKeyName } from '../rules/helpers.js';
import { redactInlineText } from '../engine/inline.js';
import { redactKeyValue } from '../engine/keyValue.js';

function redactXmlCommentText(commentVal, location, opts, ctx) {
  if (!commentVal || !commentVal.trim()) return commentVal;

  const lines = commentVal.split(/\r?\n/);
  const redactedLines = lines.map((line) => {
    // Check explicit KEY=VAL or KEY: VAL patterns inside comments
    const kvLineMatch = line.match(/^(\s*)([A-Za-z_][A-Za-z0-9_.-]*)(\s*[:=]\s*)(.+)$/);
    if (kvLineMatch && !kvLineMatch[4].startsWith('//')) {
      const [, lead, key, sep, val] = kvLineMatch;
      if (!isProtectedKey(key, opts) && isSensitiveKeyName(key)) {
        const redactedVal = redactKeyValue(key, val, `${location}:${key}`, opts, ctx);
        return `${lead}${key}${sep}${redactedVal}`;
      }
    }

    // Check inline sensitive key=value pairs inside prose comments (e.g. <!-- old smtp_pass=secret -->)
    let out = line.replace(
      /(^|[\s,(;])([A-Za-z_][A-Za-z0-9_.-]*)(=)([^\s,;]+)/g,
      (full, lead, key, eq, val) => {
        if (!isProtectedKey(key, opts) && isSensitiveKeyName(key)) {
          const redactedVal = redactKeyValue(key, val, `${location}:${key}`, opts, ctx);
          return `${lead}${key}${eq}${redactedVal}`;
        }
        return full;
      }
    );

    out = redactInlineText(out, location, opts, ctx);
    return out;
  });

  return redactedLines.join('\n');
}

/**
 * Native DOMParser / XMLSerializer XML processor (OPNsense config.xml, etc.)
 * without degrading malformed XML to text/html.
 * Accepts optional xmlImpl ({ DOMParser, XMLSerializer }) for dependency injection in Node tests.
 */
export function processXmlText(rawText, opts, ctx, xmlImpl = globalThis) {
  const Parser = xmlImpl && xmlImpl.DOMParser;
  const Serializer = xmlImpl && xmlImpl.XMLSerializer;
  if (!Parser || !Serializer) {
    throw new Error('DOMParser/XMLSerializer not available in current environment.');
  }

  let working = rawText;
  let preservedDecl = '';
  let preservedDoctype = '';

  const declMatch = working.match(/^\s*(<\?xml[^>]*\?>\s*)/i);
  if (declMatch) {
    preservedDecl = declMatch[1];
    working = working.slice(declMatch[0].length);
  }
  const docMatch = working.match(/^\s*(<!DOCTYPE[\s\S]+?>\s*)/i);
  if (docMatch) {
    preservedDoctype = docMatch[1];
    working = working.slice(docMatch[0].length);
  }

  const parser = new Parser();
  const xmlDoc = parser.parseFromString(working, 'application/xml');
  if (xmlDoc.getElementsByTagName('parsererror').length > 0 || !xmlDoc.documentElement) {
    throw new Error('Malformed XML (parsererror).');
  }

  function traverse(node, path) {
    if (node.nodeType === 8) {
      // COMMENT_NODE
      const loc = path ? `${path}/comment()` : '#document/comment()';
      const redacted = redactXmlCommentText(node.nodeValue, loc, opts, ctx);
      if (redacted !== node.nodeValue) {
        node.nodeValue = redacted;
      }
      return;
    }

    if (node.nodeType === 1) {
      // ELEMENT_NODE
      const tagName = node.nodeName;
      const elemPath = path ? `${path}/${tagName}` : tagName;

      const attrs = node.attributes ? Array.from(node.attributes) : [];
      const hasTextContent = Array.from(node.childNodes || []).some(
        (c) => (c.nodeType === 3 || c.nodeType === 4) && c.nodeValue && c.nodeValue.trim().length > 0
      );
      const hasValueAttr = attrs.some((a) => /^value$/i.test(a.name));

      let attrKey = '';
      for (const attr of attrs) {
        if (/^(?:name|key|id)$/i.test(attr.name) && attr.value) {
          attrKey = attr.value;
        }
      }

      if (attrs.length > 0) {
        for (const attr of attrs) {
          const aName = attr.name;
          if (isProtectedKey(aName, opts)) continue;

          // Treat key="..." as a field identifier (not a secret) when paired with value="..." or element text
          if (
            /^key$/i.test(aName) &&
            (hasValueAttr || (hasTextContent && /^[A-Za-z_][A-Za-z0-9_.-]{0,60}$/.test(attr.value.trim())))
          ) {
            attr.value = redactInlineText(attr.value, `${elemPath}@${aName}`, opts, ctx);
            continue;
          }

          // For <add key="db_password" value="secret" /> or <param name="api_token" value="secret" />
          if (/^value$/i.test(aName) && attrKey && !isProtectedKey(attrKey, opts)) {
            const effectiveKey = isSensitiveKeyName(attrKey) ? attrKey : aName;
            attr.value = redactKeyValue(effectiveKey, attr.value, `${elemPath}[${attrKey}]@${aName}`, opts, ctx);
            continue;
          }

          attr.value = redactKeyValue(aName, attr.value, `${elemPath}@${aName}`, opts, ctx);
        }
      }

      if (isProtectedKey(tagName, opts) || (attrKey && isProtectedKey(attrKey, opts))) {
        return;
      }

      // Prioritize tag sensitivity (<password name="main">), then attribute key (<item name="smtp_pass">)
      const keyForCheck = isSensitiveKeyName(tagName)
        ? tagName
        : (attrKey && isSensitiveKeyName(attrKey) ? attrKey : tagName);
      const displayPath = attrKey ? `${elemPath}[${attrKey}]` : elemPath;

      for (const child of Array.from(node.childNodes)) {
        if (child.nodeType === 3 || child.nodeType === 4) {
          // TEXT_NODE or CDATA_SECTION_NODE
          if (!child.nodeValue || !child.nodeValue.trim()) continue;
          const leadWs = child.nodeValue.match(/^\s*/)[0];
          const trailWs = child.nodeValue.match(/\s*$/)[0];
          const core = child.nodeValue.trim();
          const redactedCore = redactKeyValue(keyForCheck, core, displayPath, opts, ctx);
          if (redactedCore !== core) {
            child.nodeValue = `${leadWs}${redactedCore}${trailWs}`;
          }
        } else if (child.nodeType === 1 || child.nodeType === 8) {
          traverse(child, elemPath);
        }
      }
    }
  }

  // Traverse all document-level children so comments outside the root element are also sanitized
  if (xmlDoc.childNodes && xmlDoc.childNodes.length > 0) {
    for (const rootChild of Array.from(xmlDoc.childNodes)) {
      if (rootChild.nodeType === 1 || rootChild.nodeType === 8) {
        traverse(rootChild, '');
      }
    }
  } else {
    traverse(xmlDoc.documentElement, '');
  }

  const serialized = new Serializer().serializeToString(xmlDoc);
  const cleanSerialized = serialized.replace(/^\s*<\?xml[^>]*\?>\s*/i, '');
  return `${preservedDecl}${preservedDoctype}${cleanSerialized}`;
}
