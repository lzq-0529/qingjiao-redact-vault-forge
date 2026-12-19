/**
 * Utilities for extracting readable text from Jira ADF & Confluence Storage XHTML,
 * and converting sanitized plaintext back into valid ADF or Confluence Storage HTML.
 */

export function extractTextFromAdf(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (Array.isArray(node)) {
    return node.map(extractTextFromAdf).filter(Boolean).join('\n');
  }
  if (typeof node !== 'object') return '';

  if (node.type === 'text') {
    return node.text || '';
  }
  if (node.type === 'hardBreak') {
    return '\n';
  }
  if (node.type === 'mention' && node.attrs?.text) {
    return node.attrs.text;
  }
  if (node.type === 'inlineCard' && node.attrs?.url) {
    return node.attrs.url;
  }

  const children = Array.isArray(node.content) ? node.content : [];
  if (node.type === 'paragraph' || node.type === 'heading' || node.type === 'blockquote') {
    return children.map(extractTextFromAdf).join('');
  }
  if (node.type === 'codeBlock') {
    return children.map(extractTextFromAdf).join('');
  }
  if (node.type === 'listItem') {
    return `- ${children.map(extractTextFromAdf).filter(Boolean).join(' ')}`;
  }
  if (node.type === 'tableRow') {
    return children.map(extractTextFromAdf).filter(Boolean).join(' | ');
  }
  return children.map(extractTextFromAdf).filter(Boolean).join('\n');
}

export function plainTextToAdf(text) {
  const lines = String(text || '').split(/\r?\n/);
  const content = [];
  for (const line of lines) {
    if (!line.trim()) {
      content.push({ type: 'paragraph', content: [] });
    } else {
      content.push({
        type: 'paragraph',
        content: [{ type: 'text', text: line }],
      });
    }
  }
  if (content.length === 0) {
    content.push({ type: 'paragraph', content: [{ type: 'text', text: '' }] });
  }
  return {
    type: 'doc',
    version: 1,
    content,
  };
}

const HTML_ENTITIES = {
  '&amp;': '&',
  '&lt;': '<',
  '&gt;': '>',
  '&quot;': '"',
  '&#39;': "'",
  '&nbsp;': ' ',
};

export function extractTextFromConfluenceStorage(html) {
  if (!html) return '';
  return String(html)
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(?:p|div|li|h[1-6]|tr|blockquote)>/gi, '\n')
    .replace(/<\/(?:td|th)>/gi, ' | ')
    .replace(/<[^>]+>/g, '')
    .replace(/&(?:amp|lt|gt|quot|#39|nbsp);/g, (m) => HTML_ENTITIES[m] || m)
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

export function escapeXml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function plainTextToConfluenceStorage(text) {
  const lines = String(text || '').split(/\r?\n/);
  return lines
    .map((line) => (line.trim() ? `<p>${escapeXml(line)}</p>` : '<p />'))
    .join('');
}
