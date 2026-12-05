import DOMPurify from 'dompurify';
import hljs from 'highlight.js/lib/common';
import renderMathInElement from 'katex/contrib/auto-render';
import { Marked } from 'marked';
import type { Message, Reasoning, SessionSnapshot, ToolCall } from './contract';

function escapeHtml(text: string): string {
  return text.replace(/[&<>"']/g, (character) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[character]!));
}

const markdown = new Marked({
  gfm: true,
  renderer: {
    html({ text }) {
      return escapeHtml(text);
    },
    link({ tokens }) {
      return this.parser.parseInline(tokens);
    },
    image({ text }) {
      return '<span>' + escapeHtml(text) + '</span>';
    },
    code({ lang, text }) {
      const language = (lang ?? '').trim().split(/\s+/)[0].toLowerCase();
      const output = text.length < 120_000 && hljs.getLanguage(language)
        ? hljs.highlight(text, { language, ignoreIllegals: true }).value
        : escapeHtml(text);
      return '<pre><code class="hljs">' + output + '</code></pre>';
    },
  },
});

const allowedTags = [
  'b', 'blockquote', 'br', 'code', 'del', 'div', 'em', 'h1', 'h2', 'h3', 'h4',
  'h5', 'h6', 'hr', 'i', 'li', 'ol', 'p', 'pre', 's', 'span', 'strong', 'sub', 'sup',
  'table', 'tbody', 'td', 'th', 'thead', 'tr', 'ul',
];
const safeMarkup = {
  ALLOWED_TAGS: allowedTags,
  ALLOWED_ATTR: ['class', 'start', 'title', 'aria-hidden', 'role'],
  ALLOW_DATA_ATTR: false,
  ALLOW_ARIA_ATTR: false,
  SANITIZE_NAMED_PROPS: true,
  RETURN_DOM_FRAGMENT: true as const,
};

export function renderMarkdown(text: string): DocumentFragment {
  const staging = document.createElement('div');
  const rendered = markdown.parse(text, { async: false });
  staging.append(DOMPurify.sanitize(rendered, safeMarkup) ?? document.createDocumentFragment());
  renderMathInElement(staging, {
    delimiters: [
      { left: '$$', right: '$$', display: true },
      { left: '\\[', right: '\\]', display: true },
      { left: '\\(', right: '\\)', display: false },
      { left: '$', right: '$', display: false },
    ],
    ignoredTags: ['script', 'noscript', 'style', 'textarea', 'pre', 'code'],
    output: 'html',
    maxSize: 12,
    maxExpand: 500,
    trust: false,
    throwOnError: false,
    errorCallback: () => undefined,
  });
  // Only KaTeX-generated size and layout styles can survive to this pass.
  return DOMPurify.sanitize(staging.innerHTML, {
    ...safeMarkup,
    ALLOWED_ATTR: [...safeMarkup.ALLOWED_ATTR, 'style'],
  }) ?? document.createDocumentFragment();
}

export function element<K extends keyof HTMLElementTagNameMap>(tag: K, text?: string, className?: string) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function format(value: unknown): string {
  return typeof value === 'string' ? value : JSON.stringify(value, null, 2) ?? '';
}

function decodeEntities(text: string): string {
  const values: Record<string, string> = {
    '&quot;': '"', '&#39;': "'", '&#x27;': "'", '&lt;': '<', '&gt;': '>', '&amp;': '&',
  };
  return text.replace(/&quot;|&#39;|&#x27;|&lt;|&gt;|&amp;/g, (entity) => values[entity]);
}

function legacyAttribute(header: string, field: string): string | undefined {
  const expression = new RegExp('\\s' + field + '\\s*=\\s*(?:"([^"]*)"|\'([^\']*)\')', 'i');
  const match = expression.exec(header);
  return match ? decodeEntities(match[1] ?? match[2]) : undefined;
}

export function presentation(message: Message): { content: string; reasoning: Reasoning[]; tools: ToolCall[] } {
  const raw = message.content || message.raw_content || '';
  const reasoning: Reasoning[] = [];
  const tools: ToolCall[] = [];
  const content: string[] = [];
  let cursor = 0;
  if (message.role === 'assistant') {
    const tokens = /^(?: {0,3})(\x60{3,}|~{3,})|<think\s*>|<details\b[^>]{0,8192}>/gim;
    const closer = /<\/(?:think|details)\s*>/gi;
    let fence: string | undefined;
    let close = closer.exec(raw);
    for (let match = tokens.exec(raw); match; match = tokens.exec(raw)) {
      if (match[1]) {
        const value = match[1];
        if (!fence) fence = value;
        else if (fence[0] === value[0] && fence.length <= value.length) fence = undefined;
        continue;
      }
      if (fence) continue;
      const opening = match[0];
      const think = /^<think/i.test(opening);
      const type = think ? 'reasoning' : legacyAttribute(opening, 'type')?.toLowerCase();
      if (type !== 'reasoning' && type !== 'tool_calls') continue;
      while (close && close.index < tokens.lastIndex) close = closer.exec(raw);
      if (!close) break;
      if (/^<\/think/i.test(close[0]) !== think) continue;
      const inner = raw.slice(tokens.lastIndex, close.index);
      const summary = /^\s*<summary\b[^>]*>([\s\S]*?)<\/summary\s*>/i.exec(inner);
      const body = decodeEntities((summary ? inner.slice(summary[0].length) : inner).trim());
      if (type === 'reasoning') {
        reasoning.push({ summary: summary ? decodeEntities(summary[1]) : undefined, text: body });
      } else {
        tools.push({
          name: legacyAttribute(opening, 'name') || 'Tool',
          arguments: legacyAttribute(opening, 'arguments'),
          result: legacyAttribute(opening, 'result') ?? body,
          status: legacyAttribute(opening, 'status'),
        });
      }
      content.push(raw.slice(cursor, match.index));
      cursor = closer.lastIndex;
      tokens.lastIndex = cursor;
    }
  }
  content.push(raw.slice(cursor));
  return {
    content: content.join(''),
    reasoning: message.reasoning?.length ? message.reasoning : reasoning,
    tools: message.tool_calls?.length ? message.tool_calls : tools,
  };
}

function fold(title: string): HTMLDetailsElement {
  const node = element('details', undefined, 'fold');
  node.append(element('summary', title));
  return node;
}

function dataBlock(parent: HTMLElement, label: string, value: unknown) {
  if (value == null || value === '') return;
  parent.append(element('h4', label), element('pre', format(value), 'raw-data'));
}

export function sessionNodes(snapshot: SessionSnapshot): DocumentFragment {
  const fragment = document.createDocumentFragment();

  if (snapshot.system_prompt != null) {
    const system = fold('System prompt');
    system.append(element('pre', snapshot.system_prompt, 'raw-data'));
    fragment.append(system);
  }

  for (const message of snapshot.messages) {
    const display = presentation(message);
    const article = element('article', undefined, 'message ' + message.role);
    const role = message.role[0].toUpperCase() + message.role.slice(1);
    const header = element('h3', role, 'message-heading');
    if (message.model) header.append(element('span', message.model, 'model-name'));
    article.append(header);
    for (const reasoning of display.reasoning) {
      const details = fold(reasoning.summary || 'Reasoning');
      if (reasoning.text) details.append(element('pre', reasoning.text, 'raw-data'));
      article.append(details);
    }
    for (const tool of display.tools) {
      const details = fold(tool.status ? tool.name + ' · ' + tool.status : tool.name);
      dataBlock(details, 'Arguments', tool.arguments);
      dataBlock(details, 'Result', tool.result);
      article.append(details);
    }
    if (display.content) {
      const body = element('div', undefined, 'message-body');
      body.append(renderMarkdown(display.content));
      article.append(body);
    }
    if (message.sources?.length) {
      const sources = fold('Sources');
      for (const source of message.sources) {
        sources.append(element('h4', source.title || source.id || 'Source'));
        if (source.url) sources.append(element('p', source.url, 'hint'));
        if (source.text) sources.append(element('pre', source.text, 'raw-data'));
      }
      article.append(sources);
    }
    if (message.attachments_meta?.length || message.usage) {
      const metadata = fold('Message details');
      dataBlock(metadata, 'Attachments', message.attachments_meta);
      dataBlock(metadata, 'Usage', message.usage);
      article.append(metadata);
    }
    fragment.append(article);
  }

  return fragment;
}

function fenced(value: unknown): string {
  const text = format(value);
  let width = 3;
  for (const match of text.matchAll(/\x60+/g)) width = Math.max(width, match[0].length + 1);
  const fence = '\x60'.repeat(width);
  return fence + '\n' + text + '\n' + fence;
}

export function toMarkdown(snapshot: SessionSnapshot): string {
  const output = ['# ' + snapshot.title];
  if (snapshot.system_prompt != null) output.push('## System prompt', fenced(snapshot.system_prompt));
  for (const message of snapshot.messages) {
    const display = presentation(message);
    output.push('## ' + message.role + (message.model ? ' · ' + message.model : ''));
    for (const reasoning of display.reasoning) {
      output.push('### ' + (reasoning.summary || 'Reasoning'), fenced(reasoning.text ?? ''));
    }
    for (const tool of display.tools) {
      output.push('### Tool · ' + tool.name + (tool.status ? ' · ' + tool.status : ''));
      if (tool.arguments != null) output.push('Arguments', fenced(tool.arguments));
      if (tool.result != null) output.push('Result', fenced(tool.result));
    }
    if (display.content) output.push(display.content);
    if (message.sources?.length) output.push('### Sources', fenced(message.sources));
    if (message.attachments_meta?.length) output.push('### Attachments', fenced(message.attachments_meta));
    if (message.usage) output.push('### Usage', fenced(message.usage));
  }
  return output.join('\n\n') + '\n';
}
