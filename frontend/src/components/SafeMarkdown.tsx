import React from 'react';
import { sanitizeSafeUrl } from '../utils/urlSafety.js';

export function renderInlineMarkdown(text: string): React.ReactNode[] {
  const nodes: React.ReactNode[] = [];
  const tokenRe = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*|\[[^\]]+\]\([^)]+\))/g;
  let lastIdx = 0;
  let match: RegExpExecArray | null;
  let keyIdx = 0;
  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > lastIdx) {
      nodes.push(text.slice(lastIdx, match.index));
    }
    const tok = match[0];
    if (tok.startsWith('`') && tok.endsWith('`')) {
      nodes.push(
        <code
          key={`c-${keyIdx++}`}
          style={{
            background: 'var(--surface-panel)',
            border: '1px solid var(--glass-border)',
            padding: '0.08rem 0.35rem',
            borderRadius: '4px',
            fontFamily: 'var(--font-mono)',
            fontSize: '0.84em'
          }}
        >
          {tok.slice(1, -1)}
        </code>
      );
    } else if (tok.startsWith('**') && tok.endsWith('**')) {
      nodes.push(<strong key={`b-${keyIdx++}`}>{tok.slice(2, -2)}</strong>);
    } else if (tok.startsWith('*') && tok.endsWith('*')) {
      nodes.push(<em key={`i-${keyIdx++}`}>{tok.slice(1, -1)}</em>);
    } else if (tok.startsWith('[')) {
      const linkMatch = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(tok);
      if (linkMatch) {
        const safeHref = sanitizeSafeUrl(linkMatch[2]);
        if (safeHref) {
          nodes.push(
            <a
              key={`a-${keyIdx++}`}
              href={safeHref}
              target="_blank"
              rel="noopener noreferrer"
              style={{ color: 'var(--primary)', textDecoration: 'underline' }}
            >
              {linkMatch[1]}
            </a>
          );
        } else {
          nodes.push(linkMatch[1]);
        }
      } else {
        nodes.push(tok);
      }
    }
    lastIdx = tokenRe.lastIndex;
  }
  if (lastIdx < text.length) {
    nodes.push(text.slice(lastIdx));
  }
  return nodes;
}

export function renderSafeMarkdown(
  markdown: string,
  options?: { compact?: boolean }
): React.ReactNode {
  const compact = Boolean(options?.compact);
  const lines = String(markdown || '').split(/\r?\n/);
  const blocks: React.ReactNode[] = [];
  let i = 0;
  let blockKey = 0;

  while (i < lines.length) {
    const line = lines[i];
    if (/^```/.test(line.trim())) {
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !/^```/.test(lines[i].trim())) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      blocks.push(
        <pre
          key={`pre-${blockKey++}`}
          style={{
            background: 'var(--surface-panel)',
            border: '1px solid var(--glass-border)',
            borderRadius: '8px',
            padding: compact ? '0.5rem 0.7rem' : '0.75rem 0.95rem',
            fontFamily: 'var(--font-mono)',
            fontSize: compact ? '0.74rem' : '0.8rem',
            overflowX: 'auto',
            margin: compact ? '0.35rem 0' : '0.5rem 0'
          }}
        >
          <code>{codeLines.join('\n')}</code>
        </pre>
      );
      continue;
    }

    if (/^\s*(?:---|\*\*\*|___)\s*$/.test(line)) {
      blocks.push(
        <hr
          key={`hr-${blockKey++}`}
          style={{
            border: 'none',
            borderTop: '1px solid var(--glass-border)',
            margin: compact ? '0.45rem 0' : '0.75rem 0'
          }}
        />
      );
      i++;
      continue;
    }

    const headingMatch = /^(#{1,4})\s+(.+)$/.exec(line.trim());
    if (headingMatch) {
      const level = headingMatch[1].length;
      const size = compact
        ? level === 1
          ? '0.96rem'
          : level === 2
            ? '0.88rem'
            : '0.82rem'
        : level === 1
          ? '1.22rem'
          : level === 2
            ? '1.05rem'
            : '0.94rem';
      blocks.push(
        <div
          key={`h-${blockKey++}`}
          style={{
            fontSize: size,
            fontWeight: 700,
            margin: compact ? '0.45rem 0 0.2rem' : '0.65rem 0 0.25rem',
            color: 'var(--text-main)'
          }}
        >
          {renderInlineMarkdown(headingMatch[2])}
        </div>
      );
      i++;
      continue;
    }

    if (/^\s*[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*]\s+/, ''));
        i++;
      }
      blocks.push(
        <ul
          key={`ul-${blockKey++}`}
          style={{
            margin: compact ? '0.2rem 0' : '0.35rem 0',
            paddingLeft: compact ? '1.15rem' : '1.35rem',
            display: 'flex',
            flexDirection: 'column',
            gap: compact ? '0.18rem' : '0.25rem'
          }}
        >
          {items.map((item, idx) => (
            <li key={idx} style={{ lineHeight: compact ? 1.45 : 1.55 }}>
              {renderInlineMarkdown(item)}
            </li>
          ))}
        </ul>
      );
      continue;
    }

    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+\.\s+/, ''));
        i++;
      }
      blocks.push(
        <ol
          key={`ol-${blockKey++}`}
          style={{
            margin: compact ? '0.2rem 0' : '0.35rem 0',
            paddingLeft: compact ? '1.15rem' : '1.35rem',
            display: 'flex',
            flexDirection: 'column',
            gap: compact ? '0.18rem' : '0.25rem'
          }}
        >
          {items.map((item, idx) => (
            <li key={idx} style={{ lineHeight: compact ? 1.45 : 1.55 }}>
              {renderInlineMarkdown(item)}
            </li>
          ))}
        </ol>
      );
      continue;
    }

    if (!line.trim()) {
      i++;
      continue;
    }

    const paraLines: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() !== '' &&
      !/^```/.test(lines[i].trim()) &&
      !/^\s*(?:---|\*\*\*|___)\s*$/.test(lines[i]) &&
      !/^#{1,4}\s+/.test(lines[i].trim()) &&
      !/^\s*[-*]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i])
    ) {
      paraLines.push(lines[i]);
      i++;
    }
    blocks.push(
      <p key={`p-${blockKey++}`} style={{ margin: compact ? '0.22rem 0' : '0.35rem 0', lineHeight: compact ? 1.48 : 1.65 }}>
        {renderInlineMarkdown(paraLines.join(' '))}
      </p>
    );
  }

  return (
    <div style={{ fontSize: compact ? '0.78rem' : '0.88rem', color: compact ? 'var(--text-secondary)' : 'var(--text-main)' }}>
      {blocks}
    </div>
  );
}
