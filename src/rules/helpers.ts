import type { Finding, RuleMetadata, ScannedFile, Severity } from '../types.js';

export function getLineAndColumn(content: string, index: number): { line: number; column: number } {
  const safeIndex = Math.max(0, Math.min(index, content.length));
  let line = 1;
  let lastNewline = -1;
  for (let i = 0; i < safeIndex; i++) {
    if (content.charCodeAt(i) === 10) {
      line++;
      lastNewline = i;
    }
  }
  return { line, column: safeIndex - lastNewline };
}

function extractLineSnippet(content: string, lineNumber: number, maxLength = 140): string {
  const lines = content.split(/\r?\n/);
  const raw = lines[lineNumber - 1] ?? '';
  const trimmed = raw.trim();
  if (trimmed.length <= maxLength) {
    return trimmed;
  }
  return `${trimmed.slice(0, maxLength - 3)}...`;
}

export function findKeyIndex(content: string, key: string, fromIndex = 0): number {
  const needle = `"${key}"`;
  let searchFrom = Math.max(0, fromIndex);
  while (searchFrom < content.length) {
    const idx = content.indexOf(needle, searchFrom);
    if (idx === -1) return -1;
    let cursor = idx + needle.length;
    while (cursor < content.length && /\s/.test(content[cursor] ?? '')) {
      cursor++;
    }
    if (content[cursor] === ':') {
      return idx;
    }
    searchFrom = idx + needle.length;
  }
  return -1;
}

export function findKeyLine(content: string, key: string, fromIndex = 0): number {
  const idx = findKeyIndex(content, key, fromIndex);
  return idx === -1 ? 1 : getLineAndColumn(content, idx).line;
}

export function createFinding(
  rule: RuleMetadata,
  file: ScannedFile,
  line: number,
  column: number,
  message: string,
  severityOverride?: Severity
): Finding {
  return {
    ruleId: rule.id,
    title: rule.title,
    severity: severityOverride ?? rule.severity,
    category: rule.category,
    filePath: file.relativePath,
    line: Math.max(1, line),
    column: Math.max(1, column),
    snippet: extractLineSnippet(file.content, Math.max(1, line)),
    message,
    remediation: rule.remediation,
  };
}
