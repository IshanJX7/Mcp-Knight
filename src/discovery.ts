import * as fs from 'node:fs';
import * as path from 'node:path';
import type { FileKind, ScannedFile } from './types.js';

const DEFAULT_IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'dist-test',
  'build',
  'out',
  '.next',
  '.venv',
  'venv',
  '__pycache__',
  'target',
  '.apex',
  '.code-checks',
  'coverage',
]);

const MCP_CONFIG_NAMES = new Set([
  'mcp_config.json',
  '.mcp.json',
  'mcp.json',
  'claude_desktop_config.json',
  'cline_mcp_settings.json',
  'roo_mcp_settings.json',
  'opencode.json',
]);

const INSTRUCTION_NAMES = new Set([
  'skill.md',
  'agents.md',
  'claude.md',
  'gemini.md',
  'codex.md',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
  '.roorules',
  '.goosehints',
  'copilot-instructions.md',
]);

const TEXT_EXTENSIONS = new Set([
  '.md',
  '.txt',
  '.json',
  '.jsonc',
  '.yml',
  '.yaml',
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.sh',
  '.ps1',
  '.toml',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
  '.roorules',
  '.goosehints',
  '.mdc',
]);

function toPosixPath(p: string): string {
  return p.split(path.sep).join('/');
}

function classifyFile(relativePath: string): FileKind | null {
  const posix = toPosixPath(relativePath);
  const lower = posix.toLowerCase();
  const base = path.posix.basename(lower);

  if (MCP_CONFIG_NAMES.has(base)) {
    return 'mcp-config';
  }
  if (
    INSTRUCTION_NAMES.has(base) ||
    lower.endsWith('.mdc') ||
    lower.endsWith('.instructions.md') ||
    ((lower.includes('/skills/') ||
      lower.startsWith('skills/') ||
      lower.includes('/.claude/commands/') ||
      lower.startsWith('.claude/commands/') ||
      lower.includes('/.claude/agents/') ||
      lower.startsWith('.claude/agents/') ||
      lower.includes('/.cursor/rules/') ||
      lower.startsWith('.cursor/rules/') ||
      lower.includes('/.windsurf/rules/') ||
      lower.startsWith('.windsurf/rules/')) &&
      base.endsWith('.md'))
  ) {
    return 'instruction';
  }
  if (base === 'package.json') {
    return 'package-json';
  }
  if (lower === '.vscode/tasks.json' || lower.endsWith('/.vscode/tasks.json')) {
    return 'vscode-tasks';
  }
  if (
    base === 'devcontainer.json' ||
    lower === '.devcontainer/devcontainer.json' ||
    lower.endsWith('/.devcontainer/devcontainer.json')
  ) {
    return 'devcontainer';
  }
  if (base === 'makefile' || base === 'justfile') {
    return 'makefile';
  }
  if (
    (lower.startsWith('.husky/') ||
      lower.includes('/.husky/') ||
      lower.startsWith('.githooks/') ||
      lower.includes('/.githooks/')) &&
    !base.startsWith('.')
  ) {
    return 'git-hook';
  }
  if (
    (lower.startsWith('.github/workflows/') || lower.includes('/.github/workflows/')) &&
    (lower.endsWith('.yml') || lower.endsWith('.yaml'))
  ) {
    return 'github-workflow';
  }

  const ext = path.posix.extname(lower);
  if (TEXT_EXTENSIONS.has(ext) || base.startsWith('.')) {
    return 'generic-text';
  }

  return null;
}

function matchSegment(pattern: string, text: string): boolean {
  let p = 0;
  let t = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (t < text.length) {
    if (p < pattern.length && pattern[p] === text[t]) {
      p++;
      t++;
    } else if (p < pattern.length && pattern[p] === '*') {
      starIdx = p;
      matchIdx = t;
      p++;
    } else if (starIdx !== -1) {
      p = starIdx + 1;
      matchIdx++;
      t = matchIdx;
    } else {
      return false;
    }
  }

  while (p < pattern.length && pattern[p] === '*') {
    p++;
  }
  return p === pattern.length;
}

function matchGlob(pattern: string, target: string): boolean {
  const rawPatSegs = pattern.split('/');
  const patSegs: string[] = [];
  for (const seg of rawPatSegs) {
    const normalized = seg.includes('**') ? '**' : seg;
    if (normalized === '**' && patSegs[patSegs.length - 1] === '**') {
      continue;
    }
    patSegs.push(normalized);
  }
  const tgtSegs = target.split('/');

  let p = 0;
  let t = 0;
  let starPat = -1;
  let starTgt = 0;

  while (t < tgtSegs.length) {
    if (p < patSegs.length && patSegs[p] === '**') {
      starPat = p;
      starTgt = t;
      p++;
    } else if (p < patSegs.length && matchSegment(patSegs[p]!, tgtSegs[t]!)) {
      p++;
      t++;
    } else if (starPat !== -1) {
      p = starPat + 1;
      starTgt++;
      t = starTgt;
    } else {
      return false;
    }
  }

  while (p < patSegs.length && patSegs[p] === '**') {
    p++;
  }
  return p === patSegs.length;
}

function matchesIgnorePattern(relativePath: string, patterns: string[]): boolean {
  const posix = toPosixPath(relativePath).toLowerCase();
  const base = path.posix.basename(posix);
  for (const raw of patterns) {
    const pattern = toPosixPath(raw.trim()).replace(/^\.\//, '').replace(/\/+$/, '').toLowerCase();
    if (!pattern) continue;
    if (!pattern.includes('*')) {
      if (posix === pattern || posix.startsWith(`${pattern}/`) || posix.includes(`/${pattern}/`)) {
        return true;
      }
      continue;
    }
    if (pattern.includes('/')) {
      if (matchGlob(pattern, posix)) return true;
    } else if (matchSegment(pattern, base) || matchGlob(pattern, posix)) {
      return true;
    }
  }
  return false;
}

function looksBinary(buffer: Buffer): boolean {
  const sampleLen = Math.min(buffer.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buffer[i] === 0) {
      return true;
    }
  }
  return false;
}

export interface DiscoveryResult {
  files: ScannedFile[];
  skippedFiles: number;
}

export function discoverFiles(
  targetDir: string,
  ignorePatterns: string[] = [],
  maxFileSizeBytes = 1024 * 1024,
  onlyFiles?: Set<string>
): DiscoveryResult {
  const resolvedRoot = path.resolve(targetDir);
  const files: ScannedFile[] = [];
  let skippedFiles = 0;

  if (!fs.existsSync(resolvedRoot)) {
    throw new Error(`Target path does not exist: ${resolvedRoot}`);
  }

  const rootStat = fs.statSync(resolvedRoot);
  if (rootStat.isFile()) {
    const base = path.basename(resolvedRoot);
    const kind = classifyFile(base) ?? 'generic-text';
    const buf = fs.readFileSync(resolvedRoot);
    if (buf.length > maxFileSizeBytes || looksBinary(buf)) {
      return { files: [], skippedFiles: 1 };
    }
    return {
      files: [
        {
          absolutePath: resolvedRoot,
          relativePath: base,
          kind,
          content: buf.toString('utf8'),
        },
      ],
      skippedFiles: 0,
    };
  }

  function walk(currentDir: string): void {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      skippedFiles++;
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      const relPath = toPosixPath(path.relative(resolvedRoot, fullPath));

      if (entry.isSymbolicLink()) {
        skippedFiles++;
        continue;
      }

      if (entry.isDirectory()) {
        if (DEFAULT_IGNORED_DIRS.has(entry.name) || matchesIgnorePattern(relPath, ignorePatterns)) {
          continue;
        }
        walk(fullPath);
        continue;
      }

      if (!entry.isFile()) {
        continue;
      }

      if (onlyFiles && !onlyFiles.has(relPath)) {
        continue;
      }

      if (matchesIgnorePattern(relPath, ignorePatterns)) {
        skippedFiles++;
        continue;
      }

      const kind = classifyFile(relPath);
      if (!kind) {
        skippedFiles++;
        continue;
      }

      try {
        const stat = fs.statSync(fullPath);
        if (stat.size > maxFileSizeBytes) {
          skippedFiles++;
          continue;
        }
        const buf = fs.readFileSync(fullPath);
        if (looksBinary(buf)) {
          skippedFiles++;
          continue;
        }
        files.push({
          absolutePath: fullPath,
          relativePath: relPath,
          kind,
          content: buf.toString('utf8'),
        });
      } catch {
        skippedFiles++;
      }
    }
  }

  walk(resolvedRoot);
  return { files, skippedFiles };
}
