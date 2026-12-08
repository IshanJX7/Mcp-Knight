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
  'coverage',
]);

const MCP_CONFIG_NAMES = new Set([
  'mcp_config.json',
  '.mcp.json',
  'mcp.json',
  'claude_desktop_config.json',
]);

const INSTRUCTION_NAMES = new Set([
  'skill.md',
  'agents.md',
  'claude.md',
  '.cursorrules',
  '.windsurfrules',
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
    lower.includes('/skills/') && base.endsWith('.md')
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

function matchesIgnorePattern(relativePath: string, patterns: string[]): boolean {
  const posix = toPosixPath(relativePath).toLowerCase();
  for (const raw of patterns) {
    const pattern = raw.trim().toLowerCase();
    if (!pattern) continue;
    if (posix === pattern || posix.startsWith(`${pattern}/`) || posix.includes(`/${pattern}/`)) {
      return true;
    }
    if (pattern.startsWith('*') && posix.endsWith(pattern.slice(1))) {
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
