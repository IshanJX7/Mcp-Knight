import { execFileSync } from 'node:child_process';
import * as path from 'node:path';

function normalizeGitPath(repoRoot: string, targetDir: string, gitRelPath: string): string | null {
  const abs = path.resolve(repoRoot, gitRelPath);
  const relToTarget = path.relative(path.resolve(targetDir), abs);
  if (relToTarget.startsWith('..') || path.isAbsolute(relToTarget)) {
    return null;
  }
  return relToTarget.split(path.sep).join('/');
}

export function getGitChangedFiles(
  targetDir: string,
  mode: { staged?: boolean; diffBase?: string }
): Set<string> {
  const cwd = path.resolve(targetDir);
  let repoRoot: string;
  try {
    repoRoot = execFileSync('git', ['rev-parse', '--show-toplevel'], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
  } catch {
    throw new Error(`Target is not inside a git repository: ${cwd}`);
  }

  const args = mode.staged
    ? ['diff', '--cached', '--name-only', '--diff-filter=ACMR']
    : ['diff', '--name-only', '--diff-filter=ACMR', `${mode.diffBase ?? 'HEAD'}...HEAD`];

  let stdout: string;
  try {
    stdout = execFileSync('git', args, {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to run git diff: ${msg}`);
  }

  const changed = new Set<string>();
  for (const line of stdout.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const rel = normalizeGitPath(repoRoot, cwd, trimmed);
    if (rel) {
      changed.add(rel);
    }
  }
  return changed;
}
