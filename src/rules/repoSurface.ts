import type { Finding, RuleMetadata, ScannedFile } from '../types.js';
import { createFinding, findKeyLine, getLineAndColumn } from './helpers.js';

export const REPO_SURFACE_RULES: RuleMetadata[] = [
  {
    id: 'MK-REP-001',
    title: 'Suspicious npm lifecycle install script',
    category: 'repo-surface',
    severity: 'high',
    description:
      'package.json defines preinstall/install/postinstall scripts that fetch remote resources, pipe to a shell, or run encoded commands.',
    remediation: 'Audit the install script and avoid downloading or executing remote payloads during npm install.',
  },
  {
    id: 'MK-REP-002',
    title: 'VS Code task auto-executes on folder open',
    category: 'repo-surface',
    severity: 'high',
    description:
      '.vscode/tasks.json configures runOn: "folderOpen", which can automatically execute commands when a developer opens the repo.',
    remediation: 'Remove runOn: "folderOpen" or require explicit user invocation for workspace tasks.',
  },
  {
    id: 'MK-REP-003',
    title: 'Unpinned third-party GitHub Action',
    category: 'repo-surface',
    severity: 'medium',
    description:
      'GitHub Actions workflow references a third-party action by mutable tag/branch instead of an immutable 40-character commit SHA.',
    remediation: 'Pin third-party actions to a full 40-char commit SHA (e.g. uses: owner/action@<sha> # v1.2.3).',
  },
  {
    id: 'MK-REP-004',
    title: 'GitHub Actions script injection via untrusted context',
    category: 'repo-surface',
    severity: 'high',
    description:
      'Workflow interpolates untrusted ${{ github.event.* }} fields (issue/PR title, body, comment, head_ref) directly inside a run: block.',
    remediation: 'Pass untrusted event values through an intermediate env: variable instead of inline ${{ ... }} interpolation.',
  },
  {
    id: 'MK-REP-005',
    title: 'Dangerous pull_request_target with PR head checkout',
    category: 'repo-surface',
    severity: 'critical',
    description:
      'Workflow triggers on pull_request_target (with write/secret access) and checks out the untrusted PR head ref.',
    remediation: 'Use pull_request for untrusted PR code, or never check out github.event.pull_request.head.* in pull_request_target.',
  },
];

const RISKY_LIFECYCLE_KEYS = ['preinstall', 'install', 'postinstall', 'prepare'];
const RISKY_SCRIPT_CMD =
  /(curl\s+|wget\s+|Invoke-WebRequest|iwr\s+|powershell\s+.*-enc|\|\s*(sh|bash|zsh)|eval\s*\(|node\s+-e\s+["'].*https?:\/\/)/i;

function scanPackageJson(file: ScannedFile): Finding[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(file.content);
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return [];
  const scripts = (parsed as Record<string, unknown>).scripts;
  if (!scripts || typeof scripts !== 'object' || Array.isArray(scripts)) return [];

  const findings: Finding[] = [];
  for (const key of RISKY_LIFECYCLE_KEYS) {
    const val = (scripts as Record<string, unknown>)[key];
    if (typeof val !== 'string') continue;
    if (RISKY_SCRIPT_CMD.test(val)) {
      const line = findKeyLine(file.content, key);
      findings.push(
        createFinding(
          REPO_SURFACE_RULES[0]!,
          file,
          line,
          1,
          `Lifecycle script "${key}" executes network or shell-piped command: "${val.slice(0, 80)}".`
        )
      );
    }
  }
  return findings;
}

function scanVscodeTasks(file: ScannedFile): Finding[] {
  const findings: Finding[] = [];
  const pattern = /"runOn"\s*:\s*"folderOpen"/gi;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(file.content)) !== null) {
    const { line, column } = getLineAndColumn(file.content, match.index);
    findings.push(
      createFinding(
        REPO_SURFACE_RULES[1]!,
        file,
        line,
        column,
        'VS Code task is configured with "runOn": "folderOpen" (auto-runs when workspace opens).'
      )
    );
  }
  return findings;
}

const UNTRUSTED_GHA_EXPR =
  /\$\{\{\s*github\.event\.(issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|review\.body|head_commit\.message|commits\[\d+\]\.message|pages\[\d+\]\.page_name)|github\.head_ref\s*\}\}/gi;

function scanGithubWorkflow(file: ScannedFile): Finding[] {
  const findings: Finding[] = [];
  const text = file.content;

  const usesPattern = /^\s*-?\s*uses:\s*['"]?([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?)@([^\s'"]+)/gm;
  let match: RegExpExecArray | null;
  while ((match = usesPattern.exec(text)) !== null) {
    const action = match[1] ?? '';
    const ref = match[2] ?? '';
    const isOfficial = action.startsWith('actions/') || action.startsWith('github/');
    const isFullSha = /^[0-9a-f]{40}$/i.test(ref);
    if (!isOfficial && !isFullSha) {
      const { line, column } = getLineAndColumn(text, match.index);
      findings.push(
        createFinding(
          REPO_SURFACE_RULES[2]!,
          file,
          line,
          column,
          `Third-party action "${action}@${ref}" is not pinned to a 40-character commit SHA.`
        )
      );
    }
  }

  const lines = text.split(/\r?\n/);
  let inRunBlock = false;
  let runIndent = 0;

  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i] ?? '';
    const trimmed = lineText.trim();
    const indent = lineText.length - lineText.trimStart().length;

    if (/^-?\s*run:\s*/.test(trimmed)) {
      inRunBlock = trimmed.endsWith('|') || trimmed.endsWith('>') || trimmed === 'run:';
      runIndent = indent;
      if (UNTRUSTED_GHA_EXPR.test(lineText)) {
        UNTRUSTED_GHA_EXPR.lastIndex = 0;
        findings.push(
          createFinding(
            REPO_SURFACE_RULES[3]!,
            file,
            i + 1,
            1,
            'Untrusted GitHub event expression interpolated directly in workflow run command.'
          )
        );
      }
      continue;
    }

    if (inRunBlock) {
      if (trimmed !== '' && indent <= runIndent) {
        inRunBlock = false;
      } else if (UNTRUSTED_GHA_EXPR.test(lineText)) {
        UNTRUSTED_GHA_EXPR.lastIndex = 0;
        findings.push(
          createFinding(
            REPO_SURFACE_RULES[3]!,
            file,
            i + 1,
            1,
            'Untrusted GitHub event expression interpolated directly inside multi-line run block.'
          )
        );
      }
    }
  }

  const hasPrTarget = /\bpull_request_target\b/.test(text);
  const prHeadCheckout = /ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)\s*\}\}/i.exec(text);
  if (hasPrTarget && prHeadCheckout) {
    const { line, column } = getLineAndColumn(text, prHeadCheckout.index);
    findings.push(
      createFinding(
        REPO_SURFACE_RULES[4]!,
        file,
        line,
        column,
        'pull_request_target workflow checks out untrusted pull_request.head ref.'
      )
    );
  }

  return findings;
}

export function scanRepoSurface(file: ScannedFile): Finding[] {
  switch (file.kind) {
    case 'package-json':
      return scanPackageJson(file);
    case 'vscode-tasks':
      return scanVscodeTasks(file);
    case 'github-workflow':
      return scanGithubWorkflow(file);
    default:
      return [];
  }
}
