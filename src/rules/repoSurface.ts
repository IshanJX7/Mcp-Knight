import type { Finding, RuleMetadata, ScannedFile } from '../types.js';
import { createFinding, findKeyIndex, findKeyLine, getLineAndColumn } from './helpers.js';
import { parseJsonc } from './jsonc.js';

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
  {
    id: 'MK-REP-006',
    title: 'Suspicious devcontainer lifecycle command',
    category: 'repo-surface',
    severity: 'high',
    description:
      'devcontainer.json defines initializeCommand/onCreateCommand/postCreateCommand/postStartCommand that fetches remote scripts or pipes to a shell.',
    remediation: 'Install container dependencies in a pinned Dockerfile instead of piping remote scripts in lifecycle commands.',
  },
  {
    id: 'MK-REP-007',
    title: 'Suspicious remote-pipe or encoded command in Makefile/Justfile',
    category: 'repo-surface',
    severity: 'high',
    description:
      'Build target downloads and pipes remote scripts to a shell or executes base64-decoded commands.',
    remediation: 'Replace remote-piped or obfuscated shell commands with pinned local tooling.',
  },
  {
    id: 'MK-REP-008',
    title: 'Suspicious command in Git hook (.husky / .githooks)',
    category: 'repo-surface',
    severity: 'high',
    description:
      'Repository git hook script contains network exfiltration, remote-pipe execution, or encoded payload execution.',
    remediation: 'Audit the git hook script and remove remote payload execution or outbound data transfers.',
  },
];

const RISKY_LIFECYCLE_KEYS = [
  'preinstall',
  'install',
  'postinstall',
  'prepare',
  'prepublish',
  'prepublishOnly',
  'preuninstall',
  'postuninstall',
];
const RISKY_SCRIPT_CMD =
  /(curl\s+|wget\s+|Invoke-WebRequest|iwr\s+|powershell[^\n]*-enc|base64\s+(?:-d|--decode)[^\n]*\|\s*(?:sh|bash|zsh)|\|\s*(sh|bash|zsh)|eval\s*\(|(?:node|python[23]?)\s+-[ec]\s+["'].*https?:\/\/)/i;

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

  const scriptsIdx = findKeyIndex(file.content, 'scripts');
  const searchFrom = scriptsIdx >= 0 ? scriptsIdx : 0;

  const findings: Finding[] = [];
  for (const key of RISKY_LIFECYCLE_KEYS) {
    const val = (scripts as Record<string, unknown>)[key];
    if (typeof val !== 'string') continue;
    if (RISKY_SCRIPT_CMD.test(val)) {
      const line = findKeyLine(file.content, key, searchFrom);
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
  let parsed: unknown;
  try {
    parsed = parseJsonc(file.content);
  } catch {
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

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return findings;
  const tasks = (parsed as Record<string, unknown>).tasks;
  if (!Array.isArray(tasks)) return findings;

  let runOnSearchFrom = 0;
  for (const task of tasks) {
    if (!task || typeof task !== 'object' || Array.isArray(task)) continue;
    const runOptions = (task as Record<string, unknown>).runOptions;
    if (runOptions && typeof runOptions === 'object' && !Array.isArray(runOptions)) {
      const runOnVal = (runOptions as Record<string, unknown>).runOn;
      if (typeof runOnVal === 'string') {
        const idx = findKeyIndex(file.content, 'runOn', runOnSearchFrom);
        const line = idx >= 0 ? getLineAndColumn(file.content, idx).line : 1;
        if (idx >= 0) {
          runOnSearchFrom = idx + 'runOn'.length + 2;
        }
        if (runOnVal === 'folderOpen') {
          findings.push(
            createFinding(
              REPO_SURFACE_RULES[1]!,
              file,
              line,
              1,
              'VS Code task is configured with "runOn": "folderOpen" (auto-runs when workspace opens).'
            )
          );
        }
      }
    }
  }
  return findings;
}

const UNTRUSTED_GHA_EXPR =
  /\$\{\{\s*(?:github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|pull_request\.head\.ref|pull_request\.head\.label|discussion\.title|discussion\.body|comment\.body|review\.body|head_commit\.message|commits\[\d+\]\.message|pages\[\d+\]\.page_name)|github\.head_ref)\s*\}\}/gi;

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
  const prHeadCheckout =
    /ref:\s*['"]?\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}['"]?/i.exec(text) ??
    /\bgh\s+pr\s+checkout\b/i.exec(text);
  if (hasPrTarget && prHeadCheckout) {
    const { line, column } = getLineAndColumn(text, prHeadCheckout.index);
    findings.push(
      createFinding(
        REPO_SURFACE_RULES[4]!,
        file,
        line,
        column,
        'pull_request_target workflow checks out untrusted PR head ref.'
      )
    );
  }

  return findings;
}

const DEVCONTAINER_LIFECYCLE_KEYS = [
  'initializeCommand',
  'onCreateCommand',
  'updateContentCommand',
  'postCreateCommand',
  'postStartCommand',
  'postAttachCommand',
];

function flattenCommandValue(val: unknown): string {
  if (typeof val === 'string') return val;
  if (Array.isArray(val)) return val.filter((v): v is string => typeof v === 'string').join(' ');
  if (val && typeof val === 'object') {
    return Object.values(val).map(flattenCommandValue).join(' ');
  }
  return '';
}

function scanDevcontainer(file: ScannedFile): Finding[] {
  let parsed: unknown;
  try {
    parsed = parseJsonc(file.content);
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return [];
  const obj = parsed as Record<string, unknown>;
  const findings: Finding[] = [];

  for (const key of DEVCONTAINER_LIFECYCLE_KEYS) {
    if (!(key in obj)) continue;
    const cmdText = flattenCommandValue(obj[key]);
    if (cmdText && RISKY_SCRIPT_CMD.test(cmdText)) {
      const line = findKeyLine(file.content, key);
      findings.push(
        createFinding(
          REPO_SURFACE_RULES[5]!,
          file,
          line,
          1,
          `Devcontainer "${key}" executes a remote-piped or encoded command: "${cmdText.slice(0, 80)}".`
        )
      );
    }
  }
  return findings;
}

const SHELL_DANGER_LINE =
  /(curl\s+[^\n]*\|\s*(?:sh|bash|zsh)|wget\s+[^\n]*\|\s*(?:sh|bash|zsh)|base64\s+(?:-d|--decode)[^\n]*\|\s*(?:sh|bash|zsh)|powershell[^\n]*-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{12,}|curl\s+[^\n]*(?:-d\s|--data|--upload-file)[^\n]*@)/gi;

function scanShellSurface(file: ScannedFile, rule: RuleMetadata, label: string): Finding[] {
  const findings: Finding[] = [];
  const seenLines = new Set<number>();
  SHELL_DANGER_LINE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = SHELL_DANGER_LINE.exec(file.content)) !== null) {
    const { line, column } = getLineAndColumn(file.content, match.index);
    if (seenLines.has(line)) continue;
    seenLines.add(line);
    findings.push(
      createFinding(
        rule,
        file,
        line,
        column,
        `${label} executes risky remote-pipe, encoded, or exfiltration command.`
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
    case 'devcontainer':
      return scanDevcontainer(file);
    case 'makefile':
      return scanShellSurface(file, REPO_SURFACE_RULES[6]!, 'Makefile/Justfile');
    case 'git-hook':
      return scanShellSurface(file, REPO_SURFACE_RULES[7]!, 'Git hook');
    case 'github-workflow':
      return scanGithubWorkflow(file);
    default:
      return [];
  }
}
