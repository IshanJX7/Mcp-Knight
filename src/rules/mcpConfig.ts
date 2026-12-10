import type { Finding, RuleMetadata, ScannedFile } from '../types.js';
import { createFinding, findKeyIndex, findKeyLine, getLineAndColumn } from './helpers.js';
import { parseJsonc } from './jsonc.js';

export const MCP_CONFIG_RULES: RuleMetadata[] = [
  {
    id: 'MK-MCP-001',
    title: 'Unpinned auto-installing MCP server command',
    category: 'mcp-config',
    severity: 'high',
    description:
      'MCP server launches via npx/uvx/bunx/dlx/pipx without a pinned package version, allowing upstream package hijacking on every launch.',
    remediation: 'Pin an exact package version (e.g. @scope/pkg@1.2.3) or run a locally vendored binary.',
  },
  {
    id: 'MK-MCP-002',
    title: 'Insecure unencrypted MCP transport URL',
    category: 'mcp-config',
    severity: 'high',
    description:
      'MCP server points to a non-localhost http:// or ws:// endpoint, exposing tool calls and credentials to network interception.',
    remediation: 'Use https:// or wss:// for all remote MCP server URLs (plaintext is only safe for localhost/127.0.0.1).',
  },
  {
    id: 'MK-MCP-003',
    title: 'Hardcoded secret or token in MCP config',
    category: 'mcp-config',
    severity: 'critical',
    description:
      'MCP configuration contains a literal API key, bearer token, or secret instead of an environment variable reference.',
    remediation: 'Replace literal secrets with env placeholders (e.g. ${MY_API_KEY}) and load secrets from a secure store.',
  },
  {
    id: 'MK-MCP-004',
    title: 'Inline shell wrapper or sandbox bypass in MCP args',
    category: 'mcp-config',
    severity: 'high',
    description:
      'MCP server spawns an inline shell/interpreter wrapper (sh -c, cmd /c, powershell -Command, python -c, node -e) or disables sandboxing (--no-sandbox).',
    remediation: 'Invoke the target executable directly without a shell wrapper and keep sandboxing enabled.',
  },
  {
    id: 'MK-MCP-005',
    title: 'Malformed MCP JSON configuration',
    category: 'mcp-config',
    severity: 'low',
    description: 'MCP configuration file could not be parsed as valid JSON.',
    remediation: 'Fix JSON syntax errors so the config can be audited deterministically.',
  },
];

const SECRET_KEY_PATTERN = /(token|secret|password|passwd|api[-_]?key|auth|bearer|private[-_]?key|credential)/i;
const PLACEHOLDER_VALUE_PATTERN = /^(?:\$\{(?:env:|input:)?[A-Za-z0-9_.:-]+\}|\$[A-Z0-9_]+|<[^>]+>|your[_-][^\s]*|\{\{[A-Za-z0-9_.-]+\}\})$/i;
const KNOWN_TOKEN_PREFIX = /(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|AKIA[0-9A-Z]{16})/;
const RUNNER_FLAG_WITH_VALUE = new Set(['-p', '--package', '--from', '-c', '--call', '--python']);

function isPlaceholderValue(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return true;
  const withoutAuthScheme = trimmed.replace(/^(?:Bearer|Basic|Token)\s+/i, '').trim();
  return PLACEHOLDER_VALUE_PATTERN.test(trimmed) || PLACEHOLDER_VALUE_PATTERN.test(withoutAuthScheme);
}

function isPinnedPackage(arg: string): boolean {
  if (arg.startsWith('-')) return true;
  if (arg.startsWith('.') || arg.startsWith('/') || /^[A-Za-z]:\\/.test(arg)) return true;
  const withoutScope = arg.startsWith('@') ? arg.slice(arg.indexOf('/') + 1) : arg;
  return /@[0-9]+\.[0-9]+\.[0-9]+/.test(withoutScope) || /==[0-9]+/.test(withoutScope);
}

function isLocalhostUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return (
      parsed.hostname === 'localhost' ||
      parsed.hostname === '127.0.0.1' ||
      parsed.hostname === '::1' ||
      parsed.hostname === '[::1]'
    );
  } catch {
    return false;
  }
}

function extractPackageRunnerInfo(
  cmdBase: string,
  args: string[]
): { runner: string; pkgArg?: string; autoYes: boolean } | null {
  let runner = '';
  let runnerArgs = args;

  if (cmdBase === 'npx' || cmdBase === 'npx.cmd' || cmdBase === 'uvx' || cmdBase === 'bunx') {
    runner = cmdBase;
  } else if ((cmdBase === 'pnpm' || cmdBase === 'pnpm.cmd' || cmdBase === 'yarn' || cmdBase === 'yarn.cmd') && args[0] === 'dlx') {
    runner = `${cmdBase} dlx`;
    runnerArgs = args.slice(1);
  } else if ((cmdBase === 'npm' || cmdBase === 'npm.cmd') && args[0] === 'exec') {
    runner = `${cmdBase} exec`;
    runnerArgs = args.slice(1);
  } else if ((cmdBase === 'pipx' || cmdBase === 'pipx.exe') && args[0] === 'run') {
    runner = `${cmdBase} run`;
    runnerArgs = args.slice(1);
  } else {
    return null;
  }

  let autoYes = runner === 'uvx' || runner.endsWith('dlx');
  let afterDoubleDash = false;
  let explicitPkg: string | undefined;
  let positionalPkg: string | undefined;

  for (let i = 0; i < runnerArgs.length; i++) {
    const arg = runnerArgs[i] ?? '';
    if (!afterDoubleDash) {
      if (arg === '--') {
        afterDoubleDash = true;
        continue;
      }
      if (arg === '-y' || arg === '--yes') {
        autoYes = true;
        continue;
      }
      if (arg.startsWith('--package=') || arg.startsWith('--from=')) {
        explicitPkg = arg.slice(arg.indexOf('=') + 1);
        continue;
      }
      if (RUNNER_FLAG_WITH_VALUE.has(arg)) {
        const next = runnerArgs[i + 1];
        if ((arg === '-p' || arg === '--package' || arg === '--from') && next) {
          explicitPkg = next;
        }
        i++;
        continue;
      }
      if (arg.startsWith('-')) {
        continue;
      }
    }

    if (!positionalPkg) {
      positionalPkg = arg;
      break;
    }
  }

  return { runner, pkgArg: explicitPkg ?? positionalPkg, autoYes };
}

function inspectServerEntry(
  name: string,
  entry: Record<string, unknown>,
  file: ScannedFile,
  searchFromIndex: number,
  findings: Finding[]
): number {
  const serverIdx = findKeyIndex(file.content, name, searchFromIndex);
  const serverBaseIdx = serverIdx >= 0 ? serverIdx : searchFromIndex;
  const serverLine = serverIdx >= 0 ? getLineAndColumn(file.content, serverIdx).line : 1;

  let command = '';
  let cmdArgs: string[] = [];
  if (typeof entry.command === 'string') {
    command = entry.command.trim();
  } else if (Array.isArray(entry.command)) {
    const parts = entry.command.filter((a): a is string => typeof a === 'string');
    command = parts[0]?.trim() ?? '';
    cmdArgs = parts.slice(1);
  }

  const extraArgs = Array.isArray(entry.args)
    ? entry.args.filter((a): a is string => typeof a === 'string')
    : [];
  const args = [...cmdArgs, ...extraArgs];
  const fullCmd = [command, ...args].join(' ');

  const cmdBase = command.split(/[\\/]/).pop()?.toLowerCase() ?? '';
  const runnerInfo = extractPackageRunnerInfo(cmdBase, args);
  if (runnerInfo?.pkgArg && !isPinnedPackage(runnerInfo.pkgArg)) {
    const severity = runnerInfo.autoYes ? 'high' : 'medium';
    findings.push(
      createFinding(
        MCP_CONFIG_RULES[0]!,
        file,
        serverLine,
        1,
        `Server "${name}" runs "${runnerInfo.runner}" with unpinned package "${runnerInfo.pkgArg}".`,
        severity
      )
    );
  }

  if (
    /\b(sh|bash|zsh)\s+-[a-z]*c\b/i.test(fullCmd) ||
    /\bcmd(\.exe)?\s+\/[ck]\b/i.test(fullCmd) ||
    /\b(?:powershell|pwsh)(\.exe)?\s+.*-(?:enc|encodedcommand|c|command)\b/i.test(fullCmd) ||
    /\b(?:python[23]?|node)\s+-[ce]\b/i.test(fullCmd) ||
    args.some((a) => a === '--no-sandbox' || a === '--disable-sandbox')
  ) {
    findings.push(
      createFinding(
        MCP_CONFIG_RULES[3]!,
        file,
        serverLine,
        1,
        `Server "${name}" uses an inline shell/interpreter wrapper or disables sandboxing: "${fullCmd}".`
      )
    );
  }

  const urlVal =
    typeof entry.url === 'string'
      ? entry.url
      : typeof entry.serverUrl === 'string'
        ? entry.serverUrl
        : typeof entry.uri === 'string'
          ? entry.uri
          : undefined;
  if (urlVal) {
    const lowerUrl = urlVal.trim().toLowerCase();
    if ((lowerUrl.startsWith('http://') || lowerUrl.startsWith('ws://')) && !isLocalhostUrl(urlVal.trim())) {
      findings.push(
        createFinding(
          MCP_CONFIG_RULES[1]!,
          file,
          serverLine,
          1,
          `Server "${name}" connects over unencrypted transport (${urlVal}).`
        )
      );
    }
  }

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? '';
    const eqIdx = arg.indexOf('=');
    if (eqIdx > 0) {
      const flag = arg.slice(0, eqIdx);
      const val = arg.slice(eqIdx + 1);
      if (!isPlaceholderValue(val) && (KNOWN_TOKEN_PREFIX.test(val) || (SECRET_KEY_PATTERN.test(flag) && val.length >= 8))) {
        findings.push(
          createFinding(
            MCP_CONFIG_RULES[2]!,
            file,
            serverLine,
            1,
            `Server "${name}" passes a hardcoded credential in CLI argument "${flag}".`
          )
        );
      }
    } else if (arg.startsWith('-') && SECRET_KEY_PATTERN.test(arg)) {
      const next = args[i + 1];
      if (next && !next.startsWith('-') && !isPlaceholderValue(next) && (KNOWN_TOKEN_PREFIX.test(next) || next.length >= 8)) {
        findings.push(
          createFinding(
            MCP_CONFIG_RULES[2]!,
            file,
            serverLine,
            1,
            `Server "${name}" passes a hardcoded credential after "${arg}".`
          )
        );
      }
    } else if (!isPlaceholderValue(arg) && KNOWN_TOKEN_PREFIX.test(arg)) {
      findings.push(
        createFinding(
          MCP_CONFIG_RULES[2]!,
          file,
          serverLine,
          1,
          `Server "${name}" contains a known credential pattern in args.`
        )
      );
    }
  }

  const buckets: Array<Record<string, unknown>> = [];
  if (entry.env && typeof entry.env === 'object' && !Array.isArray(entry.env)) {
    buckets.push(entry.env as Record<string, unknown>);
  }
  if (entry.headers && typeof entry.headers === 'object' && !Array.isArray(entry.headers)) {
    buckets.push(entry.headers as Record<string, unknown>);
  }

  for (const bucket of buckets) {
    for (const [k, v] of Object.entries(bucket)) {
      if (typeof v !== 'string') continue;
      const trimmed = v.trim();
      if (!trimmed || isPlaceholderValue(trimmed)) continue;

      if (KNOWN_TOKEN_PREFIX.test(trimmed) || (SECRET_KEY_PATTERN.test(k) && trimmed.length >= 8)) {
        const keyLine = findKeyLine(file.content, k, serverBaseIdx);
        findings.push(
          createFinding(
            MCP_CONFIG_RULES[2]!,
            file,
            keyLine > 1 ? keyLine : serverLine,
            1,
            `Server "${name}" has a hardcoded credential in "${k}".`
          )
        );
      }
    }
  }

  return serverIdx >= 0 ? serverIdx + name.length + 2 : searchFromIndex;
}

function isRecord(val: unknown): val is Record<string, unknown> {
  return Boolean(val) && typeof val === 'object' && !Array.isArray(val);
}

function extractServerMaps(
  root: Record<string, unknown>,
  content: string
): Array<{ servers: Record<string, unknown>; startOffset: number }> {
  const maps: Array<{ servers: Record<string, unknown>; startOffset: number }> = [];
  if (isRecord(root.mcpServers)) {
    const idx = findKeyIndex(content, 'mcpServers', 0);
    maps.push({ servers: root.mcpServers, startOffset: idx >= 0 ? idx + 'mcpServers'.length + 2 : 0 });
  }
  if (isRecord(root.servers)) {
    const idx = findKeyIndex(content, 'servers', 0);
    maps.push({ servers: root.servers, startOffset: idx >= 0 ? idx + 'servers'.length + 2 : 0 });
  }
  if (isRecord(root.context_servers)) {
    const idx = findKeyIndex(content, 'context_servers', 0);
    maps.push({
      servers: root.context_servers,
      startOffset: idx >= 0 ? idx + 'context_servers'.length + 2 : 0,
    });
  }
  if (isRecord(root.mcp)) {
    const mcpIdx = findKeyIndex(content, 'mcp', 0);
    const mcpBase = mcpIdx >= 0 ? mcpIdx + 'mcp'.length + 2 : 0;
    if (isRecord(root.mcp.servers)) {
      const idx = findKeyIndex(content, 'servers', mcpBase);
      maps.push({
        servers: root.mcp.servers,
        startOffset: idx >= 0 ? idx + 'servers'.length + 2 : mcpBase,
      });
    } else {
      const openCodeServers: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(root.mcp)) {
        if (isRecord(v) && ('command' in v || 'url' in v || 'serverUrl' in v || 'type' in v)) {
          openCodeServers[k] = v;
        }
      }
      if (Object.keys(openCodeServers).length > 0) {
        maps.push({ servers: openCodeServers, startOffset: mcpBase });
      }
    }
  }
  return maps;
}

export function scanMcpConfig(file: ScannedFile): Finding[] {
  if (file.kind !== 'mcp-config') return [];

  let parsed: unknown;
  try {
    parsed = parseJsonc(file.content);
  } catch {
    return [
      createFinding(
        MCP_CONFIG_RULES[4]!,
        file,
        1,
        1,
        'Failed to parse MCP configuration as valid JSON.'
      ),
    ];
  }

  if (!isRecord(parsed)) {
    return [];
  }

  const serverMaps = extractServerMaps(parsed, file.content);
  if (serverMaps.length === 0) return [];

  const findings: Finding[] = [];
  for (const { servers, startOffset } of serverMaps) {
    let searchOffset = startOffset;
    for (const [name, value] of Object.entries(servers)) {
      if (isRecord(value)) {
        searchOffset = inspectServerEntry(name, value, file, searchOffset, findings);
      }
    }
  }
  return findings;
}
