import type { Finding, RuleMetadata, ScannedFile } from '../types.js';
import { createFinding, findKeyLine } from './helpers.js';
import { parseJsonc } from './jsonc.js';

export const MCP_CONFIG_RULES: RuleMetadata[] = [
  {
    id: 'MK-MCP-001',
    title: 'Unpinned auto-installing MCP server command',
    category: 'mcp-config',
    severity: 'high',
    description:
      'MCP server launches via npx -y / uvx / bunx without a pinned package version, allowing upstream package hijacking on every launch.',
    remediation: 'Pin an exact package version (e.g. @scope/pkg@1.2.3) or run a locally vendored binary.',
  },
  {
    id: 'MK-MCP-002',
    title: 'Insecure unencrypted MCP transport URL',
    category: 'mcp-config',
    severity: 'high',
    description:
      'MCP server points to a non-localhost http:// endpoint, exposing tool calls and credentials to network interception.',
    remediation: 'Use https:// for all remote MCP server URLs (http:// is only safe for localhost/127.0.0.1).',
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
      'MCP server spawns an inline shell (sh -c, cmd /c, powershell -Command) or disables sandboxing (--no-sandbox).',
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

const SECRET_KEY_PATTERN = /(token|secret|password|passwd|api_?key|auth|bearer|private_?key|credential)/i;
const PLACEHOLDER_PATTERN = /^\$\{?[A-Z0-9_]+\}?$|^<[^>]+>$|^your[_-]/i;
const KNOWN_TOKEN_PREFIX = /^(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|AKIA[0-9A-Z]{16})/;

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

function inspectServerEntry(
  name: string,
  entry: Record<string, unknown>,
  file: ScannedFile,
  findings: Finding[]
): void {
  const serverLine = findKeyLine(file.content, name);
  const command = typeof entry.command === 'string' ? entry.command.trim() : '';
  const args = Array.isArray(entry.args)
    ? entry.args.filter((a): a is string => typeof a === 'string')
    : [];
  const fullCmd = [command, ...args].join(' ');

  const cmdBase = command.split(/[\\/]/).pop()?.toLowerCase() ?? '';
  if (cmdBase === 'npx' || cmdBase === 'npx.cmd' || cmdBase === 'uvx' || cmdBase === 'bunx') {
    const hasAutoYes = args.some((a) => a === '-y' || a === '--yes');
    const pkgArg = args.find((a) => !a.startsWith('-'));
    if (pkgArg && !isPinnedPackage(pkgArg)) {
      const severity = hasAutoYes || cmdBase === 'uvx' ? 'high' : 'medium';
      findings.push(
        createFinding(
          MCP_CONFIG_RULES[0]!,
          file,
          serverLine,
          1,
          `Server "${name}" runs "${cmdBase}" with unpinned package "${pkgArg}".`,
          severity
        )
      );
    }
  }

  if (
    /\b(sh|bash|zsh)\s+-c\b/i.test(fullCmd) ||
    /\bcmd(\.exe)?\s+\/c\b/i.test(fullCmd) ||
    /\bpowershell(\.exe)?\s+.*(-enc|-encodedcommand|-c|-command)\b/i.test(fullCmd) ||
    args.some((a) => a === '--no-sandbox' || a === '--disable-sandbox')
  ) {
    findings.push(
      createFinding(
        MCP_CONFIG_RULES[3]!,
        file,
        serverLine,
        1,
        `Server "${name}" uses an inline shell wrapper or disables sandboxing: "${fullCmd}".`
      )
    );
  }

  const urlVal =
    typeof entry.url === 'string'
      ? entry.url
      : typeof entry.serverUrl === 'string'
        ? entry.serverUrl
        : undefined;
  if (urlVal && urlVal.toLowerCase().startsWith('http://') && !isLocalhostUrl(urlVal)) {
    findings.push(
      createFinding(
        MCP_CONFIG_RULES[1]!,
        file,
        serverLine,
        1,
        `Server "${name}" connects over unencrypted HTTP (${urlVal}).`
      )
    );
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
      if (!trimmed || PLACEHOLDER_PATTERN.test(trimmed)) continue;

      if (KNOWN_TOKEN_PREFIX.test(trimmed) || (SECRET_KEY_PATTERN.test(k) && trimmed.length >= 8)) {
        const keyLine = findKeyLine(file.content, k);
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

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return [];
  }

  const root = parsed as Record<string, unknown>;
  const serversObj =
    (root.mcpServers && typeof root.mcpServers === 'object' && !Array.isArray(root.mcpServers)
      ? root.mcpServers
      : root.servers && typeof root.servers === 'object' && !Array.isArray(root.servers)
        ? root.servers
        : null) as Record<string, unknown> | null;

  if (!serversObj) return [];

  const findings: Finding[] = [];
  for (const [name, value] of Object.entries(serversObj)) {
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      inspectServerEntry(name, value as Record<string, unknown>, file, findings);
    }
  }
  return findings;
}
