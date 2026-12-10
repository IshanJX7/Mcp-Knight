import * as fs from 'node:fs';
import * as path from 'node:path';
import { parseJsonc } from './rules/jsonc.js';
import type { Severity } from './types.js';

export interface McpKnightConfig {
  ignore: string[];
  disabledRules: Set<string>;
  severityOverrides: Record<string, Severity>;
}

const VALID_SEVERITIES = new Set<Severity>(['low', 'medium', 'high', 'critical']);

export function loadConfig(targetDir: string, explicitConfigPath?: string): McpKnightConfig {
  const empty: McpKnightConfig = {
    ignore: [],
    disabledRules: new Set<string>(),
    severityOverrides: {},
  };

  const resolvedTarget = path.resolve(targetDir);
  const baseDir = fs.existsSync(resolvedTarget) && fs.statSync(resolvedTarget).isFile()
    ? path.dirname(resolvedTarget)
    : resolvedTarget;

  const configPath = explicitConfigPath
    ? path.resolve(explicitConfigPath)
    : path.join(baseDir, '.mcpknight.json');

  if (!fs.existsSync(configPath)) {
    if (explicitConfigPath) {
      throw new Error(`Config file not found: ${configPath}`);
    }
    return empty;
  }

  let parsed: unknown;
  try {
    parsed = parseJsonc(fs.readFileSync(configPath, 'utf8'));
  } catch {
    throw new Error(`Invalid JSON in config file: ${configPath}`);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return empty;
  }

  const obj = parsed as Record<string, unknown>;
  const ignore = Array.isArray(obj.ignore)
    ? obj.ignore.filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    : [];

  const disabledRules = new Set<string>();
  if (Array.isArray(obj.disabledRules)) {
    for (const r of obj.disabledRules) {
      if (typeof r === 'string' && r.trim().length > 0) {
        disabledRules.add(r.trim().toUpperCase());
      }
    }
  }

  const severityOverrides: Record<string, Severity> = {};
  if (obj.rules && typeof obj.rules === 'object' && !Array.isArray(obj.rules)) {
    for (const [ruleId, setting] of Object.entries(obj.rules as Record<string, unknown>)) {
      const normalized = ruleId.trim().toUpperCase();
      if (setting === 'off') {
        disabledRules.add(normalized);
      } else if (typeof setting === 'string' && VALID_SEVERITIES.has(setting as Severity)) {
        severityOverrides[normalized] = setting as Severity;
      }
    }
  }

  return { ignore, disabledRules, severityOverrides };
}

function directiveMatchesRule(line: string, pattern: RegExp, targetRule: string): boolean {
  const match = pattern.exec(line);
  if (!match?.[1]) return false;
  const ids = match[1].toUpperCase().split(/[\s,]+/).filter(Boolean);
  return ids.includes('ALL') || ids.includes(targetRule);
}

export function isLineSuppressed(content: string, lineNumber: number, ruleId: string): boolean {
  const lines = content.split(/\r?\n/);
  const targetRule = ruleId.toUpperCase();

  for (const headerLine of lines.slice(0, 5)) {
    if (directiveMatchesRule(headerLine, /mcpknight-ignore-file\s+([A-Z0-9,\s-]+)/i, targetRule)) {
      return true;
    }
  }

  const currentLine = lines[lineNumber - 1] ?? '';
  if (directiveMatchesRule(currentLine, /mcpknight-ignore(?:-line)?\s+([A-Z0-9,\s-]+)/i, targetRule)) {
    return true;
  }

  const prevLine = lineNumber > 1 ? (lines[lineNumber - 2] ?? '') : '';
  return directiveMatchesRule(prevLine, /mcpknight-ignore-next-line\s+([A-Z0-9,\s-]+)/i, targetRule);
}
