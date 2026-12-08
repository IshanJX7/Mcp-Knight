import * as fs from 'node:fs';
import * as path from 'node:path';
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
    parsed = JSON.parse(fs.readFileSync(configPath, 'utf8'));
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

export function isLineSuppressed(content: string, lineNumber: number, ruleId: string): boolean {
  const lines = content.split(/\r?\n/);
  const currentLine = lines[lineNumber - 1] ?? '';
  const prevLine = lineNumber > 1 ? (lines[lineNumber - 2] ?? '') : '';

  const targetRule = ruleId.toUpperCase();
  const sameLineMatch = /mcpknight-ignore(?:-line)?\s+([A-Z0-9,\s-]+)/i.exec(currentLine);
  if (sameLineMatch?.[1]) {
    const ids = sameLineMatch[1].toUpperCase().split(/[\s,]+/).filter(Boolean);
    if (ids.includes('ALL') || ids.includes(targetRule)) {
      return true;
    }
  }

  const prevLineMatch = /mcpknight-ignore-next-line\s+([A-Z0-9,\s-]+)/i.exec(prevLine);
  if (prevLineMatch?.[1]) {
    const ids = prevLineMatch[1].toUpperCase().split(/[\s,]+/).filter(Boolean);
    if (ids.includes('ALL') || ids.includes(targetRule)) {
      return true;
    }
  }

  return false;
}
