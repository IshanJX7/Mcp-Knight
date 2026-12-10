export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type RuleCategory =
  | 'unicode'
  | 'mcp-config'
  | 'instruction-injection'
  | 'repo-surface';

export interface RuleMetadata {
  id: string;
  title: string;
  category: RuleCategory;
  severity: Severity;
  description: string;
  remediation: string;
}

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  category: RuleCategory;
  filePath: string;
  line: number;
  column: number;
  snippet: string;
  message: string;
  remediation: string;
}

export type FileKind =
  | 'mcp-config'
  | 'instruction'
  | 'package-json'
  | 'vscode-tasks'
  | 'devcontainer'
  | 'makefile'
  | 'git-hook'
  | 'github-workflow'
  | 'generic-text';

export interface ScannedFile {
  absolutePath: string;
  relativePath: string;
  kind: FileKind;
  content: string;
}

export interface ScanOptions {
  targetDir: string;
  ignorePatterns?: string[];
  minSeverity?: Severity;
  maxFileSizeBytes?: number;
  onlyFiles?: Set<string>;
  configPath?: string;
}

export interface ScanResult {
  targetDir: string;
  scannedFiles: number;
  skippedFiles: number;
  durationMs: number;
  findings: Finding[];
  summary: Record<Severity, number>;
}

export const VERSION = '0.2.0';

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};
