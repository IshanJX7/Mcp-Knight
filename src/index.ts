export { scanRepository } from './engine.js';
export { ALL_RULES } from './rules/registry.js';
export { formatJson } from './formatters/json.js';
export { formatSarif } from './formatters/sarif.js';
export { formatTerminal } from './formatters/terminal.js';
export type {
  FileKind,
  Finding,
  RuleCategory,
  RuleMetadata,
  ScanOptions,
  ScanResult,
  Severity,
} from './types.js';
