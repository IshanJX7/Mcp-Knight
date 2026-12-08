import { isLineSuppressed, loadConfig } from './config.js';
import { discoverFiles } from './discovery.js';
import { scanInstructions } from './rules/instructions.js';
import { scanMcpConfig } from './rules/mcpConfig.js';
import { scanRepoSurface } from './rules/repoSurface.js';
import { scanUnicode } from './rules/unicode.js';
import {
  SEVERITY_ORDER,
  type Finding,
  type ScanOptions,
  type ScanResult,
  type Severity,
} from './types.js';

export function scanRepository(options: ScanOptions): ScanResult {
  const start = Date.now();
  const minWeight = options.minSeverity ? SEVERITY_ORDER[options.minSeverity] : 1;
  const config = loadConfig(options.targetDir, options.configPath);
  const mergedIgnore = [...config.ignore, ...(options.ignorePatterns ?? [])];

  const { files, skippedFiles } = discoverFiles(
    options.targetDir,
    mergedIgnore,
    options.maxFileSizeBytes,
    options.onlyFiles
  );

  const allFindings: Finding[] = [];

  for (const file of files) {
    const fileFindings = [
      ...scanUnicode(file),
      ...scanMcpConfig(file),
      ...scanInstructions(file),
      ...scanRepoSurface(file),
    ];

    for (const finding of fileFindings) {
      const ruleKey = finding.ruleId.toUpperCase();
      if (config.disabledRules.has(ruleKey)) continue;
      if (isLineSuppressed(file.content, finding.line, ruleKey)) continue;

      const overrideSeverity = config.severityOverrides[ruleKey];
      if (overrideSeverity) {
        allFindings.push({ ...finding, severity: overrideSeverity });
      } else {
        allFindings.push(finding);
      }
    }
  }

  const filtered = allFindings.filter((f) => SEVERITY_ORDER[f.severity] >= minWeight);

  filtered.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const pathDiff = a.filePath.localeCompare(b.filePath);
    if (pathDiff !== 0) return pathDiff;
    return a.line - b.line;
  });

  const summary: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const f of filtered) {
    summary[f.severity]++;
  }

  return {
    targetDir: options.targetDir,
    scannedFiles: files.length,
    skippedFiles,
    durationMs: Date.now() - start,
    findings: filtered,
    summary,
  };
}
