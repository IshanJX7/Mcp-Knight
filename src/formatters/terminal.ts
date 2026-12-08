import type { Finding, ScanResult, Severity } from '../types.js';

interface AnsiPalette {
  reset: string;
  bold: string;
  dim: string;
  red: string;
  brightRed: string;
  yellow: string;
  cyan: string;
  green: string;
}

function getPalette(useColor: boolean): AnsiPalette {
  if (!useColor) {
    return {
      reset: '',
      bold: '',
      dim: '',
      red: '',
      brightRed: '',
      yellow: '',
      cyan: '',
      green: '',
    };
  }
  return {
    reset: '\x1b[0m',
    bold: '\x1b[1m',
    dim: '\x1b[2m',
    red: '\x1b[31m',
    brightRed: '\x1b[91m',
    yellow: '\x1b[33m',
    cyan: '\x1b[36m',
    green: '\x1b[32m',
  };
}

function colorForSeverity(severity: Severity, p: AnsiPalette): string {
  switch (severity) {
    case 'critical':
      return p.brightRed;
    case 'high':
      return p.red;
    case 'medium':
      return p.yellow;
    case 'low':
      return p.cyan;
  }
}

function formatFinding(f: Finding, p: AnsiPalette): string {
  const sevColor = colorForSeverity(f.severity, p);
  const badge = `${sevColor}${p.bold}[${f.severity.toUpperCase()}]${p.reset}`;
  const location = `${p.bold}${f.filePath}:${f.line}:${f.column}${p.reset}`;
  const lines = [
    `${badge} ${p.bold}${f.ruleId}${p.reset} ${f.title}`,
    `  at ${location}`,
    `  ${f.message}`,
  ];
  if (f.snippet) {
    lines.push(`  ${p.dim}> ${f.snippet}${p.reset}`);
  }
  lines.push(`  ${p.cyan}Fix:${p.reset} ${f.remediation}`);
  return lines.join('\n');
}

export function formatTerminal(result: ScanResult, useColor = Boolean(process.stdout.isTTY && !process.env.NO_COLOR)): string {
  const p = getPalette(useColor);
  const out: string[] = [];

  out.push(`${p.bold}Mcp-Knight${p.reset} ${p.dim}— deterministic static supply-chain security audit${p.reset}`);
  out.push(`${p.dim}Target: ${result.targetDir} | Scanned: ${result.scannedFiles} files | Time: ${result.durationMs}ms${p.reset}`);
  out.push('');

  if (result.findings.length === 0) {
    out.push(`${p.green}${p.bold}PASS${p.reset} No security findings detected.`);
    return out.join('\n');
  }

  for (const finding of result.findings) {
    out.push(formatFinding(finding, p));
    out.push('');
  }

  const { critical, high, medium, low } = result.summary;
  out.push(
    `${p.bold}Summary:${p.reset} ${critical} critical, ${high} high, ${medium} medium, ${low} low (${result.findings.length} total)`
  );

  return out.join('\n');
}
