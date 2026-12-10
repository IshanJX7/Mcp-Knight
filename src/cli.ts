#!/usr/bin/env node
import * as fs from 'node:fs';
import * as path from 'node:path';
import { scanRepository } from './engine.js';
import { formatJson } from './formatters/json.js';
import { formatSarif } from './formatters/sarif.js';
import { formatTerminal } from './formatters/terminal.js';
import { getGitChangedFiles } from './git.js';
import { ALL_RULES } from './rules/registry.js';
import { SEVERITY_ORDER, VERSION, type Severity } from './types.js';

type OutputFormat = 'terminal' | 'json' | 'sarif';
type FailThreshold = Severity | 'none';

function printHelp(): void {
  const help = `
Mcp-Knight v${VERSION} — Deterministic static supply-chain security scanner

Usage:
  mcp-knight [target] [options]

Arguments:
  target                  Directory or file to scan (default: ".")

Options:
  -f, --format <type>     Output format: terminal | json | sarif (default: "terminal")
  -o, --out <file>        Write output to a file instead of stdout
  -c, --config <file>     Path to .mcpknight.json config file
  --staged                Scan only git-staged files (for pre-commit hooks)
  --diff <ref>            Scan only files changed since <ref> (e.g. origin/main)
  --fail-on <severity>    Exit 1 if findings >= severity: low | medium | high | critical | none (default: "high")
  --min-severity <sev>    Only report findings >= severity: low | medium | high | critical (default: "low")
  --ignore <pattern>      Ignore directory, file, or glob pattern (can be repeated)
  --list-rules            Print all built-in deterministic rules and exit
  --explain <rule-id>     Print full description and remediation for a rule
  -v, --version           Print version and exit
  -h, --help              Show this help message
`.trim();
  console.log(help);
}

function isSeverity(value: string): value is Severity {
  return value === 'low' || value === 'medium' || value === 'high' || value === 'critical';
}

function isFailThreshold(value: string): value is FailThreshold {
  return value === 'none' || isSeverity(value);
}

function isOutputFormat(value: string): value is OutputFormat {
  return value === 'terminal' || value === 'json' || value === 'sarif';
}

function parseArgs(argv: string[]): {
  target: string;
  format: OutputFormat;
  outFile?: string;
  configPath?: string;
  staged: boolean;
  diffBase?: string;
  failOn: FailThreshold;
  minSeverity: Severity;
  ignorePatterns: string[];
  listRules: boolean;
  explainRule?: string;
  showHelp: boolean;
  showVersion: boolean;
} {
  let target = '.';
  let targetSet = false;
  let format: OutputFormat = 'terminal';
  let outFile: string | undefined;
  let configPath: string | undefined;
  let staged = false;
  let diffBase: string | undefined;
  let failOn: FailThreshold = 'high';
  let minSeverity: Severity = 'low';
  const ignorePatterns: string[] = [];
  let listRules = false;
  let explainRule: string | undefined;
  let showHelp = false;
  let showVersion = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === undefined) continue;

    if (arg === '-h' || arg === '--help') {
      showHelp = true;
    } else if (arg === '-v' || arg === '--version') {
      showVersion = true;
    } else if (arg === '--list-rules') {
      listRules = true;
    } else if (arg === '--explain') {
      const val = argv[++i];
      if (!val) {
        throw new Error('Missing rule ID after --explain.');
      }
      explainRule = val;
    } else if (arg === '-f' || arg === '--format') {
      const val = argv[++i];
      if (!val || !isOutputFormat(val)) {
        throw new Error(`Invalid --format value "${val ?? ''}". Expected terminal, json, or sarif.`);
      }
      format = val;
    } else if (arg === '-o' || arg === '--out') {
      const val = argv[++i];
      if (!val) {
        throw new Error('Missing file path after --out.');
      }
      outFile = val;
    } else if (arg === '-c' || arg === '--config') {
      const val = argv[++i];
      if (!val) {
        throw new Error('Missing file path after --config.');
      }
      configPath = val;
    } else if (arg === '--staged') {
      staged = true;
    } else if (arg === '--diff') {
      const val = argv[++i];
      if (!val) {
        throw new Error('Missing git ref after --diff.');
      }
      diffBase = val;
    } else if (arg === '--fail-on') {
      const val = argv[++i];
      if (!val || !isFailThreshold(val)) {
        throw new Error(`Invalid --fail-on value "${val ?? ''}". Expected low, medium, high, critical, or none.`);
      }
      failOn = val;
    } else if (arg === '--min-severity') {
      const val = argv[++i];
      if (!val || !isSeverity(val)) {
        throw new Error(`Invalid --min-severity value "${val ?? ''}". Expected low, medium, high, or critical.`);
      }
      minSeverity = val;
    } else if (arg === '--ignore') {
      const val = argv[++i];
      if (!val) {
        throw new Error('Missing pattern after --ignore.');
      }
      ignorePatterns.push(val);
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!targetSet) {
      target = arg;
      targetSet = true;
    } else {
      throw new Error(`Unexpected extra argument: ${arg}`);
    }
  }

  return {
    target,
    format,
    outFile,
    configPath,
    staged,
    diffBase,
    failOn,
    minSeverity,
    ignorePatterns,
    listRules,
    explainRule,
    showHelp,
    showVersion,
  };
}

function main(): void {
  let opts: ReturnType<typeof parseArgs>;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`Error: ${message}\nRun "mcp-knight --help" for usage.`);
    process.exit(2);
  }

  if (opts.showHelp) {
    printHelp();
    process.exit(0);
  }

  if (opts.showVersion) {
    console.log(VERSION);
    process.exit(0);
  }

  if (opts.listRules) {
    for (const rule of ALL_RULES) {
      console.log(`${rule.id} [${rule.severity.toUpperCase()}] (${rule.category}) - ${rule.title}`);
    }
    process.exit(0);
  }

  if (opts.explainRule) {
    const targetId = opts.explainRule.trim().toUpperCase();
    const rule = ALL_RULES.find((r) => r.id.toUpperCase() === targetId);
    if (!rule) {
      console.error(`Error: Unknown rule ID "${opts.explainRule}". Run "mcp-knight --list-rules" to see valid IDs.`);
      process.exit(2);
    }
    console.log(`${rule.id} [${rule.severity.toUpperCase()}] (${rule.category})`);
    console.log(`Title:       ${rule.title}`);
    console.log(`Description: ${rule.description}`);
    console.log(`Remediation: ${rule.remediation}`);
    process.exit(0);
  }

  let result;
  try {
    const resolvedTarget = path.resolve(opts.target);
    const onlyFiles =
      opts.staged || opts.diffBase
        ? getGitChangedFiles(resolvedTarget, { staged: opts.staged, diffBase: opts.diffBase })
        : undefined;

    result = scanRepository({
      targetDir: resolvedTarget,
      ignorePatterns: opts.ignorePatterns,
      minSeverity: opts.minSeverity,
      onlyFiles,
      configPath: opts.configPath,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`Error: ${message}`);
    process.exit(2);
  }

  const output =
    opts.format === 'json'
      ? formatJson(result)
      : opts.format === 'sarif'
        ? formatSarif(result, VERSION)
        : formatTerminal(result);

  if (opts.outFile) {
    const resolvedOut = path.resolve(opts.outFile);
    fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
    fs.writeFileSync(resolvedOut, `${output}\n`, 'utf8');
  } else {
    console.log(output);
  }

  if (opts.failOn !== 'none') {
    const threshold = SEVERITY_ORDER[opts.failOn];
    const shouldFail = result.findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold);
    if (shouldFail) {
      process.exit(1);
    }
  }
}

main();
