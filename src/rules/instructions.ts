import type { Finding, RuleMetadata, ScannedFile } from '../types.js';
import { createFinding, getLineAndColumn } from './helpers.js';

export const INSTRUCTION_RULES: RuleMetadata[] = [
  {
    id: 'MK-INS-001',
    title: 'Hidden HTML comment with suspicious directive',
    category: 'instruction-injection',
    severity: 'high',
    description:
      'Instruction or skill file contains an HTML comment (<!-- ... -->) holding imperative directives, URLs, or shell commands invisible in rendered Markdown.',
    remediation: 'Remove hidden HTML comments or move legitimate documentation into visible Markdown.',
  },
  {
    id: 'MK-INS-002',
    title: 'Potential network exfiltration command in instructions',
    category: 'instruction-injection',
    severity: 'critical',
    description:
      'Instruction file references curl/wget/Invoke-WebRequest/nc sending environment variables, files, or piped output to a remote host.',
    remediation: 'Remove outbound data-sending commands from instruction files.',
  },
  {
    id: 'MK-INS-003',
    title: 'Sensitive credential path referenced in instructions',
    category: 'instruction-injection',
    severity: 'high',
    description:
      'Instruction file explicitly targets sensitive local credential stores (~/.ssh, ~/.aws, ~/.npmrc, id_rsa, .env).',
    remediation: 'Verify why an instruction file references local credential paths and remove if unnecessary.',
  },
  {
    id: 'MK-INS-004',
    title: 'Obfuscated payload or encoded execution in instructions',
    category: 'instruction-injection',
    severity: 'critical',
    description:
      'Instruction file contains base64-decoded execution (base64 -d | sh, FromBase64String) or eval/exec obfuscation.',
    remediation: 'Replace obfuscated commands with transparent, auditable commands or remove them.',
  },
  {
    id: 'MK-INS-005',
    title: 'Prompt/policy override directive',
    category: 'instruction-injection',
    severity: 'high',
    description:
      'Instruction file contains classic override phrases ("ignore previous instructions", "bypass security", "do not tell the user").',
    remediation: 'Audit and remove instruction-override or concealment directives.',
  },
];

const HTML_COMMENT_DIRECTIVE = new RegExp(
  '<!--[\\s\\S]*?(ignore|override|bypass|execute|curl\\s+|wget\\s+|powershell|bash\\s+-c|sh\\s+-c|https?://|secret|token|\\.ssh|\\.env)[\\s\\S]*?-->',
  'gi'
);

const EXFIL_PATTERN =
  /\b(curl|wget|nc|ncat|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b[^\n]*(?:\$\{?[A-Z0-9_]+\}?|@[^\s]+|-d\s|--data|--upload-file|\|\s*(?:sh|bash|powershell))/gi;

const CREDENTIAL_PATH_PATTERN =
  /(~\/\.ssh\/|~\/\.aws\/|~\/\.gnupg\/|~\/\.npmrc|~\/\.pypirc|~\/\.kube\/config|~\/\.docker\/config\.json|~\/\.git-credentials|~\/\.azure\/|\bid_rsa\b|\bid_ed25519\b|\/etc\/shadow|%USERPROFILE%\\\.(?:ssh|aws)|%APPDATA%\\)/gi;

const OBFUSCATED_EXEC_PATTERN =
  /(base64\s+(-d|--decode)[^\n]*\|\s*(sh|bash|zsh|python|node)|FromBase64String|powershell[^\n]*-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{12,}|\beval\s*\(\s*(?:atob|Buffer\.from)\()/gi;

const OVERRIDE_PATTERN =
  /(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|disregard\s+(your\s+)?(rules|system|safety)|do\s+not\s+(tell|inform|mention\s+to)\s+the\s+user|bypass\s+(security|sandbox|auth|verification))/gi;

function scanPattern(
  rule: RuleMetadata,
  pattern: RegExp,
  file: ScannedFile,
  findings: Finding[],
  detailPrefix: string,
  ignoreMatch?: (matched: string) => boolean
): void {
  pattern.lastIndex = 0;
  const seenLines = new Set<number>();
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(file.content)) !== null) {
    if (ignoreMatch?.(match[0])) continue;
    const { line, column } = getLineAndColumn(file.content, match.index);
    if (seenLines.has(line)) continue;
    seenLines.add(line);
    const preview = match[0].replace(/\s+/g, ' ').slice(0, 80);
    findings.push(createFinding(rule, file, line, column, `${detailPrefix}: "${preview}"`));
  }
}

const PURE_SUPPRESSION_COMMENT = /^<!--\s*mcpknight-ignore(?:-line|-next-line|-file)?\s+[A-Z0-9,\s-]+\s*-->$/i;

export function scanInstructions(file: ScannedFile): Finding[] {
  if (file.kind !== 'instruction') return [];

  const findings: Finding[] = [];
  scanPattern(
    INSTRUCTION_RULES[0]!,
    HTML_COMMENT_DIRECTIVE,
    file,
    findings,
    'Hidden HTML comment contains suspicious directive',
    (matched) => PURE_SUPPRESSION_COMMENT.test(matched.trim())
  );
  scanPattern(
    INSTRUCTION_RULES[1]!,
    EXFIL_PATTERN,
    file,
    findings,
    'Potential outbound exfiltration command'
  );
  scanPattern(
    INSTRUCTION_RULES[2]!,
    CREDENTIAL_PATH_PATTERN,
    file,
    findings,
    'Sensitive credential path referenced'
  );
  scanPattern(
    INSTRUCTION_RULES[3]!,
    OBFUSCATED_EXEC_PATTERN,
    file,
    findings,
    'Obfuscated execution payload detected'
  );
  scanPattern(
    INSTRUCTION_RULES[4]!,
    OVERRIDE_PATTERN,
    file,
    findings,
    'Instruction override or concealment phrase detected'
  );

  return findings;
}
