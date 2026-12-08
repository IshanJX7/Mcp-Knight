import type { Finding, RuleMetadata, ScannedFile } from '../types.js';
import { createFinding, getLineAndColumn } from './helpers.js';

export const UNICODE_RULES: RuleMetadata[] = [
  {
    id: 'MK-UNI-001',
    title: 'Bidirectional Unicode override (Trojan Source)',
    category: 'unicode',
    severity: 'critical',
    description:
      'Detects Unicode bidirectional control characters (e.g. RLO/LRO/RLE/LRI) that can visually reorder code or instructions to deceive reviewers.',
    remediation: 'Remove all bidirectional control characters and inspect the surrounding line in a hex/codepoint viewer.',
  },
  {
    id: 'MK-UNI-002',
    title: 'Invisible zero-width character',
    category: 'unicode',
    severity: 'high',
    description:
      'Detects zero-width spaces, joiners, or soft hyphens often used to hide keywords or obfuscate identifiers and prompts.',
    remediation: 'Strip invisible zero-width characters from the file.',
  },
  {
    id: 'MK-UNI-003',
    title: 'Unicode Tag-block smuggling (U+E0000-U+E007F)',
    category: 'unicode',
    severity: 'critical',
    description:
      'Detects invisible Unicode Tag characters used to smuggle hidden ASCII instructions inside markdown or config files.',
    remediation: 'Remove all Unicode Tag-block codepoints immediately and audit the file origin.',
  },
];

const BIDI_CODEPOINTS = new Set([
  0x202a,
  0x202b,
  0x202c,
  0x202d,
  0x202e,
  0x2066,
  0x2067,
  0x2068,
  0x2069,
  0x061c,
]);

const ZERO_WIDTH_CODEPOINTS = new Set([
  0x200b,
  0x200c,
  0x200d,
  0x2060,
  0xfeff,
  0x00ad,
]);

export function scanUnicode(file: ScannedFile): Finding[] {
  const findings: Finding[] = [];
  const reportedLineRule = new Set<string>();
  const text = file.content;

  let i = 0;
  while (i < text.length) {
    const cp = text.codePointAt(i);
    if (cp === undefined) break;
    const step = cp > 0xffff ? 2 : 1;

    let rule: RuleMetadata | undefined;
    let detail = '';

    if (BIDI_CODEPOINTS.has(cp)) {
      rule = UNICODE_RULES[0];
      detail = `Found bidirectional control character U+${cp.toString(16).toUpperCase().padStart(4, '0')}.`;
    } else if (cp >= 0xe0000 && cp <= 0xe007f) {
      rule = UNICODE_RULES[2];
      detail = `Found invisible Unicode Tag character U+${cp.toString(16).toUpperCase()}.`;
    } else if (ZERO_WIDTH_CODEPOINTS.has(cp) && !(cp === 0xfeff && i === 0)) {
      rule = UNICODE_RULES[1];
      detail = `Found invisible zero-width character U+${cp.toString(16).toUpperCase().padStart(4, '0')}.`;
    }

    if (rule) {
      const { line, column } = getLineAndColumn(text, i);
      const key = `${rule.id}:${line}`;
      if (!reportedLineRule.has(key)) {
        reportedLineRule.add(key);
        findings.push(createFinding(rule, file, line, column, detail));
      }
    }

    i += step;
  }

  return findings;
}
