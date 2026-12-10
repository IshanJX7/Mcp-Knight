import { ALL_RULES } from '../rules/registry.js';
import { VERSION, type ScanResult, type Severity } from '../types.js';

function toSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
      return 'note';
  }
}

export function formatSarif(result: ScanResult, version = VERSION): string {
  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Mcp-Knight',
            version,
            informationUri: 'https://github.com/IshanJX7/Mcp-Knight',
            rules: ALL_RULES.map((rule) => ({
              id: rule.id,
              name: rule.title,
              shortDescription: { text: rule.title },
              fullDescription: { text: rule.description },
              help: {
                text: rule.remediation,
              },
              defaultConfiguration: {
                level: toSarifLevel(rule.severity),
              },
              properties: {
                category: rule.category,
                severity: rule.severity,
              },
            })),
          },
        },
        results: result.findings.map((finding) => ({
          ruleId: finding.ruleId,
          level: toSarifLevel(finding.severity),
          message: {
            text: `${finding.message} Remediation: ${finding.remediation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: finding.filePath,
                  uriBaseId: '%SRCROOT%',
                },
                region: {
                  startLine: finding.line,
                  startColumn: finding.column,
                },
              },
            },
          ],
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
