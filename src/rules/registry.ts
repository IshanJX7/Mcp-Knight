import type { RuleMetadata } from '../types.js';
import { INSTRUCTION_RULES } from './instructions.js';
import { MCP_CONFIG_RULES } from './mcpConfig.js';
import { REPO_SURFACE_RULES } from './repoSurface.js';
import { UNICODE_RULES } from './unicode.js';

export const ALL_RULES: RuleMetadata[] = [
  ...UNICODE_RULES,
  ...MCP_CONFIG_RULES,
  ...INSTRUCTION_RULES,
  ...REPO_SURFACE_RULES,
];
