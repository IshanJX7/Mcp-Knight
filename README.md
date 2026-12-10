# Mcp-Knight

**Deterministic static supply-chain security scanner** for MCP server configurations, repository instruction/skill markdown files, editor tasks, devcontainers, build files, git hooks, and GitHub Actions workflows.

- **100% deterministic & offline** — rule-based AST, JSON/JSONC, Unicode, and pattern analysis with reproducible results.
- **Zero runtime dependencies** — built purely on the Node.js standard library (`>=18`).
- **Real-world ready** — supports JSONC comments, `.mcpknight.json` config, inline suppressions, `--staged` pre-commit mode, `--diff` PR mode, and **SARIF v2.1.0**.

## Quickstart

```bash
npx mcp-knight .
```

Scan only staged files (for `pre-commit` hooks) or files changed against `main`:

```bash
npx mcp-knight . --staged
npx mcp-knight . --diff origin/main
```

## What Mcp-Knight Audits (21 Rules)

| Category | Targets | Examples Caught |
|---|---|---|
| **Unicode & Steganography** | All scanned text files | Trojan Source Bidi overrides (`MK-UNI-001`), zero-width characters (`MK-UNI-002`), Unicode Tag-block smuggling `U+E0000..U+E007F` (`MK-UNI-003`) |
| **MCP Configurations** | `mcp_config.json`, `.mcp.json`, `mcp.json`, `claude_desktop_config.json`, `cline_mcp_settings.json`, `opencode.json` (JSON & JSONC; `mcpServers`, `servers`, `context_servers`, `mcp.servers`) | Unpinned `npx -y` / `uvx` / `dlx` (`MK-MCP-001`), non-localhost `http://` / `ws://` endpoints (`MK-MCP-002`), hardcoded tokens in `env`/`headers`/`args` (`MK-MCP-003`), inline shell / `--no-sandbox` (`MK-MCP-004`), malformed JSON (`MK-MCP-005`) |
| **Instruction & Skill Files** | `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `*.instructions.md`, `.claude/commands/*.md` | Hidden HTML comment directives (`MK-INS-001`), outbound exfiltration commands (`MK-INS-002`), `~/.ssh` / `~/.aws` reads (`MK-INS-003`), base64-to-shell payloads (`MK-INS-004`), override phrases (`MK-INS-005`) |
| **Repo Execution Surfaces** | `package.json`, `.vscode/tasks.json`, `.devcontainer/devcontainer.json`, `Makefile`/`Justfile`, `.husky/*`, `.githooks/*`, `.github/workflows/*.yml` | Risky `preinstall`/`postinstall` scripts (`MK-REP-001`), `runOn: "folderOpen"` tasks (`MK-REP-002`), unpinned third-party Actions (`MK-REP-003`), `${{ github.event.* }}` script injection (`MK-REP-004`), `pull_request_target` head checkout (`MK-REP-005`), devcontainer lifecycle traps (`MK-REP-006`), Makefile/Justfile remote pipes (`MK-REP-007`), git-hook payloads (`MK-REP-008`) |

## Configuration (`.mcpknight.json`) & Inline Suppressions

Create `.mcpknight.json` in your repo root:

```json
{
  "ignore": ["fixtures", "docs/examples"],
  "disabledRules": ["MK-REP-003"],
  "rules": {
    "MK-MCP-001": "medium"
  }
}
```

Suppress a specific line, the next line, or an entire file inline (JSONC comments are also supported in `.mcpknight.json`):

```yaml
# mcpknight-ignore-next-line MK-REP-003
- uses: thirdparty/action@v1
```

File-level suppression (within the first 5 lines):

```markdown
<!-- mcpknight-ignore-file MK-INS-003 -->
```

## CLI Options

```text
mcp-knight [target] [options]

  -f, --format <type>     terminal | json | sarif (default: "terminal")
  -o, --out <file>        Write output to a file
  -c, --config <file>     Path to .mcpknight.json config file
  --staged                Scan only git-staged files (for pre-commit hooks)
  --diff <ref>            Scan only files changed since <ref> (e.g. origin/main)
  --fail-on <severity>    low | medium | high | critical | none (default: "high")
  --min-severity <sev>    low | medium | high | critical (default: "low")
  --ignore <pattern>      Ignore directory, file, or glob pattern (repeatable)
  --list-rules            List all 21 built-in rules
  --explain <rule-id>     Show full description and remediation for a rule
```

## GitHub Actions Usage (with SARIF upload)

```yaml
name: Mcp-Knight Security Audit
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  mcp-knight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: IshanJX7/Mcp-Knight@v0.2.0
        with:
          target: '.'
          sarif-file: 'mcpknight.sarif'
          fail-on: 'high'
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'mcpknight.sarif'
```

## License

[MIT](LICENSE)
