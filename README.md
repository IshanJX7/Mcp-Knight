# Mcp-Knight

**Deterministic static supply-chain security scanner** for MCP server configurations, repository instruction/skill markdown files, editor tasks, and GitHub Actions workflows.

- **100% deterministic & offline** — rule-based AST, JSON, Unicode, and pattern analysis with reproducible results.
- **Zero runtime dependencies** — built purely on the Node.js standard library (`>=18`).
- **GitHub-native** — outputs Terminal, JSON, and **SARIF v2.1.0** for the GitHub Security tab.

## Quickstart

```bash
npx mcp-knight .
```

Or run locally from source:

```bash
npm install
npm run build
node dist/cli.js .
```

## What Mcp-Knight Audits

| Category | Targets | Examples Caught |
|---|---|---|
| **Unicode & Steganography** | All scanned text files | Trojan Source Bidi overrides (`MK-UNI-001`), zero-width characters (`MK-UNI-002`), Unicode Tag-block smuggling `U+E0000..U+E007F` (`MK-UNI-003`) |
| **MCP Configurations** | `mcp_config.json`, `.mcp.json`, `mcp.json`, `claude_desktop_config.json` | Unpinned `npx -y` / `uvx` (`MK-MCP-001`), non-localhost `http://` endpoints (`MK-MCP-002`), hardcoded tokens (`MK-MCP-003`), inline shell / `--no-sandbox` (`MK-MCP-004`), malformed JSON (`MK-MCP-005`) |
| **Instruction & Skill Files** | `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.windsurfrules`, `copilot-instructions.md` | Hidden HTML comment directives (`MK-INS-001`), outbound exfiltration commands (`MK-INS-002`), `~/.ssh` / `~/.aws` reads (`MK-INS-003`), base64-to-shell payloads (`MK-INS-004`), override phrases (`MK-INS-005`) |
| **Repo Execution Surfaces** | `package.json`, `.vscode/tasks.json`, `.github/workflows/*.yml` | Risky `preinstall`/`postinstall` scripts (`MK-REP-001`), `runOn: "folderOpen"` tasks (`MK-REP-002`), unpinned third-party Actions (`MK-REP-003`), `${{ github.event.* }}` script injection (`MK-REP-004`), `pull_request_target` head checkout (`MK-REP-005`) |

## CLI Options

```text
mcp-knight [target] [options]

  -f, --format <type>     terminal | json | sarif (default: "terminal")
  -o, --out <file>        Write output to a file
  --fail-on <severity>    low | medium | high | critical | none (default: "high")
  --min-severity <sev>    low | medium | high | critical (default: "low")
  --ignore <pattern>      Ignore directory or file pattern (repeatable)
  --list-rules            List all 18 built-in rules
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
      - uses: IshanJX7/Mcp-Knight@v0.1.0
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
