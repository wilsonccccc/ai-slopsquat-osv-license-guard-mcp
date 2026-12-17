# AI Slopsquatting, Phantom Package, OSV CVE & License Guard (`flyinghippo/ai-slopsquat-osv-license-guard-mcp`)

Zero-Playwright **Apify Pay-Per-Event (PPE)** Actor & **Model Context Protocol (MCP)** server (`mcpReady: true`) built for Claude Code, Cursor, Windsurf, and DevSecOps CI/CD pipelines. Blocks AI-hallucinated phantom packages (`404` / `ETARGET`), newly-registered slopsquatting poisoning lures, known `OSV.dev` CVEs, and commercial copyleft license contamination (`GPL-3.0`, `AGPL-3.0`, `SSPL-1.0`) using zero source-code uploads.

## Quick Install in Claude Code / Claude Desktop / Cursor (`mcp.json`)

```json
{
  "mcpServers": {
    "ai-slopsquat-osv-license-guard": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://mcp.apify.com/?actors=flyinghippo/ai-slopsquat-osv-license-guard-mcp"]
    }
  }
}
```

Or run locally via stdio without cloud dependencies:

```bash
node src/main.mjs --mcp-stdio
```

## Pay-Per-Event Pricing & MCP Tools

| Tool / PPE Event | Price (USD) | Security & Compliance Audit |
|---|---|---|
| `actor-start` | `$0.0005` | Actor startup / MCP initialization |
| `registry-existence-age-batch` | `$0.004` | Checks up to 50 npm/PyPI packages against official registries for missing `404` packages, unpublished versions (`ETARGET`), and package creation age `< minPackageAgeDays` |
| `osv-cve-query` | `$0.004` | Queries `api.osv.dev/v1/querybatch` for CVE & GHSA vulnerabilities across resolved versions |
| `license-contamination-audit` | `$0.003` | Audits SPDX licenses against blocked copyleft policies (`GPL-3.0`, `AGPL-3.0`, `SSPL-1.0`) |

## Team MCP Guardrails & Offline Developer Kits

Upgrade team-wide Claude Code & multi-agent security guardrails ($49 Guardrail Kit / $99 Enterprise MCP Security Kit) at:
- https://tryouraitools.com/kit/

## Local Verification

```bash
npm test
```
