# AI Slopsquatting, Phantom Package, OSV CVE & License Guard (`flyinghippo/ai-slopsquat-osv-license-guard-mcp`)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-xiaomo945-ai-slopsquat-osv-license-guard-mcp-76012654/badge.svg)](https://www.tensorblock.co/mcp/servers/github-xiaomo945-ai-slopsquat-osv-license-guard-mcp-76012654)

[![Glama MCP Server](https://glama.ai/mcp/servers/xiaomo945/ai-slopsquat-osv-license-guard-mcp/badges/score.svg)](https://glama.ai/mcp/servers/xiaomo945/ai-slopsquat-osv-license-guard-mcp)

> 🔍 **Glama MCP Listing & Inspector**: Browse tool schemas, inspect quality checks, or test live via [Glama MCP Inspector](https://glama.ai/mcp/inspector) on [https://glama.ai/mcp/servers/xiaomo945/ai-slopsquat-osv-license-guard-mcp](https://glama.ai/mcp/servers/xiaomo945/ai-slopsquat-osv-license-guard-mcp).

Zero-Playwright **Apify Pay-Per-Event (PPE)** Actor & **Model Context Protocol (MCP)** server (`mcpReady: true`) built for Claude Code, Cursor, Windsurf, and DevSecOps CI/CD pipelines. Blocks AI-hallucinated phantom packages (`404` / `ETARGET`), newly-registered slopsquatting poisoning lures, known `OSV.dev` CVEs, and commercial copyleft license contamination (`GPL-3.0`, `AGPL-3.0`, `SSPL-1.0`) using zero source-code uploads.

- **Run Hosted on Apify Store (Pay-Per-Event)**: [flyinghippo/ai-slopsquat-osv-license-guard-mcp](https://apify.com/flyinghippo/ai-slopsquat-osv-license-guard-mcp)
- **Free Browser & Developer Hub**: [Compliance & Security Hub](https://tryouraitools.com/kit/)
- **Offline Pro Kits (One-Time License)**: [**Buy `BP1` All-Access B2B Suite (`$149` Creem)**](https://www.creem.io/product/prod_4IW32tBICwiOF5P6j1QdEG) · [Claude Code & Multi-Agent Token Cost Guardrail Kit ($49 Gumroad)](https://9062378722276.gumroad.com/l/claude-code-token-cost-guardrail-kit) · [Enterprise Agentic Ops & MCP Security Kit ($99 Gumroad)](https://9062378722276.gumroad.com/l/enterprise-agentic-ops-mcp-security-kit)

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
