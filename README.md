# ResilioCheck AI — Official MCP Server

The Model Context Protocol (MCP) server for **[ResilioCheck AI](https://resiliocheck.com)** lets any MCP-compatible AI editor (**Claude Desktop, Cursor, Windsurf, Replit, Antigravity**) scan GitHub repositories, live HTTPS apps, and local/workspace code files (even without a GitHub repo!) for OWASP Top 10 flaws, leaked secrets, dependency CVEs, and open ports.

## Quick Setup (Zero-Clone via `uvx` once published on PyPI)

1. Sign in at **[https://resiliocheck.com/dashboard/settings](https://resiliocheck.com/dashboard/settings)** and click **Copy MCP Config**.
2. Paste into your editor's MCP configuration file (`claude_desktop_config.json` or `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "resiliocheck": {
      "command": "uvx",
      "args": ["resiliocheck-mcp"],
      "env": {
        "RESILIOCHECK_API_URL": "https://resiliocheck.com",
        "RESILIOCHECK_API_KEY": "YOUR_BEARER_TOKEN_FROM_SETTINGS"
      }
    }
  }
}
```

## Local Development Install

```bash
cd mcp-server
pip install -e .
export RESILIOCHECK_API_URL="https://resiliocheck.com"
export RESILIOCHECK_API_KEY="YOUR_BEARER_TOKEN"
resiliocheck-mcp
```

## Available MCP Tools

- **`trigger_github_scan(repo_url, branch, engine)`**: Zero-timeout async security scan on a GitHub repository.
- **`trigger_live_url_scan(url, engine)`**: Defensive security scan on any authorized live HTTPS app (Replit, Lovable, v0, Vercel, AWS).
- **`trigger_direct_code_scan(files, engine)`**: Scan raw code files directly — **no GitHub repository required** (ideal for Replit, Cursor, Bolt).
- **`trigger_network_scan(target, profile)`**: Authorized Nmap open-port & TLS certificate reconnaissance.
- **`get_recent_scans()`**: Retrieve recent scan verdicts, findings, and AI patches.
