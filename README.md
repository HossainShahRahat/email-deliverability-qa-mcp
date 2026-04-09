# email-deliverability-qa-mcp

[![MCPize](https://mcpize.com/badge/@mcpize/mcpize?type=hosted)](https://mcpize.com)

Local-first email deliverability and compliance QA: audit SPF/DKIM/DMARC, lint content, parse DMARC reports, and gate sends with policy checks.

## Quick Start

```bash
npm install
npm run dev     # Start with hot reload
```

Server runs at `http://localhost:8080/mcp`

## Development

```bash
npm run dev     # Development mode with hot reload
npm run build   # Compile TypeScript
npm test        # Run tests
npm start       # Run compiled server
```

## Project Structure

```
├── src/
│   ├── index.ts        # MCP server entry point
│   └── tools.ts        # Pure tool functions (testable)
├── tests/
│   └── tools.test.ts   # Tool unit tests
├── package.json        # Dependencies and scripts
├── tsconfig.json       # TypeScript configuration
├── mcpize.yaml         # MCPize deployment manifest
├── Dockerfile          # Container build
└── .env.example        # Environment variables template
```

## Tools

- **audit_domain_auth** — Audit SPF/DKIM/DMARC posture for a domain and return a score + fix recommendations
- **lint_email_content** — Heuristic deliverability and compliance lint for email subject/body/links
- **parse_dmarc_rua_report** — Parse a DMARC aggregate (rua) XML report into actionable summaries
- **generate_dns_fix_plan** — Turn findings into step-by-step DNS remediation instructions + draft TXT records
- **policy_gate_campaign** — Apply an org policy to domain + content checks to decide send/no-send

## Testing

```bash
npm test                                  # Run unit tests
npx @anthropic-ai/mcp-inspector          # Interactive MCP testing
```

Connect to `http://localhost:8080/mcp` to test tools interactively.

## Deployment

```bash
mcpize deploy
```

## License

MIT
