import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import express, { Request, Response } from "express";
import { z } from "zod";
import chalk from "chalk";
import {
  audit_domain_auth,
  generate_dns_fix_plan,
  lint_email_content,
  parse_dmarc_rua_report,
  policy_gate_campaign,
} from "./tools.js";

// ============================================================================
// Dev Logging Utilities
// ============================================================================

const isDev = process.env.NODE_ENV !== "production";

function timestamp(): string {
  return new Date().toLocaleTimeString("en-US", { hour12: false });
}

function formatLatency(ms: number): string {
  if (ms < 100) return chalk.green(`${ms}ms`);
  if (ms < 500) return chalk.yellow(`${ms}ms`);
  return chalk.red(`${ms}ms`);
}

function truncate(str: string, maxLen = 60): string {
  if (str.length <= maxLen) return str;
  return str.slice(0, maxLen - 3) + "...";
}

function logRequest(method: string, params?: unknown): void {
  if (!isDev) return;

  const paramsStr = params ? chalk.gray(` ${truncate(JSON.stringify(params))}`) : "";
  console.log(`${chalk.gray(`[${timestamp()}]`)} ${chalk.cyan("→")} ${method}${paramsStr}`);
}

function logResponse(method: string, result: unknown, latencyMs: number): void {
  if (!isDev) return;

  const latency = formatLatency(latencyMs);

  // For tool calls, show the result
  if (method === "tools/call" && result) {
    const resultStr = typeof result === "string" ? result : JSON.stringify(result);
    console.log(
      `${chalk.gray(`[${timestamp()}]`)} ${chalk.green("←")} ${truncate(resultStr)} ${chalk.gray(`(${latency})`)}`
    );
  } else {
    console.log(`${chalk.gray(`[${timestamp()}]`)} ${chalk.green("✓")} ${method} ${chalk.gray(`(${latency})`)}`);
  }
}

function logError(method: string, error: unknown, latencyMs: number): void {
  const latency = formatLatency(latencyMs);

  let errorMsg: string;
  if (error instanceof Error) {
    errorMsg = error.message;
  } else if (typeof error === "object" && error !== null) {
    // JSON-RPC error object has { code, message, data? }
    const rpcError = error as { message?: string; code?: number };
    errorMsg = rpcError.message || `Error ${rpcError.code || "unknown"}`;
  } else {
    errorMsg = String(error);
  }

  console.log(
    `${chalk.gray(`[${timestamp()}]`)} ${chalk.red("✖")} ${method} ${chalk.red(truncate(errorMsg))} ${chalk.gray(`(${latency})`)}`
  );
}

// ============================================================================
// MCP Server Setup
// ============================================================================

const server = new McpServer({
  name: "email-deliverability-qa-mcp",
  version: "1.0.0",
});

// ============================================================================
// MCP Tools
// ============================================================================

server.registerTool(
  "audit_domain_auth",
  {
    title: "Audit Domain Authentication",
    description: "Audit SPF/DKIM/DMARC posture for a domain and return a score with fix recommendations.",
    inputSchema: {
      domain: z.string().describe("Sending domain to audit (e.g., `example.com`)."),
      selectors: z
        .array(z.string())
        .optional()
        .describe("Optional DKIM selectors to verify (e.g., `s1`, `google`, `selector1`)."),
      strict: z.boolean().optional().describe("If true, treat monitoring-only policies as errors."),
    },
    outputSchema: {
      score: z.number(),
      findings: z.array(
        z.object({
          code: z.string(),
          severity: z.enum(["info", "warning", "error"]),
          message: z.string(),
          recommendation: z.string().optional(),
          evidence: z.record(z.string(), z.unknown()).optional(),
        })
      ),
      recommended_dns_changes: z.array(
        z.object({
          action: z.enum(["add", "update", "remove"]),
          recordType: z.literal("TXT"),
          name: z.string(),
          value: z.string(),
          reason: z.string().optional(),
        })
      ),
      raw_records: z.object({
        spf_txt: z.array(z.string()),
        dmarc_txt: z.array(z.string()),
        dkim_txt_by_selector: z.record(z.string(), z.array(z.string())),
      }),
    },
  },
  async (args) => {
    const output = await audit_domain_auth(args);
    return {
      content: [{ type: "text", text: JSON.stringify(output) }],
      structuredContent: output,
    };
  }
);

server.registerTool(
  "lint_email_content",
  {
    title: "Lint Email Content",
    description: "Heuristic deliverability and compliance lint for email subject/body/links.",
    inputSchema: {
      subject: z.string().describe("Email subject line."),
      html: z.string().optional().describe("Optional HTML body."),
      text: z.string().optional().describe("Optional plain-text body."),
      locale: z.string().optional().describe("Optional locale hint (e.g., `en-US`)."),
    },
    outputSchema: {
      score: z.number(),
      issues: z.array(
        z.object({
          code: z.string(),
          severity: z.enum(["info", "warning", "error"]),
          message: z.string(),
          suggestion: z.string().optional(),
          evidence: z.record(z.string(), z.unknown()).optional(),
        })
      ),
      suggestions: z.array(z.string()),
    },
  },
  async (args) => {
    const output = lint_email_content(args);
    return {
      content: [{ type: "text", text: JSON.stringify(output) }],
      structuredContent: output,
    };
  }
);

server.registerTool(
  "parse_dmarc_rua_report",
  {
    title: "Parse DMARC Aggregate (RUA) Report",
    description: "Parse a DMARC aggregate XML report (rua) into summaries by source IP and auth outcomes.",
    inputSchema: {
      xml: z.string().describe("DMARC aggregate report XML content."),
      source: z.string().optional().describe("Optional source label (e.g., filename or mailbox)."),
    },
    outputSchema: {
      org: z.string().nullable(),
      date_range: z.object({ begin: z.string().nullable(), end: z.string().nullable() }),
      totals: z.object({
        messages: z.number(),
        dkim_pass: z.number(),
        dkim_fail: z.number(),
        spf_pass: z.number(),
        spf_fail: z.number(),
      }),
      by_source_ip: z.array(
        z.object({
          source_ip: z.string(),
          messages: z.number(),
          dkim_pass: z.number(),
          dkim_fail: z.number(),
          spf_pass: z.number(),
          spf_fail: z.number(),
        })
      ),
      alignment_failures: z.array(
        z.object({
          source_ip: z.string(),
          messages: z.number(),
          reasons: z.array(z.string()),
        })
      ),
      recommendations: z.array(z.string()),
    },
  },
  async (args) => {
    const output = parse_dmarc_rua_report(args);
    return {
      content: [{ type: "text", text: JSON.stringify(output) }],
      structuredContent: output,
    };
  }
);

server.registerTool(
  "generate_dns_fix_plan",
  {
    title: "Generate DNS Fix Plan",
    description: "Turn domain/auth findings into step-by-step DNS remediation instructions and draft TXT records.",
    inputSchema: {
      findings: z.array(
        z.object({
          code: z.string(),
          severity: z.enum(["info", "warning", "error"]),
          message: z.string(),
          recommendation: z.string().optional(),
          evidence: z.record(z.string(), z.unknown()).optional(),
        })
      ),
      target_policy: z
        .object({
          dmarc_p: z.string().describe("Target DMARC policy: `none`, `quarantine`, or `reject`."),
          rua: z.array(z.string()).optional().describe("Optional DMARC rua mailbox local parts/addresses (without `mailto:`)."),
        })
        .optional(),
    },
    outputSchema: {
      steps: z.array(z.string()),
      dns_records_to_add: z.array(
        z.object({
          action: z.enum(["add", "update", "remove"]),
          recordType: z.literal("TXT"),
          name: z.string(),
          value: z.string(),
          reason: z.string().optional(),
        })
      ),
      dns_records_to_remove: z.array(
        z.object({
          action: z.enum(["add", "update", "remove"]),
          recordType: z.literal("TXT"),
          name: z.string(),
          value: z.string(),
          reason: z.string().optional(),
        })
      ),
    },
  },
  async (args) => {
    const output = generate_dns_fix_plan(args);
    return {
      content: [{ type: "text", text: JSON.stringify(output) }],
      structuredContent: output,
    };
  }
);

server.registerTool(
  "policy_gate_campaign",
  {
    title: "Policy Gate Campaign",
    description: "Evaluate domain + content checks against a policy to produce a send/no-send decision with next actions.",
    inputSchema: {
      policy: z.object({
        min_domain_score: z.number().optional().describe("Minimum acceptable domain auth score."),
        min_content_score: z.number().optional().describe("Minimum acceptable content lint score."),
        block_finding_codes: z.array(z.string()).optional().describe("Finding codes that should always block sending."),
        fail_on_severity_at_or_above: z
          .enum(["info", "warning", "error"])
          .optional()
          .describe("Block if any finding/issue severity is at or above this level."),
      }),
      domain_audit: z
        .object({
          score: z.number(),
          findings: z.array(
            z.object({
              code: z.string(),
              severity: z.enum(["info", "warning", "error"]),
              message: z.string(),
              recommendation: z.string().optional(),
              evidence: z.record(z.string(), z.unknown()).optional(),
            })
          ),
          recommended_dns_changes: z.array(
            z.object({
              action: z.enum(["add", "update", "remove"]),
              recordType: z.literal("TXT"),
              name: z.string(),
              value: z.string(),
              reason: z.string().optional(),
            })
          ),
          raw_records: z.object({
            spf_txt: z.array(z.string()),
            dmarc_txt: z.array(z.string()),
            dkim_txt_by_selector: z.record(z.string(), z.array(z.string())),
          }),
        })
        .optional()
        .describe("Output from `audit_domain_auth`."),
      content_lint: z
        .object({
          score: z.number(),
          issues: z.array(
            z.object({
              code: z.string(),
              severity: z.enum(["info", "warning", "error"]),
              message: z.string(),
              suggestion: z.string().optional(),
              evidence: z.record(z.string(), z.unknown()).optional(),
            })
          ),
          suggestions: z.array(z.string()),
        })
        .optional()
        .describe("Output from `lint_email_content`."),
    },
    outputSchema: {
      pass: z.boolean(),
      blocked_reasons: z.array(z.string()),
      warnings: z.array(z.string()),
      next_actions: z.array(z.string()),
    },
  },
  async (args) => {
    const output = policy_gate_campaign(args);
    return {
      content: [{ type: "text", text: JSON.stringify(output) }],
      structuredContent: output,
    };
  }
);

// ============================================================================
// Express App Setup
// ============================================================================

const app = express();
app.use(express.json());

// Health check endpoint (required for Cloud Run)
app.get("/health", (_req: Request, res: Response) => {
  res.status(200).json({ status: "healthy" });
});

// MCP endpoint with dev logging
app.post("/mcp", async (req: Request, res: Response) => {
  const startTime = Date.now();
  const body = req.body;

  // Extract method and params from JSON-RPC request
  const method = body?.method || "unknown";
  const params = body?.params;

  // Log incoming request
  if (method === "tools/call") {
    const toolName = params?.name || "unknown";
    const toolArgs = params?.arguments;
    logRequest(`tools/call ${chalk.bold(toolName)}`, toolArgs);
  } else if (method !== "notifications/initialized") {
    logRequest(method, params);
  }

  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });

  // Capture response body for logging
  let responseBody = "";
  const originalWrite = res.write.bind(res) as typeof res.write;
  const originalEnd = res.end.bind(res) as typeof res.end;

  res.write = function (chunk: unknown, encodingOrCallback?: BufferEncoding | ((error: Error | null | undefined) => void), callback?: (error: Error | null | undefined) => void) {
    if (chunk) {
      responseBody += typeof chunk === "string" ? chunk : Buffer.from(chunk as ArrayBuffer).toString();
    }
    return originalWrite(chunk as string, encodingOrCallback as BufferEncoding, callback);
  };

  res.end = function (chunk?: unknown, encodingOrCallback?: BufferEncoding | (() => void), callback?: () => void) {
    if (chunk) {
      responseBody += typeof chunk === "string" ? chunk : Buffer.from(chunk as ArrayBuffer).toString();
    }

    // Log response
    if (method !== "notifications/initialized") {
      const latency = Date.now() - startTime;

      try {
        const rpcResponse = JSON.parse(responseBody) as { result?: unknown; error?: unknown };

        if (rpcResponse?.error) {
          logError(method, rpcResponse.error, latency);
        } else if (method === "tools/call") {
          const content = (rpcResponse?.result as { content?: Array<{ text?: string }> })?.content;
          const resultText = content?.[0]?.text;
          logResponse(method, resultText, latency);
        } else {
          logResponse(method, null, latency);
        }
      } catch {
        logResponse(method, null, latency);
      }
    }

    return originalEnd(chunk as string, encodingOrCallback as BufferEncoding, callback);
  };

  res.on("close", () => {
    transport.close();
  });

  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

// JSON error handler (Express defaults to HTML errors)
app.use((_err: unknown, _req: Request, res: Response, _next: Function) => {
  res.status(500).json({ error: "Internal server error" });
});

// ============================================================================
// Start Server
// ============================================================================

const port = parseInt(process.env.PORT || "8080");
const httpServer = app.listen(port, () => {
  console.log();
  console.log(chalk.bold("MCP Server running on"), chalk.cyan(`http://localhost:${port}`));
  console.log(`  ${chalk.gray("Health:")} http://localhost:${port}/health`);
  console.log(`  ${chalk.gray("MCP:")}    http://localhost:${port}/mcp`);

  if (isDev) {
    console.log();
    console.log(chalk.gray("─".repeat(50)));
    console.log();
  }
});

// Graceful shutdown for Cloud Run (SIGTERM before kill)
process.on("SIGTERM", () => {
  console.log("Received SIGTERM, shutting down...");
  httpServer.close(() => {
    process.exit(0);
  });
});
