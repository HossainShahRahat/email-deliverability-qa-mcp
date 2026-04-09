/**
 * Pure tool functions — business logic only, no MCP dependency.
 * Each function is registered as an MCP tool in index.ts.
 *
 * This separation makes tools easy to unit test without MCP infrastructure.
 */

import { resolveTxt as nodeResolveTxt } from "node:dns/promises";
import { XMLParser } from "fast-xml-parser";
import { getDomain } from "tldts";

export type Severity = "info" | "warning" | "error";

export interface Finding {
  code: string;
  severity: Severity;
  message: string;
  recommendation?: string;
  evidence?: Record<string, unknown>;
}

export interface RecommendedDnsChange {
  action: "add" | "update" | "remove";
  recordType: "TXT";
  name: string;
  value: string;
  reason?: string;
}

export interface AuditDomainAuthInput {
  domain: string;
  selectors?: string[];
  strict?: boolean;
}

export interface AuditDomainAuthResult {
  [key: string]: unknown;
  score: number;
  findings: Finding[];
  recommended_dns_changes: RecommendedDnsChange[];
  raw_records: {
    spf_txt: string[];
    dmarc_txt: string[];
    dkim_txt_by_selector: Record<string, string[]>;
  };
}

export interface DnsResolver {
  resolveTxt(name: string): Promise<string[]>;
}

function createDefaultDnsResolver(): DnsResolver {
  return {
    async resolveTxt(name: string) {
      const chunks = await nodeResolveTxt(name);
      // `resolveTxt` returns string[][], where each inner array is concatenated.
      return chunks.map((parts) => parts.join(""));
    },
  };
}

function normalizeDomain(input: string): string {
  const d = input.trim().toLowerCase().replace(/\.+$/, "");
  // If the user pasted a full URL, try to extract the registrable domain.
  const maybeDomain = getDomain(d) ?? d;
  return maybeDomain;
}

function parseSpf(txt: string): { hasHardFail: boolean; mechanismCount: number } {
  const tokens = txt
    .trim()
    .split(/\s+/)
    .map((t) => t.trim())
    .filter(Boolean);
  const mechanisms = tokens.filter((t) => t !== "v=spf1");
  return {
    hasHardFail: mechanisms.includes("-all"),
    mechanismCount: mechanisms.length,
  };
}

function parseDmarc(txt: string): Record<string, string> {
  const cleaned = txt.trim();
  const parts = cleaned
    .split(";")
    .map((p) => p.trim())
    .filter(Boolean);
  const tags: Record<string, string> = {};
  for (const part of parts) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim().toLowerCase();
    const v = part.slice(eq + 1).trim();
    if (k) tags[k] = v;
  }
  return tags;
}

function clampScore(score: number): number {
  return Math.max(0, Math.min(100, Math.round(score)));
}

export async function audit_domain_auth(
  input: AuditDomainAuthInput,
  deps?: { dns?: DnsResolver }
): Promise<AuditDomainAuthResult> {
  const strict = input.strict ?? false;
  const selectors = (input.selectors ?? []).map((s) => s.trim()).filter(Boolean);
  const dns = deps?.dns ?? createDefaultDnsResolver();

  const domain = normalizeDomain(input.domain);
  if (!domain) {
    return {
      score: 0,
      findings: [
        {
          code: "invalid_domain",
          severity: "error",
          message: "Domain is required.",
          recommendation: "Provide a domain like `example.com`.",
        },
      ],
      recommended_dns_changes: [],
      raw_records: { spf_txt: [], dmarc_txt: [], dkim_txt_by_selector: {} },
    };
  }

  const findings: Finding[] = [];
  const recommended_dns_changes: RecommendedDnsChange[] = [];

  // SPF
  let spfTxt: string[] = [];
  try {
    const txt = await dns.resolveTxt(domain);
    spfTxt = txt.filter((t) => t.toLowerCase().startsWith("v=spf1"));
  } catch {
    spfTxt = [];
  }

  // DMARC
  let dmarcTxt: string[] = [];
  const dmarcName = `_dmarc.${domain}`;
  try {
    dmarcTxt = await dns.resolveTxt(dmarcName);
    dmarcTxt = dmarcTxt.filter((t) => t.toLowerCase().includes("v=dmarc1"));
  } catch {
    dmarcTxt = [];
  }

  // DKIM
  const dkimBySelector: Record<string, string[]> = {};
  for (const selector of selectors) {
    const name = `${selector}._domainkey.${domain}`;
    try {
      const txt = await dns.resolveTxt(name);
      dkimBySelector[selector] = txt.filter((t) => t.toLowerCase().includes("v=dkim1"));
    } catch {
      dkimBySelector[selector] = [];
    }
  }

  let score = 100;

  if (spfTxt.length === 0) {
    score -= 25;
    findings.push({
      code: "spf_missing",
      severity: "error",
      message: `No SPF record found on ${domain}.`,
      recommendation: "Add a TXT record starting with `v=spf1` for your sending sources, ending with `-all` once validated.",
    });
    recommended_dns_changes.push({
      action: "add",
      recordType: "TXT",
      name: domain,
      value: "v=spf1 include:YOUR_ESP.example -all",
      reason: "SPF missing",
    });
  } else {
    const parsed = parseSpf(spfTxt[0]);
    if (!parsed.hasHardFail) {
      score -= strict ? 15 : 8;
      findings.push({
        code: "spf_not_hardfail",
        severity: strict ? "error" : "warning",
        message: "SPF does not end with `-all` (hard fail).",
        recommendation: "Once you're confident your include mechanisms are correct, tighten SPF with `-all`.",
        evidence: { spf: spfTxt[0] },
      });
    }
    if (spfTxt.length > 1) {
      score -= 10;
      findings.push({
        code: "spf_multiple",
        severity: "error",
        message: "Multiple SPF records detected (multiple `v=spf1` TXT records).",
        recommendation: "Merge SPF mechanisms into a single TXT record to avoid SPF permerror.",
        evidence: { spf_records: spfTxt },
      });
    }
  }

  if (dmarcTxt.length === 0) {
    score -= 35;
    findings.push({
      code: "dmarc_missing",
      severity: "error",
      message: `No DMARC record found at ${dmarcName}.`,
      recommendation: "Add a DMARC TXT record starting with `v=DMARC1` and at least `p=none` for monitoring.",
    });
    recommended_dns_changes.push({
      action: "add",
      recordType: "TXT",
      name: dmarcName,
      value: "v=DMARC1; p=none; rua=mailto:dmarc-reports@YOURDOMAIN",
      reason: "DMARC missing",
    });
  } else {
    const tags = parseDmarc(dmarcTxt[0]);
    const p = (tags["p"] ?? "").toLowerCase();
    const rua = tags["rua"] ?? "";
    if (p === "none") {
      score -= strict ? 20 : 12;
      findings.push({
        code: "dmarc_policy_none",
        severity: strict ? "error" : "warning",
        message: "DMARC policy is `p=none` (monitoring only).",
        recommendation: "After monitoring and fixing alignment, move to `p=quarantine` then `p=reject`.",
        evidence: { dmarc: dmarcTxt[0] },
      });
    } else if (p !== "quarantine" && p !== "reject") {
      score -= 10;
      findings.push({
        code: "dmarc_policy_invalid",
        severity: "warning",
        message: "DMARC policy tag `p=` is missing or unrecognized.",
        recommendation: "Set `p=none`, `p=quarantine`, or `p=reject`.",
        evidence: { dmarc: dmarcTxt[0] },
      });
    }
    if (!rua) {
      score -= 6;
      findings.push({
        code: "dmarc_rua_missing",
        severity: "warning",
        message: "DMARC record has no `rua=` aggregate reporting address.",
        recommendation: "Add `rua=mailto:...` so you can receive aggregate reports.",
        evidence: { dmarc: dmarcTxt[0] },
      });
    }
  }

  for (const selector of selectors) {
    const records = dkimBySelector[selector] ?? [];
    if (records.length === 0) {
      score -= 10;
      findings.push({
        code: "dkim_missing",
        severity: strict ? "error" : "warning",
        message: `No DKIM record found for selector "${selector}".`,
        recommendation: `Ensure your ESP is configured to publish DKIM at \`${selector}._domainkey.${domain}\`.`,
        evidence: { selector },
      });
    }
  }

  if (selectors.length === 0) {
    findings.push({
      code: "dkim_selectors_not_provided",
      severity: "info",
      message: "No DKIM selectors were provided; DKIM selector checks were skipped.",
      recommendation: "Provide your known selectors (often shown in ESP domain settings) to validate DKIM records.",
    });
  }

  return {
    score: clampScore(score),
    findings,
    recommended_dns_changes,
    raw_records: {
      spf_txt: spfTxt,
      dmarc_txt: dmarcTxt,
      dkim_txt_by_selector: dkimBySelector,
    },
  };
}

export interface LintEmailContentInput {
  subject: string;
  html?: string;
  text?: string;
  locale?: string;
}

export interface LintIssue {
  code: string;
  severity: Severity;
  message: string;
  suggestion?: string;
  evidence?: Record<string, unknown>;
}

export interface LintEmailContentResult {
  [key: string]: unknown;
  score: number;
  issues: LintIssue[];
  suggestions: string[];
}

function countRegex(text: string, re: RegExp): number {
  const matches = text.match(re);
  return matches ? matches.length : 0;
}

function stripHtml(html: string): string {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

export function lint_email_content(input: LintEmailContentInput): LintEmailContentResult {
  const subject = (input.subject ?? "").trim();
  const text = (input.text ?? "").trim();
  const html = (input.html ?? "").trim();

  const combined = [subject, text, stripHtml(html)].filter(Boolean).join("\n");
  const issues: LintIssue[] = [];
  const suggestions: string[] = [];

  let score = 100;

  if (!subject) {
    score -= 15;
    issues.push({
      code: "subject_missing",
      severity: "error",
      message: "Subject line is missing.",
      suggestion: "Add a concise, specific subject line (avoid ALL CAPS).",
    });
  }

  const exclamations = countRegex(subject, /!/g) + countRegex(combined, /!/g);
  if (exclamations >= 6) {
    score -= 12;
    issues.push({
      code: "excess_exclamation",
      severity: "warning",
      message: "High exclamation usage can increase spam risk.",
      suggestion: "Reduce exclamation marks; rely on specificity instead.",
      evidence: { exclamations },
    });
  }

  const allCapsWords = countRegex(combined, /\b[A-Z]{5,}\b/g);
  if (allCapsWords >= 3) {
    score -= 10;
    issues.push({
      code: "all_caps_words",
      severity: "warning",
      message: "Multiple ALL CAPS words can look spammy.",
      suggestion: "Use sentence case; reserve emphasis for a single short phrase.",
      evidence: { allCapsWords },
    });
  }

  const spamPhrases = [
    "free money",
    "act now",
    "limited time",
    "risk-free",
    "guaranteed",
    "winner",
    "100% free",
  ];
  const lowered = combined.toLowerCase();
  const hitPhrases = spamPhrases.filter((p) => lowered.includes(p));
  if (hitPhrases.length > 0) {
    score -= 14;
    issues.push({
      code: "spammy_phrases",
      severity: "warning",
      message: "Detected phrases commonly associated with spam filtering.",
      suggestion: "Rewrite to be specific and avoid exaggerated claims.",
      evidence: { phrases: hitPhrases },
    });
  }

  const urlCount = countRegex(combined, /(https?:\/\/|www\.)/gi);
  if (urlCount >= 6) {
    score -= 8;
    issues.push({
      code: "too_many_links",
      severity: "warning",
      message: "Too many links can increase spam risk and reduce trust.",
      suggestion: "Keep 1–3 primary links and remove low-value trackers where possible.",
      evidence: { urlCount },
    });
  }

  if (html && !text) {
    score -= 8;
    issues.push({
      code: "missing_plain_text",
      severity: "warning",
      message: "Plain-text version is missing.",
      suggestion: "Include a plain-text version; some filters penalize HTML-only email.",
    });
  }

  const hasUnsubscribeMention =
    lowered.includes("unsubscribe") || lowered.includes("manage preferences") || lowered.includes("email preferences");
  if (!hasUnsubscribeMention) {
    score -= 10;
    issues.push({
      code: "unsubscribe_not_mentioned",
      severity: "warning",
      message: "Unsubscribe or preferences link isn't mentioned in the content.",
      suggestion: "Include an unsubscribe or manage-preferences link in the footer.",
    });
  }

  const hasPhysicalAddressHint =
    lowered.includes("street") || lowered.includes("st.") || lowered.includes("ave") || lowered.includes("suite") || lowered.includes("zip");
  if (!hasPhysicalAddressHint) {
    score -= 6;
    issues.push({
      code: "physical_address_missing",
      severity: "info",
      message: "Footer doesn't appear to include a physical mailing address (often required).",
      suggestion: "Add your business mailing address in the footer if applicable.",
    });
  }

  if (score < 85) suggestions.push("Consider running a domain auth audit (SPF/DKIM/DMARC) before launch.");
  if (issues.some((i) => i.code === "missing_plain_text")) suggestions.push("Add a plain-text version of your email.");
  if (issues.some((i) => i.code === "spammy_phrases")) suggestions.push("Rewrite spam-trigger phrases to be more specific.");

  return {
    score: clampScore(score),
    issues,
    suggestions,
  };
}

export interface ParseDmarcRuaReportInput {
  xml: string;
  source?: string;
}

export interface ParseDmarcRuaReportResult {
  [key: string]: unknown;
  org: string | null;
  date_range: { begin: string | null; end: string | null };
  totals: { messages: number; dkim_pass: number; dkim_fail: number; spf_pass: number; spf_fail: number };
  by_source_ip: Array<{
    source_ip: string;
    messages: number;
    dkim_pass: number;
    dkim_fail: number;
    spf_pass: number;
    spf_fail: number;
  }>;
  alignment_failures: Array<{
    source_ip: string;
    messages: number;
    reasons: string[];
  }>;
  recommendations: string[];
}

function asArray<T>(v: T | T[] | undefined | null): T[] {
  if (v === undefined || v === null) return [];
  return Array.isArray(v) ? v : [v];
}

export function parse_dmarc_rua_report(input: ParseDmarcRuaReportInput): ParseDmarcRuaReportResult {
  const parser = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: "@_",
    trimValues: true,
  });

  const doc = parser.parse(input.xml) as any;
  const feedback = doc?.feedback ?? doc?.["feedback"];

  const org = feedback?.report_metadata?.org_name ?? null;
  const begin = feedback?.report_metadata?.date_range?.begin ?? null;
  const end = feedback?.report_metadata?.date_range?.end ?? null;

  const records = asArray<any>(feedback?.record);
  const byIp = new Map<string, { messages: number; dkim_pass: number; dkim_fail: number; spf_pass: number; spf_fail: number; reasons: Set<string> }>();

  for (const r of records) {
    const ip = r?.row?.source_ip ?? "unknown";
    const count = Number(r?.row?.count ?? 0) || 0;
    const dkim = String(r?.row?.policy_evaluated?.dkim ?? "").toLowerCase();
    const spf = String(r?.row?.policy_evaluated?.spf ?? "").toLowerCase();
    const reasons = asArray<any>(r?.row?.policy_evaluated?.reason).map((x) => x?.type ?? x).filter(Boolean);

    const entry = byIp.get(ip) ?? {
      messages: 0,
      dkim_pass: 0,
      dkim_fail: 0,
      spf_pass: 0,
      spf_fail: 0,
      reasons: new Set<string>(),
    };
    entry.messages += count;
    if (dkim === "pass") entry.dkim_pass += count;
    else if (dkim) entry.dkim_fail += count;
    if (spf === "pass") entry.spf_pass += count;
    else if (spf) entry.spf_fail += count;
    for (const rr of reasons) entry.reasons.add(String(rr));
    byIp.set(ip, entry);
  }

  const by_source_ip = [...byIp.entries()]
    .map(([source_ip, v]) => ({
      source_ip,
      messages: v.messages,
      dkim_pass: v.dkim_pass,
      dkim_fail: v.dkim_fail,
      spf_pass: v.spf_pass,
      spf_fail: v.spf_fail,
    }))
    .sort((a, b) => b.messages - a.messages);

  const totals = by_source_ip.reduce(
    (acc, v) => {
      acc.messages += v.messages;
      acc.dkim_pass += v.dkim_pass;
      acc.dkim_fail += v.dkim_fail;
      acc.spf_pass += v.spf_pass;
      acc.spf_fail += v.spf_fail;
      return acc;
    },
    { messages: 0, dkim_pass: 0, dkim_fail: 0, spf_pass: 0, spf_fail: 0 }
  );

  const alignment_failures = [...byIp.entries()]
    .filter(([, v]) => v.dkim_fail > 0 || v.spf_fail > 0)
    .map(([source_ip, v]) => ({
      source_ip,
      messages: v.messages,
      reasons: [...v.reasons].slice(0, 10),
    }))
    .sort((a, b) => b.messages - a.messages);

  const recommendations: string[] = [];
  if (totals.messages === 0) {
    recommendations.push("This DMARC report contained no message records. Double-check the XML source.");
  } else {
    if (totals.dkim_fail > 0) recommendations.push("DKIM failures detected. Verify DKIM signing is enabled for all sending sources and selectors are correct.");
    if (totals.spf_fail > 0) recommendations.push("SPF failures detected. Ensure all sending IPs/services are included in SPF and avoid multiple SPF records.");
    if (alignment_failures.length > 0) recommendations.push("Review top failing source IPs and confirm they are legitimate senders; block or fix misconfigured sources.");
  }

  return {
    org,
    date_range: { begin: begin ? String(begin) : null, end: end ? String(end) : null },
    totals,
    by_source_ip,
    alignment_failures,
    recommendations,
  };
}

export interface GenerateDnsFixPlanInput {
  findings: Finding[];
  target_policy?: { dmarc_p: string; rua?: string[] };
}

export interface GenerateDnsFixPlanResult {
  [key: string]: unknown;
  steps: string[];
  dns_records_to_add: RecommendedDnsChange[];
  dns_records_to_remove: RecommendedDnsChange[];
}

export function generate_dns_fix_plan(input: GenerateDnsFixPlanInput): GenerateDnsFixPlanResult {
  const steps: string[] = [];
  const dns_records_to_add: RecommendedDnsChange[] = [];
  const dns_records_to_remove: RecommendedDnsChange[] = [];

  const wantDmarcP = input.target_policy?.dmarc_p?.toLowerCase() ?? "none";
  const rua = (input.target_policy?.rua ?? []).filter(Boolean);

  for (const f of input.findings ?? []) {
    switch (f.code) {
      case "spf_missing":
        steps.push("Add an SPF TXT record at the root domain that includes all sending sources, then end with `-all` once validated.");
        dns_records_to_add.push({
          action: "add",
          recordType: "TXT",
          name: "<your-domain>",
          value: "v=spf1 include:YOUR_ESP.example -all",
          reason: "Add SPF",
        });
        break;
      case "spf_multiple":
        steps.push("Merge SPF mechanisms into a single TXT record to avoid SPF permerror.");
        break;
      case "dmarc_missing": {
        steps.push("Add a DMARC TXT record at `_dmarc.<your-domain>` to start receiving aggregate reports.");
        const ruaValue = rua.length ? `rua=${rua.map((m) => `mailto:${m}`).join(",")}` : "rua=mailto:dmarc-reports@YOURDOMAIN";
        dns_records_to_add.push({
          action: "add",
          recordType: "TXT",
          name: "_dmarc.<your-domain>",
          value: `v=DMARC1; p=${wantDmarcP}; ${ruaValue}; adkim=s; aspf=s; pct=100`,
          reason: "Add DMARC",
        });
        break;
      }
      case "dmarc_policy_none":
        steps.push("After monitoring and fixing alignment, tighten DMARC policy from `p=none` to `p=quarantine`, then `p=reject`.");
        break;
      case "dkim_missing":
        steps.push("Enable DKIM signing in your ESP and publish the required selector TXT record(s) under `<selector>._domainkey.<your-domain>`.");
        break;
      default:
        if (f.recommendation) steps.push(f.recommendation);
        break;
    }
  }

  if (steps.length === 0) steps.push("No specific DNS changes recommended from the provided findings.");

  return { steps, dns_records_to_add, dns_records_to_remove };
}

export interface PolicyGateCampaignInput {
  policy: {
    min_domain_score?: number;
    min_content_score?: number;
    block_finding_codes?: string[];
    fail_on_severity_at_or_above?: Severity;
  };
  domain_audit?: AuditDomainAuthResult;
  content_lint?: LintEmailContentResult;
}

export interface PolicyGateCampaignResult {
  [key: string]: unknown;
  pass: boolean;
  blocked_reasons: string[];
  warnings: string[];
  next_actions: string[];
}

const severityRank: Record<Severity, number> = { info: 0, warning: 1, error: 2 };

export function policy_gate_campaign(input: PolicyGateCampaignInput): PolicyGateCampaignResult {
  const policy = input.policy ?? {};
  const blocked_reasons: string[] = [];
  const warnings: string[] = [];
  const next_actions: string[] = [];

  const minDomain = policy.min_domain_score ?? 70;
  const minContent = policy.min_content_score ?? 70;
  const blockCodes = new Set((policy.block_finding_codes ?? []).filter(Boolean));
  const failSeverity = policy.fail_on_severity_at_or_above ?? "error";

  if (input.domain_audit) {
    if (input.domain_audit.score < minDomain) {
      blocked_reasons.push(`Domain auth score ${input.domain_audit.score} is below policy minimum ${minDomain}.`);
      next_actions.push("Fix SPF/DKIM/DMARC findings, then re-run `audit_domain_auth`.");
    }

    for (const f of input.domain_audit.findings) {
      if (blockCodes.has(f.code)) blocked_reasons.push(`Blocked by policy due to finding: ${f.code}`);
      if (severityRank[f.severity] >= severityRank[failSeverity]) blocked_reasons.push(`Blocked by severity ${f.severity}: ${f.message}`);
    }
  } else {
    warnings.push("No domain audit provided; domain checks were skipped.");
  }

  if (input.content_lint) {
    if (input.content_lint.score < minContent) {
      blocked_reasons.push(`Content lint score ${input.content_lint.score} is below policy minimum ${minContent}.`);
      next_actions.push("Address lint issues, then re-run `lint_email_content`.");
    }
    for (const i of input.content_lint.issues) {
      if (severityRank[i.severity] >= severityRank[failSeverity] && i.severity !== "info") {
        blocked_reasons.push(`Blocked by content issue severity ${i.severity}: ${i.message}`);
      }
    }
  } else {
    warnings.push("No content lint provided; content checks were skipped.");
  }

  const pass = blocked_reasons.length === 0;
  if (pass) next_actions.push("Looks good to send. Consider monitoring DMARC aggregate reports after launch.");

  return { pass, blocked_reasons, warnings, next_actions };
}
