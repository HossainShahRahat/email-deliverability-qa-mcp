import { describe, it, expect } from "vitest";
import {
  audit_domain_auth,
  generate_dns_fix_plan,
  lint_email_content,
  parse_dmarc_rua_report,
  policy_gate_campaign,
} from "../src/tools.js";

describe("audit_domain_auth", () => {
  it("scores a domain with SPF+DMARC+DKIM as high", async () => {
    const mockDns = {
      async resolveTxt(name: string) {
        if (name === "example.com") return ["v=spf1 include:esp.example -all"];
        if (name === "_dmarc.example.com") return ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com; adkim=s; aspf=s"];
        if (name === "s1._domainkey.example.com") return ["v=DKIM1; k=rsa; p=abc"];
        return [];
      },
    };

    const result = await audit_domain_auth(
      { domain: "example.com", selectors: ["s1"], strict: true },
      { dns: mockDns }
    );

    expect(result.score).toBeGreaterThanOrEqual(90);
    expect(result.findings.some((f) => f.severity === "error")).toBe(false);
  });

  it("flags missing DMARC", async () => {
    const mockDns = {
      async resolveTxt(name: string) {
        if (name === "example.com") return ["v=spf1 include:esp.example -all"];
        return [];
      },
    };

    const result = await audit_domain_auth({ domain: "example.com" }, { dns: mockDns });
    expect(result.findings.some((f) => f.code === "dmarc_missing")).toBe(true);
    expect(result.score).toBeLessThan(100);
  });
});

describe("lint_email_content", () => {
  it("flags spammy phrasing and missing unsubscribe mention", () => {
    const result = lint_email_content({
      subject: "FREE MONEY!!! LIMITED TIME!!!",
      text: "Act now to claim your guaranteed winner prize. Visit https://a.com https://b.com https://c.com https://d.com https://e.com https://f.com",
    });

    expect(result.score).toBeLessThan(100);
    expect(result.issues.some((i) => i.code === "spammy_phrases")).toBe(true);
    expect(result.issues.some((i) => i.code === "unsubscribe_not_mentioned")).toBe(true);
  });
});

describe("parse_dmarc_rua_report", () => {
  it("parses totals and groups by source IP", () => {
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata>
    <org_name>ExampleOrg</org_name>
    <date_range><begin>1700000000</begin><end>1700086400</end></date_range>
  </report_metadata>
  <record>
    <row>
      <source_ip>192.0.2.1</source_ip>
      <count>5</count>
      <policy_evaluated>
        <dkim>pass</dkim>
        <spf>fail</spf>
      </policy_evaluated>
    </row>
  </record>
  <record>
    <row>
      <source_ip>192.0.2.2</source_ip>
      <count>3</count>
      <policy_evaluated>
        <dkim>fail</dkim>
        <spf>pass</spf>
      </policy_evaluated>
    </row>
  </record>
</feedback>`;

    const result = parse_dmarc_rua_report({ xml });
    expect(result.org).toBe("ExampleOrg");
    expect(result.totals.messages).toBe(8);
    expect(result.by_source_ip.length).toBe(2);
    expect(result.alignment_failures.length).toBeGreaterThanOrEqual(1);
  });
});

describe("generate_dns_fix_plan", () => {
  it("produces steps for missing SPF/DMARC", () => {
    const result = generate_dns_fix_plan({
      findings: [
        { code: "spf_missing", severity: "error", message: "missing spf" },
        { code: "dmarc_missing", severity: "error", message: "missing dmarc" },
      ],
      target_policy: { dmarc_p: "quarantine", rua: ["dmarc@example.com"] },
    });

    expect(result.steps.length).toBeGreaterThan(0);
    expect(result.dns_records_to_add.some((r) => r.name.includes("_dmarc"))).toBe(true);
  });
});

describe("policy_gate_campaign", () => {
  it("blocks when scores are below minimums", () => {
    const result = policy_gate_campaign({
      policy: { min_domain_score: 90, min_content_score: 90 },
      domain_audit: {
        score: 50,
        findings: [{ code: "dmarc_missing", severity: "error", message: "No DMARC" }],
        recommended_dns_changes: [],
        raw_records: { spf_txt: [], dmarc_txt: [], dkim_txt_by_selector: {} },
      },
      content_lint: { score: 60, issues: [], suggestions: [] },
    });

    expect(result.pass).toBe(false);
    expect(result.blocked_reasons.length).toBeGreaterThan(0);
  });
});
