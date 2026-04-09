#!/usr/bin/env bash
set -euo pipefail

MCP_URL="${MCP_URL:-http://localhost:8080/mcp}"
HEALTH_URL="${HEALTH_URL:-http://localhost:8080/health}"

require() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Missing dependency: $1" >&2
    exit 1
  }
}

require curl

wait_for_health() {
  local attempts=40
  local i=0
  while (( i < attempts )); do
    if curl -fsS "$HEALTH_URL" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
    i=$((i+1))
  done
  echo "Health endpoint not ready: $HEALTH_URL" >&2
  return 1
}

jsonrpc() {
  local payload="$1"
  curl -fsS "$MCP_URL" \
    -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" \
    -d "$payload"
}

cleanup() {
  if [[ -n "${SERVER_PID:-}" ]]; then
    kill "$SERVER_PID" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "Starting server (node dist/index.js)..."
node dist/index.js >/dev/null 2>&1 &
SERVER_PID="$!"

wait_for_health

echo "initialize"
jsonrpc '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"smoke-test","version":"0.0.0"}}}' >/dev/null

echo "tools/list"
jsonrpc '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' >/dev/null

echo "tools/call audit_domain_auth"
jsonrpc '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"audit_domain_auth","arguments":{"domain":"example.com","selectors":["s1"],"strict":false}}}' >/dev/null || true

echo "tools/call lint_email_content"
jsonrpc '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lint_email_content","arguments":{"subject":"Hello","text":"Hi there. Unsubscribe: https://example.com/unsub"}}}' >/dev/null

echo "tools/call parse_dmarc_rua_report"
jsonrpc '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"parse_dmarc_rua_report","arguments":{"xml":"<?xml version=\"1.0\" encoding=\"UTF-8\"?><feedback><report_metadata><org_name>ExampleOrg</org_name><date_range><begin>1700000000</begin><end>1700086400</end></date_range></report_metadata><record><row><source_ip>192.0.2.1</source_ip><count>1</count><policy_evaluated><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row></record></feedback>"}}}' >/dev/null

echo "tools/call generate_dns_fix_plan"
jsonrpc '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"generate_dns_fix_plan","arguments":{"findings":[{"code":"dmarc_missing","severity":"error","message":"No DMARC"}],"target_policy":{"dmarc_p":"none","rua":["dmarc@example.com"]}}}}' >/dev/null

echo "tools/call policy_gate_campaign"
jsonrpc '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"policy_gate_campaign","arguments":{"policy":{"min_domain_score":70,"min_content_score":70},"domain_audit":{"score":80,"findings":[],"recommended_dns_changes":[],"raw_records":{"spf_txt":[],"dmarc_txt":[],"dkim_txt_by_selector":{}}},"content_lint":{"score":80,"issues":[],"suggestions":[]}}}}' >/dev/null

echo "Smoke test OK"
