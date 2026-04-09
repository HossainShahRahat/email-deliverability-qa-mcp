$ErrorActionPreference = "Stop"

$McpUrl = $env:MCP_URL
if ([string]::IsNullOrWhiteSpace($McpUrl)) { $McpUrl = "http://localhost:8080/mcp" }

$HealthUrl = $env:HEALTH_URL
if ([string]::IsNullOrWhiteSpace($HealthUrl)) { $HealthUrl = "http://localhost:8080/health" }

function Wait-ForHealth {
  $attempts = 60
  for ($i=0; $i -lt $attempts; $i++) {
    try {
      Invoke-RestMethod -Method Get -Uri $HealthUrl -TimeoutSec 2 | Out-Null
      return
    } catch {
      Start-Sleep -Milliseconds 250
    }
  }
  throw "Health endpoint not ready: $HealthUrl"
}

function JsonRpc($payload) {
  $headers = @{
    "Content-Type" = "application/json"
    "Accept" = "application/json, text/event-stream"
  }
  Invoke-RestMethod -Method Post -Uri $McpUrl -Headers $headers -Body $payload -TimeoutSec 10
}

Write-Host "Starting server (node dist/index.js)..."
$proc = Start-Process -FilePath "node" -ArgumentList @("dist/index.js") -PassThru -WindowStyle Hidden

try {
  Wait-ForHealth

  Write-Host "initialize"
  JsonRpc '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"smoke-test","version":"0.0.0"}}}' | Out-Null

  Write-Host "tools/list"
  JsonRpc '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | Out-Null

  Write-Host "tools/call lint_email_content"
  JsonRpc '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lint_email_content","arguments":{"subject":"Hello","text":"Hi there. Unsubscribe: https://example.com/unsub"}}}' | Out-Null

  Write-Host "tools/call parse_dmarc_rua_report"
  JsonRpc '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"parse_dmarc_rua_report","arguments":{"xml":"<?xml version=\"1.0\" encoding=\"UTF-8\"?><feedback><report_metadata><org_name>ExampleOrg</org_name><date_range><begin>1700000000</begin><end>1700086400</end></date_range></report_metadata><record><row><source_ip>192.0.2.1</source_ip><count>1</count><policy_evaluated><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row></record></feedback>"}}}' | Out-Null

  Write-Host "tools/call generate_dns_fix_plan"
  JsonRpc '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"generate_dns_fix_plan","arguments":{"findings":[{"code":"dmarc_missing","severity":"error","message":"No DMARC"}],"target_policy":{"dmarc_p":"none","rua":["dmarc@example.com"]}}}}' | Out-Null

  Write-Host "tools/call policy_gate_campaign"
  JsonRpc '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"policy_gate_campaign","arguments":{"policy":{"min_domain_score":70,"min_content_score":70},"domain_audit":{"score":80,"findings":[],"recommended_dns_changes":[],"raw_records":{"spf_txt":[],"dmarc_txt":[],"dkim_txt_by_selector":{}}},"content_lint":{"score":80,"issues":[],"suggestions":[]}}}}' | Out-Null

  Write-Host "Smoke test OK"
} finally {
  if ($proc -and !$proc.HasExited) {
    Stop-Process -Id $proc.Id -Force
  }
}

