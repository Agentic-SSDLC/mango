# Sample Reports

These reports were generated against the vulnerable test operator (`test-operator/`) on a live ROSA cluster (OpenShift 4.19) to demonstrate the tool's key capabilities.

Generated against ROSA 4.19.30 with the vuln-operator deployed. All reports use mango v1.5.0 with Red Hat severity classification, Mermaid diagrams, exploitability metadata, and 7 compliance frameworks.

## Reports

| # | Report | Command | What it demonstrates |
|---|--------|---------|---------------------|
| 01 | AI Autonomous Assessment | `--operator vuln-operator --auto-engage` | Full autonomous pentest: structured findings with Mermaid attack path diagrams, exploitability overview, compliance mapping, plus Gemini AI narrative analysis |
| 02 | AI Full Assessment | `--operator vuln-operator --full` | Safe for production: complete passive assessment with active recon, tenant isolation, verified findings, attack paths — no exploitation testing |
| 03 | Multi-Operator Assessment | `--scan-all-operators --format all` | Cluster-wide census: profiles every operator, maps combined RBAC, finds cross-operator attack chains, detects overlapping webhooks |
| 04 | MCP Agentic Response | `analyze(operator_name='vuln-operator')` | Full JSON response for Claude: findings with exploitability context, attack paths, hypotheses, operator profile, analysis framework |
| 05 | Claude Agentic Report | Claude Code + MCP `analyze()` | What Claude produces from MCP data — PTES-aligned structure |
| 06 | Comprehensive Assessment | `--operator vuln-operator --comprehensive` | **Maximum coverage**: everything in auto-engage plus simulated attacker tenant and online CVE enrichment |

## Output Formats

- `.md` — AI-enhanced markdown report (01, 02) or structured markdown (03, 05)
- `.json` — structured JSON for programmatic consumption or MCP integration (04)
- `.sarif` — SARIF 2.1.0 for CI/CD integration (GitHub Code Scanning, GitLab SAST, Azure DevOps)

## Regenerating

```bash
# Deploy the vulnerable operator first
./test-operator/deploy.sh

# Report 01: Full autonomous pentest (requires GEMINI_API_KEY)
python mango.py --operator vuln-operator --auto-engage -o examples/sample-reports/01-ai-operator-assessment --format all

# Report 02: Full passive assessment (requires GEMINI_API_KEY)
python mango.py --operator vuln-operator --full -o examples/sample-reports/02-ai-full-assessment --format all

# Report 03: Multi-operator assessment (offline — no API key needed)
python mango.py --scan-all-operators -o examples/sample-reports/03-multi-operator-assessment --format all

# Report 04: MCP agentic response (requires cluster access, no API key)
# Generated via MCP server: analyze(operator_name='vuln-operator')

# Report 06: Comprehensive — maximum coverage (requires GEMINI_API_KEY)
python mango.py --operator vuln-operator --comprehensive -o examples/sample-reports/06-comprehensive-assessment --format all

# Clean up
./test-operator/teardown.sh
```

## AI Providers

| Report | AI Provider | What it adds |
|--------|------------|-------------|
| 01 | Gemini 2.5 Pro | PTES-aligned narrative: executive summary, attack scenarios, remediation roadmap, compliance justification |
| 02 | Gemini 2.5 Pro | Same quality, without exploitation testing (safe for production assessment) |
| 03 | None (offline) | Structural analysis — cross-operator chains and webhook overlaps are algorithmic |
| 04 | None (data for Claude) | Raw JSON with PTES guidelines that powers Claude's agentic investigation |
| 05 | Claude (via MCP) | Agentic report with same PTES structure as Gemini reports |

Both AI providers follow the same report structure guidelines from `report_structure.py`. See [Agentic Testing Guide](../../docs/AGENTIC_TESTING.md) for the full workflow.
