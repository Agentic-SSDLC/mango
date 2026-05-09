# Sample Reports

These reports were generated against the vulnerable test operator (`test-operator/`) on a live ROSA cluster (OpenShift 4.19) to demonstrate the tool's key capabilities.

**Note:** Sample reports may use older severity names (HIGH/MEDIUM) and rule counts. The current tool uses Red Hat severity classification (Critical/Important/Moderate/Low) with 88 SARIF rules and 20 MCP tools. Regenerate against a live cluster for current output.

## Reports

| # | Report | Command | What it demonstrates |
|---|--------|---------|---------------------|
| 01 | AI Autonomous Assessment | `--operator vuln-operator --auto-engage` | **Flagship report.** Full autonomous pentest: AI analysis with PTES structure, scope & methodology, compliance mapping (7 frameworks), exploitability metadata, remediation roadmap, verified findings, attack paths, exploit demonstration, persistence testing, active recon, tenant isolation, target brief |
| 02 | AI Full Assessment | `--operator vuln-operator --full` | **Safe for production.** Complete passive assessment with active recon and tenant isolation but no exploitation testing. Verify + attack-paths + target-brief + all formats |
| 03 | Multi-Operator Assessment | `--scan-all-operators --format all` | **Cluster-wide census.** Profiles every operator, maps combined RBAC, finds cross-operator attack chains, detects overlapping webhook configurations |
| 04 | MCP Agentic Response | `analyze(operator_name='vuln-operator')` | **Claude integration.** The full JSON response Claude receives — findings with exploitability context, attack paths, hypotheses, operator profile, analysis framework with PTES guidelines |
| 05 | Claude Agentic Report | Claude Code + MCP `analyze()` | **Claude's report.** What Claude produces from the MCP data — PTES-aligned structure matching the Gemini reports |

## Output Formats

- `.md` — AI-enhanced markdown report (01, 02) or structured markdown (03, 05)
- `.json` — structured JSON for programmatic consumption or MCP integration (04)
- `.sarif` — SARIF 2.1.0 for CI/CD integration (GitHub Code Scanning, GitLab SAST, Azure DevOps)

## Regenerating

```bash
# Deploy the vulnerable operator first
./test-operator/deploy.sh

# Report 01: Full autonomous pentest (requires GEMINI_API_KEY)
python kubectl-recon.py --operator vuln-operator --auto-engage -o examples/sample-reports/01-ai-operator-assessment --format all

# Report 02: Full passive assessment (requires GEMINI_API_KEY)
python kubectl-recon.py --operator vuln-operator --full -o examples/sample-reports/02-ai-full-assessment --format all

# Report 03: Multi-operator assessment (offline — no API key needed)
python kubectl-recon.py --scan-all-operators -o examples/sample-reports/03-multi-operator-assessment --format all

# Report 04: MCP agentic response (requires cluster access, no API key)
# Generated via MCP server: analyze(operator_name='vuln-operator')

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
