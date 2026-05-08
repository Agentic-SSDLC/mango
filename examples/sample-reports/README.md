# Sample Reports

These reports were generated against the vulnerable test operator (`test-operator/`) on a live ROSA cluster (OpenShift 4.19) to demonstrate the tool's key capabilities.

## Reports

| # | Report | Command | What it demonstrates |
|---|--------|---------|---------------------|
| 01 | AI Operator Assessment | `--operator vuln-operator --verify --attack-paths --target-brief --format all` | **Flagship report.** AI-generated pentest assessment with RBAC blast radius, verified findings (CONFIRMED/POTENTIAL), attack path chains, compliance mapping (NIST/FedRAMP/CIS), remediation YAML, and target brief with testing commands |
| 02 | AI Exploitation & Evidence | `--operator vuln-operator --prove-exploit --active-recon --format all` | **Proof of exploitation.** AI analysis of active recon results (egress, metadata, cross-namespace probing), safe exploit demonstration of CRD schema abuse, structured evidence trail |
| 03 | Multi-Operator Assessment | `--scan-all-operators --format all` | **Cluster-wide census.** Profiles every operator, maps combined RBAC, finds cross-operator attack chains (shared namespaces, CRD manipulation across operators) |
| 04 | MCP Agentic Response | `analyze(operator_name='vuln-operator')` | **Claude integration.** The full JSON response Claude receives — findings, attack paths, hypotheses, analysis framework, evidence. Shows what powers the agentic investigation loop |
| 05 | Claude Agentic Report | Claude Code + MCP `analyze()` | **Claude's report.** What Claude produces from the MCP data — comparable to the Gemini reports but generated through the agentic investigation workflow |

## Output Formats

- `.md` — AI-enhanced markdown report (01, 02) or structured markdown (03)
- `.json` — structured JSON for programmatic consumption or MCP integration (04)
- `.sarif` — SARIF 2.1.0 for CI/CD integration (GitHub Code Scanning, GitLab SAST, Azure DevOps)

## Regenerating

```bash
# Deploy the vulnerable operator first
./test-operator/deploy.sh

# Report 01: AI operator assessment (requires GEMINI_API_KEY)
python kubectl-recon.py --operator vuln-operator --verify --attack-paths --target-brief -o examples/sample-reports/01-ai-operator-assessment --format all

# Report 02: AI exploitation & evidence (requires GEMINI_API_KEY)
python kubectl-recon.py --operator vuln-operator --prove-exploit --active-recon -o examples/sample-reports/02-ai-exploitation-evidence --format all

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
| 01, 02 | Gemini 2.5 Pro | Attack scenarios, remediation YAML, executive summary, compliance justification |
| 03 | None (offline) | Structural analysis — cross-operator chains are algorithmic |
| 04 | None (data for Claude) | Raw JSON that powers Claude's agentic loop |
| 05 | Claude (via MCP) | Agentic report with attack paths, hypotheses, investigation methodology |

Both AI providers produce pentest-quality reports. The Claude workflow is iterative (analyze -> verify -> active_recon -> report) while Gemini receives all data in a single prompt. See [Agentic Testing Guide](../../docs/AGENTIC_TESTING.md) for the full workflow.
