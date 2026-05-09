#!/usr/bin/env bash
#
# kubectl-recon Live Demo Script
#
# Walks through all major features against the vulnerable test operator.
# Designed for mixed audiences — starts high-level, gets progressively technical.
#
# Prerequisites:
#   - oc/kubectl authenticated to a cluster
#   - test-operator/deploy.sh available
#   - GEMINI_API_KEY set (for AI demo sections)
#
# Usage:
#   ./demo/demo.sh           # Interactive — pauses between sections
#   ./demo/demo.sh --auto    # Auto-advance with 3s pauses (for recording)
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DEMO_OUTPUT="$PROJECT_DIR/demo/output"
AUTO_MODE=false

if [[ "${1:-}" == "--auto" ]]; then
    AUTO_MODE=true
fi

# Colors
BOLD='\033[1m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[0;33m'
RED='\033[0;31m'
DIM='\033[2m'
RESET='\033[0m'

pause() {
    if $AUTO_MODE; then
        sleep 3
    else
        echo ""
        echo -e "${DIM}  Press Enter to continue...${RESET}"
        read -r
    fi
}

section() {
    echo ""
    echo -e "${BOLD}${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    echo -e "${BOLD}${CYAN}  $1${RESET}"
    echo -e "${BOLD}${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    echo ""
}

narrate() {
    echo -e "${GREEN}▸ $1${RESET}"
}

run_cmd() {
    echo -e "${YELLOW}\$ $1${RESET}"
    echo ""
    eval "$1"
}

warn() {
    echo -e "${RED}  ⚠  $1${RESET}"
}

cd "$PROJECT_DIR"
mkdir -p "$DEMO_OUTPUT"

# ============================================================================
# INTRO
# ============================================================================

clear
section "kubectl-recon: OpenShift/Kubernetes Security Scanner"

narrate "An AI-first security scanning tool for operator pentesting and FedRAMP compliance."
narrate ""
narrate "What it does:"
narrate "  • 88 SARIF rules across pod security, RBAC, network, operator exploitation, tenant isolation, control plane"
narrate "  • Operator-aware scanning (blast radius, RBAC graph, CRD exploitation, webhook testing)"
narrate "  • Multi-tenancy isolation testing (SA matrix, simulated attacker tenant)"
narrate "  • Active in-cluster reconnaissance (metadata, egress, privesc, kernel CVE correlation)"
narrate "  • Exploitability metadata (attacker perspective + prerequisites per finding)"
narrate "  • AI-enhanced reports (Gemini CLI or Claude MCP plugin — 20 tools)"
narrate "  • Compliance mapping (NIST 800-53, FedRAMP, CIS, NSA/CISA, PCI DSS, HIPAA, SOC 2)"
narrate "  • Pipeline integration (SARIF, JSON, --fail-on exit codes)"

pause

# ============================================================================
# SECTION 1: SETUP — Deploy Vulnerable Operator
# ============================================================================

section "1. Deploy Vulnerable Test Operator"

narrate "We'll deploy a deliberately misconfigured operator to demonstrate all features."
narrate "It has: privileged containers, cluster-admin SA, host mounts, secrets in env vars,"
narrate "no network policies, and a CRD that creates workloads in a separate namespace."
echo ""

if oc get ns vuln-operator &>/dev/null; then
    narrate "Vulnerable operator is already deployed."
else
    run_cmd "bash test-operator/deploy.sh"
fi

pause

# ============================================================================
# SECTION 2: DISCOVER & SCAN THE OPERATOR
# ============================================================================

section "2. Discover Operators & Initial Scan"

narrate "First, let's find what operators are running in the cluster:"
echo ""

run_cmd "python kubectl-recon.py --list-operators 2>/dev/null | head -20"

echo ""
narrate "We see vuln-operator. Let's scan it — this discovers the operator's full scope"
narrate "and scans across all namespaces it touches:"
echo ""

run_cmd "python kubectl-recon.py --operator vuln-operator --offline-only 2>&1 | grep -E '🔍|📋|OPERATOR SCAN|findings|CRITICAL|IMPORTANT|MODERATE' | head -15"

narrate ""
narrate "The tool automatically discovered 2 namespaces, mapped the RBAC graph,"
narrate "and found 50+ findings across pods, RBAC, network, and SCC checks."
narrate "Let's turn that into a proper report."

pause

# ============================================================================
# SECTION 3: STRUCTURED OFFLINE REPORT
# ============================================================================

section "3. Structured Security Report"

narrate "Generate a full report with executive summary, remediation YAML, and compliance refs."
narrate "Includes verification (CONFIRMED vs POTENTIAL) and attack path analysis:"
echo ""

run_cmd "python kubectl-recon.py --operator vuln-operator --offline-only --verify --attack-paths -o $DEMO_OUTPUT/offline-report --format all 2>/dev/null"

echo ""
narrate "Three output formats generated:"
run_cmd "ls -la $DEMO_OUTPUT/offline-report.*"

echo ""
narrate "Let's look at the operator access map and executive summary:"
echo ""

sed -n '/## Operator Access Map/,/## Executive Summary/p' "$DEMO_OUTPUT/offline-report.md" | head -35

echo ""
narrate "The operator has CRITICAL blast radius — wildcard cluster-wide access."
narrate "Now the executive summary:"
echo ""

sed -n '/## Executive Summary/,/## Detailed Findings/p' "$DEMO_OUTPUT/offline-report.md" | head -25

echo ""
narrate "Every finding includes: description, attack scenario, remediation YAML,"
narrate "and compliance references (NIST 800-53, FedRAMP, CIS)."

pause

# ============================================================================
# SECTION 4: ACTIVE RECONNAISSANCE
# ============================================================================

section "4. Active In-Cluster Reconnaissance"

narrate "Deploy an ephemeral pod inside the cluster to test REAL exploitability:"
narrate "  • Cloud metadata service probe (169.254.169.254)"
narrate "  • Service account token permission test"
narrate "  • Egress test (can pods reach the internet?)"
narrate "  • Kubelet API probe"
narrate "  • Cross-namespace access test"
narrate "  • Plaintext service detection"
narrate "  • Undeclared open port scan"
echo ""

narrate "First, let's preview what would happen (dry run):"
echo ""

run_cmd "python kubectl-recon.py --operator vuln-operator --checks active --dry-run --offline-only 2>/dev/null | head -20"

pause

narrate "Now let's run it for real:"
echo ""

run_cmd "python kubectl-recon.py --operator vuln-operator --checks active --offline-only 2>&1 | grep -E '🎯|✅|⚠️|🚨|ACTIVE|Check|recon|Pod is|Cleaning' | head -20"

pause

# ============================================================================
# SECTION 5: OPERATOR EXPLOITATION ANALYSIS
# ============================================================================

section "5. Operator Exploitation Analysis"

narrate "Test whether operator CRDs can be abused for privilege escalation."
narrate "Analyzes CRD schemas for exploitable fields and traces SA chains:"
echo ""

run_cmd "python kubectl-recon.py --operator vuln-operator --offline-only --checks operator 2>&1 | grep -E 'K8S-SEC-04|CRD|exploit|schema|CRITICAL|HIGH' | head -15"

echo ""
narrate "The tool found exploitable CRD fields (privileged, image, hostPath)"
narrate "and traced the SA chain from workload SA to operator-level access."
narrate ""
narrate "In MCP mode, Claude can call test_operator_escalation() to analyze these vectors"
narrate "and prove_exploit() to safely demonstrate the chain end-to-end."

pause

# ============================================================================
# SECTION 6: AI-ENHANCED REPORT (Gemini)
# ============================================================================

section "6. AI-Enhanced Security Report"

if [[ -z "${GEMINI_API_KEY:-}" ]]; then
    warn "GEMINI_API_KEY not set — showing pre-generated sample report"
    echo ""
    narrate "With AI enabled, the report reads like a professional pentest deliverable:"
    echo ""
    head -60 examples/sample-reports/07-gemini-ai-report.md | tail -45
else
    narrate "Sending scan results + cluster resources to Gemini 2.5 Pro for analysis..."
    echo ""

    run_cmd "python kubectl-recon.py --operator vuln-operator -o $DEMO_OUTPUT/ai-report.md 2>&1 | grep -v '^\s*$' | tail -5"

    echo ""
    narrate "AI report highlights:"
    echo ""
    head -60 "$DEMO_OUTPUT/ai-report.md" | tail -45
fi

pause

# ============================================================================
# SECTION 7: CLAUDE CODE MCP PLUGIN
# ============================================================================

section "7. Claude Code Integration (MCP Plugin)"

narrate "kubectl-recon also works as a Claude Code MCP plugin with 20 tools."
narrate "Claude acts as the AI analyst — no Gemini key needed."
narrate ""
narrate "The agentic workflow:"
narrate "  1. Claude calls analyze() → gets structured findings + exploitability context"
narrate "  2. Claude calls verify() → confirms Critical/Important findings"
narrate "  3. Claude calls active_recon() → tests real exploitability"
narrate "  4. Claude calls scan_tenant_isolation() → tests namespace isolation"
narrate "  5. Claude produces the final report with CONFIRMED findings and evidence"
narrate ""
narrate "Available MCP tools:"
echo ""

python -c "
import json
from mcp_server import mcp
tools = mcp._tool_manager._tools
for name in sorted(tools.keys()):
    desc = tools[name].description.split('.')[0] if tools[name].description else ''
    print(f'  {name:<20} {desc}')
" 2>/dev/null || echo "  (MCP server tools would be listed here)"

narrate ""
narrate "To try it: install as MCP plugin in Claude Code, then ask Claude to"
narrate "'Analyze the vuln-operator and produce a security audit report.'"

pause

# ============================================================================
# SECTION 8: PIPELINE INTEGRATION
# ============================================================================

section "8. CI/CD Pipeline Integration"

narrate "Gate deployments on security findings using --fail-on:"
echo ""

narrate "Exit code 0 (pass) when no CRITICAL findings exist in clean namespace:"
echo -e "${YELLOW}\$ python kubectl-recon.py -n default --offline-only --fail-on CRITICAL --checks pods 2>/dev/null; echo \"Exit code: \$?\"${RESET}"
python kubectl-recon.py -n default --offline-only --fail-on CRITICAL --checks pods 2>/dev/null; echo "Exit code: $?"

echo ""
narrate "Exit code 2 (fail) when CRITICAL findings exist:"
echo -e "${YELLOW}\$ python kubectl-recon.py -n vuln-operator --offline-only --fail-on CRITICAL --checks pods 2>/dev/null; echo \"Exit code: \$?\"${RESET}"
python kubectl-recon.py -n vuln-operator --offline-only --fail-on CRITICAL --checks pods 2>/dev/null; echo "Exit code: $?" || true

echo ""
narrate "SARIF output integrates with GitHub/GitLab security dashboards."
narrate "JSON output feeds into custom dashboards and automation."

pause

# ============================================================================
# SECTION 9: TARGET BRIEF
# ============================================================================

section "9. Penetration Testing Target Brief"

narrate "Generate a target brief for pentesters with specific testing commands:"
echo ""

python kubectl-recon.py --operator vuln-operator --offline-only --target-brief --checks pods 2>/dev/null | grep -A 3 "Exposed Services\|NodePort\|Route\|Service Account" | head -20

pause

# ============================================================================
# WRAP-UP
# ============================================================================

section "Summary"

narrate "kubectl-recon provides:"
narrate ""
narrate "  For Pentesters:"
narrate "    • Automated recon and attack surface mapping"
narrate "    • Target-specific testing guidance (not generic checklists)"
narrate "    • Verified findings with CONFIRMED/POTENTIAL distinction"
narrate "    • Active recon from inside the cluster"
narrate ""
narrate "  For Compliance:"
narrate "    • 7 frameworks: NIST 800-53, FedRAMP, CIS, NSA/CISA, PCI DSS, HIPAA, SOC 2"
narrate "    • Audit-ready reports with remediation YAML"
narrate "    • SARIF output for security dashboards"
narrate ""
narrate "  For Pipelines:"
narrate "    • --fail-on exit codes for deployment gates"
narrate "    • Offline mode (no API keys needed)"
narrate "    • JSON/SARIF structured output"
narrate ""
narrate "  AI-First:"
narrate "    • Claude Code MCP plugin (20 tools, agentic investigation loop)"
narrate "    • Gemini CLI integration"
narrate "    • AI reports indistinguishable from senior pentester deliverables"
echo ""

echo -e "${BOLD}${GREEN}  Demo complete. Reports saved to: $DEMO_OUTPUT/${RESET}"
echo ""
