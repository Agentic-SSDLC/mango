#!/usr/bin/env bash
#
# Record individual feature demos as asciinema .cast files.
#
# Prerequisites:
#   - asciinema installed (pip install asciinema)
#   - agg installed for GIF conversion (brew install agg / cargo install agg)
#   - oc authenticated to a cluster with vuln-operator deployed
#   - GEMINI_API_KEY set (for AI demo)
#
# Usage:
#   ./demo/record.sh              # Record all demos
#   ./demo/record.sh operator     # Record just the operator demo
#   ./demo/record.sh --gif        # Record all + convert to GIF
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
RECORDINGS_DIR="$SCRIPT_DIR/recordings"
DEMO_OUTPUT="$SCRIPT_DIR/output"
CONVERT_GIF=false
TARGET="${1:-all}"

if [[ "$TARGET" == "--gif" ]]; then
    CONVERT_GIF=true
    TARGET="all"
fi

mkdir -p "$RECORDINGS_DIR" "$DEMO_OUTPUT"

# Check prerequisites
check_prereqs() {
    if ! command -v asciinema &>/dev/null; then
        echo "Error: asciinema not installed. Run: pip install asciinema"
        exit 1
    fi
    if ! oc whoami &>/dev/null; then
        echo "Error: not logged into a cluster"
        exit 1
    fi
    if ! oc get ns vuln-operator &>/dev/null; then
        echo "Deploying vulnerable operator..."
        bash "$PROJECT_DIR/test-operator/deploy.sh"
    fi
}

# Record a single demo
# Args: name, title, script_function
record_demo() {
    local name="$1"
    local title="$2"
    local cast_file="$RECORDINGS_DIR/${name}.cast"

    echo ""
    echo "=== Recording: $title ==="
    echo "    Output: $cast_file"

    asciinema rec "$cast_file" \
        --title "$title" \
        --idle-time-limit 6 \
        --command "bash $SCRIPT_DIR/scenes/${name}.sh" \
        --overwrite

    echo "    Done: $(du -h "$cast_file" | cut -f1)"

    if $CONVERT_GIF && command -v agg &>/dev/null; then
        local gif_file="$RECORDINGS_DIR/${name}.gif"
        echo "    Converting to GIF: $gif_file"
        agg "$cast_file" "$gif_file" --theme monokai --cols 100 --rows 30
    fi
}

# ============================================================================
# Individual scene scripts (written to demo/scenes/)
# ============================================================================

mkdir -p "$SCRIPT_DIR/scenes"

# --- Scene: Operator Discovery & Scan ---
cat > "$SCRIPT_DIR/scenes/01-operator-scan.sh" << 'SCENE'
#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/../.."

echo ""
echo "# Discover operators in the cluster"
echo ""
sleep 3

python kubectl-recon.py --list-operators 2>/dev/null | head -15

sleep 5
echo ""
echo "# Scan vuln-operator -- discovers scope, maps RBAC, scans all namespaces"
echo ""
sleep 3

python kubectl-recon.py --operator vuln-operator --offline-only 2>&1 | head -50

sleep 6
echo ""
echo "# 50+ findings across 2 namespaces, all from one command"
sleep 5
SCENE

# --- Scene: Structured Report ---
cat > "$SCRIPT_DIR/scenes/02-report.sh" << 'SCENE'
#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/../.."
OUTPUT="demo/output/demo-report"

echo ""
echo "# Generate structured report with verification and attack paths"
echo ""
sleep 3

python kubectl-recon.py --operator vuln-operator --offline-only \
    --verify --attack-paths \
    -o "$OUTPUT" --format all 2>&1 | tail -10

sleep 4
echo ""
echo "# Three output formats generated:"
ls -la ${OUTPUT}.*

sleep 5
echo ""
echo "# Executive Summary:"
echo ""
sed -n '/## Executive Summary/,/## Detailed Findings/p' "${OUTPUT}.md" | head -20

sleep 8
echo ""
echo "# Each finding includes description, attack scenario, remediation YAML,"
echo "# and compliance references (NIST 800-53, FedRAMP, CIS)"
sleep 5
SCENE

# --- Scene: Active Recon ---
cat > "$SCRIPT_DIR/scenes/03-active-recon.sh" << 'SCENE'
#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/../.."

echo ""
echo "# Active recon: deploy ephemeral pod to test real exploitability"
echo ""
sleep 3

echo "# Dry run first -- see what checks will run:"
echo ""
python kubectl-recon.py --operator vuln-operator --checks active \
    --dry-run --offline-only 2>/dev/null | head -15

sleep 6
echo ""
echo "# Now run for real:"
echo ""
sleep 2

python kubectl-recon.py --operator vuln-operator --checks active \
    --offline-only 2>&1 | grep -E '🎯|✅|⚠️|🚨|Deploying|Waiting|Running|Cleaning|Check|ACTIVE' | head -20

sleep 6
echo ""
echo "# Real network tests from inside the cluster -- not theoretical"
sleep 5
SCENE

# --- Scene: AI-Enhanced Report ---
cat > "$SCRIPT_DIR/scenes/04-ai-report.sh" << 'SCENE'
#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/../.."
OUTPUT="demo/output/ai-report.md"

echo ""
echo "# AI-enhanced report -- Gemini 2.5 Pro analyzes findings + raw resources"
echo ""
sleep 3

if [[ -z "${GEMINI_API_KEY:-}" ]]; then
    echo "# (Using pre-generated sample -- set GEMINI_API_KEY for live demo)"
    echo ""
    sleep 2
    head -80 examples/sample-reports/07-gemini-ai-report.md | tail -65
else
    python kubectl-recon.py --operator vuln-operator -o "$OUTPUT" 2>&1 | tail -5
    sleep 3
    echo ""
    head -80 "$OUTPUT" | tail -65
fi

sleep 8
echo ""
echo "# Resource-specific attack scenarios, compliance references, remediation YAML"
echo "# -- reads like a professional pentest deliverable"
sleep 5
SCENE

# --- Scene: Agentic Pentesting (the showstopper) ---
cat > "$SCRIPT_DIR/scenes/05-agentic.sh" << 'SCENE'
#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/../.."

echo ""
echo "# Agentic Penetration Testing with Claude Code"
echo ""
echo "# kubectl-recon is an MCP plugin with 20 tools."
echo "# Claude acts as the pentester -- iterating to build the best report."
echo ""
sleep 5

echo "# The agentic workflow:"
echo ""
echo "  1. Claude calls analyze(operator_name='vuln-operator')"
echo "     -> Gets structured findings + compliance context + analysis framework"
echo ""
sleep 4
echo "  2. Claude reviews findings, identifies Critical/Important risks"
echo "     -> Decides which findings need verification"
echo ""
sleep 4
echo "  3. Claude calls verify(findings_json)"
echo "     -> Findings tagged CONFIRMED or POTENTIAL using oc auth can-i"
echo ""
sleep 4
echo "  4. Claude calls active_recon(namespace='vuln-operator')"
echo "     -> Deploys ephemeral pod, tests metadata service, egress, cross-namespace"
echo ""
sleep 4
echo "  5. Claude produces the final report:"
echo "     -> CONFIRMED findings with evidence"
echo "     -> Resource-specific attack scenarios"
echo "     -> Remediation YAML for each finding"
echo "     -> NIST 800-53 / FedRAMP compliance mapping"
echo ""
sleep 5

echo "# Available MCP tools:"
echo ""
python -c "
from mcp_server import mcp
tools = mcp._tool_manager._tools
for name in sorted(tools.keys()):
    desc = (tools[name].description or '').split('.')[0]
    print(f'  {name:<20} {desc}')
" 2>/dev/null || echo "  (20 tools: analyze, verify, active_recon, scan_operator, scan_tenant_isolation, ...)"

sleep 6
echo ""
echo "# To try it:"
echo "#   claude mcp add kubectl-recon -- python mcp_server.py"
echo "#   'Analyze vuln-operator and produce a security audit report'"
echo ""
echo "# Claude iterates autonomously -- verify, active recon, final report"
echo "# The result is indistinguishable from a senior pentester's deliverable"
sleep 5
SCENE

# --- Scene: Pipeline Integration ---
cat > "$SCRIPT_DIR/scenes/06-pipeline.sh" << 'SCENE'
#!/usr/bin/env bash
cd "$(dirname "$0")/../.."

echo ""
echo "# CI/CD Pipeline Integration"
echo ""
sleep 3

echo "# Gate deployments on security findings:"
echo ""
echo '$ python kubectl-recon.py -n vuln-operator --offline-only --fail-on CRITICAL --checks pods'
echo ""
sleep 3
python kubectl-recon.py -n vuln-operator --offline-only --fail-on CRITICAL --checks pods 2>/dev/null || true
echo ""
echo "# Exit code 2 = CRITICAL findings found = deployment blocked"

sleep 5
echo ""
echo "# Output formats for security dashboards:"
echo ""
echo "  --format markdown   Pentest-quality report"
echo "  --format json       Structured data for automation"
echo "  --format sarif      GitHub/GitLab security dashboard integration"
echo "  --format all        All three with one command"
echo ""
echo "# No API keys needed in CI/CD -- runs fully offline"
sleep 5
SCENE

# --- Scene: Target Brief ---
cat > "$SCRIPT_DIR/scenes/07-target-brief.sh" << 'SCENE'
#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/../.."

echo ""
echo "# Penetration Testing Target Brief"
echo ""
echo "# Generate target-specific testing guidance for pentesters:"
echo ""
sleep 3

python kubectl-recon.py --operator vuln-operator --offline-only --target-brief --checks pods 2>/dev/null \
    | grep -A 2 "Exposed Services\|NodePort\|Route\|Service Account\|Testing Guidance\|Attack Surface" \
    | head -25

sleep 6
echo ""
echo "# Every command references actual cluster resources -- not generic checklists"
sleep 5
SCENE

# --- Scene: README highlight reel ---
cat > "$SCRIPT_DIR/scenes/00-highlight.sh" << 'SCENE'
#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/../.."

echo ""
echo "  kubectl-recon: AI-First OpenShift/Kubernetes Security Scanner"
echo ""
sleep 4

echo "# Scan an operator -- discovers scope automatically"
echo '$ oc recon --operator vuln-operator --verify --attack-paths -o report --format all'
echo ""
sleep 3

python kubectl-recon.py --operator vuln-operator --offline-only --verify --attack-paths 2>&1 \
    | grep -E "Discovering|Scanning|SCAN COMPLETE|findings|CONFIRMED|attack path" | head -8

sleep 6
echo ""
echo "# 88 SARIF rules | 7 compliance frameworks | AI-enhanced reports"
echo "# Active recon | Attack path chaining | Pipeline gating (--fail-on)"
echo ""
echo "# Works as: oc plugin | Claude Code MCP plugin | Gemini CLI | Standalone"
sleep 5
SCENE

chmod +x "$SCRIPT_DIR/scenes/"*.sh

# ============================================================================
# Recording execution
# ============================================================================

check_prereqs

case "$TARGET" in
    all)
        record_demo "00-highlight"    "kubectl-recon: Highlight Reel"
        record_demo "01-operator-scan" "Operator Discovery & Scanning"
        record_demo "02-report"        "Structured Security Report"
        record_demo "03-active-recon"  "Active In-Cluster Reconnaissance"
        record_demo "04-ai-report"     "AI-Enhanced Security Report"
        record_demo "05-agentic"       "Agentic Pentesting with Claude"
        record_demo "06-pipeline"      "CI/CD Pipeline Integration"
        record_demo "07-target-brief"  "Penetration Testing Target Brief"
        ;;
    highlight)  record_demo "00-highlight"     "kubectl-recon: Highlight Reel" ;;
    operator)   record_demo "01-operator-scan"  "Operator Discovery & Scanning" ;;
    report)     record_demo "02-report"         "Structured Security Report" ;;
    recon)      record_demo "03-active-recon"   "Active In-Cluster Reconnaissance" ;;
    ai)         record_demo "04-ai-report"      "AI-Enhanced Security Report" ;;
    agentic)    record_demo "05-agentic"        "Agentic Pentesting with Claude" ;;
    pipeline)   record_demo "06-pipeline"       "CI/CD Pipeline Integration" ;;
    brief)      record_demo "07-target-brief"   "Penetration Testing Target Brief" ;;
    *)
        echo "Usage: $0 [all|highlight|operator|report|recon|ai|agentic|pipeline|brief] [--gif]"
        exit 1
        ;;
esac

echo ""
echo "=== Recordings complete ==="
ls -la "$RECORDINGS_DIR/"*.cast 2>/dev/null
echo ""

if $CONVERT_GIF; then
    echo "=== GIFs ==="
    ls -la "$RECORDINGS_DIR/"*.gif 2>/dev/null
    echo ""
    echo "Add to README: ![Demo](demo/recordings/00-highlight.gif)"
fi
