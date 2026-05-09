#!/bin/bash
# Feature test script for kubectl-recon
# Requires: authenticated oc/kubectl session, Python 3.7+
# Optional: GEMINI_API_KEY for AI tests, mcp package for MCP tests

set -e
SCRIPT="python3 kubectl-recon.py"
NS="${1:-openshift-monitoring}"
OPERATOR="${2:-cluster-monitoring-operator}"
OUTDIR="/tmp/recon-tests"
PASS=0
FAIL=0
SKIP=0

mkdir -p "$OUTDIR"

run_test() {
    local name="$1"
    local cmd="$2"
    local check="$3"
    printf "%-50s " "$name"
    if eval "$cmd" > "$OUTDIR/$name.out" 2>&1; then
        if [ -n "$check" ]; then
            if eval "$check" > /dev/null 2>&1; then
                echo "PASS"
                PASS=$((PASS + 1))
            else
                echo "FAIL (check)"
                FAIL=$((FAIL + 1))
            fi
        else
            echo "PASS"
            PASS=$((PASS + 1))
        fi
    else
        local exit_code=$?
        if [ "$exit_code" -eq 2 ] && echo "$name" | grep -q "fail-on"; then
            echo "PASS (exit 2)"
            PASS=$((PASS + 1))
        else
            echo "FAIL (exit $exit_code)"
            FAIL=$((FAIL + 1))
        fi
    fi
}

skip_test() {
    local name="$1"
    local reason="$2"
    printf "%-50s SKIP (%s)\n" "$name" "$reason"
    SKIP=$((SKIP + 1))
}

echo "========================================"
echo "kubectl-recon Feature Tests"
echo "========================================"
echo "Namespace: $NS"
echo "Operator:  $OPERATOR"
echo "Output:    $OUTDIR"
echo "========================================"
echo ""

# --- Core Scanning ---
echo "--- Core Scanning ---"
run_test "default-scan" \
    "$SCRIPT -n $NS --offline-only --format json -o $OUTDIR/default.json" \
    "python3 -c \"import json; d=json.load(open('$OUTDIR/default.json')); assert d['summary']['total'] > 0\""

run_test "format-all" \
    "$SCRIPT -n $NS --offline-only --format all -o $OUTDIR/all" \
    "test -f $OUTDIR/all.md && test -f $OUTDIR/all.json && test -f $OUTDIR/all.sarif"

run_test "format-sarif-stdout" \
    "$SCRIPT -n $NS --offline-only --format sarif --checks pods 2>/dev/null" \
    "python3 -c \"import json; d=json.loads(open('$OUTDIR/format-sarif-stdout.out').read()); assert 'runs' in d\""

run_test "format-json-stdout" \
    "$SCRIPT -n $NS --offline-only --format json --checks pods 2>/dev/null" \
    "python3 -c \"import json; d=json.loads(open('$OUTDIR/format-json-stdout.out').read()); assert 'findings' in d\""

# --- Checks/Skip ---
echo ""
echo "--- Checks & Skip ---"
run_test "checks-pods-only" \
    "$SCRIPT -n $NS --offline-only --checks pods --format json -o $OUTDIR/pods-only.json" \
    "python3 -c \"import json; d=json.load(open('$OUTDIR/pods-only.json')); rules=set(f['rule_id'] for f in d['findings']); assert 'K8S-SEC-011' not in rules\""

run_test "checks-rbac-only" \
    "$SCRIPT -n $NS --offline-only --checks rbac --format json -o $OUTDIR/rbac-only.json"

run_test "skip-logs" \
    "$SCRIPT -n $NS --offline-only --skip logs --format json -o $OUTDIR/skip-logs.json"

run_test "checks-invalid" \
    "$SCRIPT -n $NS --checks invalid 2>&1 || true" \
    "grep -q 'Unknown check' $OUTDIR/checks-invalid.out"

run_test "checks-skip-mutual-exclusive" \
    "$SCRIPT -n $NS --checks pods --skip logs 2>&1 || true" \
    "grep -q 'mutually exclusive' $OUTDIR/checks-skip-mutual-exclusive.out"

# --- Pipeline ---
echo ""
echo "--- Pipeline ---"
run_test "fail-on-critical" \
    "$SCRIPT -n $NS --offline-only --fail-on CRITICAL --format json -o $OUTDIR/failon.json"

run_test "version" \
    "$SCRIPT --version"

# --- Operator ---
echo ""
echo "--- Operator Scanning ---"
run_test "list-operators" \
    "$SCRIPT --list-operators" \
    "grep -q 'DEPLOYMENT' $OUTDIR/list-operators.out"

run_test "list-operators-ns" \
    "$SCRIPT --list-operators -n $NS" \
    "grep -q '$OPERATOR' $OUTDIR/list-operators-ns.out"

run_test "operator-scan" \
    "$SCRIPT --operator $OPERATOR --offline-only --format json -o $OUTDIR/operator.json" \
    "python3 -c \"import json; d=json.load(open('$OUTDIR/operator.json')); assert d['summary']['total'] > 0\""

run_test "operator-target-brief" \
    "$SCRIPT --operator $OPERATOR --offline-only --target-brief --format json -o $OUTDIR/op-brief.json"

# --- Verification & Attack Paths ---
echo ""
echo "--- Verification & Attack Paths ---"
run_test "verify" \
    "$SCRIPT -n $NS --offline-only --verify --format json -o $OUTDIR/verify.json" \
    "python3 -c \"import json; d=json.load(open('$OUTDIR/verify.json')); assert any(f.get('verification_status') for f in d['findings'])\""

run_test "attack-paths" \
    "$SCRIPT -n $NS --offline-only --attack-paths --format json -o $OUTDIR/paths.json" \
    "python3 -c \"import json; d=json.load(open('$OUTDIR/paths.json')); assert 'attack_paths' in d\""

run_test "verify-and-paths" \
    "$SCRIPT -n $NS --offline-only --verify --attack-paths --format json -o $OUTDIR/both.json"

# --- Target Brief ---
echo ""
echo "--- Target Brief ---"
run_test "target-brief" \
    "$SCRIPT -n $NS --offline-only --target-brief -o $OUTDIR/brief.md" \
    "grep -q 'OPERATOR.*CLUSTER TESTING' $OUTDIR/brief.md"

# --- Active Recon ---
echo ""
echo "--- Active Recon ---"
run_test "active-recon-dry-run" \
    "$SCRIPT -n default --active-recon --dry-run --offline-only" \
    "grep -q 'DRY RUN' $OUTDIR/active-recon-dry-run.out"

run_test "active-recon-live" \
    "$SCRIPT -n default --active-recon --offline-only --checks active --format json -o $OUTDIR/active.json" \
    "python3 -c \"import json; d=json.load(open('$OUTDIR/active.json')); assert d['summary']['total'] >= 0\""

# --- MCP Server ---
echo ""
echo "--- MCP Server ---"
if python3 -c "import mcp" 2>/dev/null; then
    run_test "mcp-tools-register" \
        "python3 -c \"from mcp_server import mcp; assert len(mcp._tool_manager._tools) >= 20, f'Expected 20+ tools, got {len(mcp._tool_manager._tools)}'\""

    run_test "mcp-scan-pods" \
        "python3 -c \"import json; from mcp_server import scan_pods; r=json.loads(scan_pods(namespace='$NS')); assert r['data']['total_findings'] > 0\""

    run_test "mcp-scan-rbac" \
        "python3 -c \"import json; from mcp_server import scan_rbac; r=json.loads(scan_rbac(namespace='$NS')); assert r['tool'] == 'scan_rbac'\""

    run_test "mcp-analyze" \
        "python3 -c \"import json; from mcp_server import analyze; r=json.loads(analyze(namespace='$NS')); assert 'analysis_framework' in r['data']; assert 'attack_paths' in r['data']\""

    run_test "mcp-verify" \
        "python3 -c \"
import json
from mcp_server import scan_pods, verify
r = json.loads(scan_pods(namespace='$NS'))
findings = json.dumps(r['data']['findings'][:5])
v = json.loads(verify(findings_json=findings))
assert 'verified_findings' in v['data']
\""

    run_test "mcp-scan-operator" \
        "python3 -c \"import json; from mcp_server import scan_operator; r=json.loads(scan_operator(operator_name='$OPERATOR')); assert r['data']['operator']['blast_radius']\""
else
    skip_test "mcp-tools" "mcp package not installed"
fi

# --- Gemini AI ---
echo ""
echo "--- Gemini AI ---"
if [ -n "$GEMINI_API_KEY" ]; then
    run_test "gemini-ai-scan" \
        "$SCRIPT -n $NS --checks pods -o $OUTDIR/gemini.md" \
        "test -s $OUTDIR/gemini.md"
else
    skip_test "gemini-ai-scan" "GEMINI_API_KEY not set"
fi

# --- Summary ---
echo ""
echo "========================================"
echo "Results: $PASS passed, $FAIL failed, $SKIP skipped"
echo "Output:  $OUTDIR/"
echo "========================================"

if [ "$FAIL" -gt 0 ]; then
    exit 1
fi
