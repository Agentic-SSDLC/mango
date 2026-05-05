#!/bin/bash
# Generic CI/CD script for kubectl-recon
# Can be used in any CI/CD system (Jenkins, CircleCI, Travis, etc.)

set -e

# Configuration
NAMESPACE="${NAMESPACE:-production}"
OUTPUT_DIR="${OUTPUT_DIR:-./security-reports}"
DATE=$(date +%Y%m%d-%H%M%S)
FAIL_ON_CRITICAL="${FAIL_ON_CRITICAL:-true}"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo "========================================"
echo "Kubernetes Security Scan"
echo "========================================"
echo "Namespace: $NAMESPACE"
echo "Date: $DATE"
echo "========================================"
echo ""

# Create output directory
mkdir -p "$OUTPUT_DIR"

# Check if kubectl-recon.py exists
if [ ! -f "kubectl-recon.py" ]; then
    echo "Downloading kubectl-recon.py..."
    curl -O https://raw.githubusercontent.com/yourrepo/kubectl-recon.py
    chmod +x kubectl-recon.py
fi

# Run security scan with SARIF output
echo "Running security scan..."
python3 kubectl-recon.py \
    -n "$NAMESPACE" \
    --all \
    --offline-only \
    --sarif \
    -o "$OUTPUT_DIR/results-${DATE}.sarif"

echo ""
echo "SARIF report generated: $OUTPUT_DIR/results-${DATE}.sarif"

# Generate human-readable report
echo "Generating detailed report..."
python3 kubectl-recon.py \
    -n "$NAMESPACE" \
    --all \
    --offline-only \
    --verbose \
    -o "$OUTPUT_DIR/report-${DATE}.md"

echo "Detailed report generated: $OUTPUT_DIR/report-${DATE}.md"
echo ""

# Parse SARIF and generate summary
if command -v jq &> /dev/null; then
    echo "========================================"
    echo "Scan Results Summary"
    echo "========================================"

    SARIF_FILE="$OUTPUT_DIR/results-${DATE}.sarif"

    TOTAL=$(jq '.runs[0].results | length' "$SARIF_FILE")
    CRITICAL=$(jq '[.runs[0].results[] | select(.properties.severity=="CRITICAL")] | length' "$SARIF_FILE")
    HIGH=$(jq '[.runs[0].results[] | select(.properties.severity=="HIGH")] | length' "$SARIF_FILE")
    MEDIUM=$(jq '[.runs[0].results[] | select(.properties.severity=="MEDIUM")] | length' "$SARIF_FILE")
    LOW=$(jq '[.runs[0].results[] | select(.properties.severity=="LOW")] | length' "$SARIF_FILE")

    echo "Total findings: $TOTAL"
    echo ""

    if [ "$CRITICAL" -gt 0 ]; then
        echo -e "${RED}🚨 CRITICAL: $CRITICAL${NC}"
    else
        echo -e "${GREEN}✅ CRITICAL: 0${NC}"
    fi

    if [ "$HIGH" -gt 0 ]; then
        echo -e "${YELLOW}⚠️  HIGH: $HIGH${NC}"
    else
        echo -e "${GREEN}✅ HIGH: 0${NC}"
    fi

    echo "📊 MEDIUM: $MEDIUM"
    echo "ℹ️  LOW: $LOW"
    echo ""

    # List critical issues if any
    if [ "$CRITICAL" -gt 0 ]; then
        echo "========================================"
        echo "Critical Issues Details"
        echo "========================================"
        jq -r '.runs[0].results[] | select(.properties.severity=="CRITICAL") | "- \(.ruleId): \(.message.text) (\(.locations[0].logicalLocations[0].name))"' "$SARIF_FILE"
        echo ""
    fi

    # Fail build if configured
    if [ "$FAIL_ON_CRITICAL" = "true" ] && [ "$CRITICAL" -gt 0 ]; then
        echo -e "${RED}========================================"
        echo "BUILD FAILED: Critical issues found!"
        echo "========================================${NC}"
        echo ""
        echo "Please review the security report and fix critical issues before proceeding."
        echo "Report: $OUTPUT_DIR/report-${DATE}.md"
        exit 1
    fi

    if [ "$CRITICAL" -eq 0 ] && [ "$HIGH" -eq 0 ]; then
        echo -e "${GREEN}========================================"
        echo "✅ Security scan PASSED!"
        echo "========================================${NC}"
    else
        echo -e "${YELLOW}========================================"
        echo "⚠️  Security scan completed with warnings"
        echo "========================================${NC}"
    fi
else
    echo "⚠️  jq not found. Install jq for detailed summary."
    echo "Results saved to: $OUTPUT_DIR/results-${DATE}.sarif"
fi

echo ""
echo "Reports saved to: $OUTPUT_DIR/"
echo "- SARIF: results-${DATE}.sarif"
echo "- Markdown: report-${DATE}.md"
