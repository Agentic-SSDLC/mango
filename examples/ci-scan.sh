#!/bin/bash
# Generic CI/CD script for kubectl-recon
# Can be used in any CI/CD system (Jenkins, CircleCI, Travis, etc.)

set -e

# Configuration
NAMESPACE="${NAMESPACE:-production}"
OUTPUT_DIR="${OUTPUT_DIR:-./security-reports}"
DATE=$(date +%Y%m%d-%H%M%S)
FAIL_SEVERITY="${FAIL_SEVERITY:-CRITICAL}"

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
echo "Fail threshold: $FAIL_SEVERITY"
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

# Run security scan — produces SARIF, JSON, and markdown in a single pass
echo "Running security scan..."
python3 kubectl-recon.py \
    -n "$NAMESPACE" \
    --comprehensive \
    --offline-only \
    --verbose \
    --format sarif -o "$OUTPUT_DIR/results-${DATE}.sarif" \
    --format json -o "$OUTPUT_DIR/results-${DATE}.json" \
    -o "$OUTPUT_DIR/report-${DATE}.md" \
    --fail-on "$FAIL_SEVERITY"

SCAN_EXIT=$?

echo ""
echo "Reports saved to: $OUTPUT_DIR/"
echo "- SARIF:    results-${DATE}.sarif"
echo "- JSON:     results-${DATE}.json"
echo "- Markdown: report-${DATE}.md"

if [ $SCAN_EXIT -eq 2 ]; then
    echo -e "${RED}========================================"
    echo "BUILD FAILED: Findings at $FAIL_SEVERITY or above!"
    echo "========================================${NC}"
    echo ""
    echo "Review the report and fix issues before proceeding."
    echo "Report: $OUTPUT_DIR/report-${DATE}.md"
    exit 1
elif [ $SCAN_EXIT -ne 0 ]; then
    echo -e "${RED}Scan encountered an error (exit code $SCAN_EXIT)${NC}"
    exit $SCAN_EXIT
else
    echo -e "${GREEN}========================================"
    echo "Security scan PASSED!"
    echo "========================================${NC}"
fi
