#!/bin/bash
# Capture real oc/kubectl responses as test fixtures
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
FIXTURES_DIR="$SCRIPT_DIR/../tests/fixtures"
mkdir -p "$FIXTURES_DIR"

echo "Capturing fixtures from live cluster..."

# Operator namespace resources
oc get pods -n vuln-operator -o json > "$FIXTURES_DIR/vuln_operator_pods.json"
oc get deployments -n vuln-operator -o json > "$FIXTURES_DIR/vuln_operator_deployments.json"
oc get serviceaccounts -n vuln-operator -o json > "$FIXTURES_DIR/vuln_operator_serviceaccounts.json"
oc get secrets -n vuln-operator -o json > "$FIXTURES_DIR/vuln_operator_secrets.json"
oc get services -n vuln-operator -o json > "$FIXTURES_DIR/vuln_operator_services.json"
oc get networkpolicies -n vuln-operator -o json > "$FIXTURES_DIR/vuln_operator_networkpolicies.json" 2>/dev/null || echo '{"items":[]}' > "$FIXTURES_DIR/vuln_operator_networkpolicies.json"
oc get namespace vuln-operator -o json > "$FIXTURES_DIR/vuln_operator_namespace.json"

# Operand namespace resources
oc get pods -n vuln-workloads -o json > "$FIXTURES_DIR/vuln_workloads_pods.json"
oc get services -n vuln-workloads -o json > "$FIXTURES_DIR/vuln_workloads_services.json"
oc get secrets -n vuln-workloads -o json > "$FIXTURES_DIR/vuln_workloads_secrets.json"
oc get serviceaccounts -n vuln-workloads -o json > "$FIXTURES_DIR/vuln_workloads_serviceaccounts.json"
oc get networkpolicies -n vuln-workloads -o json > "$FIXTURES_DIR/vuln_workloads_networkpolicies.json" 2>/dev/null || echo '{"items":[]}' > "$FIXTURES_DIR/vuln_workloads_networkpolicies.json"
oc get namespace vuln-workloads -o json > "$FIXTURES_DIR/vuln_workloads_namespace.json"

# Cluster-scoped resources
oc get clusterrolebindings -o json > "$FIXTURES_DIR/clusterrolebindings.json"
oc get clusterroles -o json > "$FIXTURES_DIR/clusterroles.json"
oc get rolebindings -A -o json > "$FIXTURES_DIR/rolebindings.json"
oc get deployments -A -o json > "$FIXTURES_DIR/all_deployments.json"

# Routes (OpenShift)
oc get routes -n vuln-workloads -o json > "$FIXTURES_DIR/vuln_workloads_routes.json" 2>/dev/null || echo '{"items":[]}' > "$FIXTURES_DIR/vuln_workloads_routes.json"

# CRDs and CRs
oc get crd vulnapps.vuln.example.com -o json > "$FIXTURES_DIR/vuln_crd.json" 2>/dev/null || echo '{}' > "$FIXTURES_DIR/vuln_crd.json"
oc get vulnapps -n vuln-workloads -o json > "$FIXTURES_DIR/vuln_workloads_vulnapps.json" 2>/dev/null || echo '{"items":[]}' > "$FIXTURES_DIR/vuln_workloads_vulnapps.json"

# Events
oc get events -n vuln-operator --field-selector type=Warning -o json > "$FIXTURES_DIR/vuln_operator_events.json" 2>/dev/null || echo '{"items":[]}' > "$FIXTURES_DIR/vuln_operator_events.json"

echo "Fixtures saved to $FIXTURES_DIR/"
ls -la "$FIXTURES_DIR/"
