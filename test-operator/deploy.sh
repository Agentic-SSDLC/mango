#!/bin/bash
# Deploy the vulnerable test operator
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MANIFESTS="$SCRIPT_DIR/manifests"

echo "Deploying vulnerable test operator..."

oc apply -f "$MANIFESTS/namespaces.yaml"
oc apply -f "$MANIFESTS/rbac.yaml"
oc apply -f "$MANIFESTS/crd.yaml"
echo "Waiting for CRD to be established..."
oc wait --for=condition=Established crd/vulnapps.vuln.example.com --timeout=30s 2>/dev/null || sleep 5
oc apply -f "$MANIFESTS/operator.yaml"
oc apply -f "$MANIFESTS/operand.yaml"
oc apply -f "$MANIFESTS/service.yaml" 2>/dev/null || true  # Route may fail on vanilla K8s
oc apply -f "$MANIFESTS/extras.yaml" 2>/dev/null || true  # ConfigMaps, group bindings for advanced scanning

echo "Waiting for pods to be ready..."
oc wait --for=condition=Ready pod -l app=vuln-operator -n vuln-operator --timeout=120s 2>/dev/null || true
oc wait --for=condition=Ready pod/vuln-app -n vuln-workloads --timeout=120s 2>/dev/null || true

echo ""
echo "Deployed:"
oc get pods -n vuln-operator --no-headers 2>/dev/null
oc get pods -n vuln-workloads --no-headers 2>/dev/null
echo ""
echo "CRDs:"
oc get vulnapps -n vuln-workloads --no-headers 2>/dev/null || true
echo ""
echo "Vulnerable operator ready for testing."
echo ""
echo "Escalation path: User creates VulnApp CR → operator reconciles"
echo "with cluster-admin SA → creates privileged pods on user's behalf"
