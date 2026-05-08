#!/bin/bash
# Remove the vulnerable test operator and all resources
set -e

echo "Tearing down vulnerable test operator..."

oc delete vulnapps --all -n vuln-workloads --ignore-not-found 2>/dev/null || true
oc delete namespace vuln-workloads --grace-period=5 --ignore-not-found 2>/dev/null || true
oc delete namespace vuln-operator --grace-period=5 --ignore-not-found 2>/dev/null || true
oc delete clusterrolebinding vuln-operator-wildcard --ignore-not-found 2>/dev/null || true
oc delete clusterrolebinding vuln-operator-admin --ignore-not-found 2>/dev/null || true
oc delete clusterrolebinding vuln-authenticated-view --ignore-not-found 2>/dev/null || true
oc delete clusterrole vuln-operator-role --ignore-not-found 2>/dev/null || true
oc delete crd vulnapps.vuln.example.com --ignore-not-found 2>/dev/null || true

echo "Cleanup complete."
