# Multi-Operator Security Assessment

## Scan Metadata

| Field | Value |
|-------|-------|
| Scanner | mango v1.5.0 |
| Scan Start | 2026-05-11T16:04:21Z |
| Scan End | 2026-05-11T16:05:01Z |
| Platform | OpenShift (ROSA) 4.19.30 |
| Kubernetes Version | 1.32 |
| Nodes | 2 |
| Scope | namespace: default |
| Arguments | `--scan-all-operators --offline-only -o examples/sample-reports/03-multi-operator-assessment --format all` |

## Multi-Operator Attack Surface

**10 operators profiled**

### Operator Census

| Operator | Namespace | SA | Blast Radius | CRDs | Namespaces |
|----------|-----------|-----|-------------|------|-----------|
| console-operator | openshift-console-operator | console-operator | **LOW** | 0 | 1 |
| insights-operator | openshift-insights | operator | **LOW** | 0 | 1 |
| prometheus-operator-admission-webhook | openshift-monitoring | prometheus-operator-admission-webhook | **LOW** | 0 | 1 |
| cluster-samples-operator | openshift-cluster-samples-operator | cluster-samples-operator | **CRITICAL** | 0 | 1 |
| deployment-validation-operator | openshift-deployment-validation-operator | deployment-validation-operator | **CRITICAL** | 0 | 1 |
| kube-storage-version-migrator-operator | openshift-kube-storage-version-migrator-operator | kube-storage-version-migrator-operator | **CRITICAL** | 0 | 1 |
| cluster-monitoring-operator | openshift-monitoring | cluster-monitoring-operator | **CRITICAL** | 0 | 1 |
| prometheus-operator | openshift-monitoring | prometheus-operator | **CRITICAL** | 0 | 1 |
| service-ca-operator | openshift-service-ca-operator | service-ca-operator | **CRITICAL** | 0 | 1 |
| vuln-operator | vuln-operator | vuln-operator-sa | **CRITICAL** | 1 | 2 |

### Cross-Operator Attack Chains

- 🚨 Cross-operator: kube-storage-version-migrator-operator SA 'kube-storage-version-migrator-operator' can CREATE VulnApp CRs owned by vuln-operator -- Compromising kube-storage-version-migrator-operator enables manipulation of vuln-operator
- 🚨 Cross-operator: service-ca-operator SA 'service-ca-operator' can CREATE VulnApp CRs owned by vuln-operator -- Compromising service-ca-operator enables manipulation of vuln-operator
- ⚠️  Cross-operator: kube-storage-version-migrator-operator SA 'kube-storage-version-migrator-operator' can UPDATE VulnApp CRs owned by vuln-operator
- ⚠️  Cross-operator: service-ca-operator SA 'service-ca-operator' can UPDATE VulnApp CRs owned by vuln-operator
- ⚠️  Multiple operators with CRITICAL blast radius: cluster-samples-operator, deployment-validation-operator, kube-storage-version-migrator-operator, cluster-monitoring-operator, prometheus-operator, service-ca-operator, vuln-operator -- Compromising any one gives cluster-admin access to all others
