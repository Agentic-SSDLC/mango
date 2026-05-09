# External Attack Surface Intelligence

kubectl-recon gathers external attack surface data from inside the cluster — Routes, Ingresses, NodePort/LoadBalancer services, cluster endpoints, and technology-specific unauthenticated paths. The output is designed to feed directly into external testing tools.

## What It Discovers

### Namespace-Scoped Exposure

When scanning a specific namespace (`-n NS`):

- **OpenShift Routes** — hostname, TLS termination type, backend service
- **Ingress resources** — hostnames, paths, backend services, TLS configuration
- **NodePort services** — port mappings, external access via any node IP
- **LoadBalancer services** — external IPs and ports

### Cluster-Wide Endpoints (with `-A` or `--external-surface`)

- **API server** — server URL from kubeconfig
- **Web console** — OpenShift console URL
- **OAuth server** — OAuth authorization endpoint
- **Image registry** — internal/external registry endpoint

### Technology-Specific Endpoints

For each exposed service, kubectl-recon checks for known unauthenticated paths:

| Technology | Endpoints Checked |
|-----------|------------------|
| **Prometheus** | `/api/v1/query`, `/federate`, `/metrics`, `/graph` |
| **Grafana** | `/api/dashboards`, `/api/org`, `/login` |
| **Alertmanager** | `/api/v1/alerts`, `/api/v1/silences` |
| **Kibana** | `/api/status`, `/app/kibana` |
| **ArgoCD** | `/api/v1/applications`, `/auth/login` |
| **Jenkins** | `/api/json`, `/login` |
| **Console** | `/oauth/authorize`, `/oauth/token` |

## Usage

```bash
# Namespace-scoped — only in-scope exposure
oc recon -n production --external-surface --offline-only

# Cluster-wide — all Routes, Ingresses, plus cluster endpoints
oc recon -A --external-surface --offline-only

# With full assessment (external surface auto-included with -A)
oc recon -A --offline-only -o report --format all
```

### MCP (Claude Code)

```
# Namespace-scoped
scan_external_surface(namespace="production")

# Cluster-wide with cluster endpoints
scan_external_surface(all_namespaces=True, cluster_wide=True)
```

## Tool-Ready Output

The output is formatted for direct use with external testing tools:

### Hostname List (for Nuclei, ffuf, subdomain tools)

```
prometheus-k8s-openshift-monitoring.apps.cluster.example.com
grafana-openshift-monitoring.apps.cluster.example.com
console-openshift-console.apps.cluster.example.com
oauth-openshift.apps.cluster.example.com
```

### nmap Command

```bash
nmap -sV -sC -p 443,8443,6443 \
  prometheus-k8s-openshift-monitoring.apps.cluster.example.com \
  grafana-openshift-monitoring.apps.cluster.example.com \
  console-openshift-console.apps.cluster.example.com
```

### URL List (for Burp Suite, ZAP)

```
https://prometheus-k8s-openshift-monitoring.apps.cluster.example.com/api/v1/query
https://prometheus-k8s-openshift-monitoring.apps.cluster.example.com/federate
https://grafana-openshift-monitoring.apps.cluster.example.com/api/dashboards
https://grafana-openshift-monitoring.apps.cluster.example.com/login
```

## Scope Awareness

The external surface scanner respects your scope:

- **`-n production`** — only shows Routes/Ingresses/NodePorts in `production`. Prevents junior testers from accidentally testing cluster infrastructure.
- **`-A`** — shows all namespace exposure cluster-wide. Automatically includes cluster endpoints (API server, console, OAuth).
- **`--external-surface`** — explicitly enables cluster endpoint discovery even in namespace-scoped mode.

This is intentional — on most engagements, the API server and console are managed infrastructure and out of scope unless the assessment explicitly covers them.

## Workflow

A typical external surface workflow:

```bash
# 1. Gather the surface
oc recon -A --external-surface --offline-only -o surface.md

# 2. Feed hostnames to Nuclei for vulnerability scanning
# (extract from the hostname list section of the report)

# 3. Feed URLs to Burp Suite for authenticated testing
# (extract from the URL list section)

# 4. Run nmap for service fingerprinting
# (copy the generated nmap command)

# 5. Combine external findings with internal scan results
oc recon -A --offline-only --verify --attack-paths --format all -o full-report
```

The external surface data is included in the markdown report when `--external-surface` is used, so your final report shows both the external exposure map and the internal security findings.
