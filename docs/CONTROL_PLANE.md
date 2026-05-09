# Control Plane Scanning

kubectl-recon checks control plane configuration and tests managed service attack scenarios that node-level tools like kube-bench can't reach on ROSA, ARO, and other managed OpenShift clusters.

## Why This Matters

On managed clusters, you can't SSH into control plane nodes or inspect etcd directly. But the control plane is still configurable via the API — audit logging, ingress TLS, proxy settings, and node scheduling are all accessible. And service account permissions to managed resources (OAuthClients, MachineConfigs, IngressControllers) create attack paths that generic scanners miss entirely.

## Control Plane Configuration Checks

### Audit Logging (K8S-SEC-083)

Checks the API server audit profile:

| Profile | Finding |
|---------|---------|
| `None` or not set | **Important** — audit logging disabled, cannot detect unauthorized access |
| `Default` | **Info** — basic metadata logging |
| `WriteRequestBodies` / `AllRequestBodies` | **Info** — detailed logging enabled |

### Ingress Controller TLS

Checks each IngressController for:
- **Default certificate** — auto-generated cert vs custom CA-signed cert
- **TLS profile** — `Old` profile allows weak ciphers and legacy TLS versions

### Proxy Configuration

Checks the cluster-wide proxy for:
- HTTP proxy without HTTPS proxy — egress may not be encrypted
- Wildcard `*` in noProxy — proxy is effectively bypassed

### Node Isolation (K8S-SEC-081, K8S-SEC-082)

Checks for workloads running on control plane nodes:
- **Workloads on master nodes** (Critical) — proximity to etcd and API server process
- **Control plane tolerations** (Important) — pods that can schedule on master/control-plane nodes
- **Wildcard tolerations** (Moderate) — pods tolerating all taints, including control plane

## Managed Service Attack Scenarios

Seven `auth can-i` checks per service account test whether SAs can abuse managed OpenShift resources for persistence or escalation:

| Attack | Resource | Impact | Rule |
|--------|----------|--------|------|
| **OAuth Client Injection** | `create oauthclients` | Inject rogue OAuth client to harvest user tokens via phishing | K8S-SEC-074 |
| **MachineConfig Tampering** | `update machineconfigs` | Plant SSH keys, cron jobs, or backdoors on nodes at next reboot | K8S-SEC-075 |
| **ClusterVersion Manipulation** | `update clusterversions` | Force cluster downgrade or redirect update channel | K8S-SEC-076 |
| **Alert Suppression** | `create silences` or `update alertmanagerconfigs` | Silence alerts during active exploitation | K8S-SEC-077 |
| **Ingress Controller Abuse** | `update ingresscontrollers` | MitM via wildcard certs or backend redirect | K8S-SEC-078 |
| **Image Registry Redirect** | `update images.config.openshift.io` | Redirect all cluster image pulls to attacker-controlled registry | K8S-SEC-079 |
| **Monitoring Injection** | `create prometheusrules` or `create servicemonitors` | Inject monitoring targets that scrape credentials from application endpoints | K8S-SEC-080 |

All checks are **read-only** (`auth can-i`). No resources are created or modified.

## Usage

```bash
# Control plane checks run automatically as part of standard scans
oc recon -n production --offline-only

# Cluster-wide — tests all SAs across all namespaces
oc recon -A --offline-only

# With operator — tests operator SAs for managed service attacks
oc recon --operator cluster-monitoring-operator --offline-only
```

Control plane scanning is part of the default check set when `rbac` checks are enabled (which they are by default). No extra flags needed.

## ROSA / ARO / Managed OpenShift

On managed platforms:
- **kube-bench can't run** — no access to control plane nodes
- **kubectl-recon fills the gap** — checks audit logging, TLS, and managed service attack surfaces via the API
- **Platform detected automatically** — infrastructure resource reveals AWS/Azure/GCP and managed control plane topology
- **Managed platform noted in reports** — scan metadata includes platform type and version

## Example Findings

```
🚨 openshift-monitoring/prometheus-k8s: SA can modify MachineConfigs
   -- plant SSH keys/cron on nodes at next reboot [K8S-SEC-075]

🚨 vuln-operator/vuln-operator-sa: SA can create OAuthClients
   -- inject rogue OAuth client to harvest user tokens [K8S-SEC-074]

⚠️  vuln-operator/vuln-operator-sa: SA can suppress Alertmanager alerts
   -- hide ongoing compromise from monitoring [K8S-SEC-077]

⚠️  Cluster: API server audit logging is disabled or not configured
   -- cannot detect unauthorized access [K8S-SEC-083]

🚨 production/app-pod: Workload running on control plane node 'master-0'
   -- proximity to etcd and API server [K8S-SEC-081]
```

## Exploitability

All managed service attack findings require `sa_token_theft` as a prerequisite — the attacker must first steal or access the specific service account token. The typical attack chain:

1. Compromise a pod (via application vulnerability)
2. Read the mounted SA token (`/var/run/secrets/kubernetes.io/serviceaccount/token`)
3. Use the token to call managed service APIs (MachineConfig, OAuthClient, etc.)
4. Achieve persistence or escalation

This is why these findings are tagged with the `compromised_pod` and `insider` attacker perspectives.
