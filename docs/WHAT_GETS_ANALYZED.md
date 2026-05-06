# What Gets Analyzed in Each Mode

This guide clearly explains what gets analyzed depending on which flags you use.

## Quick Reference Table

| Command | Pod Security Scan | Log Scanning | K8s Resources | AI Analysis | API Key |
|---------|-------------------|--------------|---------------|-------------|---------|
| `kubectl recon -n ns` | ❌ | ❌ | ✅ | ✅ | Required |
| `kubectl recon -n ns --scan-pods` | ✅ | ❌ | ✅ | ✅ | Required |
| `kubectl recon -n ns --scan-logs` | ❌ | ✅ | ✅ | ✅ | Required |
| `kubectl recon -n ns --comprehensive` ⭐ | ✅ | ✅ | ✅ | ✅ | Required |
| `kubectl recon -n ns --pods-only` | ✅ | ❌ | ❌ | ✅ | Required |
| `kubectl recon -n ns --comprehensive --offline-only` | ✅ | ✅ | ❌ | ❌ | Not needed |
| `kubectl recon -n ns --recon` | ❌ | ❌ | Limited | ❌ | Not needed |

## Detailed Breakdown

### 1. Basic Command (Resources Only)

```bash
kubectl recon -n production
```

**What Gets Analyzed:**
- ✅ **Kubernetes Resources**: Deployments, Services, ConfigMaps, Secrets (metadata only)
- ✅ **RBAC**: Roles, RoleBindings, ClusterRoles, ClusterRoleBindings
- ✅ **Network Policies**: NetworkPolicy resources
- ✅ **Service Exposure**: Services (LoadBalancer, NodePort), Ingresses, Routes
- ✅ **Custom Resources**: CRDs, ValidatingWebhooks, MutatingWebhooks
- ✅ **Events**: Warning events (CrashLoops, failures)
- ✅ **AI Analysis**: Full Gemini AI analysis of all above

**What Does NOT Get Analyzed:**
- ❌ Pod security configurations (privileged, capabilities, etc.)
- ❌ Pod logs for sensitive data
- ❌ Running container analysis

**Best For:**
- Quick resource configuration review
- RBAC audits
- Network policy analysis
- When you just need faster analysis (no pod scanning overhead)

**Example Output:**
```markdown
## RBAC Analysis
- Excessive permissions in ClusterRole 'developer'
- ClusterRoleBinding grants cluster-admin to service account

## Network Policy Gaps
- Namespace 'production' has no NetworkPolicies
- Default-allow traffic between all pods

## Service Exposure
- LoadBalancer 'api-gateway' exposes port 443 publicly
```

---

### 2. With Pod Security Scanning

```bash
kubectl recon -n production --scan-pods
```

**What Gets Analyzed:**
- ✅ Everything from basic mode PLUS:
- ✅ **Pod Security Checks** (40+ checks):
  - Privileged containers
  - Host namespace access (hostNetwork, hostPID, hostIPC)
  - Running as root
  - Privilege escalation settings
  - Linux capabilities
  - HostPath mounts
  - Image security (:latest tags, digest pinning)
  - Resource limits
  - Secrets in environment variables
  - Service account configuration
  - Security profiles (AppArmor, seccomp, SELinux)
  - Liveness/readiness probes
- ✅ **AI Analysis**: Includes attack scenarios for pod vulnerabilities

**Best For:**
- Container security audits
- Pod hardening reviews
- When you care about runtime security

**Example Output:**
```markdown
## Pod Security Issues

### CRITICAL
- Pod 'monitoring/prometheus' runs privileged with Docker socket mount
  Attack Path: Compromise container → Use Docker socket → Escape to host

### HIGH
- Pod 'api/web-server' runs as root (UID 0)
  Attack Path: Exploit application CVE → Root shell → Container escape attempt
```

---

### 3. With Log Scanning

```bash
kubectl recon -n production --scan-logs
```

**What Gets Analyzed:**
- ✅ Everything from basic mode PLUS:
- ✅ **Pod Logs** (last 50 lines by default):
  - AWS Access Keys (AKIA...)
  - Google API Keys (AIza...)
  - Private key headers (-----BEGIN PRIVATE KEY-----)
  - Generic passwords/tokens/API keys
  - Custom patterns (if --log-patterns provided)
- ✅ **AI Analysis**: Explains impact of leaked credentials

**Best For:**
- Credential leak detection
- Compliance audits (PCI, SOC2)
- After security incidents

**Example Output:**
```markdown
## Log Security Scan

⚠️ WARNING: The following pods have logs matching sensitive patterns:
- Pod 'api/backend': Matches ['AWS Access Key', 'Generic Password/Token']
- Pod 'worker/processor': Matches ['Private Key Header']

CRITICAL: Credentials are being logged in plaintext!
```

---

### 4. Comprehensive Audit (--comprehensive) ⭐

```bash
kubectl recon -n production --comprehensive
# Equivalent to:
kubectl recon -n production --scan-pods --scan-logs
```

**What Gets Analyzed:**
- ✅ **EVERYTHING**: All Kubernetes resources
- ✅ **Pod Security**: All 40+ security checks
- ✅ **Log Scanning**: Credential leak detection
- ✅ **AI Analysis**: Complete attack surface analysis

**Best For:**
- Monthly/quarterly compliance audits
- Comprehensive security assessments
- Before production deployments
- Security team reviews

**Example Output:**
```markdown
# Executive Summary
The production namespace exhibits CRITICAL security issues requiring immediate attention.

## Attack Surface Analysis
- 3 privileged containers with host access
- 2 pods with leaked AWS credentials in logs
- 5 ClusterRoleBindings with excessive permissions
- No NetworkPolicies (default-allow)

## Detailed Findings
[Combines RBAC + Pod Security + Log Leaks + Network Policy gaps]
```

---

### 5. Pods-Only Mode (Faster)

```bash
kubectl recon -n production --pods-only
```

**What Gets Analyzed:**
- ✅ **Pod Security Only**: All 40+ pod security checks
- ✅ **AI Analysis**: Focused on container security

**What Does NOT Get Analyzed:**
- ❌ RBAC, Network Policies, Secrets
- ❌ Logs
- ❌ Other Kubernetes resources

**Best For:**
- Weekly pod security reviews
- Container hardening sprints
- When you want AI insights faster/cheaper than full audit
- Post-deployment validation

**Speed & Cost:**
- ⚡ 3-5x faster than full audit
- 💰 ~80% cheaper API costs

---

### 6. Offline Mode (No AI)

```bash
kubectl recon -n production --comprehensive --offline-only --verbose
```

**What Gets Analyzed:**
- ✅ **Pod Security**: All 40+ checks (if --scan-pods or --comprehensive)
- ✅ **Logs**: Pattern matching (if --scan-logs or --comprehensive)
- ✅ **Events**: Warning events
- ✅ **Enhanced Explanations**: With --verbose flag

**What Does NOT Get Analyzed:**
- ❌ Kubernetes resources (RBAC, NetworkPolicies, etc.)
- ❌ NO AI analysis

**Best For:**
- Daily security checks
- CI/CD pipelines
- Air-gapped environments
- When API key unavailable

**Speed & Cost:**
- ⚡⚡⚡ Fastest (5-10 seconds)
- 💰 Free

---

### 7. Recon Mode (For Pentesters)

```bash
kubectl recon -n production --recon
```

**What Gets Analyzed:**
- ✅ **Exposed Services**: LoadBalancers, NodePorts (with IPs/ports)
- ✅ **HTTP Endpoints**: Ingresses, Routes (with URLs)
- ✅ **Service Accounts**: Names and secret counts
- ✅ **Secrets**: Names and types (not contents)
- ✅ **Technology Stack**: Detected from container images
- ✅ **Attack Surface**: Risk-rated summary

**What Does NOT Get Analyzed:**
- ❌ Security issues (just reconnaissance)
- ❌ NO AI analysis

**Best For:**
- Penetration testing reconnaissance
- Attack surface mapping
- Red team exercises

---

## Kubernetes Resources Analyzed (When Not Using --pods-only or --recon)

### Always Analyzed:
- Deployments, StatefulSets, DaemonSets
- Services (all types)
- ConfigMaps (truncated if large)
- Secrets (redacted data, only metadata)
- Pods (high-level info)
- Events (Warning type)

### With Cluster Permissions (no --no-cluster-scope):
- Nodes
- ClusterRoles
- ClusterRoleBindings
- ValidatingWebhookConfigurations
- MutatingWebhookConfigurations

### Namespace-Scoped:
- Roles
- RoleBindings
- ServiceAccounts
- NetworkPolicies
- Ingresses
- Routes (OpenShift)
- LimitRanges
- ResourceQuotas
- PodSecurityPolicies
- Custom Resources

### Explicitly Ignored (too noisy):
- Events (except Warning type in summary)
- Endpoints
- EndpointSlices
- ComponentStatuses
- APIServices

---

## Common Questions

**Q: What's the difference between basic mode and --comprehensive?**

| Mode | Command | What's Analyzed |
|------|---------|-----------------|
| **Basic** | `kubectl recon -n ns` | Just Kubernetes resources (RBAC, NetworkPolicies, Services, etc.) |
| **--comprehensive** | `kubectl recon -n ns --comprehensive` | Resources + Pod Security + Log Scanning |

**Q: Why would I use basic mode instead of --comprehensive?**
- Faster (no pod/log scanning)
- Cheaper (less API tokens)
- When you only care about RBAC/NetworkPolicy issues
- When pods are already hardened

**Q: Does basic mode check pod security at all?**
- It analyzes Pod resources (which containers exist, images used, etc.)
- It does NOT perform the 40+ detailed security checks
- For pod security, use --scan-pods or --comprehensive

**Q: What's included in "Kubernetes resources"?**
- Deployments, Services, ConfigMaps, Secrets (metadata)
- RBAC: Roles, RoleBindings, ClusterRoles, ClusterRoleBindings
- NetworkPolicies
- Ingresses, Routes
- Service exposure (LoadBalancer, NodePort)
- CRDs, Webhooks
- See full list above

**Q: Do I always need --comprehensive?**
- No! Use basic mode for quick RBAC/NetworkPolicy reviews
- Use --pods-only for pod-focused audits
- Use --comprehensive for comprehensive compliance audits

**Q: Can I do pod security scanning without AI?**
- Yes: `kubectl recon -n ns --scan-pods --offline-only --verbose`
- Gets raw findings + explanations
- No API key needed

---

## Recommendations by Use Case

### Daily/Weekly Security Checks
```bash
# Offline pod scan (fast, free)
kubectl recon -n prod --scan-pods --offline-only --verbose
```

### Monthly Compliance Audit
```bash
# Everything with AI analysis
kubectl recon -n prod --comprehensive -o monthly-audit.md
```

### RBAC Review
```bash
# Just resources (no pod/log scanning needed)
kubectl recon -n prod -o rbac-audit.md
```

### Container Security Sprint
```bash
# Pods only with AI (focused, faster than full audit)
kubectl recon -n prod --pods-only -o pod-hardening.md
```

### Penetration Test
```bash
# Recon mode
kubectl recon -n prod --recon -o pentest-recon.txt
```

### CI/CD Pipeline
```bash
# Offline pod scan (fast, free, fails on CRITICAL)
kubectl recon -n staging --scan-pods --offline-only -o scan.txt
```

---

## Visual Comparison

```
┌─────────────────────────────────────────────────────────────────┐
│ Basic Mode: kubectl recon -n ns                                │
├─────────────────────────────────────────────────────────────────┤
│ ✅ RBAC Analysis                                                │
│ ✅ NetworkPolicy Analysis                                       │
│ ✅ Service Exposure                                             │
│ ✅ Secrets Management (metadata)                                │
│ ✅ ConfigMaps                                                   │
│ ✅ AI Analysis                                                  │
├─────────────────────────────────────────────────────────────────┤
│ ❌ Pod Security Checks                                          │
│ ❌ Log Scanning                                                 │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│ --comprehensive Mode: kubectl recon -n ns --comprehensive ⭐ RECOMMENDED           │
├─────────────────────────────────────────────────────────────────┤
│ ✅ RBAC Analysis                                                │
│ ✅ NetworkPolicy Analysis                                       │
│ ✅ Service Exposure                                             │
│ ✅ Secrets Management                                           │
│ ✅ ConfigMaps                                                   │
│ ✅ Pod Security Checks (40+)                                    │
│ ✅ Log Scanning (credentials)                                   │
│ ✅ AI Analysis (comprehensive)                                  │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│ --pods-only Mode: kubectl recon -n ns --pods-only             │
├─────────────────────────────────────────────────────────────────┤
│ ✅ Pod Security Checks (40+)                                    │
│ ✅ AI Analysis (pod-focused)                                    │
├─────────────────────────────────────────────────────────────────┤
│ ❌ RBAC, NetworkPolicies, etc.                                  │
│ ❌ Log Scanning                                                 │
└─────────────────────────────────────────────────────────────────┘
```
