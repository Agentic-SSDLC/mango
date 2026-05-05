# --pods-only Mode: Example Output

This document shows what you get when you run `kubectl recon --pods-only` with AI-enhanced pod security analysis.

## Command

```bash
kubectl recon -n production --pods-only -o pod-security-report.md
```

## Console Output

```
🔒 Running comprehensive pod security scan...
🤖 Analyzing pod security findings with Gemini AI...

======================================================================
POD SECURITY ANALYSIS REPORT (AI-Enhanced)
======================================================================

# Executive Summary

The production namespace exhibits a **CRITICAL security posture** requiring immediate
remediation. Out of 15 pods scanned, **42 security issues** were identified across
all severity levels:

- 🚨 **CRITICAL**: 3 issues (container escape vectors)
- ⚠️ **HIGH**: 8 issues (privilege escalation risks)
- ⚠️ **MEDIUM**: 18 issues (defense-in-depth gaps)
- ℹ️ **LOW**: 13 issues (best practice violations)

**Overall Risk Level: CRITICAL RISK**

The most concerning findings include privileged containers with host access, Docker
socket mounts, and multiple pods running as root. An attacker compromising any of
the 3 critical pods could achieve full host-level access and potentially pivot to
other nodes in the cluster.

---

## Critical Attack Vectors

### 1. 🚨 Privileged Container + Docker Socket = Guaranteed Host Escape

**Affected Resources:**
- `production/monitoring[prometheus]`

**The Vulnerability:**
This container runs with BOTH `privileged: true` AND mounts the Docker socket
(`/var/run/docker.sock`). This is one of the most dangerous Kubernetes
misconfigurations possible.

**Attack Path:**
1. **Initial Access**: Attacker compromises the Prometheus container (e.g., via CVE
   in Prometheus, SSRF vulnerability, or misconfigured admin API)
2. **Docker Socket Access**: Attacker uses the mounted Docker socket to communicate
   directly with the Docker daemon on the host
3. **Privileged Container Spawn**: Attacker executes:
   ```bash
   docker -H unix:///var/run/docker.sock run -it --privileged --net=host \
     --pid=host --ipc=host --volume /:/host alpine chroot /host
   ```
4. **Complete Host Takeover**: Attacker now has root shell on the underlying node
5. **Lateral Movement**: From the node, attacker can:
   - Read kubelet credentials and access K8s API as node
   - Access secrets of all pods on the node
   - Modify other containers
   - Pivot to other nodes

**Blast Radius:** ENTIRE CLUSTER

**Why It Matters:**
- No CVE exploitation needed - the misconfiguration IS the vulnerability
- Trivial to exploit (single Docker command)
- Impossible to detect with standard monitoring (looks like normal Docker API usage)
- Complete loss of container isolation

**Remediation:**

```yaml
# BEFORE (VULNERABLE):
apiVersion: v1
kind: Pod
metadata:
  name: prometheus
spec:
  containers:
  - name: prometheus
    image: prom/prometheus:latest
    securityContext:
      privileged: true
    volumeMounts:
    - name: docker-sock
      mountPath: /var/run/docker.sock
  volumes:
  - name: docker-sock
    hostPath:
      path: /var/run/docker.sock

# AFTER (SECURE):
apiVersion: v1
kind: Pod
metadata:
  name: prometheus
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    fsGroup: 65534
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: prometheus
    image: prom/prometheus:v2.45.0@sha256:abc123...  # Pin by digest
    securityContext:
      privileged: false
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
    resources:
      limits:
        memory: "2Gi"
        cpu: "1000m"
      requests:
        memory: "1Gi"
        cpu: "500m"
    # Remove Docker socket mount entirely
    # Use Kubernetes service discovery instead
```

---

### 2. 🚨 Host Network Access in API Gateway

**Affected Resources:**
- `production/api-gateway[nginx]`

**The Vulnerability:**
The API gateway pod uses `hostNetwork: true`, sharing the host's network namespace.
This means the pod can bind to any port on the host and access any network service
the host can reach.

**Attack Path:**
1. **Initial Compromise**: Attacker exploits vulnerability in nginx (e.g., CVE-2021-23017)
2. **Network Reconnaissance**: From within the container, attacker can now:
   ```bash
   # Scan localhost for services not exposed to containers
   nmap -p- localhost
   # Access kubelet API (usually 10250)
   curl -k https://localhost:10250/pods
   # Access etcd if on master node
   curl https://localhost:2379/v2/keys
   ```
3. **Service Account Token Theft**: Use kubelet API to extract service account tokens
   from other pods
4. **Lateral Movement**: Access internal services that trust the host network
5. **Traffic Interception**: Sniff all network traffic on the host

**Blast Radius:** HOST NODE + Cluster API

**Remediation:**

```yaml
# BEFORE (VULNERABLE):
spec:
  hostNetwork: true
  containers:
  - name: nginx
    ports:
    - containerPort: 80
    - containerPort: 443

# AFTER (SECURE):
spec:
  # Remove hostNetwork completely
  # Use Service with type LoadBalancer or Ingress instead
  containers:
  - name: nginx
    ports:
    - containerPort: 8080  # Non-privileged port
    - containerPort: 8443
    securityContext:
      runAsNonRoot: true
      runAsUser: 101  # nginx user
      capabilities:
        drop:
        - ALL
---
apiVersion: v1
kind: Service
metadata:
  name: api-gateway
spec:
  type: LoadBalancer  # or use Ingress
  selector:
    app: api-gateway
  ports:
  - name: http
    port: 80
    targetPort: 8080
  - name: https
    port: 443
    targetPort: 8443
```

---

### 3. 🚨 Multiple Pods Running as Root with Host PID

**Affected Resources:**
- `production/admin-pod[admin]`

**The Vulnerability:**
Pod runs with `hostPID: true` AND containers run as root (UID 0).

**Attack Path:**
1. **Compromise**: Attacker gains code execution in the admin pod
2. **Process Visibility**: Can see ALL processes on the host:
   ```bash
   ps aux  # Shows host processes, not just container
   ```
3. **Process Manipulation**: Can send signals to host processes:
   ```bash
   kill -9 <kubelet-pid>  # Crash the kubelet
   kill -STOP <critical-service>  # DoS attack
   ```
4. **Memory Inspection**: Can inspect memory of other processes:
   ```bash
   gdb -p <pid>  # Attach debugger to host process
   ```
5. **Credential Extraction**: Extract secrets from other pod processes

**Blast Radius:** HOST NODE

**Remediation:**

```yaml
# BEFORE (VULNERABLE):
spec:
  hostPID: true
  containers:
  - name: admin
    securityContext:
      runAsUser: 0

# AFTER (SECURE):
spec:
  # Remove hostPID unless absolutely necessary
  # If truly required, implement strict controls:
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    seccompProfile:
      type: Localhost
      localhostProfile: profiles/admin-restricted.json
  containers:
  - name: admin
    securityContext:
      readOnlyRootFilesystem: true
      allowPrivilegeEscalation: false
      capabilities:
        drop:
        - ALL
```

---

## Medium & Low Priority Issues

### Image Security (HIGH - 8 instances)

Multiple pods use `:latest` tags instead of pinned digests:
- Unpredictable deployments
- Supply chain risk
- Rollback difficulties

**Quick Fix**: Pin all images by SHA256 digest:
```yaml
image: myapp:v1.2.3@sha256:abc123...
```

### Missing Resource Limits (MEDIUM - 12 instances)

Pods without memory/CPU limits can:
- Consume unlimited resources (noisy neighbor)
- Cause node instability
- Enable DoS attacks

**Quick Fix**: Add resource limits to all containers:
```yaml
resources:
  limits:
    memory: "512Mi"
    cpu: "500m"
  requests:
    memory: "256Mi"
    cpu: "250m"
```

### Capabilities Not Dropped (MEDIUM - 15 instances)

Best practice is to drop all capabilities and add only required ones.

**Quick Fix**:
```yaml
securityContext:
  capabilities:
    drop:
    - ALL
```

### Missing Probes (LOW - 10 instances)

Pods without liveness/readiness probes can't be automatically restarted or removed
from load balancing when unhealthy.

---

## Defense in Depth Recommendations

**Immediate Actions (This Week):**
1. ✅ Remove all privileged containers (Critical)
2. ✅ Unmount Docker/container runtime sockets (Critical)
3. ✅ Remove hostNetwork/hostPID/hostIPC usage (Critical)
4. ✅ Add `runAsNonRoot: true` to all pods (High)
5. ✅ Drop all capabilities, add only required ones (High)

**Short-Term Actions (This Month):**
1. 📌 Pin all images by SHA256 digest
2. 📌 Add resource limits to all containers
3. 📌 Enable `readOnlyRootFilesystem` where possible
4. 📌 Set `allowPrivilegeEscalation: false` everywhere
5. 📌 Add liveness and readiness probes

**Long-Term Actions (This Quarter):**
1. 🔒 Implement Pod Security Standards (Restricted profile)
2. 🔒 Deploy OPA Gatekeeper with pod security policies
3. 🔒 Enable seccomp profiles (RuntimeDefault minimum)
4. 🔒 Implement NetworkPolicies (default deny)
5. 🔒 Deploy Falco for runtime security monitoring
6. 🔒 Regular image scanning with Trivy in CI/CD
7. 🔒 Service mesh with mTLS (Istio/Linkerd)

**Kubernetes-Native Controls:**

```yaml
# Enforce Pod Security Standards at namespace level
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
```

---

## Additional Remediation Examples

### Hardened Deployment Template

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: secure-app
spec:
  replicas: 3
  selector:
    matchLabels:
      app: secure-app
  template:
    metadata:
      labels:
        app: secure-app
    spec:
      # Pod-level security context
      securityContext:
        runAsNonRoot: true
        runAsUser: 10000
        fsGroup: 10000
        seccompProfile:
          type: RuntimeDefault
      # Disable service account token auto-mount if not needed
      automountServiceAccountToken: false

      containers:
      - name: app
        image: myapp:v1.0.0@sha256:abc123...

        # Container-level security context
        securityContext:
          privileged: false
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          runAsNonRoot: true
          runAsUser: 10000
          capabilities:
            drop:
            - ALL

        # Resource limits
        resources:
          limits:
            memory: "512Mi"
            cpu: "500m"
          requests:
            memory: "256Mi"
            cpu: "250m"

        # Health checks
        livenessProbe:
          httpGet:
            path: /healthz
            port: 8080
          initialDelaySeconds: 30
          periodSeconds: 10
        readinessProbe:
          httpGet:
            path: /ready
            port: 8080
          initialDelaySeconds: 5
          periodSeconds: 5

        # Use tmpfs for writable directories
        volumeMounts:
        - name: tmp
          mountPath: /tmp
        - name: cache
          mountPath: /app/cache

      volumes:
      - name: tmp
        emptyDir: {}
      - name: cache
        emptyDir: {}
```

---

## Appendix

### Checks Performed

This analysis was based on the following automated security checks:

✓ Privileged containers and host namespace access
✓ Running as root (UID 0) and privilege escalation
✓ Linux capabilities (dangerous capabilities added)
✓ Read-only root filesystem enforcement
✓ Image security (latest tags, digest pinning, registry trust)
✓ Resource limits and requests (CPU/memory)
✓ Liveness and readiness probes
✓ Secrets in environment variables
✓ HostPath mounts and sensitive path access
✓ Service account configuration and token mounting
✓ AppArmor, SELinux, and seccomp profiles

### Recommended Additional Tools

For comprehensive Kubernetes security, combine this analysis with:

1. **Trivy** - Container image CVE scanning
2. **Falco** - Runtime security monitoring and threat detection
3. **kube-bench** - CIS Kubernetes benchmark compliance
4. **OPA Gatekeeper** - Policy enforcement via admission control
5. **kube-hunter** - Active penetration testing
6. **Goldilocks** - Right-sizing resource requests/limits

---

**Disclaimer:** This analysis is based on pod configuration data. Runtime behavior
analysis and CVE scanning require additional tools (Falco, Trivy, etc.).

✅ Report saved to: pod-security-report.md

======================================================================
======================================================================
```

## What Makes This Different

### vs. Offline Mode (`--offline-only`)

**Offline Mode:**
```
🚨 production/monitoring[prometheus]: PRIVILEGED container
```

**Pods-Only Mode:**
```
🚨 Privileged Container + Docker Socket = Guaranteed Host Escape

Attack Path:
1. Attacker compromises Prometheus container
2. Uses Docker socket to spawn privileged container
3. Escapes to host system with root access
4. Pivots to other nodes

Remediation:
[Complete secure YAML configuration]
```

### vs. Full Audit Mode

**Full Audit:** Analyzes EVERYTHING (RBAC, network policies, secrets, etc.) - slower, more expensive

**Pods-Only Mode:** Focuses ONLY on pods - faster, cheaper, but still AI-enhanced

## Performance Comparison

| Mode | Time (15 pods) | API Tokens | Cost Estimate |
|------|----------------|------------|---------------|
| Offline | 5 seconds | 0 | $0.00 |
| **Pods-Only** | **30 seconds** | **~20K** | **~$0.02** |
| Full Audit | 2-3 minutes | ~100K+ | ~$0.10+ |

## When to Use --pods-only

✅ **Use pods-only when:**
- You want AI insights focused on container security
- You're doing weekly pod hardening reviews
- You need faster results than full audit
- You're validating pod security after deployment
- You want attack scenarios without full cluster analysis

❌ **Use full audit when:**
- You need comprehensive compliance report
- RBAC review is required
- Network policy analysis needed
- Full cluster security assessment for audit

❌ **Use offline-only when:**
- No API key available
- CI/CD pipeline (speed critical)
- Air-gapped environment
- Just need raw findings quickly
