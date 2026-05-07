# SECURITY SCAN RESULTS

## Scan Metadata

| Field | Value |
|-------|-------|
| Scanner | kubectl-recon v1.1.0 |
| Scan Start | 2026-05-07T09:39:59Z |
| Scan End | 2026-05-07T09:40:05Z |
| Cluster Version | 1.34 |
| Nodes | 2 |
| Scope | namespace: vuln-operator |
| Arguments | `-n vuln-operator --offline-only --verbose --verify --attack-paths --format all -o examples/sample-reports/08-namespace-verbose` |

--- OFFLINE POD SECURITY SCAN ---
Scanned 1 of 1 pods. Found 21 potential security issues:


### CRITICAL (5 issues)
🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Uses HOST NETWORK - Pod can access host's network stack and sniff traffic
🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Uses HOST PID namespace - Can see and kill processes on the host
🚨 vuln-operator/vuln-operator-8484cbd976-p2552[operator]: PRIVILEGED container - Has full access to host devices and can break container isolation
🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Mounts SENSITIVE host path '/' - Can access/modify critical host files
🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Mounts SENSITIVE host path '/etc' - Can access/modify critical host files

### HIGH (5 issues)
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Running as ROOT (UID 0) - Compromise could lead to container escape
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Privilege escalation ALLOWED - Process can gain more privileges than parent
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Using ':latest' or untagged image 'alpine:latest' - Unpredictable and irreproducible deployments
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Potentially sensitive env var 'DB_PASSWORD' set as plain value - Use secrets instead
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Potentially sensitive env var 'API_TOKEN' set as plain value - Use secrets instead

### MEDIUM (3 issues)
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Capabilities not dropped - Consider dropping ALL and adding only required ones
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Image 'alpine:latest' not pinned by digest - Tags can be overwritten
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: No resource LIMITS set - Can consume unlimited CPU/memory (DoS risk)

### LOW (7 issues)
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Root filesystem is WRITABLE - Increases attack surface
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: imagePullPolicy 'IfNotPresent' on mutable tag - May run stale image
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: No resource REQUESTS set - Scheduler cannot make optimal placement decisions
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: No liveness probe - Kubernetes cannot detect and restart unhealthy containers
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: No readiness probe - May receive traffic before ready
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552: Service account token auto-mounted - Disable if pod doesn't need K8s API access
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552: No AppArmor profile specified - Consider adding for additional security

### INFO (1 issues)
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552: No SELinux context specified

--- CHECKS PERFORMED ---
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

(Note: This offline scan checks pod configurations. Runtime behavior analysis requires additional tools.)

--- NETWORK POLICY SCAN ---
1 network policy issue(s)

--- OPENSHIFT SCC SCAN ---
SCC usage: node-exporter(1)
Found 1 permissive SCC issue(s)

--- RBAC SCAN ---
Checked 4 service accounts, 2 cluster role bindings
Found 3 RBAC issue(s)



--- DETAILED FINDING EXPLANATIONS ---


### CRITICAL Severity Issues

🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Uses HOST NETWORK - Pod can access host's network stack and sniff traffic
  ℹ️  Why this matters: Pod shares host's network namespace and can bind to any port
  💥 Potential impact: Network sniffing, access to host services, bypass network policies
  🎯 Attack technique: Scan localhost for services, access kubelet API on port 10250, sniff traffic
  ✅ Quick fix: Remove hostNetwork: true. Use Service type LoadBalancer or Ingress instead
  📋 Compliance:
     - NIST 800-53: Boundary Protection (https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-7/)
     - NIST 800-53: Least Functionality (https://csf.tools/reference/nist-sp-800-53/r5/cm/cm-7/)
     - NIST 800-53: Boundary Protection: Deny by Default / Allow by Exception (https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-7/sc-7-5/)
     - NIST 800-53: Information Flow Enforcement (https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-4/)

🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Uses HOST PID namespace - Can see and kill processes on the host
  ℹ️  Why this matters: Pod can see and manipulate all host processes
  💥 Potential impact: Process manipulation, credential theft from other containers, DoS
  🎯 Attack technique: Kill critical processes, inspect memory of other containers, extract secrets
  ✅ Quick fix: Remove hostPID: true unless absolutely necessary for monitoring/debugging
  📋 Compliance:
     - NIST 800-53: Process Isolation (https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-39/)
     - NIST 800-53: Access Enforcement (https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-3/)
     - NIST 800-53: Least Privilege (https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/)

🚨 vuln-operator/vuln-operator-8484cbd976-p2552[operator]: PRIVILEGED container - Has full access to host devices and can break container isolation
  ℹ️  Why this matters: Privileged containers have access to all host devices and can bypass security controls
  💥 Potential impact: Container escape, host compromise, access to all node resources
  🎯 Attack technique: Use --privileged access to load kernel modules, access raw disks, or escape to host
  ✅ Quick fix: Remove privileged: true. Use capabilities instead of full privileged access
  📋 Compliance:
     - NIST 800-53: Least Functionality (https://csf.tools/reference/nist-sp-800-53/r5/cm/cm-7/)
     - NIST 800-53: Process Isolation (https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-39/)
     - NIST 800-53: Least Privilege: Log Use of Privileged Functions (https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/ac-6-9/)
     - NIST 800-53: Least Privilege: Prohibit Non-Privileged Users from Executing Privileged Functions (https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/ac-6-10/)

🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Mounts SENSITIVE host path '/' - Can access/modify critical host files
  ℹ️  Why this matters: Direct access to host filesystem breaks container isolation
  💥 Potential impact: Read/modify host files, escape container, persist malware
  🎯 Attack technique: Modify /etc/crontab, read /etc/shadow, write to /root/.ssh/authorized_keys
  ✅ Quick fix: Use Persistent Volumes instead. If required, mount as readOnly
  📋 Compliance:
     - NIST 800-53: Information in Shared System Resources (https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-4/)
     - NIST 800-53: Process Isolation (https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-39/)
     - NIST 800-53: Protection of Information at Rest (https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-28/)
     - NIST 800-53: Access Enforcement (https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-3/)

🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Mounts SENSITIVE host path '/etc' - Can access/modify critical host files

🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Using SCC 'node-exporter' - Grants full host access and elevated privileges

🚨 vuln-operator/vuln-operator-sa: SA bound to cluster-admin via ClusterRoleBinding 'vuln-operator-admin' - Full cluster access


### HIGH Severity Issues

⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Running as ROOT (UID 0) - Compromise could lead to container escape
  ℹ️  Why this matters: Container runs as root (UID 0), increasing impact of compromise
  💥 Potential impact: Easier privilege escalation, more capabilities by default
  🎯 Attack technique: Exploit CVE in application, gain root shell, attempt container escape
  ✅ Quick fix: Set runAsUser to non-zero value (e.g., 10000). Use runAsNonRoot: true
  📋 Compliance:
     - NIST 800-53: Least Privilege (https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/)
     - NIST 800-53: Least Functionality (https://csf.tools/reference/nist-sp-800-53/r5/cm/cm-7/)
     - NIST 800-53: Least Privilege: Non-Privileged Access for Nonsecurity Functions (https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/ac-6-2/)
     - NIST 800-53: Least Functionality: Periodic Review (https://csf.tools/reference/nist-sp-800-53/r5/cm/cm-7/cm-7-1/)

⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Privilege escalation ALLOWED - Process can gain more privileges than parent
  ℹ️  Why this matters: Process can gain more privileges than parent
  💥 Potential impact: Privilege escalation via setuid binaries
  🎯 Attack technique: Use setuid binaries to escalate from normal user to root
  ✅ Quick fix: Set allowPrivilegeEscalation: false explicitly
  📋 Compliance:
     - NIST 800-53: Least Privilege (https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/)
     - NIST 800-53: Least Privilege: Prohibit Non-Privileged Users from Executing Privileged Functions (https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/ac-6-10/)

⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Using ':latest' or untagged image 'alpine:latest' - Unpredictable and irreproducible deployments

⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Potentially sensitive env var 'DB_PASSWORD' set as plain value - Use secrets instead

⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Potentially sensitive env var 'API_TOKEN' set as plain value - Use secrets instead

⚠️  vuln-operator/vuln-operator-sa: Wildcard RBAC role 'vuln-operator-role' grants * resources and * verbs via ClusterRoleBinding


--- IMMEDIATE REMEDIATION CHECKLIST ---

🚨 URGENT: 7 CRITICAL issues found

Priority 1 (This Week):
  [ ] Remove all privileged: true containers
  [ ] Unmount container runtime sockets (/var/run/docker.sock)
  [ ] Remove hostNetwork, hostPID, hostIPC usage
  [ ] Unmount sensitive host paths (/, /etc, /var, /proc, /sys)

⚠️  IMPORTANT: 6 HIGH severity issues found

Priority 2 (This Month):
  [ ] Set runAsNonRoot: true on all pods
  [ ] Set allowPrivilegeEscalation: false
  [ ] Drop all capabilities, add only required ones
  [ ] Pin all images by digest (not :latest)

Long-term improvements:
  [ ] Implement Pod Security Standards (restricted profile)
  [ ] Add resource limits to all containers
  [ ] Enable readOnlyRootFilesystem where possible
  [ ] Deploy admission controller (OPA/Gatekeeper)
  [ ] Add security profiles (seccomp, AppArmor)


---

--- OFFLINE LOG SECURITY SCAN ---
⚠️  WARNING: The following pods have logs matching sensitive regex patterns:
- Pod 'vuln-operator/vuln-operator-8484cbd976-p2552': Matches ['AWS Access Key', 'Generic Password/Token']
(Note: Raw log data was NOT sent to the AI. Only these metadata findings are included.)

---

No active 'Warning' events detected in the cluster.

---

