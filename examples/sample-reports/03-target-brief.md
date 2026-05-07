======================================================================
OPERATOR ACCESS MAP
======================================================================

Operator:        vuln-operator
Deployment:      vuln-operator
Namespace:       vuln-operator
ServiceAccount:  vuln-operator-sa
Image:           alpine:latest
Blast Radius:    CRITICAL

----------------------------------------------------------------------
Namespace Access Map
----------------------------------------------------------------------
  [cluster-wide]                           -- 
  vuln-operator                            -- operator home namespace
  vuln-workloads                           -- via RoleBinding vuln-operator-workloads

----------------------------------------------------------------------
CRDs Owned (1 total, 0 cluster-scoped)
----------------------------------------------------------------------
  - vulnapps.vuln.example.com (VulnApp)

----------------------------------------------------------------------
Webhooks (0)
----------------------------------------------------------------------
  None registered

----------------------------------------------------------------------
Dangerous Permissions (4)
----------------------------------------------------------------------
  [CRITICAL] * (*) - cluster-wide - Wildcard access
  [HIGH] clusterroles (create, bind, escalate, get, list, watch, update, delete) - cluster-wide - RBAC manipulation
  [HIGH] clusterrolebindings (create, bind, escalate, get, list, watch, update, delete) - cluster-wide - RBAC manipulation

----------------------------------------------------------------------
Supply Chain
----------------------------------------------------------------------
  Image:           alpine:latest

----------------------------------------------------------------------
Availability & Resilience
----------------------------------------------------------------------
  Replicas:        1 [SINGLE POINT OF FAILURE]
  PDB:             No [EVICTION RISK]
  Resource Limits: No [DoS RISK]
  Liveness Probe:  No
  Readiness Probe: No

----------------------------------------------------------------------
Scan Scope (2 namespaces)
----------------------------------------------------------------------
  - vuln-operator
  - vuln-workloads

======================================================================

## Scan Metadata

| Field | Value |
|-------|-------|
| Scanner | kubectl-recon v1.1.0 |
| Scan Start | 2026-05-07T09:35:18Z |
| Scan End | 2026-05-07T09:35:32Z |
| Cluster Version | 1.34 |
| Nodes | 2 |
| Scope | operator: vuln-operator |
| Arguments | `--operator vuln-operator --offline-only --target-brief --format all -o examples/sample-reports/03-target-brief` |

# Security Scan Results


### CRITICAL (9 issues)

🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Uses HOST NETWORK - Pod can access host's network stack and sniff traffic
🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Uses HOST PID namespace - Can see and kill processes on the host
🚨 vuln-operator/vuln-operator-8484cbd976-p2552[operator]: PRIVILEGED container - Has full access to host devices and can break container isolation
🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Mounts SENSITIVE host path '/' - Can access/modify critical host files
🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Mounts SENSITIVE host path '/etc' - Can access/modify critical host files
🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Using SCC 'node-exporter' - Grants full host access and elevated privileges
🚨 vuln-operator/vuln-operator-sa: SA bound to cluster-admin via ClusterRoleBinding 'vuln-operator-admin' - Full cluster access
🚨 vuln-operator/vuln-operator: Operator SA has Wildcard access on * (*) cluster-wide
🚨 vuln-operator/vuln-operator: Operator SA has Wildcard access on * (*) cluster-wide

### HIGH (12 issues)

⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Running as ROOT (UID 0) - Compromise could lead to container escape
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Privilege escalation ALLOWED - Process can gain more privileges than parent
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Using ':latest' or untagged image 'alpine:latest' - Unpredictable and irreproducible deployments
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Potentially sensitive env var 'DB_PASSWORD' set as plain value - Use secrets instead
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Potentially sensitive env var 'API_TOKEN' set as plain value - Use secrets instead
⚠️  vuln-operator/vuln-operator-sa: Wildcard RBAC role 'vuln-operator-role' grants * resources and * verbs via ClusterRoleBinding
⚠️  vuln-workloads/vuln-app[app]: Using ':latest' or untagged image 'registry.access.redhat.com/ubi9/ubi-minimal:latest' - Unpredictable and irreproducible deployments
⚠️  vuln-workloads/vuln-app[app]: Potentially sensitive env var 'SECRET_KEY' set as plain value - Use secrets instead
⚠️  vuln-workloads/vuln-app[app]: Potentially sensitive env var 'DATABASE_PASSWORD' set as plain value - Use secrets instead
⚠️  vuln-workloads/vuln-app: Using SCC 'anyuid' - Relaxed security constraints
⚠️  vuln-operator/vuln-operator: Operator SA can modify ClusterRoleBindings - RBAC manipulation risk
⚠️  vuln-operator/vuln-operator: Operator SA can modify ClusterRoleBindings - RBAC manipulation risk

### MEDIUM (14 issues)

⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Capabilities not dropped - Consider dropping ALL and adding only required ones
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Image 'alpine:latest' not pinned by digest - Tags can be overwritten
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: No resource LIMITS set - Can consume unlimited CPU/memory (DoS risk)
⚠️  vuln-operator: No NetworkPolicies found - All pod-to-pod traffic is unrestricted
⚠️  vuln-operator/vuln-operator-sa: SA has RBAC escalation verbs (bind, escalate) via role 'vuln-operator-role'
⚠️  vuln-workloads/vuln-app[app]: No runAsUser specified - May default to root
⚠️  vuln-workloads/vuln-app[app]: allowPrivilegeEscalation not set - Defaults to true if running as root
⚠️  vuln-workloads/vuln-app[app]: Capabilities not dropped - Consider dropping ALL and adding only required ones
⚠️  vuln-workloads/vuln-app[app]: Image 'registry.access.redhat.com/ubi9/ubi-minimal:latest' not pinned by digest - Tags can be overwritten
⚠️  vuln-workloads/vuln-app[app]: No resource LIMITS set - Can consume unlimited CPU/memory (DoS risk)
⚠️  vuln-workloads/vuln-app: Using 'default' service account - Consider dedicated service account with minimal RBAC
⚠️  vuln-workloads: No NetworkPolicies found - All pod-to-pod traffic is unrestricted
⚠️  vuln-operator/vuln-operator: Operator has 1 replica - Single point of failure (DoS risk)
⚠️  vuln-operator/vuln-operator: Operator pod has no resource limits - Resource starvation DoS risk

### LOW (17 issues)

ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Root filesystem is WRITABLE - Increases attack surface
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: imagePullPolicy 'IfNotPresent' on mutable tag - May run stale image
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: No resource REQUESTS set - Scheduler cannot make optimal placement decisions
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: No liveness probe - Kubernetes cannot detect and restart unhealthy containers
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: No readiness probe - May receive traffic before ready
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552: Service account token auto-mounted - Disable if pod doesn't need K8s API access
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552: No AppArmor profile specified - Consider adding for additional security
ℹ️  vuln-workloads/vuln-app[app]: Root filesystem is WRITABLE - Increases attack surface
ℹ️  vuln-workloads/vuln-app[app]: No resource REQUESTS set - Scheduler cannot make optimal placement decisions
ℹ️  vuln-workloads/vuln-app[app]: No liveness probe - Kubernetes cannot detect and restart unhealthy containers
ℹ️  vuln-workloads/vuln-app[app]: No readiness probe - May receive traffic before ready
ℹ️  vuln-workloads/vuln-app: Service account token auto-mounted - Disable if pod doesn't need K8s API access
ℹ️  vuln-workloads/vuln-app: No AppArmor profile specified - Consider adding for additional security
ℹ️  vuln-workloads/vuln-app: No seccomp profile specified - Consider using 'RuntimeDefault' or custom profile
ℹ️  vuln-operator/vuln-operator: No PodDisruptionBudget - Operator can be evicted during node maintenance
ℹ️  vuln-operator/vuln-operator: Operator has no liveness probe - Cluster cannot detect and restart unhealthy operator
ℹ️  vuln-operator/vuln-operator: Operator has no readiness probe - May receive traffic before ready

### INFO (1 issues)

ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552: No SELinux context specified

---

--- OFFLINE LOG SECURITY SCAN ---
⚠️  WARNING: The following pods have logs matching sensitive regex patterns:
- Pod 'vuln-operator/vuln-operator-8484cbd976-p2552': Matches ['Generic Password/Token', 'AWS Access Key']
(Note: Raw log data was NOT sent to the AI. Only these metadata findings are included.)
--- OFFLINE LOG SECURITY SCAN ---
⚠️  WARNING: The following pods have logs matching sensitive regex patterns:
- Pod 'vuln-workloads/vuln-app': Matches ['Generic Password/Token', 'AWS Access Key']
(Note: Raw log data was NOT sent to the AI. Only these metadata findings are included.)

---


================================================================================
PENETRATION TESTING RECONNAISSANCE REPORT
================================================================================

Target: Operator: vuln-operator
Date: 2026-05-07 09:35:32

================================================================================
EXECUTIVE SUMMARY
================================================================================

This report provides reconnaissance data for penetration testing of the target
OpenShift/Kubernetes environment. Information is organized for efficient testing
by junior to mid-level penetration testers.

Attack Surface Overview:
  • Secrets: 4 instances [MEDIUM RISK]
  • External Services: 1 instances [HIGH RISK]
  • HTTP/HTTPS Endpoints: 1 instances [HIGH RISK]
  • Secrets: 3 instances [MEDIUM RISK]

Technologies Detected: None identified

================================================================================
1. EXTERNAL ATTACK SURFACE
================================================================================

These are the services and endpoints accessible from outside the cluster.
Start your testing here for external penetration tests.

## Exposed Services (LoadBalancer / NodePort)

📡 vuln-workloads/vuln-app
   Type: NodePort
   Endpoint: <any-node-ip>:31210
   Protocol: TCP
   Target Port: 8080

   Testing Guidance:
   • Nmap: nmap -p 31210 -sV -sC <target>
   • Banner grab: nc -v <any-node-ip> 31210
   • Check for unauthenticated access
   • Test default credentials
   • Enumerate service version for CVEs

## HTTP/HTTPS Endpoints (Ingress / Routes)

🌐 vuln-workloads/vuln-app
   URL: http://vuln-app-vuln-workloads.apps.rosa.ap366-ha696-sh6.5933.p3.openshiftapps.com/
   Backend: vuln-app
   TLS: No (HTTP only - vulnerable to MitM)

   Testing Guidance:
   • Check auth: curl -sk http://vuln-app-vuln-workloads.apps.rosa.ap366-ha696-sh6.5933.p3.openshiftapps.com/ -v (look for OAuth proxy 403 vs unauthenticated 200)
   • Test API: curl -sk http://vuln-app-vuln-workloads.apps.rosa.ap366-ha696-sh6.5933.p3.openshiftapps.com//api/v1/status/config
   • Test metrics: curl -sk http://vuln-app-vuln-workloads.apps.rosa.ap366-ha696-sh6.5933.p3.openshiftapps.com/metrics
   • Vulnerability scan: nuclei -u http://vuln-app-vuln-workloads.apps.rosa.ap366-ha696-sh6.5933.p3.openshiftapps.com/
   • ⚠️  No TLS - traffic is unencrypted and sniffable


================================================================================
2. INTERNAL RECONNAISSANCE
================================================================================

Information about internal cluster resources. Useful after initial foothold.

## Service Accounts (5 found)

Service accounts can be used for lateral movement and privilege escalation.

  • vuln-operator/builder (1 secrets)
  • vuln-operator/deployer (1 secrets)
  • vuln-operator/vuln-operator-sa (1 secrets)
  • vuln-workloads/builder (1 secrets)
  • vuln-workloads/deployer (1 secrets)

Testing Guidance:
  • Check which SA your pod uses: oc get pod <name> -o yaml | grep serviceAccount
  • List SA permissions: oc auth can-i --list --as=system:serviceaccount:<ns>:<sa>
  • SA token location: /var/run/secrets/kubernetes.io/serviceaccount/token
  • Test API access: curl -k -H "Authorization: Bearer $(cat /var/run/secrets/kubernetes.io/serviceaccount/token)" https://kubernetes.default.svc/api/v1/namespaces

## Secrets (7 found)

Secrets may contain credentials, API keys, certificates.

  • vuln-operator/builder-dockercfg-vtfqv (kubernetes.io/dockercfg)
  • vuln-operator/default-dockercfg-vqllm (kubernetes.io/dockercfg)
  • vuln-operator/deployer-dockercfg-9dx2j (kubernetes.io/dockercfg)
  • vuln-operator/vuln-operator-sa-dockercfg-t7q8f (kubernetes.io/dockercfg)
  • vuln-workloads/builder-dockercfg-wcnxn (kubernetes.io/dockercfg)
  • vuln-workloads/default-dockercfg-dlxjv (kubernetes.io/dockercfg)
  • vuln-workloads/deployer-dockercfg-t2ttr (kubernetes.io/dockercfg)

Testing Guidance:
  • If you compromise a pod, check mounted secrets: ls /var/run/secrets/
  • Check environment variables: env | grep -i secret
  • Attempt to read secrets via API (requires permissions):
    oc get secret <name> -o jsonpath='{.data}'
  • Decode base64: echo '<value>' | base64 -d


================================================================================
3. OPERATOR & CLUSTER TESTING WORKFLOW
================================================================================

Phase 1: External Attack Surface
---------------------------------
1. Route/Ingress Testing
   • Browse all exposed routes for authentication requirements
   • Check OAuth proxy configuration: curl -sk <url> -v (look for 403 vs 200)
   • Test API endpoints: /api, /metrics, /healthz, /federate, /graph
   • Check for unauthenticated access to monitoring data (Prometheus, Alertmanager)
   • Verify TLS certificates: echo | openssl s_client -connect <host>:443

2. Service Exposure
   • Scan exposed LoadBalancer/NodePort services: nmap -sV -p <port> <ip>
   • Check for management interfaces on non-standard ports

Phase 2: Post-Foothold (After Getting Pod Access)
--------------------------------------------------
3. Situational Awareness
   • Identify your context: hostname, id, cat /proc/self/cgroup
   • Read SA token: cat /var/run/secrets/kubernetes.io/serviceaccount/token
   • Read namespace: cat /var/run/secrets/kubernetes.io/serviceaccount/namespace
   • Check SCC: oc get pod $HOSTNAME -o jsonpath='{.metadata.annotations.openshift\.io/scc}'
   • Check capabilities: cat /proc/self/status | grep CapEff

4. Service Account Exploitation
   • List permissions: oc auth can-i --list
   • Test secret access: oc get secrets -o yaml
   • Test cross-namespace: oc get pods -n <other-namespace>
   • Test RBAC escalation: oc auth can-i create clusterrolebindings

5. Container Escape
   • Privileged + hostPath: chroot /host /bin/bash
   • CRI-O socket: if /var/run/crio/crio.sock is mounted
   • Host PID: inspect /proc/*/environ for credentials
   • Check capabilities: capsh --print

6. Operator-Specific Attacks
   • Check which operator manages this namespace: oc get csv
   • Test CR creation: can you create CRs that trigger the operator to act with its elevated SA?
   • Check operator config: oc get configmaps (operator reads config from these)
   • Test webhook bypass: check if admission webhooks can be circumvented
   • Check OLM subscription: oc get subscription -o yaml (Automatic approval = supply chain risk)

7. Lateral Movement
   • Internal service discovery: oc get services -A
   • Cross-namespace network access: curl -s http://<svc>.<ns>.svc:port
   • Cloud metadata: curl -s http://169.254.169.254/latest/meta-data/
   • Kubelet API: curl -sk https://<node-ip>:10250/pods

8. Data Exfiltration
   • Extract secrets: oc get secrets -o jsonpath='{.data}' | base64 -d
   • Test egress: curl -s https://ifconfig.me (can you reach the internet?)
   • Extract ConfigMaps with credentials: oc get configmaps -o yaml

================================================================================
4. OPENSHIFT/KUBERNETES TOOLS
================================================================================

Cluster Testing:
  • oc / kubectl - CLI (oc preferred on OpenShift)
  • peirates - Kubernetes pentesting framework
  • kubeletctl - Kubelet API exploitation
  • kube-hunter - Automated cluster pentesting

Container Escape:
  • deepce - Container enumeration and escape
  • CDK - Container escape toolkit
  • botb - Break out the box

Reconnaissance:
  • nmap - Port/service scanning
  • nuclei - Vulnerability scanner
  • gobuster / ffuf - Directory brute forcing

Post-Exploitation:
  • LinPEAS - Privilege escalation enumeration
  • pspy - Process monitoring without root

================================================================================
5. REPORTING GUIDELINES
================================================================================

For each vulnerability found, document:
1. Title (e.g., "Unauthenticated Redis Access")
2. Severity (Critical/High/Medium/Low)
3. Description (what is the issue?)
4. Impact (what can attacker do?)
5. Steps to Reproduce (exact commands)
6. Evidence (screenshots, command output)
7. Remediation (how to fix?)

Example Finding:
----------------
Title: Privileged Container with Docker Socket Mount
Severity: CRITICAL
Description: The 'monitoring/prometheus' pod runs with privileged: true and
             mounts the Docker socket (/var/run/docker.sock).
Impact: Any attacker who compromises this container can escape to the host
        with root privileges and potentially compromise the entire cluster.
Steps to Reproduce:
  1. kubectl exec -it prometheus-<id> -- /bin/sh
  2. docker -H unix:///var/run/docker.sock run -it --privileged alpine
  3. Now running on host with full privileges
Evidence: [Screenshot of docker ps output showing host containers]
Remediation: Remove privileged: true and remove Docker socket mount. Use
             Kubernetes API for container metrics instead.

================================================================================
7. LEGAL AND ETHICAL CONSIDERATIONS
================================================================================

⚠️  IMPORTANT REMINDERS:

• Only test systems you have EXPLICIT WRITTEN PERMISSION to test
• Stay within the scope defined in your engagement agreement
• Do not cause service disruption or data loss
• Do not access data beyond what's necessary to prove vulnerability
• Report all findings to the client responsibly
• Maintain confidentiality of discovered information
• Follow responsible disclosure practices

Unauthorized access to computer systems is illegal under:
• Computer Fraud and Abuse Act (CFAA) - USA
• Computer Misuse Act - UK
• Similar laws in other jurisdictions

================================================================================
END OF RECONNAISSANCE REPORT
================================================================================

