# Security Framework Coverage

This document maps kubectl-recon's capabilities against industry-standard security frameworks. Use it to demonstrate coverage to leadership and auditors, and to identify where complementary tools are needed.

**Last updated:** 2026-05-09 | **Version:** 1.5.0 | **SARIF Rules:** 88 | **Tests:** 597

## OWASP Kubernetes Top 10 (2025)

Source: [owasp.org/www-project-kubernetes-top-ten](https://owasp.org/www-project-kubernetes-top-ten/)

| Risk | Coverage | How We Address It | Gaps / Roadmap |
|------|----------|-------------------|----------------|
| **K01** Insecure Workload Configurations | **Excellent** | 32 pod security checks: privileged, hostNetwork, hostPID, root, capabilities, hostPath, image security, resource limits, probes, secrets in env vars, seccomp/SELinux/AppArmor profiles | — |
| **K02** Overly Permissive Authorization | **Excellent** | 12 RBAC checks: cluster-admin, wildcard roles, escalation verbs, group bindings, aggregate roles, SA permissions | — |
| **K03** Secrets Management Failures | **Excellent** | Secrets in env vars (K8S-SEC-009), credentials in logs (K8S-SEC-010), sensitive data in ConfigMaps (K8S-SEC-052/053), unused/orphaned secrets (K8S-SEC-069), encryption at rest (K8S-SEC-070), credential env vars inside target pods | — |
| **K04** Lack of Policy Enforcement | **Good** | PSA enforcement vs warn-only (K8S-SEC-071), SCC usage analyzed (8 types), webhook existence + effectiveness testing | — |
| **K05** Missing Network Segmentation | **Excellent** | NetworkPolicy coverage, default-deny detection, active cross-namespace access testing, DNS interception, port scanning | — |
| **K06** Overly Exposed Components | **Excellent** | Routes, Ingresses, NodePort/LB with external IPs, API server/console/OAuth/registry exposure, technology-specific endpoint testing, tool-ready output (nmap/Nuclei/Burp) | — |
| **K07** Misconfigured Cluster Components | **Excellent** | Operator blast radius, supply chain, RBAC drift, audit logging (K8S-SEC-083), ingress controller TLS, proxy config, node isolation (K8S-SEC-081/082) | — |
| **K08** Cluster-to-Cloud Lateral Movement | **Partial** | Cloud metadata service probing (AWS/Azure/GCP), external connection mapping with cloud service detection | Roadmap: ROSA STS role trust analysis, ARO managed identity scope, OIDC trust validation |
| **K09** Broken Authentication | **Good** | OAuth config audit (K8S-SEC-072), legacy SA tokens (K8S-SEC-073), impersonation (K8S-SEC-068), default SA usage flagged, SA token type detection | — |
| **K10** Inadequate Logging/Monitoring | **Partial** | Audit logging detection (K8S-SEC-083), Alertmanager suppression detection (K8S-SEC-077) | Runtime monitoring out of scope (Falco) |

## MITRE ATT&CK for Containers (v19)

Source: [attack.mitre.org/matrices/enterprise/containers](https://attack.mitre.org/matrices/enterprise/containers/)

### Initial Access

| Technique | ID | Coverage | Details |
|-----------|----|----------|---------|
| Exploit Public-Facing Application | T1190 | **Covered** | Routes, Ingresses, NodePort/LoadBalancer exposure mapped. Technology-specific endpoints identified. |
| Valid Accounts / Default Accounts | T1078 | **Covered** | Default SA usage flagged, overpermissioned SAs detected, cluster-admin bindings found |
| External Remote Services | T1133 | **Covered** | Exposed services enumerated, kubelet API probed |

### Execution

| Technique | ID | Coverage | Details |
|-----------|----|----------|---------|
| Container Administration Command | T1609 | **Covered** | Pod exec permissions checked (auth can-i create pods/exec) |
| Deploy Container | T1610 | **Covered** | CR creation permissions tested against operator CRDs |
| Container Orchestration Job | T1053.007 | **Covered** | CronJob creation permissions checked (K8S-SEC-064) |

### Persistence

| Technique | ID | Coverage | Details |
|-----------|----|----------|---------|
| RBAC Manipulation | — | **Covered** | ClusterRoleBinding creation (K8S-SEC-056), webhook injection (K8S-SEC-057) |
| Subscription Tampering | — | **Covered** | OLM Subscription modification (K8S-SEC-058) |
| HostPath Persistence | — | **Covered** | Writable hostPath to sensitive dirs (K8S-SEC-059) |
| Implant Internal Image | T1525 | **Covered** | Image registry write access checked (K8S-SEC-065) |
| Scheduled Task | T1053.007 | **Covered** | CronJob creation permissions checked (K8S-SEC-064) |

### Privilege Escalation

| Technique | ID | Coverage | Details |
|-----------|----|----------|---------|
| Escape to Host | T1611 | **Excellent** | SUID binaries, capabilities, writable paths, cgroup release_agent, core_pattern, ld.so.preload, runtime sockets, block devices, SELinux spc_t — all checked inside target pods |
| Exploitation for Privilege Escalation | T1068 | **Covered** | Kernel version correlated against 13 known container escape CVEs (Dirty Pipe, nf_tables, OverlayFS, etc.). SUID binaries matched against 100+ GTFOBins entries. Optional OSV.dev enrichment via --online-enrich. |

### Defense Evasion

| Technique | ID | Coverage | Details |
|-----------|----|----------|---------|
| Build Image on Host | T1612 | **Covered** | OpenShift Build/BuildConfig creation checked (K8S-SEC-066) |
| Impair Defenses | T1562 | **Covered** | Alertmanager suppression (K8S-SEC-077), monitoring injection (K8S-SEC-080) |
| Indicator Removal | T1070 | **Covered** | Event deletion permissions checked (K8S-SEC-067) |

### Credential Access

| Technique | ID | Coverage | Details |
|-----------|----|----------|---------|
| Unsecured Credentials | T1552 | **Covered** | Secrets in env vars, credentials in logs, SA tokens mounted, credential env vars inside target pods, ConfigMap content scanning |

### Discovery

| Technique | ID | Coverage | Details |
|-----------|----|----------|---------|
| Container & Resource Discovery | T1613 | **Covered** | Pod enumeration, service discovery, DNS enumeration, CRD listing |
| Network Service Discovery | T1046 | **Covered** | Port scanning (nmap), ss/netstat from inside pods, cross-namespace service probing |

### Lateral Movement

| Technique | ID | Coverage | Details |
|-----------|----|----------|---------|
| Exploitation of Remote Services | T1210 | **Covered** | Cross-namespace access testing, operator pod exec, CR-based lateral movement via operator |

### Impact

| Technique | ID | Coverage | Details |
|-----------|----|----------|---------|
| Resource Hijacking | T1496 | **Roadmap** | Crypto mining indicators not yet checked |
| Endpoint Denial of Service | T1499 | **Partial** | No resource limits flagged, single-replica operators detected |

## NSA/CISA Kubernetes Hardening Guide (v1.2)

Source: [NSA/CISA Kubernetes Hardening Guidance](https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF)

| Section | Coverage | Details |
|---------|----------|---------|
| **Pod Security** | **Excellent** | Privileged containers, root execution, capabilities, host namespaces, hostPath mounts, read-only filesystem, security contexts |
| **Network Separation** | **Excellent** | NetworkPolicy coverage, default-deny, cross-namespace testing, DNS interception, TLS validation |
| **Authentication & Authorization** | **Excellent** | RBAC analysis, cluster-admin detection, SA permissions, escalation verbs, impersonation (K8S-SEC-068), OAuth audit (K8S-SEC-072), token lifetime (K8S-SEC-073) |
| **Audit Logging** | **Covered** | Audit logging detection (K8S-SEC-083) — profile level checked |
| **Secrets Management** | **Excellent** | Env var secrets, ConfigMap content, log scanning, encryption at rest (K8S-SEC-070), unused secrets (K8S-SEC-069) |
| **Supply Chain** | **Good** | OLM auto-approval, image tag/digest pinning, operator RBAC drift |
| **Control Plane Hardening** | **Good** | Audit logging, ingress controller TLS, proxy config, node isolation. Roadmap: cloud-specific identity (STS/OIDC) |

## CIS Kubernetes Benchmark (v1.10)

Source: [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)

Compliance mappings are inline with every finding via `COMPLIANCE_MAP`. Coverage:

| Section | Coverage |
|---------|----------|
| 5.1 — RBAC & Service Accounts | **Excellent** |
| 5.2 — Pod Security | **Excellent** |
| 5.3 — Network Policies | **Good** |
| 5.4 — Secrets & ConfigMaps | **Good** |
| 5.1 — RBAC & SA | **Excellent** | Impersonation (K8S-SEC-068), token lifetime (K8S-SEC-073) added |
| 5.5 — Pod Security Standards | **Good** | PSA enforcement validation (K8S-SEC-071) |
| 2.x — Control Plane | **Roadmap** (managed clusters) |
| 4.x — Admission Controllers | **Good** | PSA enforcement checked (K8S-SEC-071) |

## OpenShift-Specific Coverage

| Capability | Coverage | Details |
|-----------|----------|---------|
| SCC Analysis | **Excellent** | 8 SCC types analyzed (privileged, anyuid, hostaccess, etc.) |
| OLM Supply Chain | **Excellent** | CSV analysis, auto-approval detection, RBAC drift |
| CRD Exploitation | **Excellent** | Schema analysis, exposed SA tracing, config injection |
| Operator Profiling | **Excellent** | Purpose inference, business impact, data flow mapping |
| ROSA/ARO Detection | **Covered** | Platform detected from infrastructure resource, managed control plane noted |
| SELinux Enforcement | **Covered** | spc_t detection inside target pods |
| CRI-O Runtime | **Covered** | Detected from cgroup paths |
| OpenShift Routes | **Covered** | Enumerated with TLS termination type |

## Multi-Tenancy Isolation (Insinuator Methodology)

Source: [Insinuator Namespace-Based Multi-Tenancy Assessment](https://insinuator.net/2026/03/methodology-for-assessing-namespace-based-multi-tenancy-setups/)

| Assessment Area | Coverage | Details |
|----------------|----------|---------|
| RBAC cross-namespace permissions | **Excellent** | SA-to-namespace isolation matrix with 6 resource/verb tests per SA pair (K8S-SEC-084) |
| NetworkPolicy isolation | **Excellent** | Per-tenant default-deny check (K8S-SEC-093), cross-tenant allow rules (K8S-SEC-094), active probing via simulated tenant |
| CRD cross-namespace references | **Covered** | ExternalName service cross-references (K8S-SEC-091), Ingress annotation interference (K8S-SEC-092) |
| Resource quotas/limits | **Covered** | ResourceQuota (K8S-SEC-088) and LimitRange (K8S-SEC-089) per tenant namespace |
| Webhook tenant scope | **Covered** | MutatingWebhook/ValidatingWebhook namespace selector analysis (K8S-SEC-087) |
| Annotation-based interference | **Covered** | NGINX Ingress annotation cross-tenant interference detection (K8S-SEC-092) |
| Node scheduling isolation | **Covered** | nodeSelector/affinity analysis per tenant (K8S-SEC-090) |
| DNS-based interference | **Covered** | DNS name squatting and search domain abuse (K8S-SEC-054/055) |
| Simulated attacker tenant | **Covered** | `--tenant-test` deploys recon pod as neighbor tenant, tests API + network isolation |

## Compliance Frameworks in Reports

Every finding includes inline compliance references to:

| Framework | Status |
|-----------|--------|
| NIST 800-53 | **Implemented** — control IDs with descriptions and URLs |
| FedRAMP | **Implemented** — baseline levels (Low/Moderate/High) |
| CIS Kubernetes Benchmark | **Implemented** — section numbers |
| NSA/CISA Hardening Guide | **Implemented** — section references |
| PCI-DSS 4.0 | **Implemented** — Req 1.2/1.3, 2.2.1, 3.4/3.5, 7.1/7.2, 8.3/8.6, 10.1-10.3, 11.4.5 |
| HIPAA Security Rule | **Implemented** — 164.312(a)(1), (a)(2)(iv), (b), (d), (e)(1), (e)(2)(ii) |
| SOC 2 TSC | **Implemented** — CC4.1, CC6.1-CC6.7, CC7.1, CC7.2 |

## Summary

| Framework | Fully Covered | Partially Covered | On Roadmap | Out of Scope |
|-----------|--------------|-------------------|------------|--------------|
| OWASP K8s Top 10 | K01, K02, K03, K04, K05, K07, K09 | K06, K08, K10 | — | — |
| MITRE ATT&CK Containers | 16 techniques | 2 techniques | 1 technique | — |
| NSA/CISA v1.2 | 6 sections | 1 section | — | — |
| CIS Benchmark v1.10 | 5 sections | 1 section | 1 section | — |

**Complementary tools for areas we don't cover:**
- Runtime behavior monitoring → Falco
- Node-level CIS benchmarking → kube-bench
- Container image CVE scanning → Clair / Trivy
