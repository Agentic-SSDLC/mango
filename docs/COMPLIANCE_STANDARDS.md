# Compliance Standards Compatibility

kubectl-recon maps every finding to seven compliance frameworks. This document explains how the tool supports each standard, which controls are covered, and what auditors need to know.

## Frameworks Supported

| Framework | Version | Controls Mapped | Focus Area |
|-----------|---------|----------------|------------|
| **NIST 800-53** | Rev 5 | AC, AU, CM, IA, SC, SI, SA, CP | Federal information systems |
| **FedRAMP** | Moderate/High | AC, AU, CM, SC, SI, IA | Federal cloud authorization |
| **CIS Kubernetes Benchmark** | v1.10 | Sections 1-5 | Kubernetes hardening |
| **NSA/CISA** | v1.2 | Sections 2-7 | Kubernetes hardening for DoD |
| **PCI DSS** | v4.0 | Req 1-3, 7-8, 10-11 | Payment card data protection |
| **HIPAA** | Security Rule | 164.312(a)-(e) | Protected health information |
| **SOC 2** | Trust Service Criteria | CC4, CC6, CC7 | Service organization controls |

## How Compliance Mappings Work

Every finding includes inline compliance references:

```
**Compliance:** CIS: 5.2.1 | NIST 800-53: AC-6(9) | FedRAMP: AC-6 [Moderate, High] | PCI DSS: 2.2.1 | HIPAA: 164.312(a)(1) | SOC 2: CC6.1
```

The Compliance Mapping section in reports groups all findings by framework and control, showing auditors exactly which controls are failing.

## PCI DSS 4.0

Source: [PCI DSS v4.0](https://www.pcisecuritystandards.org/)

### Penetration Testing (Req 11.4)

| Requirement | What we cover |
|-------------|--------------|
| **11.4.1** Documented methodology | PTES-aligned report structure with scope, methodology, findings, remediation |
| **11.4.2** Internal penetration testing | Full internal scan: RBAC, pod security, operator exploitation, privesc |
| **11.4.3** External penetration testing | External surface intelligence (--external-surface) feeds external tools |
| **11.4.4** Remediation & retesting | --baseline comparison with re-verification of fixed findings |
| **11.4.5** Segmentation validation | NetworkPolicy coverage, active cross-namespace probing, DNS interception |

### Key Controls Mapped

| PCI DSS Control | kubectl-recon Rules |
|----------------|-------------------|
| 1.2 Network segmentation | K8S-SEC-011, K8S-SEC-081 |
| 1.3 Restrict inbound traffic | K8S-SEC-002 |
| 2.2.1 Secure configuration | K8S-SEC-001, K8S-SEC-003, K8S-SEC-006, K8S-SEC-060, K8S-SEC-061, K8S-SEC-071 |
| 3.4 Render PAN unreadable | K8S-SEC-009, K8S-SEC-010, K8S-SEC-052, K8S-SEC-070 |
| 7.1 Restrict access by need | K8S-SEC-030, K8S-SEC-031, K8S-SEC-056, K8S-SEC-068 |
| 8.3/8.6 Authentication | K8S-SEC-068, K8S-SEC-072, K8S-SEC-073 |
| 10.1-10.3 Audit trails | K8S-SEC-010, K8S-SEC-075, K8S-SEC-083 |
| 11.4.5 Segmentation testing | K8S-SEC-011 (NetworkPolicy + active cross-NS probing) |

## HIPAA Security Rule

Source: [HHS HIPAA Security Rule](https://www.hhs.gov/hipaa/for-professionals/security/index.html)

### Key Safeguards Mapped

| HIPAA Safeguard | kubectl-recon Rules |
|----------------|-------------------|
| **164.312(a)(1)** Access Control | K8S-SEC-001, K8S-SEC-003, K8S-SEC-006, K8S-SEC-030, K8S-SEC-031, K8S-SEC-056, K8S-SEC-060, K8S-SEC-061, K8S-SEC-071, K8S-SEC-081 |
| **164.312(a)(2)(iv)** Encryption | K8S-SEC-009, K8S-SEC-052, K8S-SEC-070 |
| **164.312(b)** Audit Controls | K8S-SEC-010, K8S-SEC-075, K8S-SEC-083 |
| **164.312(d)** Authentication | K8S-SEC-068, K8S-SEC-072, K8S-SEC-073 |
| **164.312(e)(1)** Transmission Security | K8S-SEC-002, K8S-SEC-011 |
| **164.312(e)(2)(ii)** Encryption | K8S-SEC-070 |

### Pentest Requirements (2025 Update)

The proposed 2025 HIPAA Security Rule update mandates annual penetration testing for all covered entities. kubectl-recon's PTES-aligned reports include the documentation, methodology, and evidence structure required for HIPAA pentest compliance.

## SOC 2 Trust Service Criteria

Source: [AICPA Trust Services Criteria](https://www.aicpa.org/)

### Key Criteria Mapped

| SOC 2 Criterion | Description | kubectl-recon Rules |
|-----------------|-------------|-------------------|
| **CC4.1** Monitoring Activities | Validate security controls are present and functioning | K8S-SEC-083 (audit logging), verification (--verify), prove_exploit |
| **CC6.1** Logical Access | Restrict logical access to information assets | K8S-SEC-001, K8S-SEC-030, K8S-SEC-031, K8S-SEC-056, K8S-SEC-060, K8S-SEC-068, K8S-SEC-071, K8S-SEC-072, K8S-SEC-073 |
| **CC6.2** User Authentication | Authentication mechanisms | K8S-SEC-072 |
| **CC6.3** Role-Based Access | RBAC enforcement | K8S-SEC-030 |
| **CC6.6** System Boundaries | Network segmentation and system isolation | K8S-SEC-002, K8S-SEC-011, K8S-SEC-081 |
| **CC6.7** Data Classification | Protect classified data | K8S-SEC-009, K8S-SEC-052, K8S-SEC-070 |
| **CC7.1** Configuration Changes | Detect unauthorized configuration changes | K8S-SEC-075 (MachineConfig), RBAC drift |
| **CC7.2** Security Events | Detect and respond to security events | K8S-SEC-010, K8S-SEC-083 |

### Type II Considerations

SOC 2 Type II auditors expect penetration testing evidence demonstrating controls are functioning over time. kubectl-recon's engagement state management (--save-engagement, --resume, --baseline) provides the multi-session evidence trail auditors require.

## Using Compliance Data in Reports

### For Auditors

The Compliance Mapping section in each report groups findings by framework:

```markdown
### PCI DSS 4.0

| Control | Findings | Severity |
|---------|----------|----------|
| 7.1 - Restrict access by business need | K8S-SEC-030, K8S-SEC-031 | CRITICAL |
| 11.4.5 - Segmentation validation | K8S-SEC-011 | HIGH |
```

### For Engineering

Each finding includes remediation guidance with YAML examples and the specific compliance controls it violates, making it clear which controls need fixing and how.

### For Leadership

The Executive Summary provides an overall risk level with business impact context. The compliance mapping shows the organization's posture against each framework at a glance.

## References

- [PCI DSS Penetration Testing Guide](https://deepstrike.io/blog/pci-dss-penetration-testing-2025-guide)
- [HIPAA 2025 Penetration Testing Requirements](https://www.accountablehq.com/post/hipaa-2025-penetration-testing-requirements-explained-what-s-new-and-what-isn-t)
- [SOC 2 Penetration Testing Requirements](https://www.blazeinfosec.com/post/soc-2-penetration-testing-requirements/)
- [Kubernetes HIPAA Compliance](https://www.accountablehq.com/post/securing-kubernetes-in-healthcare-hipaa-compliance-and-phi-protection-best-practices)
- [PCI DSS Kubernetes Segmentation](https://oneuptime.com/blog/post/2026-02-09-pci-dss-network-segmentation/view)
- [Red Hat OpenShift Compliance](https://www.redhat.com/en/topics/containers/compliance)
