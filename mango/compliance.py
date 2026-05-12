"""Compliance framework mappings and reference data."""

# PCI DSS 4.0, HIPAA Security Rule, SOC 2 Trust Service Criteria mappings
# Added to COMPLIANCE_MAP entries via _EXTRA_FRAMEWORKS below
_EXTRA_FRAMEWORKS = {
    "K8S-SEC-001": {
        "pci_dss": ["2.2.1 - Secure configuration standards"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-002": {
        "pci_dss": ["1.3.1 - Restrict inbound traffic to CDE"],
        "hipaa": ["164.312(e)(1) - Transmission Security"],
        "soc2": ["CC6.6 - System Boundaries"],
    },
    "K8S-SEC-003": {
        "pci_dss": ["2.2.1 - Secure configuration standards"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-006": {
        "pci_dss": ["2.2.1 - Secure configuration standards"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-009": {
        "pci_dss": ["3.4 - Render PAN unreadable"],
        "hipaa": ["164.312(a)(2)(iv) - Encryption"],
        "soc2": ["CC6.7 - Data Classification"],
    },
    "K8S-SEC-010": {
        "pci_dss": ["3.4 - Render PAN unreadable", "10.3 - Audit trail records"],
        "hipaa": ["164.312(b) - Audit Controls"],
        "soc2": ["CC7.2 - Security Events"],
    },
    "K8S-SEC-011": {
        "pci_dss": ["1.2 - Network segmentation controls", "11.4.5 - Segmentation validation"],
        "hipaa": ["164.312(e)(1) - Transmission Security"],
        "soc2": ["CC6.6 - System Boundaries"],
    },
    "K8S-SEC-030": {
        "pci_dss": ["7.1 - Restrict access by business need"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access", "CC6.3 - Role-Based Access"],
    },
    "K8S-SEC-031": {
        "pci_dss": ["7.1 - Restrict access by business need", "7.2 - Access control system"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-052": {
        "pci_dss": ["3.4 - Render PAN unreadable"],
        "hipaa": ["164.312(a)(2)(iv) - Encryption"],
        "soc2": ["CC6.7 - Data Classification"],
    },
    "K8S-SEC-056": {
        "pci_dss": ["7.1 - Restrict access by business need"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-060": {
        "pci_dss": ["2.2.1 - Secure configuration standards"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-061": {
        "pci_dss": ["2.2.1 - Secure configuration standards"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-068": {
        "pci_dss": ["7.1 - Restrict access by business need", "8.6 - Authentication mechanisms"],
        "hipaa": ["164.312(d) - Authentication"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-070": {
        "pci_dss": ["3.4 - Render PAN unreadable", "3.5 - Protect cryptographic keys"],
        "hipaa": ["164.312(a)(2)(iv) - Encryption", "164.312(e)(2)(ii) - Encryption"],
        "soc2": ["CC6.7 - Data Classification"],
    },
    "K8S-SEC-071": {
        "pci_dss": ["2.2.1 - Secure configuration standards"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-072": {
        "pci_dss": ["8.3 - Secure authentication for users"],
        "hipaa": ["164.312(d) - Authentication"],
        "soc2": ["CC6.1 - Logical Access", "CC6.2 - User Authentication"],
    },
    "K8S-SEC-073": {
        "pci_dss": ["8.6 - Authentication mechanisms"],
        "hipaa": ["164.312(d) - Authentication"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-075": {
        "pci_dss": ["2.2.1 - Secure configuration standards", "10.3 - Audit trail records"],
        "hipaa": ["164.312(b) - Audit Controls"],
        "soc2": ["CC7.1 - Configuration Changes"],
    },
    "K8S-SEC-081": {
        "pci_dss": ["1.2 - Network segmentation controls", "2.2.1 - Secure configuration standards"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.6 - System Boundaries"],
    },
    "K8S-SEC-083": {
        "pci_dss": ["10.1 - Audit trails for system components", "10.2 - Audit logs for all CDE access"],
        "hipaa": ["164.312(b) - Audit Controls"],
        "soc2": ["CC4.1 - Monitoring Activities", "CC7.2 - Security Events"],
    },
    "K8S-SEC-084": {
        "pci_dss": ["7.1 - Restrict access by business need"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access", "CC6.3 - Role-Based Access"],
    },
    "K8S-SEC-085": {
        "pci_dss": ["1.2 - Network segmentation controls"],
        "hipaa": ["164.312(e)(1) - Transmission Security"],
        "soc2": ["CC6.6 - System Boundaries"],
    },
    "K8S-SEC-086": {
        "pci_dss": ["7.1 - Restrict access by business need"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-087": {
        "pci_dss": ["2.2.1 - Secure configuration standards"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-088": {
        "pci_dss": ["2.2.1 - Secure configuration standards"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-089": {
        "pci_dss": ["2.2.1 - Secure configuration standards"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-090": {
        "pci_dss": ["1.2 - Network segmentation controls"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.6 - System Boundaries"],
    },
    "K8S-SEC-091": {
        "pci_dss": ["7.1 - Restrict access by business need"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-092": {
        "pci_dss": ["2.2.1 - Secure configuration standards"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-093": {
        "pci_dss": ["1.2 - Network segmentation controls", "11.4.5 - Segmentation validation"],
        "hipaa": ["164.312(e)(1) - Transmission Security"],
        "soc2": ["CC6.6 - System Boundaries"],
    },
    "K8S-SEC-094": {
        "pci_dss": ["1.2 - Network segmentation controls"],
        "hipaa": ["164.312(e)(1) - Transmission Security"],
        "soc2": ["CC6.6 - System Boundaries"],
    },
    "K8S-SEC-095": {
        "pci_dss": ["2.2.1 - Secure configuration standards"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-096": {
        "pci_dss": ["4.1 - Strong cryptography for transmission"],
        "hipaa": ["164.312(e)(1) - Transmission Security"],
        "soc2": ["CC6.6 - System Boundaries"],
    },
    "K8S-SEC-097": {
        "pci_dss": ["7.1 - Restrict access by business need"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-098": {
        "pci_dss": ["4.1 - Strong cryptography for transmission", "1.2 - Network segmentation controls"],
        "hipaa": ["164.312(e)(1) - Transmission Security"],
        "soc2": ["CC6.6 - System Boundaries"],
    },
    "K8S-SEC-099": {
        "pci_dss": ["2.2.1 - Secure configuration standards", "7.1 - Restrict access by business need"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-100": {
        "pci_dss": ["7.1 - Restrict access by business need"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access", "CC6.3 - Role-Based Access"],
    },
    "K8S-SEC-101": {
        "pci_dss": ["2.2.1 - Secure configuration standards"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-102": {
        "pci_dss": ["3.4 - Render PAN unreadable", "8.3 - Authentication factors"],
        "hipaa": ["164.312(a)(2)(iv) - Encryption"],
        "soc2": ["CC6.7 - Data Classification", "CC6.1 - Logical Access"],
    },
    "K8S-SEC-103": {
        "pci_dss": ["3.4 - Render PAN unreadable"],
        "hipaa": ["164.312(a)(2)(iv) - Encryption"],
        "soc2": ["CC6.7 - Data Classification"],
    },
    "K8S-SEC-104": {
        "pci_dss": ["2.2.1 - Secure configuration standards", "3.4 - Render PAN unreadable"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-105": {
        "pci_dss": ["3.4 - Render PAN unreadable"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access"],
    },
    "K8S-SEC-106": {
        "pci_dss": ["3.4 - Render PAN unreadable", "6.5 - Secure development"],
        "hipaa": ["164.312(a)(1) - Access Control"],
        "soc2": ["CC6.1 - Logical Access", "CC6.7 - Data Classification"],
    },
    "K8S-SEC-107": {
        "pci_dss": ["3.4 - Render PAN unreadable", "8.3 - Authentication factors"],
        "hipaa": ["164.312(a)(2)(iv) - Encryption"],
        "soc2": ["CC6.7 - Data Classification"],
    },
}

COMPLIANCE_MAP = {
    "K8S-SEC-001": {
        "cis_benchmark": ["5.2.1 - Minimize the admission of privileged containers"],
        "nist_800_190": ["CM-7 - Least Functionality", "SC-39 - Process Isolation"],
        "nsa_cisa": ["Section 3 - Pod Security: Containers should not run as privileged"],
        "nist_800_53": [
            "AC-6(9) - Least Privilege: Log Use of Privileged Functions",
            "AC-6(10) - Least Privilege: Prohibit Non-Privileged Users from Executing Privileged Functions",
            "CM-7(1) - Least Functionality: Periodic Review",
        ],
        "fedramp": ["AC-6(9) [Moderate, High]", "AC-6(10) [Moderate, High]", "CM-7(1) [Moderate, High]"],
    },
    "K8S-SEC-002": {
        "cis_benchmark": ["5.2.4 - Minimize the admission of containers with hostNetwork"],
        "nist_800_190": ["SC-7 - Boundary Protection", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict host network namespace sharing"],
        "nist_800_53": [
            "SC-7 - Boundary Protection",
            "SC-7(5) - Deny by Default / Allow by Exception",
            "AC-4 - Information Flow Enforcement",
        ],
        "fedramp": ["SC-7 [Low, Moderate, High]", "AC-4 [Moderate, High]"],
    },
    "K8S-SEC-003": {
        "cis_benchmark": ["5.2.2 - Minimize the admission of containers with hostPID"],
        "nist_800_190": ["SC-39 - Process Isolation", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict host PID namespace sharing"],
        "nist_800_53": ["SC-39 - Process Isolation", "AC-3 - Access Enforcement", "AC-6 - Least Privilege"],
        "fedramp": ["AC-3 [Low, Moderate, High]", "AC-6 [Moderate, High]"],
    },
    "K8S-SEC-004": {
        "cis_benchmark": ["5.2.6 - Minimize the admission of root containers"],
        "nist_800_190": ["AC-6 - Least Privilege", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 3 - Pod Security: Containers should run as non-root user"],
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-6(2) - Non-Privileged Access for Nonsecurity Functions",
            "CM-7(1) - Least Functionality: Periodic Review",
        ],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(2) [Moderate, High]"],
    },
    "K8S-SEC-005": {
        "cis_benchmark": ["5.2.5 - Minimize the admission of containers with allowPrivilegeEscalation"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 3 - Pod Security: Prevent privilege escalation"],
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-6(10) - Least Privilege: Prohibit Non-Privileged Users from Executing Privileged Functions",
        ],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(10) [Moderate, High]"],
    },
    "K8S-SEC-006": {
        "cis_benchmark": ["5.2.13 - Minimize the admission of containers with host path volumes"],
        "nist_800_190": ["SC-4 - Information in Shared System Resources", "SC-39 - Process Isolation"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict hostPath volume mounts"],
        "nist_800_53": [
            "SC-4 - Information in Shared System Resources",
            "SC-28 - Protection of Information at Rest",
            "AC-3 - Access Enforcement",
        ],
        "fedramp": ["SC-4 [Moderate, High]", "SC-28 [Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-007": {
        "cis_benchmark": ["5.5.1 - Configure Image Provenance using ImagePolicyWebhook"],
        "nist_800_190": ["SI-7 - Software Integrity", "CM-2 - Baseline Configuration"],
        "nsa_cisa": ["Section 4 - Image Security: Use image digests instead of tags"],
        "nist_800_53": [
            "SI-7 - Software, Firmware, and Information Integrity",
            "SI-7(1) - Integrity Checks",
            "SA-12 - Supply Chain Protection",
            "CM-2 - Baseline Configuration",
        ],
        "fedramp": ["SI-7 [Moderate, High]", "SI-7(1) [Moderate, High]", "CM-2 [Low, Moderate, High]"],
    },
    "K8S-SEC-008": {
        "cis_benchmark": ["5.4.1 - Ensure resource requests and limits are set"],
        "nist_800_190": ["SC-6 - Resource Availability", "AU-4 - Audit Log Storage Capacity"],
        "nsa_cisa": ["Section 3 - Pod Security: Set resource requests and limits"],
        "nist_800_53": [
            "SC-6 - Resource Availability",
            "SC-5 - Denial-of-Service Protection",
            "CP-2 - Contingency Plan",
        ],
        "fedramp": ["SC-5 [Low, Moderate, High]", "SC-6 [High]"],
    },
    "K8S-SEC-009": {
        "cis_benchmark": ["5.4.1 - Prefer using secrets as files over environment variables"],
        "nist_800_190": ["SC-28 - Protection of Information at Rest", "IA-5 - Authenticator Management"],
        "nsa_cisa": ["Section 5 - Secrets Management: Mount secrets as volumes, not env vars"],
        "nist_800_53": [
            "SC-28 - Protection of Information at Rest",
            "SC-28(1) - Cryptographic Protection",
            "IA-5 - Authenticator Management",
            "IA-5(7) - No Embedded Unencrypted Static Authenticators",
        ],
        "fedramp": ["SC-28 [Moderate, High]", "IA-5 [Low, Moderate, High]", "IA-5(7) [Moderate, High]"],
    },
    "K8S-SEC-010": {
        "cis_benchmark": ["5.1.2 - Minimize access to secrets"],
        "nist_800_190": ["AU-3 - Content of Audit Records", "SI-4 - System Monitoring"],
        "nsa_cisa": ["Section 5 - Secrets Management: Prevent secret leakage in logs"],
        "nist_800_53": [
            "AU-3 - Content of Audit Records",
            "AU-12 - Audit Record Generation",
            "SI-4 - System Monitoring",
            "SI-11 - Error Handling",
        ],
        "fedramp": ["AU-3 [Low, Moderate, High]", "AU-12 [Low, Moderate, High]", "SI-4 [Low, Moderate, High]"],
    },
    "K8S-SEC-011": {
        "cis_benchmark": ["5.3.2 - Ensure NetworkPolicy is configured for all namespaces"],
        "nist_800_190": ["SC-7 - Boundary Protection", "AC-4 - Information Flow Enforcement"],
        "nsa_cisa": ["Section 6 - Network Separation: Use NetworkPolicies to restrict traffic"],
        "nist_800_53": [
            "SC-7 - Boundary Protection",
            "SC-7(5) - Deny by Default / Allow by Exception",
            "AC-4 - Information Flow Enforcement",
        ],
        "fedramp": ["SC-7 [Low, Moderate, High]", "SC-7(5) [Moderate, High]", "AC-4 [Moderate, High]"],
    },
    "K8S-SEC-012": {
        "cis_benchmark": [],
        "nist_800_190": ["AC-6 - Least Privilege", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 3 - Pod Security: Use restricted SCCs where possible"],
        "openshift": ["Use restricted or restricted-v2 SCC; avoid privileged, anyuid, hostaccess"],
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-6(9) - Least Privilege: Log Use of Privileged Functions",
            "CM-7 - Least Functionality",
        ],
        "fedramp": ["AC-6 [Moderate, High]", "CM-7 [Low, Moderate, High]"],
    },
    "K8S-SEC-013": {
        "cis_benchmark": ["5.7.1 - Create administrative boundaries using namespaces"],
        "nist_800_190": ["CM-6 - Configuration Settings", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 3 - Pod Security: Enforce Pod Security Standards at namespace level"],
        "nist_800_53": [
            "CM-6 - Configuration Settings",
            "CM-6(1) - Automated Management, Application, and Verification",
            "AC-3 - Access Enforcement",
        ],
        "fedramp": ["CM-6 [Low, Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-014": {
        "cis_benchmark": ["5.5.1 - Configure Image Provenance using ImagePolicyWebhook"],
        "nist_800_190": ["SI-7 - Software Integrity", "CM-3 - Configuration Change Control"],
        "nsa_cisa": ["Section 4 - Image Security: Ensure images are pulled from trusted sources"],
        "nist_800_53": [
            "SI-7 - Software, Firmware, and Information Integrity",
            "SI-7(1) - Integrity Checks",
            "CM-3 - Configuration Change Control",
        ],
        "fedramp": ["SI-7 [Moderate, High]", "SI-7(1) [Moderate, High]", "CM-3 [Moderate, High]"],
    },
    "K8S-SEC-015": {
        "cis_benchmark": ["5.1.1 - Ensure that the cluster-admin role is only used where required"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 2 - RBAC: Restrict access to sensitive resources"],
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions",
        ],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(10) [Moderate, High]"],
    },
    "K8S-SEC-016": {
        "cis_benchmark": ["5.1.8 - Limit use of the Bind, Impersonate and Escalate permissions"],
        "nist_800_190": ["AC-6 - Least Privilege", "AC-2 - Account Management"],
        "nsa_cisa": ["Section 2 - RBAC: Prevent RBAC privilege escalation"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-2 - Account Management", "AC-3 - Access Enforcement"],
        "fedramp": ["AC-2 [Low, Moderate, High]", "AC-6 [Moderate, High]"],
    },
    "K8S-SEC-017": {
        "cis_benchmark": [],
        "nist_800_190": ["CM-7 - Least Functionality", "SC-7 - Boundary Protection"],
        "nsa_cisa": ["Section 2 - RBAC: Understand scope of custom resources"],
        "nist_800_53": ["CM-7 - Least Functionality", "SC-7 - Boundary Protection"],
        "fedramp": ["CM-7 [Low, Moderate, High]"],
    },
    "K8S-SEC-018": {
        "cis_benchmark": [],
        "nist_800_190": ["CM-3 - Configuration Change Control"],
        "nsa_cisa": ["Section 2 - RBAC: Audit RBAC configuration regularly"],
        "nist_800_53": [
            "CM-3 - Configuration Change Control",
            "SA-10 - Developer Configuration Management",
            "AU-6 - Audit Record Review",
        ],
        "fedramp": ["CM-3 [Moderate, High]", "AU-6 [Low, Moderate, High]"],
        "openshift": ["Compare CSV-declared permissions against actual ClusterRole/Role bindings"],
    },
    "K8S-SEC-019": {
        "cis_benchmark": [],
        "nist_800_190": ["SI-7 - Software Integrity", "SA-12 - Supply Chain Protection"],
        "nsa_cisa": ["Section 4 - Image Security: Verify operator supply chain"],
        "nist_800_53": [
            "SI-7 - Software, Firmware, and Information Integrity",
            "SA-12 - Supply Chain Protection",
            "CM-3 - Configuration Change Control",
        ],
        "fedramp": ["SI-7 [Moderate, High]", "CM-3 [Moderate, High]"],
        "openshift": ["Set InstallPlan approval to Manual for production operators"],
    },
    "K8S-SEC-030": {
        "cis_benchmark": ["5.1.1 - Ensure that the cluster-admin role is only used where required"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 2 - RBAC: Restrict service account permissions"],
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions",
        ],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(10) [Moderate, High]"],
    },
    "K8S-SEC-031": {
        "cis_benchmark": ["5.1.1 - Ensure that the cluster-admin role is only used where required"],
        "nist_800_190": ["AC-6 - Least Privilege", "AC-2 - Account Management"],
        "nsa_cisa": ["Section 2 - RBAC: Avoid cluster-admin bindings"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-2 - Account Management", "AC-2(7) - Privileged User Accounts"],
        "fedramp": ["AC-2 [Low, Moderate, High]", "AC-6 [Moderate, High]"],
    },
    "K8S-SEC-032": {
        "cis_benchmark": ["5.1.3 - Minimize wildcard use in Roles and ClusterRoles"],
        "nist_800_190": ["AC-6 - Least Privilege", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 2 - RBAC: Avoid wildcard permissions in roles"],
        "nist_800_53": ["AC-6 - Least Privilege", "CM-7 - Least Functionality", "AC-3 - Access Enforcement"],
        "fedramp": ["AC-6 [Moderate, High]", "CM-7 [Low, Moderate, High]"],
    },
    "K8S-SEC-033": {
        "cis_benchmark": ["5.1.8 - Limit use of the Bind, Impersonate and Escalate permissions"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 2 - RBAC: Prevent RBAC privilege escalation"],
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-3 - Access Enforcement",
            "AC-6(2) - Non-Privileged Access for Nonsecurity Functions",
        ],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(2) [Moderate, High]"],
    },
    "K8S-SEC-020": {
        "cis_benchmark": [],
        "nist_800_190": ["SC-7 - Boundary Protection"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict access to cloud metadata services"],
        "nist_800_53": ["SC-7 - Boundary Protection", "AC-3 - Access Enforcement"],
        "fedramp": ["SC-7 [Low, Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-021": {
        "cis_benchmark": [],
        "nist_800_190": ["SC-8 - Transmission Confidentiality and Integrity"],
        "nsa_cisa": ["Section 6 - Network Separation: Encrypt all traffic"],
        "nist_800_53": [
            "SC-8 - Transmission Confidentiality and Integrity",
            "SC-8(1) - Cryptographic Protection",
            "SC-23 - Session Authenticity",
        ],
        "fedramp": ["SC-8 [Moderate, High]", "SC-8(1) [Moderate, High]"],
    },
    "K8S-SEC-022": {
        "cis_benchmark": ["5.3.2 - Ensure NetworkPolicy is configured for all namespaces"],
        "nist_800_190": ["SC-7 - Boundary Protection", "AC-4 - Information Flow Enforcement"],
        "nsa_cisa": ["Section 6 - Network Separation: Verify NetworkPolicy enforcement"],
        "nist_800_53": ["SC-7(5) - Deny by Default / Allow by Exception", "AC-4 - Information Flow Enforcement"],
        "fedramp": ["SC-7 [Low, Moderate, High]", "AC-4 [Moderate, High]"],
    },
    "K8S-SEC-023": {
        "cis_benchmark": ["5.1.5 - Ensure that default service accounts are not actively used"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 2 - RBAC: Verify actual SA permissions match declared"],
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions",
        ],
        "fedramp": ["AC-6 [Moderate, High]"],
    },
    "K8S-SEC-024": {
        "cis_benchmark": ["5.3.2 - Ensure NetworkPolicy is configured for all namespaces"],
        "nist_800_190": ["SC-7 - Boundary Protection"],
        "nsa_cisa": ["Section 6 - Network Separation: Restrict cross-namespace access"],
        "nist_800_53": ["SC-7 - Boundary Protection", "AC-4 - Information Flow Enforcement"],
        "fedramp": ["SC-7 [Low, Moderate, High]"],
    },
    "K8S-SEC-025": {
        "cis_benchmark": [],
        "nist_800_190": ["SC-8 - Transmission Confidentiality and Integrity"],
        "nsa_cisa": ["Section 6 - Network Separation: Encrypt all internal traffic"],
        "nist_800_53": ["SC-8 - Transmission Confidentiality and Integrity", "SC-8(1) - Cryptographic Protection"],
        "fedramp": ["SC-8 [Moderate, High]"],
    },
    "K8S-SEC-026": {
        "cis_benchmark": ["4.2.1 - Ensure that the kubelet service file permissions are set"],
        "nist_800_190": ["SC-7 - Boundary Protection", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict kubelet API access"],
        "nist_800_53": ["SC-7 - Boundary Protection", "AC-3 - Access Enforcement"],
        "fedramp": ["SC-7 [Low, Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-027": {
        "cis_benchmark": [],
        "nist_800_190": ["SC-7 - Boundary Protection"],
        "nsa_cisa": ["Section 6 - Network Separation: Restrict egress traffic"],
        "nist_800_53": [
            "SC-7 - Boundary Protection",
            "SC-7(5) - Deny by Default / Allow by Exception",
            "AC-4 - Information Flow Enforcement",
        ],
        "fedramp": ["SC-7 [Low, Moderate, High]", "AC-4 [Moderate, High]"],
    },
    "K8S-SEC-028": {
        "cis_benchmark": [],
        "nist_800_190": ["SC-8 - Transmission Confidentiality and Integrity"],
        "nsa_cisa": ["Section 6 - Network Separation: Ensure service mesh enforcement"],
        "nist_800_53": ["SC-8 - Transmission Confidentiality and Integrity", "SC-7 - Boundary Protection"],
        "fedramp": ["SC-8 [Moderate, High]"],
    },
    "K8S-SEC-029": {
        "cis_benchmark": [],
        "nist_800_190": ["AC-3 - Access Enforcement", "AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 2 - RBAC: Restrict CRD access"],
        "nist_800_53": ["AC-3 - Access Enforcement", "AC-6 - Least Privilege"],
        "fedramp": ["AC-3 [Low, Moderate, High]", "AC-6 [Moderate, High]"],
    },
    "K8S-SEC-040": {
        "cis_benchmark": ["5.2.1 - Minimize the admission of privileged containers"],
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions",
            "CM-7 - Least Functionality",
        ],
        "nsa_cisa": [
            "Section 3 - Pod Security: Operators should not create privileged pods from user-controlled CR input"
        ],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(10) [Moderate, High]", "CM-7 [Moderate, High]"],
    },
    "K8S-SEC-041": {
        "cis_benchmark": ["5.5.1 - Configure Image Provenance using ImagePolicyWebhook"],
        "nist_800_53": [
            "SI-7 - Software, Firmware, and Information Integrity",
            "SA-10 - Developer Configuration Management",
        ],
        "nsa_cisa": ["Section 4 - Supply Chain: Verify container images"],
        "fedramp": ["SI-7 [Moderate, High]", "SA-10 [Moderate, High]"],
    },
    "K8S-SEC-042": {
        "cis_benchmark": [],
        "nist_800_53": [
            "AC-3 - Access Enforcement",
            "AC-6 - Least Privilege",
            "SI-7 - Software, Firmware, and Information Integrity",
        ],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict command execution through CRDs"],
        "fedramp": ["AC-3 [Low, Moderate, High]", "SI-7 [Moderate, High]"],
    },
    "K8S-SEC-043": {
        "cis_benchmark": ["5.2.13 - Minimize the admission of containers with host path volumes"],
        "nist_800_53": ["SC-4 - Information in Shared System Resources", "SC-39 - Process Isolation"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict hostPath volume mounts via CRDs"],
        "fedramp": ["SC-4 [Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-044": {
        "cis_benchmark": [],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 2 - RBAC: Prevent SA impersonation via CRDs"],
        "fedramp": ["AC-6 [Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-045": {
        "cis_benchmark": [],
        "nist_800_53": [
            "CM-3 - Configuration Change Control",
            "CM-5 - Access Restrictions for Change",
            "AC-3 - Access Enforcement",
        ],
        "nsa_cisa": ["Section 2 - RBAC: Restrict access to operator configuration"],
        "fedramp": ["CM-3 [Moderate, High]", "CM-5 [Moderate, High]"],
    },
    "K8S-SEC-046": {
        "cis_benchmark": [],
        "nist_800_53": [
            "SC-28 - Protection of Information at Rest",
            "AC-3 - Access Enforcement",
            "IA-5 - Authenticator Management",
        ],
        "nsa_cisa": ["Section 2 - Secrets: Restrict who can modify operator secrets"],
        "fedramp": ["SC-28 [Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-047": {
        "cis_benchmark": [],
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions",
            "AC-3 - Access Enforcement",
        ],
        "nsa_cisa": ["Section 2 - RBAC: Exposed pods should not have CRD manipulation permissions"],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(10) [Moderate, High]"],
    },
    "K8S-SEC-048": {
        "cis_benchmark": [],
        "nist_800_53": ["CM-5 - Access Restrictions for Change", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 2 - RBAC: Exposed pods should not have operator config modification permissions"],
        "fedramp": ["CM-5 [Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-050": {
        "cis_benchmark": ["5.1.5 - Ensure that default service accounts are not actively used"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 2 - RBAC: Restrict broad group bindings"],
        "fedramp": ["AC-6 [Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-051": {
        "cis_benchmark": ["5.1.5 - Ensure that default service accounts are not actively used"],
        "nist_800_53": [
            "AC-14 - Permitted Actions Without Identification or Authentication",
            "AC-3 - Access Enforcement",
        ],
        "nsa_cisa": ["Section 2 - RBAC: No unauthenticated access to cluster resources"],
        "fedramp": ["AC-14 [Low, Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-052": {
        "cis_benchmark": ["5.4.1 - Prefer using secrets as files over environment variables"],
        "nist_800_53": ["SC-28 - Protection of Information at Rest", "IA-5 - Authenticator Management"],
        "nsa_cisa": ["Section 5 - Secrets Management: Do not store credentials in ConfigMaps"],
        "fedramp": ["SC-28 [Moderate, High]", "IA-5 [Low, Moderate, High]"],
    },
    "K8S-SEC-053": {
        "cis_benchmark": [],
        "nist_800_53": ["SC-28 - Protection of Information at Rest", "IA-5 - Authenticator Management"],
        "nsa_cisa": ["Section 5 - Secrets Management: Connection strings should not be in ConfigMaps"],
        "fedramp": ["SC-28 [Moderate, High]", "IA-5 [Low, Moderate, High]"],
    },
    "K8S-SEC-054": {
        "cis_benchmark": [],
        "nist_800_53": [
            "SC-7 - Boundary Protection",
            "SC-8 - Transmission Confidentiality and Integrity",
            "AC-4 - Information Flow Enforcement",
        ],
        "nsa_cisa": ["Section 6 - Network Separation: Use FQDN for cross-namespace service references"],
        "fedramp": ["SC-7 [Low, Moderate, High]", "SC-8 [Moderate, High]"],
    },
    "K8S-SEC-055": {
        "cis_benchmark": [],
        "nist_800_53": ["SC-7 - Boundary Protection", "SC-8 - Transmission Confidentiality and Integrity"],
        "nsa_cisa": ["Section 6 - Network Separation: Use FQDN for service references to prevent DNS interception"],
        "fedramp": ["SC-7 [Low, Moderate, High]", "SC-8 [Moderate, High]"],
    },
    "K8S-SEC-056": {
        "cis_benchmark": ["5.1.8 - Limit use of the Bind, Impersonate and Escalate permissions"],
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-2 - Account Management",
            "AC-6(9) - Log Use of Privileged Functions",
        ],
        "nsa_cisa": ["Section 4 - RBAC: Restrict ability to create ClusterRoleBindings"],
        "fedramp": ["AC-6 [Moderate, High]", "AC-2 [Low, Moderate, High]"],
    },
    "K8S-SEC-057": {
        "cis_benchmark": [],
        "nist_800_53": [
            "SI-7 - Software, Firmware, and Information Integrity",
            "CM-5 - Access Restrictions for Change",
        ],
        "nsa_cisa": ["Section 4 - RBAC: Restrict webhook configuration creation to platform administrators"],
        "fedramp": ["SI-7 [Moderate, High]", "CM-5 [Moderate, High]"],
    },
    "K8S-SEC-058": {
        "cis_benchmark": [],
        "nist_800_53": [
            "SI-7 - Software, Firmware, and Information Integrity",
            "SA-12 - Supply Chain Protection",
            "CM-3 - Configuration Change Control",
        ],
        "nsa_cisa": ["Section 5 - Supply Chain: Restrict operator subscription modification to OLM service accounts"],
        "fedramp": ["SI-7 [Moderate, High]", "CM-3 [Moderate, High]"],
    },
    "K8S-SEC-060": {
        "cis_benchmark": ["5.2.9 - Minimize the admission of containers with SUID binaries"],
        "nist_800_53": ["AC-6 - Least Privilege", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 3 - Pod Security: Use minimal container images without unnecessary binaries"],
        "fedramp": ["AC-6 [Moderate, High]", "CM-7 [Moderate, High]"],
    },
    "K8S-SEC-061": {
        "cis_benchmark": ["5.2.8 - Minimize the admission of containers with added capabilities"],
        "nist_800_53": ["AC-6 - Least Privilege", "SC-39 - Process Isolation"],
        "nsa_cisa": ["Section 3 - Pod Security: Drop all capabilities and add only those required"],
        "fedramp": ["AC-6 [Moderate, High]", "SC-39 [Moderate, High]"],
    },
    "K8S-SEC-062": {
        "cis_benchmark": ["5.2.7 - Minimize the admission of containers with writable root filesystem"],
        "nist_800_53": ["AC-3 - Access Enforcement", "SC-4 - Information in Shared System Resources"],
        "nsa_cisa": ["Section 3 - Pod Security: Use read-only root filesystem"],
        "fedramp": ["AC-3 [Low, Moderate, High]", "SC-4 [Moderate, High]"],
    },
    "K8S-SEC-063": {
        "cis_benchmark": [],
        "nist_800_53": ["AC-6 - Least Privilege", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 3 - Pod Security: Never mount container runtime sockets"],
        "fedramp": ["AC-6 [Moderate, High]", "CM-7 [Moderate, High]"],
    },
    "K8S-SEC-064": {
        "cis_benchmark": [],
        "nist_800_53": ["AC-6 - Least Privilege", "SI-7 - Software, Firmware, and Information Integrity"],
        "nsa_cisa": ["Section 4 - RBAC: Restrict CronJob/Job creation to authorized service accounts"],
        "fedramp": ["AC-6 [Moderate, High]", "SI-7 [Moderate, High]"],
    },
    "K8S-SEC-065": {
        "cis_benchmark": [],
        "nist_800_53": [
            "CM-5 - Access Restrictions for Change",
            "SI-7 - Software, Firmware, and Information Integrity",
        ],
        "nsa_cisa": ["Section 5 - Supply Chain: Restrict image push to CI/CD service accounts"],
        "fedramp": ["CM-5 [Moderate, High]", "SI-7 [Moderate, High]"],
    },
    "K8S-SEC-066": {
        "cis_benchmark": [],
        "nist_800_53": ["CM-5 - Access Restrictions for Change", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 5 - Supply Chain: Restrict build capabilities"],
        "fedramp": ["CM-5 [Moderate, High]", "CM-7 [Moderate, High]"],
    },
    "K8S-SEC-067": {
        "cis_benchmark": [],
        "nist_800_53": ["AU-9 - Protection of Audit Information", "AU-12 - Audit Record Generation"],
        "nsa_cisa": ["Section 7 - Logging: Protect audit logs from modification"],
        "fedramp": ["AU-9 [Low, Moderate, High]", "AU-12 [Low, Moderate, High]"],
    },
    "K8S-SEC-068": {
        "cis_benchmark": ["5.1.8 - Limit use of the Bind, Impersonate and Escalate permissions"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 4 - RBAC: Restrict impersonation permissions"],
        "fedramp": ["AC-6 [Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-069": {
        "cis_benchmark": [],
        "nist_800_53": ["SC-12 - Cryptographic Key Establishment and Management", "IA-5 - Authenticator Management"],
        "nsa_cisa": ["Section 5 - Supply Chain: Remove unused credentials"],
        "fedramp": ["SC-12 [Moderate, High]", "IA-5 [Low, Moderate, High]"],
    },
    "K8S-SEC-070": {
        "cis_benchmark": ["1.2.29 - Ensure that the --encryption-provider-config argument is set"],
        "nist_800_53": ["SC-28 - Protection of Information at Rest"],
        "nsa_cisa": ["Section 3 - Secrets: Enable encryption at rest for etcd"],
        "fedramp": ["SC-28 [Moderate, High]"],
    },
    "K8S-SEC-071": {
        "cis_benchmark": ["5.7.2 - Ensure Pod Security Admission is set to enforce"],
        "nist_800_53": ["CM-6 - Configuration Settings", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 3 - Pod Security: Enforce Pod Security Standards"],
        "fedramp": ["CM-6 [Low, Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-072": {
        "cis_benchmark": [],
        "nist_800_53": ["IA-2 - Identification and Authentication", "IA-5 - Authenticator Management"],
        "nsa_cisa": ["Section 4 - Authentication: Use secure identity providers"],
        "fedramp": ["IA-2 [Low, Moderate, High]", "IA-5 [Low, Moderate, High]"],
    },
    "K8S-SEC-073": {
        "cis_benchmark": ["5.1.6 - Ensure that Service Account Tokens are only mounted where necessary"],
        "nist_800_53": ["IA-5 - Authenticator Management", "AC-2 - Account Management"],
        "nsa_cisa": ["Section 4 - Authentication: Use bound service account tokens with expiry"],
        "fedramp": ["IA-5 [Low, Moderate, High]", "AC-2 [Low, Moderate, High]"],
    },
    "K8S-SEC-074": {
        "cis_benchmark": [],
        "nist_800_53": ["IA-2 - Identification and Authentication", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 4 - Authentication: Restrict OAuth client creation"],
        "fedramp": ["IA-2 [Low, Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-075": {
        "cis_benchmark": [],
        "nist_800_53": ["CM-3 - Configuration Change Control", "SI-7 - Software, Firmware, and Information Integrity"],
        "nsa_cisa": ["Section 2 - Control Plane: Restrict MachineConfig modification"],
        "fedramp": ["CM-3 [Moderate, High]", "SI-7 [Moderate, High]"],
    },
    "K8S-SEC-076": {
        "cis_benchmark": [],
        "nist_800_53": ["CM-3 - Configuration Change Control", "SA-12 - Supply Chain Protection"],
        "nsa_cisa": ["Section 5 - Supply Chain: Restrict cluster version modification"],
        "fedramp": ["CM-3 [Moderate, High]", "SA-12 [Moderate, High]"],
    },
    "K8S-SEC-077": {
        "cis_benchmark": [],
        "nist_800_53": ["AU-9 - Protection of Audit Information", "SI-4 - System Monitoring"],
        "nsa_cisa": ["Section 7 - Logging: Protect monitoring configuration from tampering"],
        "fedramp": ["AU-9 [Low, Moderate, High]", "SI-4 [Low, Moderate, High]"],
    },
    "K8S-SEC-078": {
        "cis_benchmark": [],
        "nist_800_53": ["SC-8 - Transmission Confidentiality and Integrity", "SC-7 - Boundary Protection"],
        "nsa_cisa": ["Section 6 - Network Separation: Restrict ingress controller modification"],
        "fedramp": ["SC-8 [Moderate, High]", "SC-7 [Low, Moderate, High]"],
    },
    "K8S-SEC-079": {
        "cis_benchmark": [],
        "nist_800_53": [
            "SI-7 - Software, Firmware, and Information Integrity",
            "CM-5 - Access Restrictions for Change",
        ],
        "nsa_cisa": ["Section 5 - Supply Chain: Restrict image registry configuration"],
        "fedramp": ["SI-7 [Moderate, High]", "CM-5 [Moderate, High]"],
    },
    "K8S-SEC-080": {
        "cis_benchmark": [],
        "nist_800_53": ["SI-4 - System Monitoring", "AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 7 - Logging: Restrict monitoring resource creation"],
        "fedramp": ["SI-4 [Low, Moderate, High]", "AC-6 [Moderate, High]"],
    },
    "K8S-SEC-081": {
        "cis_benchmark": [],
        "nist_800_53": ["SC-39 - Process Isolation", "AC-4 - Information Flow Enforcement"],
        "nsa_cisa": ["Section 2 - Control Plane: Workloads must not run on control plane nodes"],
        "fedramp": ["SC-39 [Moderate, High]", "AC-4 [Moderate, High]"],
    },
    "K8S-SEC-082": {
        "cis_benchmark": [],
        "nist_800_53": ["AC-6 - Least Privilege", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict control plane node tolerations"],
        "fedramp": ["AC-6 [Moderate, High]", "CM-7 [Moderate, High]"],
    },
    "K8S-SEC-083": {
        "cis_benchmark": ["3.2.1 - Ensure that a minimal audit policy is created"],
        "nist_800_53": ["AU-2 - Audit Events", "AU-3 - Content of Audit Records", "AU-12 - Audit Record Generation"],
        "nsa_cisa": ["Section 7 - Logging: Enable audit logging on API server"],
        "fedramp": ["AU-2 [Low, Moderate, High]", "AU-3 [Low, Moderate, High]", "AU-12 [Low, Moderate, High]"],
    },
    "K8S-SEC-084": {
        "cis_benchmark": ["5.7.1 - Create administrative boundaries using namespaces", "5.1.1 - Ensure RBAC is in use"],
        "nist_800_53": ["AC-4 - Information Flow Enforcement", "AC-6 - Least Privilege", "SC-4 - Information in Shared System Resources"],
        "nsa_cisa": ["Section 2 - RBAC: Restrict cross-tenant access"],
        "fedramp": ["AC-4 [Moderate, High]", "AC-6 [Moderate, High]"],
    },
    "K8S-SEC-085": {
        "cis_benchmark": ["5.3.2 - Ensure NetworkPolicies defined for all namespaces"],
        "nist_800_53": ["SC-7 - Boundary Protection", "AC-4 - Information Flow Enforcement"],
        "nsa_cisa": ["Section 6 - Network Separation: Restrict cross-namespace traffic"],
        "fedramp": ["SC-7 [Low, Moderate, High]"],
    },
    "K8S-SEC-086": {
        "cis_benchmark": ["5.1.5 - Ensure default SA is not actively used", "5.7.1 - Create administrative boundaries"],
        "nist_800_53": ["AC-4 - Information Flow Enforcement", "AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 2 - RBAC: Default SA isolation"],
        "fedramp": ["AC-4 [Moderate, High]", "AC-6 [Moderate, High]"],
    },
    "K8S-SEC-087": {
        "cis_benchmark": [],
        "nist_800_53": ["SI-7 - Software Integrity", "CM-5 - Access Restrictions for Change", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 4 - RBAC: Restrict webhook creation scope"],
        "fedramp": ["SI-7 [Moderate, High]", "CM-5 [Moderate, High]"],
    },
    "K8S-SEC-088": {
        "cis_benchmark": ["5.4.1 - Ensure Resource Quotas are configured"],
        "nist_800_53": ["SC-6 - Resource Availability", "SC-5 - Denial-of-Service Protection"],
        "nsa_cisa": ["Section 3 - Pod Security: Configure resource limits"],
        "fedramp": ["SC-5 [Low, Moderate, High]", "SC-6 [High]"],
    },
    "K8S-SEC-089": {
        "cis_benchmark": ["5.4.1 - Ensure Resource Quotas are configured"],
        "nist_800_53": ["SC-6 - Resource Availability"],
        "nsa_cisa": ["Section 3 - Pod Security: Configure LimitRange defaults"],
        "fedramp": ["SC-6 [High]"],
    },
    "K8S-SEC-090": {
        "cis_benchmark": [],
        "nist_800_53": ["SC-39 - Process Isolation", "AC-4 - Information Flow Enforcement"],
        "nsa_cisa": ["Section 3 - Pod Security: Node isolation"],
        "fedramp": ["SC-39 [Moderate, High]"],
    },
    "K8S-SEC-091": {
        "cis_benchmark": [],
        "nist_800_53": ["AC-4 - Information Flow Enforcement", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 6 - Network Separation: Cross-namespace references"],
        "fedramp": ["AC-4 [Moderate, High]"],
    },
    "K8S-SEC-092": {
        "cis_benchmark": [],
        "nist_800_53": ["SI-7 - Software Integrity", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 6 - Network Separation: Ingress annotation interference"],
        "fedramp": ["SI-7 [Moderate, High]"],
    },
    "K8S-SEC-093": {
        "cis_benchmark": ["5.3.2 - Ensure NetworkPolicies defined for all namespaces"],
        "nist_800_53": ["SC-7 - Boundary Protection", "AC-4 - Information Flow Enforcement"],
        "nsa_cisa": ["Section 6 - Network Separation: Default-deny per tenant"],
        "fedramp": ["SC-7 [Low, Moderate, High]"],
    },
    "K8S-SEC-094": {
        "cis_benchmark": ["5.3.2 - Ensure NetworkPolicies defined for all namespaces"],
        "nist_800_53": ["SC-7 - Boundary Protection", "AC-4 - Information Flow Enforcement"],
        "nsa_cisa": ["Section 6 - Network Separation: Cross-tenant network rules"],
        "fedramp": ["SC-7 [Low, Moderate, High]"],
    },
    "K8S-SEC-095": {
        "cis_benchmark": [],
        "nist_800_53": ["SI-2 - Flaw Remediation", "RA-5 - Vulnerability Monitoring and Scanning"],
        "nsa_cisa": ["Section 3 - Pod Security: Keep kernel and container runtime updated"],
        "fedramp": ["SI-2 [Low, Moderate, High]", "RA-5 [Low, Moderate, High]"],
    },
    "K8S-SEC-096": {
        "cis_benchmark": [],
        "nist_800_53": ["SC-8 - Transmission Confidentiality and Integrity", "SC-23 - Session Authenticity"],
        "nsa_cisa": ["Section 6 - Network Separation: Enforce mTLS between services"],
        "fedramp": ["SC-8 [Moderate, High]"],
    },
    "K8S-SEC-097": {
        "cis_benchmark": [],
        "nist_800_53": ["AC-3 - Access Enforcement", "AC-4 - Information Flow Enforcement"],
        "nsa_cisa": ["Section 2 - RBAC: Restrict service-to-service access"],
        "fedramp": ["AC-3 [Low, Moderate, High]", "AC-4 [Moderate, High]"],
    },
    "K8S-SEC-098": {
        "cis_benchmark": [],
        "nist_800_53": ["SC-8 - Transmission Confidentiality and Integrity", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 6 - Network Separation: Ensure sidecar injection for mesh policies"],
        "fedramp": ["SC-8 [Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-099": {
        "cis_benchmark": ["5.7.1 - Create administrative boundaries using namespaces"],
        "nist_800_53": ["AC-3 - Access Enforcement", "AC-6 - Least Privilege", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 3 - Pod Security: Do not use run-level labels on user namespaces"],
        "fedramp": ["AC-3 [Low, Moderate, High]", "AC-6 [Moderate, High]"],
    },
    "K8S-SEC-100": {
        "cis_benchmark": ["5.1.1 - Ensure RBAC is in use"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-6(9) - Log Use of Privileged Functions"],
        "nsa_cisa": ["Section 2 - RBAC: Restrict namespace creation to administrators"],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(9) [Moderate, High]"],
    },
    "K8S-SEC-101": {
        "cis_benchmark": ["5.2.13 - Minimize the admission of containers with added capabilities"],
        "nist_800_53": ["AC-6 - Least Privilege", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 3 - Pod Security: Remove file capabilities from container images"],
        "fedramp": ["AC-6 [Moderate, High]", "CM-7 [Moderate, High]"],
    },
    "K8S-SEC-102": {
        "cis_benchmark": ["5.4.2 - Minimize access to create pods"],
        "nist_800_53": ["IA-5 - Authenticator Management", "SC-12 - Cryptographic Key Establishment"],
        "nsa_cisa": ["Section 5 - Secrets Management: Use workload identity for cloud access"],
        "fedramp": ["IA-5 [Low, Moderate, High]", "SC-12 [Moderate, High]"],
    },
    "K8S-SEC-103": {
        "cis_benchmark": [],
        "nist_800_53": ["SC-12 - Cryptographic Key Establishment", "IA-5 - Authenticator Management"],
        "nsa_cisa": ["Section 5 - Secrets Management: Protect private keys"],
        "fedramp": ["SC-12 [Moderate, High]"],
    },
    "K8S-SEC-104": {
        "cis_benchmark": ["5.4.1 - Prefer using secrets over environment variables"],
        "nist_800_53": ["IA-5 - Authenticator Management", "SC-28 - Protection of Information at Rest"],
        "nsa_cisa": ["Section 5 - Secrets Management: Use Secrets, not ConfigMaps"],
        "fedramp": ["IA-5 [Low, Moderate, High]", "SC-28 [Moderate, High]"],
    },
    "K8S-SEC-105": {
        "cis_benchmark": [],
        "nist_800_53": ["IA-5 - Authenticator Management", "AU-11 - Audit Record Retention"],
        "nsa_cisa": ["Section 5 - Secrets Management: Clear credential artifacts"],
        "fedramp": ["IA-5 [Low, Moderate, High]"],
    },
    "K8S-SEC-106": {
        "cis_benchmark": [],
        "nist_800_53": ["CM-2 - Baseline Configuration", "SA-11 - Developer Testing"],
        "nsa_cisa": ["Section 5 - Secrets Management: Exclude .git from images"],
        "fedramp": ["CM-2 [Low, Moderate, High]"],
    },
    "K8S-SEC-107": {
        "cis_benchmark": [],
        "nist_800_53": ["IA-5 - Authenticator Management", "SC-28 - Protection of Information at Rest"],
        "nsa_cisa": ["Section 5 - Secrets Management: Use Secrets for database credentials"],
        "fedramp": ["IA-5 [Low, Moderate, High]", "SC-28 [Moderate, High]"],
    },
    "K8S-SEC-059": {
        "cis_benchmark": ["5.2.13 - Minimize the admission of containers with added capabilities"],
        "nist_800_53": ["SC-4 - Information in Shared System Resources", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict hostPath volume mounts to read-only"],
        "fedramp": ["SC-4 [Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
}

# Merge PCI DSS 4.0, HIPAA, SOC 2 mappings into COMPLIANCE_MAP
for _rule_id, _extra in _EXTRA_FRAMEWORKS.items():
    if _rule_id in COMPLIANCE_MAP:
        COMPLIANCE_MAP[_rule_id].update(_extra)

# Offline reference for compliance controls — title, description, and documentation URL
# Used by --verbose reports and MCP tools to provide authoritative context
COMPLIANCE_REFERENCE = {
    # NIST 800-53 Controls
    "AC-3": {
        "framework": "NIST 800-53",
        "title": "Access Enforcement",
        "description": "Enforce approved authorizations for logical access to information and system resources in accordance with applicable access control policies.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-3/",
    },
    "AC-4": {
        "framework": "NIST 800-53",
        "title": "Information Flow Enforcement",
        "description": "Enforce approved authorizations for controlling the flow of information within the system and between connected systems based on information flow control policies.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-4/",
    },
    "AC-6": {
        "framework": "NIST 800-53",
        "title": "Least Privilege",
        "description": "Employ the principle of least privilege, allowing only authorized accesses for users and processes which are necessary to accomplish assigned organizational tasks.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/",
    },
    "AC-6(2)": {
        "framework": "NIST 800-53",
        "title": "Least Privilege: Non-Privileged Access for Nonsecurity Functions",
        "description": "Require that users of system accounts (or roles) with access to security functions or security-relevant information use non-privileged accounts or roles when accessing nonsecurity functions.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/ac-6-2/",
    },
    "AC-6(9)": {
        "framework": "NIST 800-53",
        "title": "Least Privilege: Log Use of Privileged Functions",
        "description": "Log the execution of privileged functions.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/ac-6-9/",
    },
    "AC-6(10)": {
        "framework": "NIST 800-53",
        "title": "Least Privilege: Prohibit Non-Privileged Users from Executing Privileged Functions",
        "description": "Prevent non-privileged users from executing privileged functions.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/ac-6-10/",
    },
    "AU-3": {
        "framework": "NIST 800-53",
        "title": "Content of Audit Records",
        "description": "Ensure that audit records contain information that establishes the type of event, when and where it occurred, the source, the outcome, and the identity of any individuals or subjects associated with the event.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/au/au-3/",
    },
    "AU-12": {
        "framework": "NIST 800-53",
        "title": "Audit Record Generation",
        "description": "Provide audit record generation capability for the event types the system is capable of auditing. Allow designated organizational personnel to select the event types that are to be audited.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/au/au-12/",
    },
    "CM-2": {
        "framework": "NIST 800-53",
        "title": "Baseline Configuration",
        "description": "Develop, document, and maintain a current baseline configuration of the system under configuration control.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/cm/cm-2/",
    },
    "CM-7": {
        "framework": "NIST 800-53",
        "title": "Least Functionality",
        "description": "Configure the system to provide only mission-essential capabilities. Prohibit or restrict the use of functions, ports, protocols, and services as defined by organizational policy.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/cm/cm-7/",
    },
    "CM-7(1)": {
        "framework": "NIST 800-53",
        "title": "Least Functionality: Periodic Review",
        "description": "Review the system periodically to identify unnecessary and/or nonsecure functions, ports, protocols, and services. Disable or remove those deemed unnecessary.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/cm/cm-7/cm-7-1/",
    },
    "CP-2": {
        "framework": "NIST 800-53",
        "title": "Contingency Plan",
        "description": "Develop a contingency plan for the system that identifies essential mission and business functions, provides recovery objectives and restoration priorities, and addresses contingency roles and responsibilities.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/cp/cp-2/",
    },
    "IA-5": {
        "framework": "NIST 800-53",
        "title": "Authenticator Management",
        "description": "Manage system authenticators by verifying the identity of the individual, group, role, service, or device receiving the authenticator as part of the initial authenticator distribution.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ia/ia-5/",
    },
    "IA-5(7)": {
        "framework": "NIST 800-53",
        "title": "Authenticator Management: No Embedded Unencrypted Static Authenticators",
        "description": "Ensure that unencrypted static authenticators are not embedded in applications or other forms of static storage.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ia/ia-5/ia-5-7/",
    },
    "SA-12": {
        "framework": "NIST 800-53",
        "title": "Supply Chain Protection",
        "description": "Protect against supply chain threats by employing security safeguards as part of a comprehensive, defense-in-breadth information security strategy.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sa/sa-12/",
    },
    "SC-4": {
        "framework": "NIST 800-53",
        "title": "Information in Shared System Resources",
        "description": "Prevent unauthorized and unintended information transfer via shared system resources.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-4/",
    },
    "SC-5": {
        "framework": "NIST 800-53",
        "title": "Denial-of-Service Protection",
        "description": "Protect against or limit the effects of denial-of-service attacks by employing security safeguards.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-5/",
    },
    "SC-6": {
        "framework": "NIST 800-53",
        "title": "Resource Availability",
        "description": "Protect the availability of resources by allocating resources by priority, quota, or combination thereof.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-6/",
    },
    "SC-7": {
        "framework": "NIST 800-53",
        "title": "Boundary Protection",
        "description": "Monitor and control communications at the external managed interfaces to the system and at key internal managed interfaces within the system.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-7/",
    },
    "SC-7(5)": {
        "framework": "NIST 800-53",
        "title": "Boundary Protection: Deny by Default / Allow by Exception",
        "description": "Deny network communications traffic by default and allow network communications traffic by exception.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-7/sc-7-5/",
    },
    "SC-28": {
        "framework": "NIST 800-53",
        "title": "Protection of Information at Rest",
        "description": "Protect the confidentiality and integrity of information at rest.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-28/",
    },
    "SC-28(1)": {
        "framework": "NIST 800-53",
        "title": "Protection of Information at Rest: Cryptographic Protection",
        "description": "Implement cryptographic mechanisms to prevent unauthorized disclosure and modification of information at rest.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-28/sc-28-1/",
    },
    "SC-39": {
        "framework": "NIST 800-53",
        "title": "Process Isolation",
        "description": "Maintain a separate execution domain for each executing system process.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-39/",
    },
    "SI-4": {
        "framework": "NIST 800-53",
        "title": "System Monitoring",
        "description": "Monitor the system to detect attacks and indicators of potential attacks, unauthorized local, network, and remote connections.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/si/si-4/",
    },
    "SI-7": {
        "framework": "NIST 800-53",
        "title": "Software, Firmware, and Information Integrity",
        "description": "Employ integrity verification tools to detect unauthorized changes to software, firmware, and information.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/si/si-7/",
    },
    "SI-7(1)": {
        "framework": "NIST 800-53",
        "title": "Software Integrity: Integrity Checks",
        "description": "Perform an integrity check of software, firmware, and information at startup, at transitional states, or at regular intervals.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/si/si-7/si-7-1/",
    },
    "SI-11": {
        "framework": "NIST 800-53",
        "title": "Error Handling",
        "description": "Generate error messages that provide information necessary for corrective actions without revealing information that could be exploited.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/si/si-11/",
    },
    # CIS Kubernetes Benchmark Sections
    "CIS-5.1.2": {
        "framework": "CIS Kubernetes Benchmark",
        "title": "Minimize access to secrets",
        "description": "Restrict access to secrets to only those service accounts and users that require them. Use RBAC policies to limit which subjects can access Secret resources.",
        "url": "https://www.cisecurity.org/benchmark/kubernetes",
    },
    "CIS-5.2.1": {
        "framework": "CIS Kubernetes Benchmark",
        "title": "Minimize the admission of privileged containers",
        "description": "Do not generally permit containers to be run with the privileged flag set to true. Privileged containers have access to all Linux kernel capabilities and devices.",
        "url": "https://www.cisecurity.org/benchmark/kubernetes",
    },
    "CIS-5.3.2": {
        "framework": "CIS Kubernetes Benchmark",
        "title": "Ensure that all namespaces have NetworkPolicies defined",
        "description": "Use network policies to isolate traffic in your cluster network. Running different applications on the same Kubernetes cluster creates a risk of one compromised application attacking a neighboring application.",
        "url": "https://www.cisecurity.org/benchmark/kubernetes",
    },
    "CIS-5.7.1": {
        "framework": "CIS Kubernetes Benchmark",
        "title": "Create administrative boundaries between resources using namespaces",
        "description": "Use namespaces to isolate your Kubernetes objects and to enable the application of RBAC and network policies.",
        "url": "https://www.cisecurity.org/benchmark/kubernetes",
    },
    # FedRAMP Reference
    "FedRAMP": {
        "framework": "FedRAMP",
        "title": "Federal Risk and Authorization Management Program",
        "description": "FedRAMP provides a standardized approach to security authorizations for cloud service offerings. Control baselines (Low, Moderate, High) define the minimum set of NIST 800-53 controls required for authorization at each impact level.",
        "url": "https://www.fedramp.gov/program-basics/",
    },
    "FedRAMP-Moderate": {
        "framework": "FedRAMP",
        "title": "FedRAMP Moderate Baseline",
        "description": "The Moderate baseline applies to cloud systems where the loss of confidentiality, integrity, or availability would have a serious adverse effect on organizational operations, assets, or individuals. Requires 325 controls from NIST 800-53.",
        "url": "https://www.fedramp.gov/baselines/",
    },
    "FedRAMP-High": {
        "framework": "FedRAMP",
        "title": "FedRAMP High Baseline",
        "description": "The High baseline applies to cloud systems where the loss of confidentiality, integrity, or availability would have a severe or catastrophic adverse effect. Requires 421 controls from NIST 800-53.",
        "url": "https://www.fedramp.gov/baselines/",
    },
}


def get_compliance_context(control_id):
    """Look up a compliance control and return its reference info, or None."""
    ref = COMPLIANCE_REFERENCE.get(control_id)
    if ref:
        return ref
    base_id = control_id.split("(")[0] if "(" in control_id else control_id
    return COMPLIANCE_REFERENCE.get(base_id)
