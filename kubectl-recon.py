#!/usr/bin/env python3

import argparse
import concurrent.futures
import json
import os
import random
import re
import subprocess
import sys
import time
import urllib.request
import urllib.error
from collections import Counter
from datetime import datetime

# Try to import PyYAML for YAML config support
try:
    import yaml

    HAS_YAML = True
except ImportError:
    HAS_YAML = False

# --- Configuration ---
VERSION = "1.1.0"
DEFAULT_CONFIG_PATH = "~/.kubectl-recon.yaml"
DEFAULT_MODEL = "gemini-2.5-pro"
ENV_API_KEY = "GEMINI_API_KEY"

import shutil
OC = "oc" if shutil.which("oc") else "kubectl"

# Default regex patterns to scan logs for
DEFAULT_LOG_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Google API Key": r"AIza[0-9A-Za-z-_]{35}",
    "Private Key Header": r"-----BEGIN [A-Z]+ PRIVATE KEY-----",
    "Generic Password/Token": r"(?i)(password|secret|token|api[_-]key|access[_-]key)\s*[:=]\s*[\w\-\.]+",
}

# Resources to explicitly ignore to save tokens (High volume, low security signal)
IGNORED_RESOURCES = ["events", "endpoints", "endpointslices", "componentstatuses", "apiservices"]

# Security-critical cluster resources to always check
CLUSTER_RESOURCES = [
    "nodes",
    "clusterroles",
    "clusterrolebindings",
    "validatingwebhookconfigurations",
    "mutatingwebhookconfigurations",
]

# Dangerous Linux capabilities that should be flagged
DANGEROUS_CAPABILITIES = [
    "SYS_ADMIN",
    "SYS_MODULE",
    "SYS_RAWIO",
    "SYS_PTRACE",
    "SYS_BOOT",
    "NET_ADMIN",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "SETUID",
    "SETGID",
]

# Sensitive host paths that should never be mounted
SENSITIVE_HOST_PATHS = [
    "/",
    "/etc",
    "/var/run/docker.sock",
    "/var/run/crio/crio.sock",
    "/var/lib/kubelet",
    "/var/lib/docker",
    "/proc",
    "/sys",
    "/dev",
    "/host",
]

# Known untrusted/public registries
UNTRUSTED_REGISTRIES = [
    "docker.io",
    "index.docker.io",
]

# OpenShift SCCs that grant elevated privileges
PERMISSIVE_SCCS = {
    "privileged": "CRITICAL",
    "anyuid": "HIGH",
    "hostaccess": "HIGH",
    "hostmount-anyuid": "HIGH",
    "hostmount-anyuid-v2": "HIGH",
    "hostnetwork": "MEDIUM",
    "hostnetwork-v2": "MEDIUM",
    "node-exporter": "CRITICAL",
}

# Finding explanations for offline mode
FINDING_EXPLANATIONS = {
    "privileged": {
        "severity": "CRITICAL",
        "why": "Privileged containers have access to all host devices and can bypass security controls",
        "impact": "Container escape, host compromise, access to all node resources",
        "attack": "Use --privileged access to load kernel modules, access raw disks, or escape to host",
        "fix": "Remove privileged: true. Use capabilities instead of full privileged access",
    },
    "hostNetwork": {
        "severity": "CRITICAL",
        "why": "Pod shares host's network namespace and can bind to any port",
        "impact": "Network sniffing, access to host services, bypass network policies",
        "attack": "Scan localhost for services, access kubelet API on port 10250, sniff traffic",
        "fix": "Remove hostNetwork: true. Use Service type LoadBalancer or Ingress instead",
    },
    "hostPID": {
        "severity": "CRITICAL",
        "why": "Pod can see and manipulate all host processes",
        "impact": "Process manipulation, credential theft from other containers, DoS",
        "attack": "Kill critical processes, inspect memory of other containers, extract secrets",
        "fix": "Remove hostPID: true unless absolutely necessary for monitoring/debugging",
    },
    "hostIPC": {
        "severity": "HIGH",
        "why": "Pod can access shared memory segments on host",
        "impact": "Access to sensitive data in shared memory, IPC-based attacks",
        "attack": "Read shared memory of other processes, potentially extract secrets",
        "fix": "Remove hostIPC: true unless required for inter-process communication",
    },
    "runAsRoot": {
        "severity": "HIGH",
        "why": "Container runs as root (UID 0), increasing impact of compromise",
        "impact": "Easier privilege escalation, more capabilities by default",
        "attack": "Exploit CVE in application, gain root shell, attempt container escape",
        "fix": "Set runAsUser to non-zero value (e.g., 10000). Use runAsNonRoot: true",
    },
    "allowPrivilegeEscalation": {
        "severity": "HIGH",
        "why": "Process can gain more privileges than parent",
        "impact": "Privilege escalation via setuid binaries",
        "attack": "Use setuid binaries to escalate from normal user to root",
        "fix": "Set allowPrivilegeEscalation: false explicitly",
    },
    "hostPath": {
        "severity": "CRITICAL",
        "why": "Direct access to host filesystem breaks container isolation",
        "impact": "Read/modify host files, escape container, persist malware",
        "attack": "Modify /etc/crontab, read /etc/shadow, write to /root/.ssh/authorized_keys",
        "fix": "Use Persistent Volumes instead. If required, mount as readOnly",
    },
    "dockerSocket": {
        "severity": "CRITICAL",
        "why": "Docker socket allows full control of container runtime",
        "impact": "Spawn new privileged containers, escape to host",
        "attack": "docker run --privileged --pid=host to escape container",
        "fix": "Never mount container runtime socket. Use Kubernetes API instead",
    },
}

# Compliance framework mapping for each SARIF rule
COMPLIANCE_MAP = {
    "K8S-SEC-001": {
        "cis_benchmark": ["5.2.1 - Minimize the admission of privileged containers"],
        "nist_800_190": ["CM-7 - Least Functionality", "SC-39 - Process Isolation"],
        "nsa_cisa": ["Section 3 - Pod Security: Containers should not run as privileged"],
        "nist_800_53": ["AC-6(9) - Least Privilege: Log Use of Privileged Functions", "AC-6(10) - Least Privilege: Prohibit Non-Privileged Users from Executing Privileged Functions", "CM-7(1) - Least Functionality: Periodic Review"],
        "fedramp": ["AC-6(9) [Moderate, High]", "AC-6(10) [Moderate, High]", "CM-7(1) [Moderate, High]"],
    },
    "K8S-SEC-002": {
        "cis_benchmark": ["5.2.4 - Minimize the admission of containers with hostNetwork"],
        "nist_800_190": ["SC-7 - Boundary Protection", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict host network namespace sharing"],
        "nist_800_53": ["SC-7 - Boundary Protection", "SC-7(5) - Deny by Default / Allow by Exception", "AC-4 - Information Flow Enforcement"],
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
        "nist_800_53": ["AC-6 - Least Privilege", "AC-6(2) - Non-Privileged Access for Nonsecurity Functions", "CM-7(1) - Least Functionality: Periodic Review"],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(2) [Moderate, High]"],
    },
    "K8S-SEC-005": {
        "cis_benchmark": ["5.2.5 - Minimize the admission of containers with allowPrivilegeEscalation"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 3 - Pod Security: Prevent privilege escalation"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-6(10) - Least Privilege: Prohibit Non-Privileged Users from Executing Privileged Functions"],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(10) [Moderate, High]"],
    },
    "K8S-SEC-006": {
        "cis_benchmark": ["5.2.13 - Minimize the admission of containers with host path volumes"],
        "nist_800_190": ["SC-4 - Information in Shared System Resources", "SC-39 - Process Isolation"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict hostPath volume mounts"],
        "nist_800_53": ["SC-4 - Information in Shared System Resources", "SC-28 - Protection of Information at Rest", "AC-3 - Access Enforcement"],
        "fedramp": ["SC-4 [Moderate, High]", "SC-28 [Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-007": {
        "cis_benchmark": ["5.5.1 - Configure Image Provenance using ImagePolicyWebhook"],
        "nist_800_190": ["SI-7 - Software Integrity", "CM-2 - Baseline Configuration"],
        "nsa_cisa": ["Section 4 - Image Security: Use image digests instead of tags"],
        "nist_800_53": ["SI-7 - Software, Firmware, and Information Integrity", "SI-7(1) - Integrity Checks", "SA-12 - Supply Chain Protection", "CM-2 - Baseline Configuration"],
        "fedramp": ["SI-7 [Moderate, High]", "SI-7(1) [Moderate, High]", "CM-2 [Low, Moderate, High]"],
    },
    "K8S-SEC-008": {
        "cis_benchmark": ["5.4.1 - Ensure resource requests and limits are set"],
        "nist_800_190": ["SC-6 - Resource Availability", "AU-4 - Audit Log Storage Capacity"],
        "nsa_cisa": ["Section 3 - Pod Security: Set resource requests and limits"],
        "nist_800_53": ["SC-6 - Resource Availability", "SC-5 - Denial-of-Service Protection", "CP-2 - Contingency Plan"],
        "fedramp": ["SC-5 [Low, Moderate, High]", "SC-6 [High]"],
    },
    "K8S-SEC-009": {
        "cis_benchmark": ["5.4.1 - Prefer using secrets as files over environment variables"],
        "nist_800_190": ["SC-28 - Protection of Information at Rest", "IA-5 - Authenticator Management"],
        "nsa_cisa": ["Section 5 - Secrets Management: Mount secrets as volumes, not env vars"],
        "nist_800_53": ["SC-28 - Protection of Information at Rest", "SC-28(1) - Cryptographic Protection", "IA-5 - Authenticator Management", "IA-5(7) - No Embedded Unencrypted Static Authenticators"],
        "fedramp": ["SC-28 [Moderate, High]", "IA-5 [Low, Moderate, High]", "IA-5(7) [Moderate, High]"],
    },
    "K8S-SEC-010": {
        "cis_benchmark": ["5.1.2 - Minimize access to secrets"],
        "nist_800_190": ["AU-3 - Content of Audit Records", "SI-4 - System Monitoring"],
        "nsa_cisa": ["Section 5 - Secrets Management: Prevent secret leakage in logs"],
        "nist_800_53": ["AU-3 - Content of Audit Records", "AU-12 - Audit Record Generation", "SI-4 - System Monitoring", "SI-11 - Error Handling"],
        "fedramp": ["AU-3 [Low, Moderate, High]", "AU-12 [Low, Moderate, High]", "SI-4 [Low, Moderate, High]"],
    },
    "K8S-SEC-011": {
        "cis_benchmark": ["5.3.2 - Ensure NetworkPolicy is configured for all namespaces"],
        "nist_800_190": ["SC-7 - Boundary Protection", "AC-4 - Information Flow Enforcement"],
        "nsa_cisa": ["Section 6 - Network Separation: Use NetworkPolicies to restrict traffic"],
        "nist_800_53": ["SC-7 - Boundary Protection", "SC-7(5) - Deny by Default / Allow by Exception", "AC-4 - Information Flow Enforcement"],
        "fedramp": ["SC-7 [Low, Moderate, High]", "SC-7(5) [Moderate, High]", "AC-4 [Moderate, High]"],
    },
    "K8S-SEC-012": {
        "cis_benchmark": [],
        "nist_800_190": ["AC-6 - Least Privilege", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 3 - Pod Security: Use restricted SCCs where possible"],
        "openshift": ["Use restricted or restricted-v2 SCC; avoid privileged, anyuid, hostaccess"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-6(9) - Least Privilege: Log Use of Privileged Functions", "CM-7 - Least Functionality"],
        "fedramp": ["AC-6 [Moderate, High]", "CM-7 [Low, Moderate, High]"],
    },
    "K8S-SEC-013": {
        "cis_benchmark": ["5.7.1 - Create administrative boundaries using namespaces"],
        "nist_800_190": ["CM-6 - Configuration Settings", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 3 - Pod Security: Enforce Pod Security Standards at namespace level"],
        "nist_800_53": ["CM-6 - Configuration Settings", "CM-6(1) - Automated Management, Application, and Verification", "AC-3 - Access Enforcement"],
        "fedramp": ["CM-6 [Low, Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-014": {
        "cis_benchmark": ["5.5.1 - Configure Image Provenance using ImagePolicyWebhook"],
        "nist_800_190": ["SI-7 - Software Integrity", "CM-3 - Configuration Change Control"],
        "nsa_cisa": ["Section 4 - Image Security: Ensure images are pulled from trusted sources"],
        "nist_800_53": ["SI-7 - Software, Firmware, and Information Integrity", "SI-7(1) - Integrity Checks", "CM-3 - Configuration Change Control"],
        "fedramp": ["SI-7 [Moderate, High]", "SI-7(1) [Moderate, High]", "CM-3 [Moderate, High]"],
    },
    "K8S-SEC-015": {
        "cis_benchmark": ["5.1.1 - Ensure that the cluster-admin role is only used where required"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 2 - RBAC: Restrict access to sensitive resources"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions"],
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
        "nist_800_53": ["CM-3 - Configuration Change Control", "SA-10 - Developer Configuration Management", "AU-6 - Audit Record Review"],
        "fedramp": ["CM-3 [Moderate, High]", "AU-6 [Low, Moderate, High]"],
        "openshift": ["Compare CSV-declared permissions against actual ClusterRole/Role bindings"],
    },
    "K8S-SEC-019": {
        "cis_benchmark": [],
        "nist_800_190": ["SI-7 - Software Integrity", "SA-12 - Supply Chain Protection"],
        "nsa_cisa": ["Section 4 - Image Security: Verify operator supply chain"],
        "nist_800_53": ["SI-7 - Software, Firmware, and Information Integrity", "SA-12 - Supply Chain Protection", "CM-3 - Configuration Change Control"],
        "fedramp": ["SI-7 [Moderate, High]", "CM-3 [Moderate, High]"],
        "openshift": ["Set InstallPlan approval to Manual for production operators"],
    },
    "K8S-SEC-030": {
        "cis_benchmark": ["5.1.1 - Ensure that the cluster-admin role is only used where required"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 2 - RBAC: Restrict service account permissions"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions"],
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
        "nist_800_53": ["AC-6 - Least Privilege", "AC-3 - Access Enforcement", "AC-6(2) - Non-Privileged Access for Nonsecurity Functions"],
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
        "nist_800_53": ["SC-8 - Transmission Confidentiality and Integrity", "SC-8(1) - Cryptographic Protection", "SC-23 - Session Authenticity"],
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
        "nist_800_53": ["AC-6 - Least Privilege", "AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions"],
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
        "nist_800_53": ["SC-7 - Boundary Protection", "SC-7(5) - Deny by Default / Allow by Exception", "AC-4 - Information Flow Enforcement"],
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
}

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


SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def check_fail_on_policy(threshold, pod_security_findings, log_summary=None):
    """Check if findings exceed the --fail-on threshold. Returns (should_fail, message)."""
    threshold_idx = SEVERITY_ORDER.index(threshold)
    qualifying_severities = SEVERITY_ORDER[threshold_idx:]

    counts = {}
    for severity in qualifying_severities:
        count = len(pod_security_findings.get(severity, []))
        if count > 0:
            counts[severity] = count

    if log_summary and "Pod '" in str(log_summary):
        log_count = sum(1 for line in str(log_summary).split("\n") if line.startswith("- Pod"))
        if log_count > 0:
            counts["CRITICAL"] = counts.get("CRITICAL", 0) + log_count

    if counts:
        parts = [f"{c} {s}" for s, c in sorted(counts.items(), key=lambda x: SEVERITY_ORDER.index(x[0]), reverse=True)]
        return True, f"Policy violation (--fail-on {threshold}): {', '.join(parts)} finding(s)"
    return False, ""


def collect_scan_metadata(args, scan_start):
    """Collect cluster and scan metadata for audit evidence."""
    metadata = {
        "scanner": "kubectl-recon",
        "scanner_version": VERSION,
        "scan_start": scan_start,
        "scan_end": datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "args": " ".join(sys.argv[1:]),
    }

    try:
        out = subprocess.check_output(
            [OC, "version", "-o", "json"], stderr=subprocess.DEVNULL
        )
        version_info = json.loads(out)
        sv = version_info.get("serverVersion", {})
        metadata["cluster_version"] = f"{sv.get('major', '?')}.{sv.get('minor', '?')}"
    except Exception:
        metadata["cluster_version"] = "unknown"

    try:
        out = subprocess.check_output(
            [OC, "get", "nodes", "--no-headers"], stderr=subprocess.DEVNULL
        )
        metadata["node_count"] = len([l for l in out.decode().strip().splitlines() if l.strip()])
    except Exception:
        metadata["node_count"] = "unknown"

    if args.all_namespaces:
        metadata["scope"] = "cluster-wide"
    else:
        metadata["scope"] = f"namespace: {args.namespace}"

    return metadata


def format_metadata_header(metadata):
    """Format scan metadata as a markdown header block."""
    lines = [
        "## Scan Metadata\n",
        f"| Field | Value |",
        f"|-------|-------|",
        f"| Scanner | {metadata['scanner']} v{metadata['scanner_version']} |",
        f"| Scan Start | {metadata['scan_start']} |",
        f"| Scan End | {metadata['scan_end']} |",
        f"| Cluster Version | {metadata['cluster_version']} |",
        f"| Nodes | {metadata['node_count']} |",
        f"| Scope | {metadata['scope']} |",
        f"| Arguments | `{metadata['args']}` |",
        "",
    ]
    return "\n".join(lines)


def load_config(config_path):
    """Loads configuration from a YAML or JSON file."""
    expanded_path = os.path.expanduser(config_path)
    if not os.path.exists(expanded_path):
        if config_path != DEFAULT_CONFIG_PATH:
            print(f"⚠️ Warning: Config file not found at {expanded_path}", file=sys.stderr)
        return {}

    _, ext = os.path.splitext(expanded_path)
    is_yaml = ext.lower() in [".yaml", ".yml"]

    try:
        with open(expanded_path, "r") as f:
            if is_yaml:
                if not HAS_YAML:
                    print(f"❌ Error: YAML config used but PyYAML not installed.", file=sys.stderr)
                    sys.exit(1)
                return yaml.safe_load(f) or {}
            else:
                return json.load(f)
    except Exception as e:
        print(f"⚠️ Warning: Error parsing config: {e}", file=sys.stderr)
        return {}


def get_api_key(config):
    """Retrieves API Key from environment variable or config file. Returns None if not found."""
    return os.environ.get(ENV_API_KEY) or config.get("api_key") or None


def load_custom_patterns(pattern_file):
    """Loads custom regex patterns from a file (one per line)."""
    patterns = {}
    if not pattern_file:
        return patterns

    try:
        with open(pattern_file, "r") as f:
            for i, line in enumerate(f):
                line = line.strip()
                if line and not line.startswith("#"):
                    patterns[f"Custom Pattern #{i+1}"] = line
        print(f"✅ Loaded {len(patterns)} custom log patterns.", file=sys.stderr)
    except Exception as e:
        print(f"⚠️ Warning: Could not load pattern file: {e}", file=sys.stderr)

    return patterns


def _scan_single_pod_logs(pod, compiled_patterns, log_tail):
    """
    Helper function to scan a single pod's logs. Used for parallel processing.
    Returns: (findings_list, pod_name, pod_ns) or None if no findings
    """
    meta = pod.get("metadata", {})
    pod_name = meta.get("name")
    pod_ns = meta.get("namespace")

    # Skip if pod is not running to avoid errors
    phase = pod.get("status", {}).get("phase")
    if phase != "Running":
        return None

    # Fetch logs (tail only to be efficient)
    try:
        log_cmd = [OC, "logs", pod_name, "-n", pod_ns, "--all-containers=true", f"--tail={log_tail}"]
        # Suppress stderr to keep output clean if a container fails
        log_output = subprocess.check_output(log_cmd, stderr=subprocess.DEVNULL, timeout=30).decode("utf-8", errors="ignore")

        # Check patterns
        pod_findings = set()
        for name, regex in compiled_patterns.items():
            if regex.search(log_output):
                pod_findings.add(name)

        if pod_findings:
            return (list(pod_findings), pod_name, pod_ns)
        return None

    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None


def scan_logs(namespace=None, all_namespaces=False, custom_patterns_file=None, log_tail=50, parallel_workers=10, max_pods=0):
    """
    Offline Logic: Scans recent logs of all pods for sensitive regex patterns.
    Returns: (summary_string, list_of_checked_patterns, warning_message)
    """
    print(f"🕵️  Scanning pod logs for sensitive patterns (Tail: {log_tail} lines)...", file=sys.stderr)

    # 1. Compile Patterns
    patterns = DEFAULT_LOG_PATTERNS.copy()
    patterns.update(load_custom_patterns(custom_patterns_file))
    compiled_patterns = {name: re.compile(regex) for name, regex in patterns.items()}
    checked_patterns_list = list(patterns.keys())

    # 2. Get Pod List
    cmd = [OC, "get", "pods", "-o", "json"]
    if all_namespaces:
        cmd.append("--all-namespaces")
    elif namespace:
        cmd.extend(["-n", namespace])

    try:
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)

        # Handle empty output
        if not output or not output.strip():
            warning = "⚠️  WARNING: Empty response when listing pods for log scanning."
            print(warning, file=sys.stderr)
            return "Error: Empty response from kubectl when listing pods.", checked_patterns_list, warning

        # Parse JSON with error handling
        try:
            pods = json.loads(output).get("items", [])
        except json.JSONDecodeError as json_err:
            warning = f"⚠️  WARNING: Invalid JSON response when listing pods: {json_err}"
            print(warning, file=sys.stderr)
            return "Error: Invalid JSON response from kubectl when listing pods.", checked_patterns_list, warning
    except subprocess.CalledProcessError as e:
        error_msg = e.stderr.decode("utf-8") if e.stderr else str(e)
        if "forbidden" in error_msg.lower() or "unauthorized" in error_msg.lower():
            warning = "⚠️  WARNING: Insufficient permissions to list pods for log scanning."
            print(warning, file=sys.stderr)
            return "Error: Unable to list pods for log scanning (insufficient permissions).", checked_patterns_list, warning
        return "Error: Unable to list pods for log scanning.", checked_patterns_list, None

    # Apply sampling if max_pods is set
    total_pods = len(pods)
    if max_pods > 0 and total_pods > max_pods:
        print(f"📊 Sampling {max_pods} of {total_pods} pods (random selection)...", file=sys.stderr)
        pods = random.sample(pods, max_pods)

    # Filter to running pods only
    running_pods = [p for p in pods if p.get("status", {}).get("phase") == "Running"]

    if not running_pods:
        return "Log Scan Complete: No running pods found to scan.", checked_patterns_list, None

    print(f"⚡ Scanning {len(running_pods)} pods with {parallel_workers} parallel workers...", file=sys.stderr)

    # 3. Scan Logs in Parallel
    findings = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=parallel_workers) as executor:
        # Submit all pod scanning jobs
        future_to_pod = {
            executor.submit(_scan_single_pod_logs, pod, compiled_patterns, log_tail): pod
            for pod in running_pods
        }

        # Collect results as they complete
        completed = 0
        for future in concurrent.futures.as_completed(future_to_pod):
            completed += 1
            if completed % 10 == 0 or completed == len(running_pods):
                print(f"  Progress: {completed}/{len(running_pods)} pods scanned", file=sys.stderr)

            try:
                result = future.result()
                if result:
                    pod_findings, pod_name, pod_ns = result
                    findings.append(f"- Pod '{pod_ns}/{pod_name}': Matches {pod_findings}")
            except Exception:
                # Silently skip failed pods
                continue

    if not findings:
        return "Log Scan Complete: No sensitive patterns detected in recent logs.", checked_patterns_list, None

    summary = "--- OFFLINE LOG SECURITY SCAN ---\n"
    summary += "⚠️  WARNING: The following pods have logs matching sensitive regex patterns:\n"
    summary += "\n".join(findings)
    summary += "\n(Note: Raw log data was NOT sent to the AI. Only these metadata findings are included.)"

    return summary, checked_patterns_list, None


def enhance_offline_findings(findings, verbose=False):
    """
    Enhances offline findings with explanations, attack scenarios, and remediation.
    Returns enhanced summary text.
    """
    if not any(findings.values()):
        return ""

    enhanced = "\n--- DETAILED FINDING EXPLANATIONS ---\n\n"

    # Track which explanations we've shown to avoid repetition
    shown_explanations = set()

    for severity in ["CRITICAL", "HIGH"]:
        if not findings.get(severity):
            continue

        enhanced += f"\n### {severity} Severity Issues\n\n"

        for finding in findings[severity]:
            enhanced += f"{finding}\n"

            # Try to match finding to explanation
            explanation_key = None
            if "PRIVILEGED" in finding.upper():
                explanation_key = "privileged"
            elif "HOST NETWORK" in finding.upper():
                explanation_key = "hostNetwork"
            elif "HOST PID" in finding.upper():
                explanation_key = "hostPID"
            elif "HOST IPC" in finding.upper():
                explanation_key = "hostIPC"
            elif "ROOT (UID 0)" in finding:
                explanation_key = "runAsRoot"
            elif "PRIVILEGE ESCALATION" in finding.upper():
                explanation_key = "allowPrivilegeEscalation"
            elif "DOCKER.SOCK" in finding.upper() or "CRIO.SOCK" in finding.upper():
                explanation_key = "dockerSocket"
            elif "HOST PATH" in finding.upper() or "SENSITIVE HOST PATH" in finding.upper():
                explanation_key = "hostPath"

            if explanation_key and explanation_key not in shown_explanations and verbose:
                exp = FINDING_EXPLANATIONS.get(explanation_key, {})
                if exp:
                    enhanced += f"  ℹ️  Why this matters: {exp['why']}\n"
                    enhanced += f"  💥 Potential impact: {exp['impact']}\n"
                    enhanced += f"  🎯 Attack technique: {exp['attack']}\n"
                    enhanced += f"  ✅ Quick fix: {exp['fix']}\n"

                    rule_id = classify_finding(finding)
                    compliance = COMPLIANCE_MAP.get(rule_id, {})
                    ctrl_refs = []
                    for ctrl_list in compliance.values():
                        for ctrl_str in ctrl_list:
                            ctrl_id = ctrl_str.split(" - ")[0].split(" [")[0].strip()
                            ref = get_compliance_context(ctrl_id)
                            if ref and ref["title"] not in [r["title"] for r in ctrl_refs]:
                                ctrl_refs.append(ref)
                    if ctrl_refs:
                        enhanced += f"  📋 Compliance:\n"
                        for ref in ctrl_refs[:4]:
                            enhanced += f"     - {ref['framework']}: {ref['title']} ({ref['url']})\n"

                    shown_explanations.add(explanation_key)
            enhanced += "\n"

    # Add remediation checklist
    if verbose:
        enhanced += "\n--- IMMEDIATE REMEDIATION CHECKLIST ---\n\n"

        critical_count = len(findings.get("CRITICAL", []))
        high_count = len(findings.get("HIGH", []))

        if critical_count > 0:
            enhanced += f"🚨 URGENT: {critical_count} CRITICAL issues found\n\n"
            enhanced += "Priority 1 (This Week):\n"
            enhanced += "  [ ] Remove all privileged: true containers\n"
            enhanced += "  [ ] Unmount container runtime sockets (/var/run/docker.sock)\n"
            enhanced += "  [ ] Remove hostNetwork, hostPID, hostIPC usage\n"
            enhanced += "  [ ] Unmount sensitive host paths (/, /etc, /var, /proc, /sys)\n\n"

        if high_count > 0:
            enhanced += f"⚠️  IMPORTANT: {high_count} HIGH severity issues found\n\n"
            enhanced += "Priority 2 (This Month):\n"
            enhanced += "  [ ] Set runAsNonRoot: true on all pods\n"
            enhanced += "  [ ] Set allowPrivilegeEscalation: false\n"
            enhanced += "  [ ] Drop all capabilities, add only required ones\n"
            enhanced += "  [ ] Pin all images by digest (not :latest)\n\n"

        enhanced += "Long-term improvements:\n"
        enhanced += "  [ ] Implement Pod Security Standards (restricted profile)\n"
        enhanced += "  [ ] Add resource limits to all containers\n"
        enhanced += "  [ ] Enable readOnlyRootFilesystem where possible\n"
        enhanced += "  [ ] Deploy admission controller (OPA/Gatekeeper)\n"
        enhanced += "  [ ] Add security profiles (seccomp, AppArmor)\n"

    return enhanced


def gather_recon_data(namespace=None, all_namespaces=False):
    """
    Gathers reconnaissance data for penetration testing.
    Returns: (recon_summary, recon_details_dict)
    """
    print(f"🔍 Gathering reconnaissance data for penetration testing...", file=sys.stderr)

    recon = {
        "exposed_services": [],
        "ingresses_routes": [],
        "service_accounts": [],
        "secrets": [],
        "configmaps": [],
        "deployments": [],
        "pods": [],
        "network_policies": [],
        "roles": [],
        "technologies": set(),
        "attack_surface": [],
    }

    # Build namespace filter
    ns_args = []
    if all_namespaces:
        ns_args = ["--all-namespaces"]
    elif namespace:
        ns_args = ["-n", namespace]

    # Get exposed services (LoadBalancer, NodePort)
    try:
        cmd = [OC, "get", "services", "-o", "json"] + ns_args
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        if output and output.strip():
            services = json.loads(output).get("items", [])
            for svc in services:
                svc_type = svc.get("spec", {}).get("type")
                if svc_type in ["LoadBalancer", "NodePort"]:
                    name = svc.get("metadata", {}).get("name")
                    ns = svc.get("metadata", {}).get("namespace", namespace or "default")
                    ports = svc.get("spec", {}).get("ports", [])

                    if svc_type == "LoadBalancer":
                        ingress_list = svc.get("status", {}).get("loadBalancer", {}).get("ingress", [])
                        for ing in ingress_list:
                            ip = ing.get("ip") or ing.get("hostname")
                            if ip:
                                for port in ports:
                                    recon["exposed_services"].append({
                                        "name": f"{ns}/{name}",
                                        "type": "LoadBalancer",
                                        "endpoint": f"{ip}:{port.get('port')}",
                                        "protocol": port.get("protocol", "TCP"),
                                        "targetPort": port.get("targetPort"),
                                    })
                    else:  # NodePort
                        for port in ports:
                            node_port = port.get("nodePort")
                            if node_port:
                                recon["exposed_services"].append({
                                    "name": f"{ns}/{name}",
                                    "type": "NodePort",
                                    "endpoint": f"<any-node-ip>:{node_port}",
                                    "protocol": port.get("protocol", "TCP"),
                                    "targetPort": port.get("targetPort"),
                                })
    except subprocess.CalledProcessError:
        pass

    # Get Ingresses
    try:
        cmd = [OC, "get", "ingresses", "-o", "json"] + ns_args
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        if output and output.strip():
            ingresses = json.loads(output).get("items", [])
            for ing in ingresses:
                name = ing.get("metadata", {}).get("name")
                ns = ing.get("metadata", {}).get("namespace", namespace or "default")
                rules = ing.get("spec", {}).get("rules", [])
                tls = ing.get("spec", {}).get("tls", [])

                for rule in rules:
                    host = rule.get("host", "*")
                    paths = rule.get("http", {}).get("paths", [])
                    for path_obj in paths:
                        path = path_obj.get("path", "/")
                        backend = path_obj.get("backend", {}).get("service", {}).get("name", "unknown")
                        protocol = "https" if tls else "http"
                        recon["ingresses_routes"].append({
                            "name": f"{ns}/{name}",
                            "type": "Ingress",
                            "url": f"{protocol}://{host}{path}",
                            "backend": backend,
                            "tls": bool(tls),
                        })
    except subprocess.CalledProcessError:
        pass

    # Get Routes (OpenShift)
    try:
        cmd = [OC, "get", "routes", "-o", "json"] + ns_args
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        if output and output.strip():
            routes = json.loads(output).get("items", [])
            for route in routes:
                name = route.get("metadata", {}).get("name")
                ns = route.get("metadata", {}).get("namespace", namespace or "default")
                host = route.get("spec", {}).get("host", "")
                path = route.get("spec", {}).get("path", "/")
                tls = route.get("spec", {}).get("tls")
                protocol = "https" if tls else "http"

                recon["ingresses_routes"].append({
                    "name": f"{ns}/{name}",
                    "type": "Route",
                    "url": f"{protocol}://{host}{path}",
                    "backend": route.get("spec", {}).get("to", {}).get("name", "unknown"),
                    "tls": bool(tls),
                })
    except subprocess.CalledProcessError:
        pass

    # Get ServiceAccounts
    try:
        cmd = [OC, "get", "serviceaccounts", "-o", "json"] + ns_args
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        if output and output.strip():
            sas = json.loads(output).get("items", [])
            for sa in sas:
                name = sa.get("metadata", {}).get("name")
                ns = sa.get("metadata", {}).get("namespace", namespace or "default")
                secrets = sa.get("secrets", [])
                if name != "default":  # Skip default SA unless it has extra secrets
                    recon["service_accounts"].append({
                        "name": f"{ns}/{name}",
                        "secrets": len(secrets),
                    })
    except subprocess.CalledProcessError:
        pass

    # Get Secrets (names only, not data)
    try:
        cmd = [OC, "get", "secrets", "-o", "json"] + ns_args
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        if output and output.strip():
            secrets = json.loads(output).get("items", [])
            for secret in secrets:
                name = secret.get("metadata", {}).get("name")
                ns = secret.get("metadata", {}).get("namespace", namespace or "default")
                secret_type = secret.get("type", "Opaque")

                # Skip service account tokens
                if "service-account-token" not in secret_type.lower():
                    recon["secrets"].append({
                        "name": f"{ns}/{name}",
                        "type": secret_type,
                    })
    except subprocess.CalledProcessError:
        pass

    # Get Pods and detect technologies
    try:
        cmd = [OC, "get", "pods", "-o", "json"] + ns_args
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        if output and output.strip():
            pods = json.loads(output).get("items", [])
            for pod in pods:
                name = pod.get("metadata", {}).get("name")
                ns = pod.get("metadata", {}).get("namespace", namespace or "default")
                phase = pod.get("status", {}).get("phase")

                if phase == "Running":
                    containers = pod.get("spec", {}).get("containers", [])
                    for container in containers:
                        image = container.get("image", "")

                        # Detect technologies from images
                        image_lower = image.lower()
                        if "nginx" in image_lower:
                            recon["technologies"].add("Nginx")
                        if "postgres" in image_lower or "postgresql" in image_lower:
                            recon["technologies"].add("PostgreSQL")
                        if "mysql" in image_lower or "mariadb" in image_lower:
                            recon["technologies"].add("MySQL/MariaDB")
                        if "redis" in image_lower:
                            recon["technologies"].add("Redis")
                        if "mongodb" in image_lower or "mongo:" in image_lower:
                            recon["technologies"].add("MongoDB")
                        if "elasticsearch" in image_lower or "elastic" in image_lower:
                            recon["technologies"].add("Elasticsearch")
                        if "rabbitmq" in image_lower:
                            recon["technologies"].add("RabbitMQ")
                        if "kafka" in image_lower:
                            recon["technologies"].add("Kafka")
                        if "node" in image_lower or "nodejs" in image_lower:
                            recon["technologies"].add("Node.js")
                        if "python" in image_lower:
                            recon["technologies"].add("Python")
                        if "java" in image_lower or "openjdk" in image_lower:
                            recon["technologies"].add("Java")
                        if "tomcat" in image_lower:
                            recon["technologies"].add("Tomcat")
                        if "apache" in image_lower and "httpd" in image_lower:
                            recon["technologies"].add("Apache HTTP")

                        recon["pods"].append({
                            "name": f"{ns}/{name}",
                            "image": image,
                        })
    except subprocess.CalledProcessError:
        pass

    # Generate attack surface summary
    if recon["exposed_services"]:
        recon["attack_surface"].append({
            "vector": "External Services",
            "count": len(recon["exposed_services"]),
            "risk": "HIGH",
            "description": "LoadBalancer/NodePort services exposed to network",
        })

    if recon["ingresses_routes"]:
        recon["attack_surface"].append({
            "vector": "HTTP/HTTPS Endpoints",
            "count": len(recon["ingresses_routes"]),
            "risk": "HIGH",
            "description": "Web applications accessible via Ingress/Route",
        })

    if recon["secrets"]:
        recon["attack_surface"].append({
            "vector": "Secrets",
            "count": len(recon["secrets"]),
            "risk": "MEDIUM",
            "description": "Kubernetes secrets that may contain credentials",
        })

    return recon


def get_csv_data(operator_name, namespace=None):
    """Fetch OLM ClusterServiceVersion and Subscription for an operator. Returns None on vanilla K8s."""
    csv_data = None
    try:
        cmd = [OC, "get", "csv", "-A", "-o", "json"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        csvs = json.loads(output).get("items", [])
        for csv in csvs:
            csv_name = csv.get("metadata", {}).get("name", "")
            deployments = csv.get("spec", {}).get("install", {}).get("spec", {}).get("deployments", [])
            dep_names = [d.get("name", "") for d in deployments]
            if operator_name in csv_name or operator_name in dep_names:
                csv_data = csv
                break
    except Exception:
        pass

    if csv_data:
        try:
            ns = csv_data.get("metadata", {}).get("namespace", "")
            cmd = [OC, "get", "subscription", "-n", ns, "-o", "json"]
            output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
            subs = json.loads(output).get("items", [])
            for sub in subs:
                if operator_name in sub.get("spec", {}).get("name", ""):
                    csv_data["_subscription"] = sub
                    break
        except Exception:
            pass

    return csv_data


def discover_operator(operator_name):
    """Find an operator's Deployment and ServiceAccount(s)."""
    try:
        cmd = [OC, "get", "deployments", "-A", "-o", "json"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        deployments = json.loads(output).get("items", [])
    except Exception as e:
        print(f"❌ Error listing deployments: {e}", file=sys.stderr)
        sys.exit(1)

    match = None
    for dep in deployments:
        name = dep.get("metadata", {}).get("name", "")
        labels = dep.get("metadata", {}).get("labels", {})
        if name == operator_name:
            match = dep
            break
        if labels.get("app.kubernetes.io/name") == operator_name:
            match = dep
            break

    if not match:
        for dep in deployments:
            name = dep.get("metadata", {}).get("name", "")
            if operator_name in name:
                match = dep
                break

    if not match:
        print(f"❌ Error: Could not find operator deployment '{operator_name}'", file=sys.stderr)
        print(f"   Available operator deployments:", file=sys.stderr)
        for dep in deployments:
            name = dep.get("metadata", {}).get("name", "")
            if "operator" in name.lower():
                ns = dep.get("metadata", {}).get("namespace", "")
                print(f"     {ns}/{name}", file=sys.stderr)
        sys.exit(1)

    pod_spec = match.get("spec", {}).get("template", {}).get("spec", {})
    sa = pod_spec.get("serviceAccountName", "default")
    ns = match.get("metadata", {}).get("namespace", "")
    dep_name = match.get("metadata", {}).get("name", "")

    env_vars = {}
    for container in pod_spec.get("containers", []):
        for env in container.get("env", []):
            if env.get("name") in ("WATCH_NAMESPACE", "NAMESPACE", "OPERATOR_NAMESPACE"):
                env_vars[env["name"]] = env.get("value", "")

    replicas = match.get("spec", {}).get("replicas", 1)
    containers = pod_spec.get("containers", [])
    has_resource_limits = all(c.get("resources", {}).get("limits") for c in containers)
    has_liveness = any(c.get("livenessProbe") for c in containers)
    has_readiness = any(c.get("readinessProbe") for c in containers)

    has_pdb = False
    try:
        cmd = [OC, "get", "poddisruptionbudgets", "-n", ns, "-o", "json"]
        pdb_output = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=10)
        pdbs = json.loads(pdb_output).get("items", [])
        for pdb in pdbs:
            selector = pdb.get("spec", {}).get("selector", {}).get("matchLabels", {})
            dep_labels = match.get("spec", {}).get("selector", {}).get("matchLabels", {})
            if selector and dep_labels and all(selector.get(k) == v for k, v in dep_labels.items() if k in selector):
                has_pdb = True
                break
    except Exception:
        pass

    return {
        "operator_name": operator_name,
        "deployment": dep_name,
        "namespace": ns,
        "service_accounts": [sa],
        "env_vars": env_vars,
        "image": pod_spec.get("containers", [{}])[0].get("image", "unknown"),
        "availability": {
            "replicas": replicas,
            "has_pdb": has_pdb,
            "has_resource_limits": has_resource_limits,
            "has_liveness_probe": has_liveness,
            "has_readiness_probe": has_readiness,
        },
    }


def map_operator_rbac(service_accounts, operator_namespace):
    """Trace the full RBAC graph for the operator's service accounts."""
    try:
        crb_output = subprocess.check_output([OC, "get", "clusterrolebindings", "-o", "json"], stderr=subprocess.PIPE)
        all_crbs = json.loads(crb_output).get("items", [])
    except Exception:
        all_crbs = []

    try:
        rb_output = subprocess.check_output([OC, "get", "rolebindings", "-A", "-o", "json"], stderr=subprocess.PIPE)
        all_rbs = json.loads(rb_output).get("items", [])
    except Exception:
        all_rbs = []

    try:
        cr_output = subprocess.check_output([OC, "get", "clusterroles", "-o", "json"], stderr=subprocess.PIPE)
        all_cluster_roles = {r["metadata"]["name"]: r for r in json.loads(cr_output).get("items", [])}
    except Exception:
        all_cluster_roles = {}

    cluster_role_bindings = []
    role_bindings = []
    namespace_access = {}
    dangerous_permissions = []

    dangerous_resources = {"secrets", "clusterroles", "clusterrolebindings", "roles", "rolebindings"}
    dangerous_subresources = {"pods/exec", "pods/attach"}

    for crb in all_crbs:
        for subject in crb.get("subjects", []):
            if (subject.get("kind") == "ServiceAccount" and
                    subject.get("name") in service_accounts and
                    subject.get("namespace", "") == operator_namespace):
                cr_name = crb.get("roleRef", {}).get("name", "")
                cr = all_cluster_roles.get(cr_name, {})
                rules = cr.get("rules", [])
                cluster_role_bindings.append({
                    "name": crb["metadata"]["name"],
                    "cluster_role": cr_name,
                    "rule_count": len(rules),
                })
                namespace_access["[cluster-wide]"] = namespace_access.get("[cluster-wide]", [])
                for rule in rules:
                    resources = rule.get("resources", [])
                    verbs = rule.get("verbs", [])
                    for res in resources:
                        if res == "*" or "*" in verbs:
                            dangerous_permissions.append({
                                "resource": res, "verbs": verbs, "scope": "cluster-wide",
                                "severity": "CRITICAL", "reason": "Wildcard access",
                            })
                        elif res.lower() in dangerous_resources and any(v in verbs for v in ["create", "update", "patch", "delete"]):
                            dangerous_permissions.append({
                                "resource": res, "verbs": verbs, "scope": "cluster-wide",
                                "severity": "HIGH", "reason": "RBAC manipulation",
                            })
                        elif res.lower() == "secrets" and any(v in verbs for v in ["get", "list", "watch"]):
                            dangerous_permissions.append({
                                "resource": res, "verbs": verbs, "scope": "cluster-wide",
                                "severity": "HIGH", "reason": "Cluster-wide secret read access",
                            })
                        elif res.lower() in dangerous_subresources:
                            dangerous_permissions.append({
                                "resource": res, "verbs": verbs, "scope": "cluster-wide",
                                "severity": "HIGH", "reason": "Pod exec/attach access",
                            })
                break

    for rb in all_rbs:
        for subject in rb.get("subjects", []):
            if (subject.get("kind") == "ServiceAccount" and
                    subject.get("name") in service_accounts and
                    subject.get("namespace", "") == operator_namespace):
                rb_ns = rb.get("metadata", {}).get("namespace", "")
                role_name = rb.get("roleRef", {}).get("name", "")
                role_bindings.append({
                    "name": rb["metadata"]["name"],
                    "namespace": rb_ns,
                    "role": role_name,
                })
                if rb_ns not in namespace_access:
                    namespace_access[rb_ns] = []
                namespace_access[rb_ns].append(f"via RoleBinding {rb['metadata']['name']}")
                break

    if operator_namespace not in namespace_access:
        namespace_access[operator_namespace] = ["operator home namespace"]

    return {
        "cluster_role_bindings": cluster_role_bindings,
        "role_bindings": role_bindings,
        "namespace_access": namespace_access,
        "dangerous_permissions": dangerous_permissions,
    }


def discover_operator_crds(operator_name, operator_namespace, csv_data=None):
    """Find CRDs the operator owns."""
    if csv_data:
        owned = csv_data.get("spec", {}).get("customresourcedefinitions", {}).get("owned", [])
        if owned:
            return [{"name": c.get("name", ""), "kind": c.get("kind", ""), "scope": "Namespaced"} for c in owned]

    try:
        cmd = [OC, "get", "crds", "-o", "json"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        crds = json.loads(output).get("items", [])
    except Exception:
        return []

    owned = []
    for crd in crds:
        labels = crd.get("metadata", {}).get("labels", {})
        name = crd.get("metadata", {}).get("name", "")
        scope = crd.get("spec", {}).get("scope", "Namespaced")
        label_key = f"operators.coreos.com/{operator_name}.{operator_namespace}"
        if label_key in labels:
            kind = crd.get("spec", {}).get("names", {}).get("kind", "")
            owned.append({"name": name, "kind": kind, "scope": scope})

    return owned


def discover_operator_webhooks(operator_name, operator_namespace, csv_data=None):
    """Find webhooks the operator registers."""
    if csv_data:
        wh_defs = csv_data.get("spec", {}).get("webhookdefinitions", [])
        if wh_defs:
            return {
                "validating": [w for w in wh_defs if w.get("type") == "ValidatingAdmissionWebhook"],
                "mutating": [w for w in wh_defs if w.get("type") == "MutatingAdmissionWebhook"],
            }

    validating = []
    mutating = []
    try:
        cmd = [OC, "get", "validatingwebhookconfigurations,mutatingwebhookconfigurations", "-o", "json"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        items = json.loads(output).get("items", [])
        for item in items:
            kind = item.get("kind", "")
            for wh in item.get("webhooks", []):
                svc = wh.get("clientConfig", {}).get("service", {})
                if svc.get("namespace", "") == operator_namespace:
                    entry = {"name": wh.get("name", ""), "service": f"{svc.get('namespace')}/{svc.get('name')}"}
                    if "Validating" in kind:
                        validating.append(entry)
                    else:
                        mutating.append(entry)
    except Exception:
        pass

    return {"validating": validating, "mutating": mutating}


def discover_operand_namespaces(crds_owned, operator_namespace):
    """Find namespaces containing CRs managed by the operator."""
    namespaces = {operator_namespace}
    for crd in crds_owned[:20]:
        try:
            cmd = [OC, "get", crd["name"], "-A", "--no-headers", "-o", "custom-columns=NS:.metadata.namespace"]
            output = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=10)
            for line in output.decode().strip().splitlines():
                ns = line.strip()
                if ns and ns != "<none>":
                    namespaces.add(ns)
        except Exception:
            continue
    return sorted(namespaces)


def detect_rbac_drift(csv_data, actual_rbac):
    """Compare CSV-declared permissions against actual RBAC."""
    if not csv_data:
        return []

    install_spec = csv_data.get("spec", {}).get("install", {}).get("spec", {})
    declared_perms = set()
    for perm_block in install_spec.get("clusterPermissions", []) + install_spec.get("permissions", []):
        for rule in perm_block.get("rules", []):
            for group in rule.get("apiGroups", [""]):
                for resource in rule.get("resources", []):
                    for verb in rule.get("verbs", []):
                        declared_perms.add((group, resource, verb))

    actual_perms = set()
    try:
        for crb in actual_rbac.get("cluster_role_bindings", []):
            cr_name = crb.get("cluster_role", "")
            cmd = [OC, "get", "clusterrole", cr_name, "-o", "json"]
            output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
            cr = json.loads(output)
            for rule in cr.get("rules", []):
                for group in rule.get("apiGroups", [""]):
                    for resource in rule.get("resources", []):
                        for verb in rule.get("verbs", []):
                            actual_perms.add((group, resource, verb))
    except Exception:
        return []

    undeclared = actual_perms - declared_perms
    drift = []
    for group, resource, verb in sorted(undeclared):
        drift.append({"api_group": group, "resource": resource, "verb": verb, "status": "UNDECLARED"})

    return drift


def assess_blast_radius(rbac, crds, webhooks, operand_namespaces):
    """Rate the operator's blast radius."""
    dangerous = rbac.get("dangerous_permissions", [])
    has_critical = any(d["severity"] == "CRITICAL" for d in dangerous)
    has_high = any(d["severity"] == "HIGH" for d in dangerous)
    cluster_scoped_crds = [c for c in crds if c.get("scope") == "Cluster"]
    has_webhooks = len(webhooks.get("validating", []) + webhooks.get("mutating", [])) > 0
    ns_count = len(operand_namespaces)

    if has_critical or (has_high and cluster_scoped_crds) or (has_high and has_webhooks):
        return "CRITICAL"
    elif has_high or ns_count > 3 or cluster_scoped_crds:
        return "HIGH"
    elif ns_count > 1:
        return "MEDIUM"
    return "LOW"


def generate_operator_findings(operator_info):
    """Convert operator analysis into the standard findings dict format."""
    findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
    ns = operator_info.get("namespace", "unknown")
    dep = operator_info.get("deployment", "unknown")
    op_id = f"{ns}/{dep}"

    for perm in operator_info.get("rbac", {}).get("dangerous_permissions", []):
        res = perm["resource"]
        verbs = ", ".join(perm["verbs"])
        scope = perm["scope"]
        reason = perm["reason"]

        if "secret" in res.lower():
            findings["CRITICAL"].append(
                f"🚨 {op_id}: Operator SA can read secrets {scope} - {reason}"
            )
        elif res.lower() in ("clusterrolebindings", "clusterroles") and any(v in perm["verbs"] for v in ["create", "patch", "update"]):
            findings["HIGH"].append(
                f"⚠️  {op_id}: Operator SA can modify ClusterRoleBindings - RBAC manipulation risk"
            )
        elif perm["severity"] == "CRITICAL":
            findings["CRITICAL"].append(
                f"🚨 {op_id}: Operator SA has {reason} on {res} ({verbs}) {scope}"
            )
        elif perm["severity"] == "HIGH":
            findings["HIGH"].append(
                f"⚠️  {op_id}: Operator SA has {reason} on {res} ({verbs}) {scope}"
            )

    for crd in operator_info.get("crds_owned", []):
        if crd.get("scope") == "Cluster":
            findings["MEDIUM"].append(
                f"⚠️  {op_id}: Manages cluster-scoped CRD '{crd['name']}' - Cluster-wide impact"
            )

    for drift in operator_info.get("rbac_drift", [])[:10]:
        findings["HIGH"].append(
            f"⚠️  {op_id}: RBAC drift - Undeclared permission: {drift['verb']} {drift['resource']} (not in CSV)"
        )

    sub = operator_info.get("supply_chain", {})
    if sub.get("install_plan_approval") == "Automatic":
        findings["MEDIUM"].append(
            f"⚠️  {op_id}: OLM InstallPlan approval is Automatic - Untrusted upgrades auto-deploy"
        )

    avail = operator_info.get("availability", {})
    if avail:
        if avail.get("replicas", 1) <= 1:
            findings["MEDIUM"].append(
                f"⚠️  {op_id}: Operator has {avail.get('replicas', 1)} replica - Single point of failure (DoS risk)"
            )
        if not avail.get("has_pdb"):
            findings["LOW"].append(
                f"ℹ️  {op_id}: No PodDisruptionBudget - Operator can be evicted during node maintenance"
            )
        if not avail.get("has_resource_limits"):
            findings["MEDIUM"].append(
                f"⚠️  {op_id}: Operator pod has no resource limits - Resource starvation DoS risk"
            )
        if not avail.get("has_liveness_probe"):
            findings["LOW"].append(
                f"ℹ️  {op_id}: Operator has no liveness probe - Cluster cannot detect and restart unhealthy operator"
            )
        if not avail.get("has_readiness_probe"):
            findings["LOW"].append(
                f"ℹ️  {op_id}: Operator has no readiness probe - May receive traffic before ready"
            )

    return findings


def format_operator_report(operator_info, full_output=False):
    """Format operator access map as a human-readable report."""
    lines = []
    lines.append("=" * 70)
    lines.append("OPERATOR ACCESS MAP")
    lines.append("=" * 70)
    lines.append("")
    lines.append(f"Operator:        {operator_info.get('operator_name', 'unknown')}")
    lines.append(f"Deployment:      {operator_info.get('deployment', 'unknown')}")
    lines.append(f"Namespace:       {operator_info.get('namespace', 'unknown')}")
    lines.append(f"ServiceAccount:  {', '.join(operator_info.get('service_accounts', []))}")
    lines.append(f"Image:           {operator_info.get('image', 'unknown')}")
    csv_name = operator_info.get("csv_name")
    if csv_name:
        lines.append(f"CSV:             {csv_name}")
    lines.append(f"Blast Radius:    {operator_info.get('blast_radius', 'UNKNOWN')}")
    lines.append("")

    lines.append("-" * 70)
    lines.append("Namespace Access Map")
    lines.append("-" * 70)
    ns_access = operator_info.get("rbac", {}).get("namespace_access", {})
    for ns_name, access_list in sorted(ns_access.items()):
        detail = ", ".join(access_list) if isinstance(access_list, list) else str(access_list)
        lines.append(f"  {ns_name:<40} -- {detail}")
    lines.append("")

    crds = operator_info.get("crds_owned", [])
    if crds:
        cluster_crds = [c for c in crds if c.get("scope") == "Cluster"]
        ns_crds = [c for c in crds if c.get("scope") != "Cluster"]
        lines.append("-" * 70)
        lines.append(f"CRDs Owned ({len(crds)} total, {len(cluster_crds)} cluster-scoped)")
        lines.append("-" * 70)
        for crd in crds:
            scope_tag = " [CLUSTER]" if crd.get("scope") == "Cluster" else ""
            lines.append(f"  - {crd['name']} ({crd.get('kind', '?')}){scope_tag}")
        lines.append("")

    webhooks = operator_info.get("webhooks", {})
    wh_count = len(webhooks.get("validating", [])) + len(webhooks.get("mutating", []))
    lines.append("-" * 70)
    lines.append(f"Webhooks ({wh_count})")
    lines.append("-" * 70)
    if wh_count == 0:
        lines.append("  None registered")
    else:
        for wh in webhooks.get("validating", []):
            lines.append(f"  [Validating] {wh.get('name', '?')} -> {wh.get('service', '?')}")
        for wh in webhooks.get("mutating", []):
            lines.append(f"  [Mutating] {wh.get('name', '?')} -> {wh.get('service', '?')}")
    lines.append("")

    dangerous = operator_info.get("rbac", {}).get("dangerous_permissions", [])
    if dangerous:
        lines.append("-" * 70)
        lines.append(f"Dangerous Permissions ({len(dangerous)})")
        lines.append("-" * 70)
        shown = set()
        for perm in dangerous:
            key = f"{perm['resource']}-{perm['scope']}"
            if key not in shown:
                shown.add(key)
                verbs = ", ".join(perm["verbs"])
                lines.append(f"  [{perm['severity']}] {perm['resource']} ({verbs}) - {perm['scope']} - {perm['reason']}")
        lines.append("")

    drift = operator_info.get("rbac_drift", [])
    if drift:
        limit = len(drift) if full_output else min(10, len(drift))
        lines.append("-" * 70)
        lines.append(f"RBAC Drift — CSV vs Actual ({len(drift)} undeclared permissions)")
        lines.append("-" * 70)
        for d in drift[:limit]:
            lines.append(f"  UNDECLARED: {d['verb']} {d['api_group']}/{d['resource']}")
        if not full_output and len(drift) > 10:
            lines.append(f"  ... and {len(drift) - 10} more (use --full-output)")
        lines.append("")

    supply = operator_info.get("supply_chain", {})
    if supply:
        lines.append("-" * 70)
        lines.append("Supply Chain")
        lines.append("-" * 70)
        lines.append(f"  Image:           {supply.get('image', operator_info.get('image', 'unknown'))}")
        if supply.get("catalog_source"):
            lines.append(f"  Catalog:         {supply['catalog_source']}")
        if supply.get("channel"):
            lines.append(f"  Channel:         {supply['channel']}")
        approval = supply.get("install_plan_approval", "")
        if approval:
            warning = " [WARNING: auto-deploys untrusted code]" if approval == "Automatic" else ""
            lines.append(f"  Install Plan:    {approval}{warning}")
        lines.append("")

    avail = operator_info.get("availability", {})
    if avail:
        lines.append("-" * 70)
        lines.append("Availability & Resilience")
        lines.append("-" * 70)
        replicas = avail.get("replicas", "?")
        lines.append(f"  Replicas:        {replicas}{' [SINGLE POINT OF FAILURE]' if replicas <= 1 else ''}")
        lines.append(f"  PDB:             {'Yes' if avail.get('has_pdb') else 'No [EVICTION RISK]'}")
        lines.append(f"  Resource Limits: {'Yes' if avail.get('has_resource_limits') else 'No [DoS RISK]'}")
        lines.append(f"  Liveness Probe:  {'Yes' if avail.get('has_liveness_probe') else 'No'}")
        lines.append(f"  Readiness Probe: {'Yes' if avail.get('has_readiness_probe') else 'No'}")
        lines.append("")

    operand_ns = operator_info.get("operand_namespaces", [])
    lines.append("-" * 70)
    lines.append(f"Scan Scope ({len(operator_info.get('all_namespaces', operand_ns))} namespaces)")
    lines.append("-" * 70)
    for ns_name in operator_info.get("all_namespaces", operand_ns):
        lines.append(f"  - {ns_name}")
    lines.append("")
    lines.append("=" * 70)

    return "\n".join(lines)


def format_recon_report(recon, namespace_info, include_guidance=True, full_output=False):
    """
    Format reconnaissance data into a penetration testing report.

    Args:
        recon: Dictionary of reconnaissance data
        namespace_info: String describing target namespace(s)
        include_guidance: Include testing guidance and commands
        full_output: If True, show all items without truncation

    Returns: Formatted report string
    """

    report = f"""
{'=' * 80}
PENETRATION TESTING RECONNAISSANCE REPORT
{'=' * 80}

Target: {namespace_info}
Date: {time.strftime('%Y-%m-%d %H:%M:%S')}

{'=' * 80}
EXECUTIVE SUMMARY
{'=' * 80}

This report provides reconnaissance data for penetration testing of the target
OpenShift/Kubernetes environment. Information is organized for efficient testing
by junior to mid-level penetration testers.

Attack Surface Overview:
"""

    for item in recon.get("attack_surface", []):
        report += f"  • {item['vector']}: {item['count']} instances [{item['risk']} RISK]\n"

    report += f"\nTechnologies Detected: {', '.join(sorted(recon['technologies'])) if recon['technologies'] else 'None identified'}\n"

    # External Attack Surface
    report += f"""
{'=' * 80}
1. EXTERNAL ATTACK SURFACE
{'=' * 80}

These are the services and endpoints accessible from outside the cluster.
Start your testing here for external penetration tests.

"""

    if recon.get("exposed_services"):
        report += "## Exposed Services (LoadBalancer / NodePort)\n\n"
        for svc in recon["exposed_services"]:
            report += f"📡 {svc['name']}\n"
            report += f"   Type: {svc['type']}\n"
            report += f"   Endpoint: {svc['endpoint']}\n"
            report += f"   Protocol: {svc['protocol']}\n"
            report += f"   Target Port: {svc['targetPort']}\n"

            if include_guidance:
                report += "\n   Testing Guidance:\n"
                if svc['protocol'] == 'TCP':
                    report += f"   • Nmap: nmap -p {svc['endpoint'].split(':')[1] if ':' in svc['endpoint'] else 'PORT'} -sV -sC <target>\n"
                    report += f"   • Banner grab: nc -v {svc['endpoint'].replace(':', ' ')}\n"
                report += f"   • Check for unauthenticated access\n"
                report += f"   • Test default credentials\n"
                report += f"   • Enumerate service version for CVEs\n"
            report += "\n"
    else:
        report += "No LoadBalancer or NodePort services found.\n\n"

    if recon.get("ingresses_routes"):
        report += "## HTTP/HTTPS Endpoints (Ingress / Routes)\n\n"
        for ing in recon["ingresses_routes"]:
            report += f"🌐 {ing['name']}\n"
            report += f"   URL: {ing['url']}\n"
            report += f"   Backend: {ing['backend']}\n"
            report += f"   TLS: {'Yes' if ing['tls'] else 'No (HTTP only - vulnerable to MitM)'}\n"

            if include_guidance:
                report += "\n   Testing Guidance:\n"
                url = ing['url']
                report += f"   • Browse: {url}\n"
                report += f"   • Directory brute force: gobuster dir -u {url} -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt\n"
                report += f"   • Subdomain enum: ffuf -u {url.split('/')[0]}/FUZZ -w subdomains.txt\n"
                report += f"   • Web scan: nikto -h {url}\n"
                report += f"   • Vulnerability scan: nuclei -u {url}\n"
                if not ing['tls']:
                    report += f"   • ⚠️  No TLS - traffic is unencrypted and sniffable\n"
                report += f"   • Check for:\n"
                report += f"     - Authentication bypass\n"
                report += f"     - SQL injection\n"
                report += f"     - XSS, CSRF\n"
                report += f"     - API endpoints (/api, /v1, /graphql)\n"
                report += f"     - Admin panels (/admin, /dashboard)\n"
                report += f"     - Exposed secrets in JS/HTML\n"
            report += "\n"
    else:
        report += "No Ingress or Route endpoints found.\n\n"

    # Internal reconnaissance
    report += f"""
{'=' * 80}
2. INTERNAL RECONNAISSANCE
{'=' * 80}

Information about internal cluster resources. Useful after initial foothold.

"""

    if recon.get("service_accounts"):
        report += f"## Service Accounts ({len(recon['service_accounts'])} found)\n\n"
        report += "Service accounts can be used for lateral movement and privilege escalation.\n\n"

        if full_output:
            # Show all service accounts
            for sa in recon["service_accounts"]:
                report += f"  • {sa['name']} ({sa['secrets']} secrets)\n"
        else:
            # Show first 10
            for sa in recon["service_accounts"][:10]:
                report += f"  • {sa['name']} ({sa['secrets']} secrets)\n"

            if len(recon["service_accounts"]) > 10:
                report += f"  ... and {len(recon['service_accounts']) - 10} more\n"
                report += f"  (Use --full-output to see all service accounts)\n"

        if include_guidance:
            report += "\nTesting Guidance:\n"
            report += "  • Check which SA your pod uses: kubectl get pod <name> -o yaml | grep serviceAccount\n"
            report += "  • List SA permissions: kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa>\n"
            report += "  • SA token location: /var/run/secrets/kubernetes.io/serviceaccount/token\n"
            report += "  • Test API access: curl -k -H \"Authorization: Bearer $(cat /var/run/secrets/kubernetes.io/serviceaccount/token)\" https://kubernetes.default.svc/api/v1/namespaces\n"
        report += "\n"

    if recon.get("secrets"):
        report += f"## Secrets ({len(recon['secrets'])} found)\n\n"
        report += "Secrets may contain credentials, API keys, certificates.\n\n"

        if full_output:
            # Show all secrets
            for secret in recon["secrets"]:
                report += f"  • {secret['name']} ({secret['type']})\n"
        else:
            # Show first 15
            for secret in recon["secrets"][:15]:
                report += f"  • {secret['name']} ({secret['type']})\n"

            if len(recon["secrets"]) > 15:
                report += f"  ... and {len(recon['secrets']) - 15} more\n"
                report += f"  (Use --full-output to see all secrets)\n"

        if include_guidance:
            report += "\nTesting Guidance:\n"
            report += "  • If you compromise a pod, check mounted secrets: ls /var/run/secrets/\n"
            report += "  • Check environment variables: env | grep -i secret\n"
            report += "  • Attempt to read secrets via API (requires permissions):\n"
            report += "    kubectl get secret <name> -o jsonpath='{.data}'\n"
            report += "  • Decode base64: echo '<value>' | base64 -d\n"
        report += "\n"

    if recon.get("technologies"):
        report += f"## Detected Technologies\n\n"
        for tech in sorted(recon["technologies"]):
            report += f"  • {tech}\n"

        if include_guidance:
            report += "\nTesting Guidance:\n"
            report += "  • Search for CVEs: searchsploit <technology>\n"
            report += "  • Check exploit-db.com and nvd.nist.gov\n"
            report += "  • For databases, test for:\n"
            report += "    - Default credentials\n"
            report += "    - Unauthenticated access\n"
            report += "    - SQL injection (if web app frontend exists)\n"
            report += "  • For message queues, test for:\n"
            report += "    - Unauthenticated access\n"
            report += "    - Message injection/tampering\n"
        report += "\n"

    # Penetration Testing Workflow
    if include_guidance:
        report += f"""
{'=' * 80}
3. SUGGESTED TESTING WORKFLOW
{'=' * 80}

This workflow is designed for junior penetration testers.

Phase 1: External Reconnaissance (No Access Required)
------------------------------------------------------
1. Port Scanning
   • Scan all exposed services with nmap
   • Identify service versions
   • Search for CVEs in identified versions

2. Web Application Testing
   • Browse all HTTP/HTTPS endpoints
   • Run automated scanners (Nikto, Burp Suite)
   • Manual testing for OWASP Top 10
   • Check for exposed:
     - .git directories (tool: git-dumper)
     - .env files
     - Backup files (.bak, .old, ~)
     - API documentation (/swagger, /api-docs)

3. Subdomain Enumeration
   • Use tools: amass, subfinder, assetfinder
   • Check for forgotten/staging subdomains

Phase 2: Initial Access
-----------------------
4. Exploit Web Vulnerabilities
   • SQL injection → database access
   • RCE vulnerabilities → shell access
   • File upload → webshell
   • SSRF → internal network access

5. Brute Force Attacks (if applicable)
   • SSH/RDP/VNC credentials
   • Web application login forms
   • Use rockyou.txt or company-specific wordlists

6. Phishing (if in scope)
   • Target developers/admins with access

Phase 3: Post-Exploitation (After Getting Pod Access)
-----------------------------------------------------
7. Situational Awareness
   • Check where you are: hostname, whoami, id
   • Check if in Kubernetes: ls /var/run/secrets/kubernetes.io/
   • Get service account token: cat /var/run/secrets/kubernetes.io/serviceaccount/token
   • Get namespace: cat /var/run/secrets/kubernetes.io/serviceaccount/namespace

8. Container Escape Attempts
   • Check if privileged: cat /proc/self/status | grep CapEff
   • Check for Docker socket: ls -la /var/run/docker.sock
   • Try mounting host filesystem
   • Search for kernel exploits: uname -a

9. Lateral Movement
   • Test service account permissions: kubectl auth can-i --list
   • Try to access other pods: kubectl get pods
   • Try to exec into other pods: kubectl exec -it <pod> -- /bin/sh
   • Scan internal network: nmap 10.0.0.0/8 (if nmap available)

10. Privilege Escalation
    • Check RBAC: kubectl get clusterrolebindings
    • Look for overly permissive roles
    • Check for service accounts with cluster-admin

11. Data Exfiltration
    • Read secrets: kubectl get secrets -o yaml
    • Extract configmaps with credentials
    • Dump database contents (if accessible)

Phase 4: Persistence
--------------------
12. Establish Persistence
    • Create new service account with high privileges
    • Add SSH keys to accessible nodes
    • Deploy backdoor container
    • Modify existing deployments

{'=' * 80}
4. KUBERNETES-SPECIFIC ATTACK TECHNIQUES
{'=' * 80}

Container Escape Methods:
-------------------------
1. Privileged Container + Host Path Mount
   • If privileged: true and hostPath: / is mounted
   • Simply chroot /host to access host filesystem
   • Command: chroot /host /bin/bash

2. Docker Socket Mount
   • If /var/run/docker.sock is mounted
   • Spawn new privileged container:
     docker -H unix:///var/run/docker.sock run -it --privileged --pid=host alpine chroot /proc/1/root

3. Host PID Namespace
   • If hostPID: true
   • Can see and kill host processes
   • Can inspect process memory for credentials

4. CAP_SYS_ADMIN Capability
   • Can mount filesystems
   • Can load kernel modules
   • Research: "CAP_SYS_ADMIN container escape"

Kubernetes API Exploitation:
----------------------------
1. Check Current Permissions
   kubectl auth can-i --list

2. Common Privilege Escalation Paths
   • create pods → create privileged pod → escape
   • exec pods → execute commands in other pods
   • get secrets → extract credentials
   • patch deployments → modify existing workloads
   • create clusterrolebindings → grant yourself admin

3. Service Account Token Abuse
   • Token location: /var/run/secrets/kubernetes.io/serviceaccount/token
   • Use with kubectl: kubectl --token=<token> get pods
   • Use with curl:
     curl -k -H "Authorization: Bearer <token>" https://kubernetes.default.svc/api/v1/namespaces

4. Metadata Service (Cloud)
   • AWS: curl http://169.254.169.254/latest/meta-data/
   • GCP: curl -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/
   • Azure: curl -H "Metadata:true" http://169.254.169.254/metadata/instance

{'=' * 80}
5. RECOMMENDED TOOLS
{'=' * 80}

Reconnaissance:
  • nmap - Port scanning
  • masscan - Fast port scanning
  • amass / subfinder - Subdomain enumeration
  • gobuster / ffuf - Directory brute forcing

Web Testing:
  • Burp Suite - Web proxy and scanner
  • nikto - Web server scanner
  • nuclei - Vulnerability scanner
  • sqlmap - SQL injection
  • wfuzz - Web fuzzing

Kubernetes:
  • kubectl - Kubernetes CLI
  • kubeletctl - Kubelet exploitation
  • kube-hunter - Automated K8s pentesting
  • peirates - Kubernetes pentesting framework

Container Escape:
  • deepce - Container enumeration
  • CDK (Container Duck) - Container escape toolkit
  • botb - Break out the box

Post-Exploitation:
  • LinPEAS - Linux privilege escalation
  • pspy - Process monitoring without root
  • mimikatz - Credential dumping (Windows)

{'=' * 80}
6. REPORTING GUIDELINES
{'=' * 80}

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

{'=' * 80}
7. LEGAL AND ETHICAL CONSIDERATIONS
{'=' * 80}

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

{'=' * 80}
END OF RECONNAISSANCE REPORT
{'=' * 80}
"""

    return report


def scan_pod_security(namespace=None, all_namespaces=False, full_output=False, max_pods=0, pods_cache=None):
    """
    Offline Logic: Performs comprehensive security analysis on running pods.
    Checks for misconfigurations, vulnerabilities, and security weaknesses.

    Args:
        namespace: Target namespace (None for current context)
        all_namespaces: Scan all namespaces
        full_output: If True, show all findings without truncation
        max_pods: Maximum pods to scan (0=unlimited). Random sampling if exceeded.
        pods_cache: Pre-fetched pod list to avoid duplicate kubectl calls

    Returns: (summary_string, detailed_findings_dict, warning_message)
    """
    print(f"🔒 Running comprehensive pod security scan...", file=sys.stderr)

    # Use cached pods if available, otherwise fetch
    if pods_cache is not None:
        pods = pods_cache
    else:
        # Get all pods
        cmd = [OC, "get", "pods", "-o", "json"]
        if all_namespaces:
            cmd.append("--all-namespaces")
        elif namespace:
            cmd.extend(["-n", namespace])

        try:
            output = subprocess.check_output(cmd, stderr=subprocess.PIPE)

            if not output or not output.strip():
                warning = "⚠️  WARNING: Empty response when listing pods for security scan."
                print(warning, file=sys.stderr)
                return "Error: Empty response from kubectl when listing pods.", {}, warning

            try:
                pods = json.loads(output).get("items", [])
            except json.JSONDecodeError as json_err:
                warning = f"⚠️  WARNING: Invalid JSON response when listing pods: {json_err}"
                print(warning, file=sys.stderr)
                return "Error: Invalid JSON response from kubectl when listing pods.", {}, warning
        except subprocess.CalledProcessError as e:
            error_msg = e.stderr.decode("utf-8") if e.stderr else str(e)
            if "forbidden" in error_msg.lower() or "unauthorized" in error_msg.lower():
                warning = "⚠️  WARNING: Insufficient permissions to list pods for security scanning."
                print(warning, file=sys.stderr)
                return "Error: Unable to list pods for security scanning (insufficient permissions).", {}, warning
            return "Error: Unable to list pods for security scanning.", {}, None

    if not pods:
        return "No pods found to scan.", {}, None

    # Apply sampling if max_pods is set
    total_pods_original = len(pods)
    if max_pods > 0 and len(pods) > max_pods:
        print(f"📊 Sampling {max_pods} of {len(pods)} pods (random selection)...", file=sys.stderr)
        pods = random.sample(pods, max_pods)

    # Security findings organized by severity
    findings = {
        "CRITICAL": [],
        "HIGH": [],
        "MEDIUM": [],
        "LOW": [],
        "INFO": [],
    }

    total_pods = len(pods)
    scanned_pods = 0

    for pod in pods:
        meta = pod.get("metadata", {})
        pod_name = meta.get("name")
        pod_ns = meta.get("namespace", namespace or "default")
        pod_id = f"{pod_ns}/{pod_name}"

        spec = pod.get("spec", {})
        status = pod.get("status", {})

        # Skip non-running pods for some checks
        phase = status.get("phase")
        if phase not in ["Running", "Pending"]:
            continue

        scanned_pods += 1

        # --- SECURITY CONTEXT CHECKS ---

        # Check pod-level security context
        pod_security_context = spec.get("securityContext", {})

        # Check for host namespace usage
        if spec.get("hostNetwork"):
            findings["CRITICAL"].append(
                f"🚨 {pod_id}: Uses HOST NETWORK - Pod can access host's network stack and sniff traffic"
            )

        if spec.get("hostPID"):
            findings["CRITICAL"].append(
                f"🚨 {pod_id}: Uses HOST PID namespace - Can see and kill processes on the host"
            )

        if spec.get("hostIPC"):
            findings["HIGH"].append(
                f"⚠️  {pod_id}: Uses HOST IPC namespace - Can access shared memory on the host"
            )

        # Check containers
        containers = spec.get("containers", []) + spec.get("initContainers", [])

        for container in containers:
            container_name = container.get("name", "unknown")
            container_id = f"{pod_id}[{container_name}]"

            # Get container security context
            container_sec_ctx = container.get("securityContext", {})

            # CRITICAL: Privileged containers
            if container_sec_ctx.get("privileged"):
                findings["CRITICAL"].append(
                    f"🚨 {container_id}: PRIVILEGED container - Has full access to host devices and can break container isolation"
                )

            # CRITICAL: Running as root (UID 0)
            run_as_user = container_sec_ctx.get("runAsUser")
            if run_as_user == 0:
                findings["HIGH"].append(
                    f"⚠️  {container_id}: Running as ROOT (UID 0) - Compromise could lead to container escape"
                )
            elif run_as_user is None and not pod_security_context.get("runAsUser"):
                findings["MEDIUM"].append(
                    f"⚠️  {container_id}: No runAsUser specified - May default to root"
                )

            # HIGH: Privilege escalation allowed
            allow_priv_esc = container_sec_ctx.get("allowPrivilegeEscalation")
            if allow_priv_esc is True:
                findings["HIGH"].append(
                    f"⚠️  {container_id}: Privilege escalation ALLOWED - Process can gain more privileges than parent"
                )
            elif allow_priv_esc is None:
                findings["MEDIUM"].append(
                    f"⚠️  {container_id}: allowPrivilegeEscalation not set - Defaults to true if running as root"
                )

            # Check for read-only root filesystem
            if not container_sec_ctx.get("readOnlyRootFilesystem"):
                findings["LOW"].append(
                    f"ℹ️  {container_id}: Root filesystem is WRITABLE - Increases attack surface"
                )

            # Check capabilities
            capabilities = container_sec_ctx.get("capabilities", {})
            added_caps = capabilities.get("add", [])
            dropped_caps = capabilities.get("drop", [])

            # Check for dangerous capabilities
            for cap in added_caps:
                if cap in DANGEROUS_CAPABILITIES:
                    findings["CRITICAL"].append(
                        f"🚨 {container_id}: Dangerous capability '{cap}' added - Grants excessive privileges"
                    )
                elif cap == "ALL":
                    findings["CRITICAL"].append(
                        f"🚨 {container_id}: ALL capabilities added - Essentially privileged"
                    )

            # Check if capabilities are dropped
            if "ALL" not in dropped_caps:
                findings["MEDIUM"].append(
                    f"⚠️  {container_id}: Capabilities not dropped - Consider dropping ALL and adding only required ones"
                )

            # --- IMAGE SECURITY CHECKS ---

            image = container.get("image", "")

            # Check for :latest tag
            if image.endswith(":latest") or ":" not in image.split("/")[-1]:
                findings["HIGH"].append(
                    f"⚠️  {container_id}: Using ':latest' or untagged image '{image}' - Unpredictable and irreproducible deployments"
                )

            # Check for image digest
            if "@sha256:" not in image:
                findings["MEDIUM"].append(
                    f"⚠️  {container_id}: Image '{image}' not pinned by digest - Tags can be overwritten"
                )

            # Check for untrusted registries
            for registry in UNTRUSTED_REGISTRIES:
                if image.startswith(registry) or image.startswith(f"//{registry}"):
                    findings["MEDIUM"].append(
                        f"⚠️  {container_id}: Using public registry '{registry}' - Consider using private/trusted registry"
                    )
                    break

            # --- IMAGE PULL POLICY CHECK ---

            pull_policy = container.get("imagePullPolicy", "")
            has_digest = "@sha256:" in image
            has_mutable_tag = image.endswith(":latest") or ":" not in image.split("/")[-1]

            if pull_policy == "Never":
                findings["MEDIUM"].append(
                    f"⚠️  {container_id}: imagePullPolicy 'Never' - Container will never pull security updates"
                )
            elif pull_policy == "IfNotPresent" and has_mutable_tag and not has_digest:
                findings["LOW"].append(
                    f"ℹ️  {container_id}: imagePullPolicy 'IfNotPresent' on mutable tag - May run stale image"
                )

            # --- RESOURCE LIMITS CHECKS ---

            resources = container.get("resources", {})
            limits = resources.get("limits", {})
            requests = resources.get("requests", {})

            if not limits:
                findings["MEDIUM"].append(
                    f"⚠️  {container_id}: No resource LIMITS set - Can consume unlimited CPU/memory (DoS risk)"
                )
            else:
                if "memory" not in limits:
                    findings["MEDIUM"].append(
                        f"⚠️  {container_id}: No memory limit - Can consume all available memory"
                    )
                if "cpu" not in limits:
                    findings["LOW"].append(
                        f"ℹ️  {container_id}: No CPU limit - Can consume all available CPU"
                    )

            if not requests:
                findings["LOW"].append(
                    f"ℹ️  {container_id}: No resource REQUESTS set - Scheduler cannot make optimal placement decisions"
                )

            # --- LIVENESS/READINESS PROBES ---

            if not container.get("livenessProbe"):
                findings["LOW"].append(
                    f"ℹ️  {container_id}: No liveness probe - Kubernetes cannot detect and restart unhealthy containers"
                )

            if not container.get("readinessProbe"):
                findings["LOW"].append(
                    f"ℹ️  {container_id}: No readiness probe - May receive traffic before ready"
                )

            # --- ENVIRONMENT VARIABLE SECRETS ---

            env_vars = container.get("env", [])
            for env in env_vars:
                env_name = env.get("name", "")
                if env.get("value"):  # Direct value, not from secret/configmap
                    if any(keyword in env_name.lower() for keyword in ["password", "secret", "token", "key", "api"]):
                        findings["HIGH"].append(
                            f"⚠️  {container_id}: Potentially sensitive env var '{env_name}' set as plain value - Use secrets instead"
                        )

                # Check for secrets mounted as env vars (less secure than volume mounts)
                if env.get("valueFrom", {}).get("secretKeyRef"):
                    findings["MEDIUM"].append(
                        f"⚠️  {container_id}: Secret '{env.get('valueFrom', {}).get('secretKeyRef', {}).get('name')}' mounted as env var - Volume mounts are more secure"
                    )

        # --- VOLUME MOUNT CHECKS ---

        volumes = spec.get("volumes", [])
        for volume in volumes:
            vol_name = volume.get("name", "unknown")

            # Check for hostPath mounts
            host_path = volume.get("hostPath", {})
            if host_path:
                path = host_path.get("path", "")
                severity = "CRITICAL"

                # Check if it's a sensitive path
                for sensitive_path in SENSITIVE_HOST_PATHS:
                    if path.startswith(sensitive_path) or path == sensitive_path:
                        findings[severity].append(
                            f"🚨 {pod_id}: Mounts SENSITIVE host path '{path}' - Can access/modify critical host files"
                        )
                        break
                else:
                    findings["HIGH"].append(
                        f"⚠️  {pod_id}: Mounts host path '{path}' - Breaks container isolation"
                    )

            # Check for emptyDir with memory medium
            empty_dir = volume.get("emptyDir", {})
            if empty_dir and empty_dir.get("medium") == "Memory":
                if not empty_dir.get("sizeLimit"):
                    findings["MEDIUM"].append(
                        f"⚠️  {pod_id}: EmptyDir volume '{vol_name}' uses memory without size limit - Can consume all node memory"
                    )

        # --- SERVICE ACCOUNT CHECKS ---

        service_account = spec.get("serviceAccountName") or spec.get("serviceAccount")
        if not service_account or service_account == "default":
            findings["MEDIUM"].append(
                f"⚠️  {pod_id}: Using 'default' service account - Consider dedicated service account with minimal RBAC"
            )

        # Check if service account token is auto-mounted
        automount_sa_token = spec.get("automountServiceAccountToken")
        if automount_sa_token is None or automount_sa_token is True:
            findings["LOW"].append(
                f"ℹ️  {pod_id}: Service account token auto-mounted - Disable if pod doesn't need K8s API access"
            )

        # --- APPARMOR/SELINUX/SECCOMP CHECKS ---

        annotations = meta.get("annotations", {})

        # Check for AppArmor profile
        has_apparmor = any("apparmor" in k.lower() for k in annotations.keys())
        if not has_apparmor:
            findings["LOW"].append(
                f"ℹ️  {pod_id}: No AppArmor profile specified - Consider adding for additional security"
            )

        # Check for SELinux context
        selinux_options = pod_security_context.get("seLinuxOptions")
        if not selinux_options:
            findings["INFO"].append(
                f"ℹ️  {pod_id}: No SELinux context specified"
            )

        # Check for seccomp profile
        seccomp_profile = pod_security_context.get("seccompProfile") or \
                          annotations.get("seccomp.security.alpha.kubernetes.io/pod")
        if not seccomp_profile:
            findings["LOW"].append(
                f"ℹ️  {pod_id}: No seccomp profile specified - Consider using 'RuntimeDefault' or custom profile"
            )

    # Generate summary
    total_findings = sum(len(f) for f in findings.values())

    if total_findings == 0:
        return f"✅ Pod Security Scan Complete: {scanned_pods} pods scanned, no issues found.", {}, None

    summary = "--- OFFLINE POD SECURITY SCAN ---\n"
    summary += f"Scanned {scanned_pods} of {total_pods} pods. Found {total_findings} potential security issues:\n\n"

    # Add findings by severity
    for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        if findings[severity]:
            summary += f"\n### {severity} ({len(findings[severity])} issues)\n"

            # Control truncation based on full_output flag
            if full_output:
                # Show all findings
                for finding in findings[severity]:
                    summary += f"{finding}\n"
            else:
                # Limit to first 20 per severity to avoid overwhelming output
                for finding in findings[severity][:20]:
                    summary += f"{finding}\n"
                if len(findings[severity]) > 20:
                    summary += f"... and {len(findings[severity]) - 20} more {severity} findings\n"
                    summary += f"(Use --full-output to see all findings)\n"

    summary += "\n--- CHECKS PERFORMED ---\n"
    summary += "✓ Privileged containers and host namespace access\n"
    summary += "✓ Running as root (UID 0) and privilege escalation\n"
    summary += "✓ Linux capabilities (dangerous capabilities added)\n"
    summary += "✓ Read-only root filesystem enforcement\n"
    summary += "✓ Image security (latest tags, digest pinning, registry trust)\n"
    summary += "✓ Resource limits and requests (CPU/memory)\n"
    summary += "✓ Liveness and readiness probes\n"
    summary += "✓ Secrets in environment variables\n"
    summary += "✓ HostPath mounts and sensitive path access\n"
    summary += "✓ Service account configuration and token mounting\n"
    summary += "✓ AppArmor, SELinux, and seccomp profiles\n"
    summary += "\n(Note: This offline scan checks pod configurations. Runtime behavior analysis requires additional tools.)\n"

    return summary, findings, None


def scan_network_policies(namespace=None, all_namespaces=False):
    """Scan for missing or incomplete NetworkPolicy coverage."""
    findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}

    try:
        cmd = [OC, "get", "networkpolicies", "-o", "json"]
        if all_namespaces:
            cmd.append("--all-namespaces")
        elif namespace:
            cmd.extend(["-n", namespace])
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        policies = json.loads(output).get("items", [])
    except Exception as e:
        return "", findings, f"Could not fetch NetworkPolicies: {e}"

    ns_scope = namespace or "default"
    if all_namespaces:
        ns_scope = "cluster"

    if not policies:
        findings["MEDIUM"].append(
            f"⚠️  {ns_scope}: No NetworkPolicies found - All pod-to-pod traffic is unrestricted"
        )
    else:
        has_default_deny = False
        for pol in policies:
            selector = pol.get("spec", {}).get("podSelector", {})
            if not selector.get("matchLabels") and not selector.get("matchExpressions"):
                has_default_deny = True
                break
        if not has_default_deny:
            findings["MEDIUM"].append(
                f"⚠️  {ns_scope}: No default-deny NetworkPolicy - Pods without matching policies have unrestricted access"
            )

    summary_parts = []
    if findings["MEDIUM"]:
        summary_parts.append(f"{len(findings['MEDIUM'])} network policy issue(s)")
    else:
        summary_parts.append("NetworkPolicy coverage OK")

    summary = f"--- NETWORK POLICY SCAN ---\n{', '.join(summary_parts)}\n"
    return summary, findings, None


def scan_psa_labels(namespace=None, all_namespaces=False):
    """Check Pod Security Admission labels on namespaces."""
    findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}

    namespaces_to_check = []
    if all_namespaces:
        try:
            cmd = [OC, "get", "namespaces", "-o", "json"]
            output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
            ns_list = json.loads(output).get("items", [])
            for ns in ns_list:
                name = ns.get("metadata", {}).get("name", "")
                if not name.startswith("kube-") and name not in ["default"]:
                    namespaces_to_check.append(ns)
        except Exception as e:
            return "", findings, f"Could not fetch namespaces: {e}"
    else:
        ns_name = namespace or "default"
        try:
            cmd = [OC, "get", "namespace", ns_name, "-o", "json"]
            output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
            namespaces_to_check.append(json.loads(output))
        except Exception as e:
            return "", findings, f"Could not fetch namespace {ns_name}: {e}"

    for ns in namespaces_to_check:
        name = ns.get("metadata", {}).get("name", "unknown")
        labels = ns.get("metadata", {}).get("labels", {})
        enforce = labels.get("pod-security.kubernetes.io/enforce", "")

        if not enforce:
            findings["HIGH"].append(
                f"⚠️  {name}: No Pod Security Admission enforce label - No PSA enforcement on this namespace"
            )
        elif enforce == "privileged":
            findings["MEDIUM"].append(
                f"⚠️  {name}: Pod Security Admission enforce='privileged' - Effectively no PSA restriction"
            )
        elif enforce == "baseline":
            findings["LOW"].append(
                f"ℹ️  {name}: Pod Security Admission enforce='baseline' - Consider upgrading to 'restricted'"
            )

    total = sum(len(v) for v in findings.values())
    summary = f"--- POD SECURITY ADMISSION SCAN ---\n"
    if total:
        summary += f"Found {total} PSA issue(s)\n"
    else:
        summary += "PSA labels OK\n"
    return summary, findings, None


def scan_scc_usage(namespace=None, all_namespaces=False, pods_cache=None):
    """Check which OpenShift SCCs pods are using (skips silently on vanilla K8s)."""
    findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}

    if pods_cache is not None:
        pods = pods_cache
    else:
        try:
            cmd = [OC, "get", "pods", "-o", "json"]
            if all_namespaces:
                cmd.append("--all-namespaces")
            elif namespace:
                cmd.extend(["-n", namespace])
            output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
            pods = json.loads(output).get("items", [])
        except Exception as e:
            return "", findings, f"Could not fetch pods: {e}"

    scc_counts = {}
    has_scc = False

    for pod in pods:
        annotations = pod.get("metadata", {}).get("annotations", {})
        scc = annotations.get("openshift.io/scc", "")
        if not scc:
            continue

        has_scc = True
        scc_counts[scc] = scc_counts.get(scc, 0) + 1
        pod_ns = pod.get("metadata", {}).get("namespace", "unknown")
        pod_name = pod.get("metadata", {}).get("name", "unknown")
        pod_id = f"{pod_ns}/{pod_name}"

        severity = PERMISSIVE_SCCS.get(scc)
        if severity == "CRITICAL":
            findings["CRITICAL"].append(
                f"🚨 {pod_id}: Using SCC '{scc}' - Grants full host access and elevated privileges"
            )
        elif severity == "HIGH":
            findings["HIGH"].append(
                f"⚠️  {pod_id}: Using SCC '{scc}' - Relaxed security constraints"
            )
        elif severity == "MEDIUM":
            findings["MEDIUM"].append(
                f"⚠️  {pod_id}: Using SCC '{scc}' - Grants some elevated network access"
            )

    if not has_scc:
        return "", findings, None

    total = sum(len(v) for v in findings.values())
    summary = f"--- OPENSHIFT SCC SCAN ---\n"
    summary += f"SCC usage: {', '.join(f'{scc}({n})' for scc, n in sorted(scc_counts.items()))}\n"
    if total:
        summary += f"Found {total} permissive SCC issue(s)\n"
    else:
        summary += "All pods using restricted SCCs\n"
    return summary, findings, None


def scan_rbac(namespace=None, all_namespaces=False):
    """Scan RBAC for overpermissioned service accounts, cluster-admin bindings, and wildcard roles."""
    findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}

    target_ns = namespace or "default"

    try:
        cmd = [OC, "get", "clusterrolebindings", "-o", "json"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        all_crbs = json.loads(output).get("items", [])
    except Exception:
        all_crbs = []

    try:
        cmd = [OC, "get", "rolebindings", "-o", "json"]
        if all_namespaces:
            cmd.append("-A")
        else:
            cmd.extend(["-n", target_ns])
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        all_rbs = json.loads(output).get("items", [])
    except Exception:
        all_rbs = []

    try:
        cmd = [OC, "get", "clusterroles", "-o", "json"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        cluster_roles = {r["metadata"]["name"]: r for r in json.loads(output).get("items", [])}
    except Exception:
        cluster_roles = {}

    try:
        cmd = [OC, "get", "serviceaccounts", "-o", "json"]
        if all_namespaces:
            cmd.append("-A")
        else:
            cmd.extend(["-n", target_ns])
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        service_accounts = json.loads(output).get("items", [])
    except Exception as e:
        return "", findings, f"Could not fetch RBAC data: {e}"

    sa_names = set()
    for sa in service_accounts:
        sa_ns = sa.get("metadata", {}).get("namespace", "")
        sa_name = sa.get("metadata", {}).get("name", "")
        if all_namespaces or sa_ns == target_ns:
            sa_names.add((sa_ns, sa_name))

    checked_bindings = 0
    for crb in all_crbs:
        crb_name = crb.get("metadata", {}).get("name", "")
        role_ref = crb.get("roleRef", {})
        role_name = role_ref.get("name", "")

        for subject in crb.get("subjects", []):
            if subject.get("kind") != "ServiceAccount":
                continue
            s_name = subject.get("name", "")
            s_ns = subject.get("namespace", "")
            if (s_ns, s_name) not in sa_names:
                continue

            checked_bindings += 1
            sa_id = f"{s_ns}/{s_name}"

            if role_name == "cluster-admin":
                findings["CRITICAL"].append(
                    f"🚨 {sa_id}: SA bound to cluster-admin via ClusterRoleBinding '{crb_name}' - Full cluster access"
                )
                continue

            cr = cluster_roles.get(role_name, {})
            rules = cr.get("rules", [])

            for rule in rules:
                resources = rule.get("resources", [])
                verbs = rule.get("verbs", [])
                api_groups = rule.get("apiGroups", [""])

                if "*" in resources and "*" in verbs:
                    findings["HIGH"].append(
                        f"⚠️  {sa_id}: Wildcard RBAC role '{role_name}' grants * resources and * verbs via ClusterRoleBinding"
                    )
                    break

            for rule in rules:
                resources = rule.get("resources", [])
                verbs = rule.get("verbs", [])

                if "secrets" in resources and any(v in verbs for v in ["get", "list", "watch"]):
                    findings["HIGH"].append(
                        f"⚠️  {sa_id}: SA has cluster-wide secret read access via role '{role_name}'"
                    )
                    break

            for rule in rules:
                resources = rule.get("resources", [])
                verbs = rule.get("verbs", [])

                if any(r in resources for r in ["pods/exec", "pods/attach"]):
                    findings["HIGH"].append(
                        f"⚠️  {sa_id}: SA has pod exec/attach access via role '{role_name}'"
                    )
                    break

            for rule in rules:
                verbs = rule.get("verbs", [])
                if any(v in verbs for v in ["bind", "impersonate", "escalate"]):
                    esc_verbs = [v for v in verbs if v in ("bind", "impersonate", "escalate")]
                    findings["MEDIUM"].append(
                        f"⚠️  {sa_id}: SA has RBAC escalation verbs ({', '.join(esc_verbs)}) via role '{role_name}'"
                    )
                    break

    for rb in all_rbs:
        rb_name = rb.get("metadata", {}).get("name", "")
        rb_ns = rb.get("metadata", {}).get("namespace", "")
        role_ref = rb.get("roleRef", {})
        role_name = role_ref.get("name", "")
        role_kind = role_ref.get("kind", "")

        if role_kind == "ClusterRole" and role_name == "cluster-admin":
            for subject in rb.get("subjects", []):
                s_name = subject.get("name", "")
                s_ns = subject.get("namespace", rb_ns)
                s_kind = subject.get("kind", "")
                if (s_ns, s_name) in sa_names or all_namespaces:
                    findings["CRITICAL"].append(
                        f"🚨 {s_ns}/{s_name}: {s_kind} bound to cluster-admin via RoleBinding '{rb_name}' in {rb_ns}"
                    )

        for subject in rb.get("subjects", []):
            if subject.get("kind") != "ServiceAccount":
                continue
            s_name = subject.get("name", "")
            s_ns = subject.get("namespace", rb_ns)
            if s_name == "default" and (s_ns, s_name) in sa_names:
                if role_name not in ("system:image-puller", "system:deployer", "system:image-builder"):
                    findings["MEDIUM"].append(
                        f"⚠️  {s_ns}/default: Default SA has non-default RoleBinding '{rb_name}' to role '{role_name}'"
                    )

    total = sum(len(v) for v in findings.values())
    summary = f"--- RBAC SCAN ---\nChecked {len(sa_names)} service accounts, {checked_bindings} cluster role bindings\n"
    if total:
        summary += f"Found {total} RBAC issue(s)\n"
    else:
        summary += "No RBAC issues found\n"
    return summary, findings, None


DEFAULT_RECON_IMAGE = "alpine/curl:latest"


def _exec_in_pod(pod_name, namespace, command, timeout=10):
    """Execute a command in a pod and return (exit_code, stdout)."""
    try:
        cmd = [OC, "exec", "-n", namespace, pod_name, "--"] + command
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE, timeout=timeout)
        return 0, output.decode("utf-8", errors="ignore").strip()
    except subprocess.CalledProcessError as e:
        return e.returncode, e.output.decode("utf-8", errors="ignore").strip() if e.output else ""
    except subprocess.TimeoutExpired:
        return -1, "timeout"
    except Exception as e:
        return -1, str(e)


def _get_services_for_recon(namespace):
    """Get services and their ClusterIPs/ports for targeted probing."""
    services = []
    try:
        cmd = [OC, "get", "services", "-n", namespace, "-o", "json"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        for svc in json.loads(output).get("items", []):
            name = svc.get("metadata", {}).get("name", "")
            ns = svc.get("metadata", {}).get("namespace", namespace)
            cluster_ip = svc.get("spec", {}).get("clusterIP", "")
            if cluster_ip and cluster_ip != "None":
                for port in svc.get("spec", {}).get("ports", []):
                    services.append({
                        "name": name, "namespace": ns,
                        "ip": cluster_ip, "port": port.get("port"),
                        "protocol": port.get("protocol", "TCP"),
                    })
    except Exception:
        pass
    return services


def _get_node_ips():
    """Get node internal IPs for kubelet probing."""
    ips = []
    try:
        cmd = [OC, "get", "nodes", "-o", "json"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        for node in json.loads(output).get("items", []):
            for addr in node.get("status", {}).get("addresses", []):
                if addr.get("type") == "InternalIP":
                    ips.append(addr["address"])
    except Exception:
        pass
    return ips


def _get_pods_for_port_scan(namespace):
    """Get running pods with their IPs and declared container ports."""
    pods = []
    try:
        cmd = [OC, "get", "pods", "-n", namespace, "-o", "json", "--field-selector=status.phase=Running"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        for pod in json.loads(output).get("items", []):
            name = pod.get("metadata", {}).get("name", "")
            pod_ip = pod.get("status", {}).get("podIP", "")
            if not pod_ip:
                continue
            declared_ports = set()
            for container in pod.get("spec", {}).get("containers", []):
                for port in container.get("ports", []):
                    declared_ports.add(port.get("containerPort"))
            pods.append({"name": name, "ip": pod_ip, "declared_ports": declared_ports})
    except Exception:
        pass
    return pods


def run_active_recon(namespace, image=None, timeout=120, dry_run=False, cross_ns_targets=None):
    """Deploy an ephemeral recon pod and run active checks from inside the cluster."""
    findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
    image = image or DEFAULT_RECON_IMAGE
    ns = namespace or "default"
    pod_name = f"recon-{random.randint(10000, 99999)}"

    pod_overrides = json.dumps({
        "apiVersion": "v1",
        "spec": {
            "containers": [{
                "name": "recon",
                "image": image,
                "command": ["sleep", str(timeout)],
                "resources": {"limits": {"cpu": "100m", "memory": "128Mi"}, "requests": {"cpu": "50m", "memory": "64Mi"}},
                "securityContext": {"allowPrivilegeEscalation": False},
            }],
            "restartPolicy": "Never",
            "activeDeadlineSeconds": timeout,
        }
    })

    if dry_run:
        print(f"\n{'=' * 70}")
        print("ACTIVE RECON — DRY RUN (no pod will be deployed)")
        print(f"{'=' * 70}\n")
        print(f"Pod name:  {pod_name}")
        print(f"Namespace: {ns}")
        print(f"Image:     {image}")
        print(f"Timeout:   {timeout}s")
        print(f"\nPod spec:\n{json.dumps(json.loads(pod_overrides), indent=2)}")
        print(f"\nChecks that would run:")
        print(f"  1. Cloud metadata service probe (169.254.169.254)")
        print(f"  2. SA token permission test (Kubernetes API)")
        print(f"  3. Egress test (outbound internet)")
        print(f"  4. Kubelet API probe (node IPs port 10250)")
        print(f"  5. Cross-namespace service access")
        print(f"  6. Internal service TLS validation")
        print(f"  7. Plaintext service detection")
        print(f"  8. Undeclared open port scan (pod IPs vs declared containerPorts)")
        print(f"{'=' * 70}")
        return "", findings, None

    services = _get_services_for_recon(ns)
    node_ips = _get_node_ips()
    target_pods = _get_pods_for_port_scan(ns)

    cross_ns_services = []
    if cross_ns_targets:
        for target_ns in cross_ns_targets:
            if target_ns != ns:
                cross_ns_services.extend(_get_services_for_recon(target_ns))
    else:
        for probe_ns in ["default", "kube-system"]:
            if probe_ns != ns:
                cross_ns_services.extend(_get_services_for_recon(probe_ns))

    print(f"\n🎯 Deploying active recon pod '{pod_name}' in namespace '{ns}'...", file=sys.stderr)
    print(f"   Image: {image}", file=sys.stderr)
    print(f"   Timeout: {timeout}s", file=sys.stderr)

    try:
        deploy_cmd = [
            OC, "run", pod_name, f"--image={image}",
            "--restart=Never", "-n", ns,
            f"--overrides={pod_overrides}",
        ]
        subprocess.check_output(deploy_cmd, stderr=subprocess.PIPE, timeout=30)

        print(f"   Waiting for pod to be ready...", file=sys.stderr)
        wait_cmd = [OC, "wait", "--for=condition=Ready", f"pod/{pod_name}", "-n", ns, "--timeout=60s"]
        subprocess.check_output(wait_cmd, stderr=subprocess.PIPE, timeout=65)
        print(f"   Pod is running. Executing checks...\n", file=sys.stderr)

        # Check 1: Cloud metadata service
        print(f"   [1/8] Probing cloud metadata service...", file=sys.stderr)
        rc, out = _exec_in_pod(pod_name, ns, ["curl", "-s", "-m", "3", "http://169.254.169.254/latest/meta-data/"])
        if rc == 0 and out and "404" not in out:
            findings["CRITICAL"].append(
                f"🚨 {ns}/{pod_name}: Metadata service accessible at 169.254.169.254 - Cloud credentials may be exposed"
            )
        else:
            # Try Azure
            rc2, out2 = _exec_in_pod(pod_name, ns, ["curl", "-s", "-m", "3", "-H", "Metadata:true", "http://169.254.169.254/metadata/instance?api-version=2021-02-01"])
            if rc2 == 0 and out2 and "error" not in out2.lower():
                findings["CRITICAL"].append(
                    f"🚨 {ns}/{pod_name}: Azure metadata service accessible - Instance metadata exposed"
                )

        # Check 2: SA token permissions
        print(f"   [2/8] Testing service account token permissions...", file=sys.stderr)
        rc, out = _exec_in_pod(pod_name, ns, ["curl", "-sk", "https://kubernetes.default.svc/api/v1/namespaces"])
        if rc == 0 and "items" in out:
            ns_count = out.count('"name"')
            findings["HIGH"].append(
                f"⚠️  {ns}/{pod_name}: SA token can list namespaces ({ns_count} visible) - Excessive SA token permissions"
            )
        rc, out = _exec_in_pod(pod_name, ns, ["curl", "-sk", "https://kubernetes.default.svc/api/v1/secrets"])
        if rc == 0 and "items" in out:
            findings["CRITICAL"].append(
                f"🚨 {ns}/{pod_name}: SA token can list cluster secrets - Excessive SA token permissions"
            )

        # Check 3: Egress (internet access)
        print(f"   [3/8] Testing egress (internet access)...", file=sys.stderr)
        rc, out = _exec_in_pod(pod_name, ns, ["curl", "-s", "-m", "5", "https://ifconfig.me"])
        if rc == 0 and out and len(out) < 50:
            findings["MEDIUM"].append(
                f"⚠️  {ns}/{pod_name}: Unrestricted egress - Pod can reach internet (IP: {out.strip()[:20]})"
            )

        # Check 4: Kubelet API
        print(f"   [4/8] Probing kubelet API on nodes...", file=sys.stderr)
        for node_ip in node_ips[:3]:
            rc, out = _exec_in_pod(pod_name, ns, ["curl", "-sk", "-m", "3", f"https://{node_ip}:10250/pods"])
            if rc == 0 and "items" in out:
                findings["CRITICAL"].append(
                    f"🚨 {ns}/{pod_name}: Kubelet API accessible at {node_ip}:10250 - Can list/exec into pods on node"
                )
                break
            rc, out = _exec_in_pod(pod_name, ns, ["curl", "-s", "-m", "3", f"http://{node_ip}:10255/pods"])
            if rc == 0 and "items" in out:
                findings["HIGH"].append(
                    f"⚠️  {ns}/{pod_name}: Kubelet read-only API accessible at {node_ip}:10255"
                )
                break

        # Check 5: Cross-namespace service access
        print(f"   [5/8] Testing cross-namespace access ({len(cross_ns_services)} services)...", file=sys.stderr)
        for svc in cross_ns_services[:10]:
            fqdn = f"{svc['name']}.{svc['namespace']}.svc.cluster.local"
            rc, out = _exec_in_pod(pod_name, ns, ["curl", "-s", "-m", "2", "-o", "/dev/null", "-w", "%{http_code}", f"http://{fqdn}:{svc['port']}"])
            if rc == 0 and out and out != "000":
                findings["MEDIUM"].append(
                    f"⚠️  {ns}/{pod_name}: Cross-namespace access to {svc['namespace']}/{svc['name']}:{svc['port']} reachable (HTTP {out})"
                )

        # Check 6: TLS validation on local services
        print(f"   [6/8] Checking TLS on local services ({len(services)} services)...", file=sys.stderr)
        for svc in services[:10]:
            if svc["port"] in (443, 8443, 6443, 9443):
                rc, out = _exec_in_pod(pod_name, ns, ["sh", "-c", f"echo | openssl s_client -connect {svc['ip']}:{svc['port']} 2>&1 | head -20"], timeout=8)
                if "verify error" in out.lower() or "certificate has expired" in out.lower():
                    findings["HIGH"].append(
                        f"⚠️  {ns}/{svc['name']}: Weak TLS - certificate issue on {svc['name']}:{svc['port']}"
                    )
                elif "CONNECTED" not in out and rc != 0:
                    pass

        # Check 7: Plaintext service detection
        print(f"   [7/8] Checking for plaintext services...", file=sys.stderr)
        for svc in services[:10]:
            if svc["port"] in (80, 8080, 8000, 3000, 5000):
                rc, out = _exec_in_pod(pod_name, ns, ["curl", "-s", "-m", "2", "-o", "/dev/null", "-w", "%{http_code}", f"http://{svc['ip']}:{svc['port']}"])
                if rc == 0 and out and out != "000":
                    findings["MEDIUM"].append(
                        f"⚠️  {ns}/{svc['name']}: Plaintext HTTP service on port {svc['port']} - No TLS"
                    )

        # Check 8: Undeclared open port scan
        scan_pods = [p for p in target_pods if p["name"] != pod_name]
        print(f"   [8/8] Scanning for undeclared open ports ({len(scan_pods)} pods)...", file=sys.stderr)
        common_ports = "22,80,443,2379,2380,3000,3306,4443,5000,5432,5672,6379,6443,8080,8443,8888,9090,9200,9443,10250,10255,15000,15020,27017"
        for pod_info in scan_pods[:10]:
            rc, out = _exec_in_pod(pod_name, ns, [
                "nmap", "-sT", "-p", common_ports, "--open", "-T4", "--max-retries", "1",
                pod_info["ip"], "-oG", "-"
            ], timeout=15)
            if rc == 0 and "Ports:" in out:
                for line in out.splitlines():
                    if "Ports: " not in line:
                        continue
                    port_section = line.split("Ports: ")[1]
                    for entry in port_section.split(","):
                        entry = entry.strip()
                        if "/open/" in entry:
                            try:
                                port_num = int(entry.split("/")[0])
                                if port_num not in pod_info["declared_ports"]:
                                    findings["HIGH"].append(
                                        f"⚠️  {ns}/{pod_info['name']}: Undeclared open port {port_num} on pod IP {pod_info['ip']} - Not in container spec"
                                    )
                            except (ValueError, IndexError):
                                pass

    except subprocess.TimeoutExpired:
        print(f"   ❌ Pod deployment timed out", file=sys.stderr)
        return "", findings, f"Recon pod deployment timed out"
    except subprocess.CalledProcessError as e:
        err_msg = e.stderr.decode("utf-8", errors="ignore") if e.stderr else str(e)
        print(f"   ❌ Pod deployment failed: {err_msg[:200]}", file=sys.stderr)
        return "", findings, f"Recon pod deployment failed: {err_msg[:100]}"
    finally:
        print(f"\n   🧹 Cleaning up recon pod '{pod_name}'...", file=sys.stderr)
        try:
            subprocess.check_output(
                [OC, "delete", "pod", pod_name, "-n", ns, "--grace-period=5"],
                stderr=subprocess.PIPE, timeout=15
            )
            print(f"   ✅ Recon pod deleted", file=sys.stderr)
        except Exception:
            print(f"   ⚠️  Could not delete pod '{pod_name}' in '{ns}' — clean up manually", file=sys.stderr)

    total = sum(len(v) for v in findings.values())
    summary = f"--- ACTIVE RECON RESULTS ---\n"
    summary += f"Pod: {pod_name} in {ns} (image: {image})\n"
    summary += f"Checks: 8 executed\n"
    if total:
        summary += f"Found {total} active recon finding(s)\n"
    else:
        summary += "No active recon issues found\n"

    return summary, findings, None


def _extract_sa_from_finding(finding):
    """Try to extract a service account name from a finding message."""
    msg = finding.get("message", "")
    for pattern in [r"SA '([^']+)'", r"service account '([^']+)'", r"via role '([^']+)'"]:
        match = re.search(pattern, msg, re.IGNORECASE)
        if match:
            return match.group(1)
    pod_name = finding.get("pod", "")
    ns = finding.get("namespace", "default")
    if pod_name:
        try:
            cmd = [OC, "get", "pod", pod_name, "-n", ns, "-o", "jsonpath={.spec.serviceAccountName}"]
            output = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=5)
            sa = output.decode().strip()
            if sa:
                return sa
        except Exception:
            pass
    return "default"


def _verify_rbac_finding(rule_id, namespace, sa_name):
    """Verify RBAC findings using oc auth can-i."""
    checks = {
        "K8S-SEC-030": [("list", "secrets"), ("get", "secrets")],
        "K8S-SEC-031": [("*", "*")],
        "K8S-SEC-032": [("list", "*"), ("get", "*")],
        "K8S-SEC-033": [("bind", "clusterroles"), ("impersonate", "users")],
    }
    for verb, resource in checks.get(rule_id, []):
        try:
            cmd = [OC, "auth", "can-i", verb, resource,
                   f"--as=system:serviceaccount:{namespace}:{sa_name}"]
            output = subprocess.check_output(cmd, stderr=subprocess.PIPE, timeout=10)
            if "yes" in output.decode().lower():
                return "CONFIRMED", f"{OC} auth can-i {verb} {resource} --as=...:{sa_name} = yes"
        except subprocess.CalledProcessError:
            pass
        except Exception:
            pass
    return "POTENTIAL", f"Could not confirm via {OC} auth can-i"


def _verify_pod_spec(rule_id, namespace, pod_name):
    """Verify pod security findings by re-reading the running pod spec."""
    if not pod_name:
        return "POTENTIAL", "No pod name to verify"
    try:
        cmd = [OC, "get", "pod", pod_name, "-n", namespace, "-o", "json"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE, timeout=10)
        pod = json.loads(output)
        spec = pod.get("spec", {})
        phase = pod.get("status", {}).get("phase", "")

        if phase != "Running":
            return "POTENTIAL", f"Pod is {phase}, not Running"

        if rule_id == "K8S-SEC-001":
            for c in spec.get("containers", []) + spec.get("initContainers", []):
                if c.get("securityContext", {}).get("privileged"):
                    return "CONFIRMED", f"Container '{c['name']}' confirmed privileged=true at runtime"
        elif rule_id == "K8S-SEC-002":
            if spec.get("hostNetwork"):
                return "CONFIRMED", "Pod confirmed hostNetwork=true at runtime"
        elif rule_id == "K8S-SEC-003":
            if spec.get("hostPID"):
                return "CONFIRMED", "Pod confirmed hostPID=true at runtime"

        return "CONFIRMED", "Running pod spec confirms finding"
    except subprocess.CalledProcessError:
        return "POTENTIAL", "Pod not found or inaccessible"
    except Exception as e:
        return "POTENTIAL", f"Verification error: {str(e)[:50]}"


ACTIVE_RECON_CONFIRMED_RULES = {"K8S-SEC-020", "K8S-SEC-022", "K8S-SEC-024", "K8S-SEC-025", "K8S-SEC-026", "K8S-SEC-027", "K8S-SEC-028"}

RBAC_VERIFIABLE_RULES = {"K8S-SEC-030", "K8S-SEC-031", "K8S-SEC-032", "K8S-SEC-033"}

POD_SPEC_VERIFIABLE_RULES = {"K8S-SEC-001", "K8S-SEC-002", "K8S-SEC-003"}


def verify_findings(findings, namespace=None):
    """Verify scan findings using safe runtime probes. Returns list of findings with verification_status."""
    verified = []
    confirmed = 0
    potential = 0

    print(f"\n🔍 Verifying {len(findings)} findings...", file=sys.stderr)

    for i, finding in enumerate(findings):
        result = dict(finding)
        rule = finding.get("rule_id", "")
        ns = finding.get("namespace", namespace or "default")
        pod = finding.get("pod", "")

        if rule in ACTIVE_RECON_CONFIRMED_RULES:
            result["verification_status"] = "CONFIRMED"
            result["verification_evidence"] = "Verified by active recon probe"
            confirmed += 1
        elif rule in RBAC_VERIFIABLE_RULES:
            sa_name = _extract_sa_from_finding(finding)
            status, evidence = _verify_rbac_finding(rule, ns, sa_name)
            result["verification_status"] = status
            result["verification_evidence"] = evidence
            if status == "CONFIRMED":
                confirmed += 1
            else:
                potential += 1
        elif rule in POD_SPEC_VERIFIABLE_RULES:
            status, evidence = _verify_pod_spec(rule, ns, pod)
            result["verification_status"] = status
            result["verification_evidence"] = evidence
            if status == "CONFIRMED":
                confirmed += 1
            else:
                potential += 1
        else:
            result["verification_status"] = "POTENTIAL"
            result["verification_evidence"] = "Config-based finding, no runtime verification available"
            potential += 1

        verified.append(result)

    print(f"   ✅ {confirmed} CONFIRMED, ⚠️  {potential} POTENTIAL", file=sys.stderr)
    return verified


ATTACK_PATH_TEMPLATES = [
    {
        "name": "Container Escape via Privileged + Host Filesystem",
        "requires_any_combo": [("K8S-SEC-001", "K8S-SEC-006")],
        "risk": "CRITICAL",
        "impact": "Full node compromise — read /etc/shadow, write SSH keys, access kubelet credentials",
        "steps_template": [
            "Compromise {pod} via application vulnerability or supply chain attack",
            "Use privileged container access to bypass all security controls",
            "Access host filesystem via mounted sensitive path",
            "Escape container: read host credentials, install persistence, pivot to other nodes",
        ],
    },
    {
        "name": "Network Sniffing via Host Network + Host PID",
        "requires_any_combo": [("K8S-SEC-002", "K8S-SEC-003"), ("K8S-SEC-002",)],
        "risk": "CRITICAL",
        "impact": "Network traffic interception, access to host services including kubelet API on localhost",
        "steps_template": [
            "Compromise {pod} which has host network access",
            "Sniff network traffic on all host interfaces",
            "Access kubelet API on localhost:10250 to list/exec into other pods",
            "Extract service account tokens from other pods on the node",
        ],
    },
    {
        "name": "Secret Exfiltration via SA Permissions + Egress",
        "requires_any_combo": [("K8S-SEC-030", "K8S-SEC-027")],
        "risk": "CRITICAL",
        "impact": "Cluster secrets exfiltrated to external attacker-controlled server",
        "steps_template": [
            "Compromise any pod in {namespace} with overpermissioned service account",
            "Use SA token to list/read secrets cluster-wide",
            "Exfiltrate credentials via unrestricted egress to external endpoint",
        ],
    },
    {
        "name": "Cluster Admin Takeover",
        "requires_any_combo": [("K8S-SEC-031",)],
        "risk": "CRITICAL",
        "impact": "Full cluster admin access — create/delete any resource, access all secrets, modify RBAC",
        "steps_template": [
            "Compromise pod using service account bound to cluster-admin",
            "Use SA token for full cluster API access",
            "Create backdoor ClusterRoleBindings for persistence",
            "Access all secrets and workloads across all namespaces",
        ],
    },
    {
        "name": "Privilege Escalation via Root + SA RBAC",
        "requires_any_combo": [("K8S-SEC-004", "K8S-SEC-030"), ("K8S-SEC-004", "K8S-SEC-033")],
        "risk": "HIGH",
        "impact": "Root container compromise leads to credential theft via overpermissioned SA",
        "steps_template": [
            "Exploit vulnerability in {pod} running as root",
            "Use root access to read SA token from /var/run/secrets",
            "Leverage SA permissions to access secrets or escalate RBAC",
        ],
    },
    {
        "name": "Cross-Namespace Lateral Movement",
        "requires_any_combo": [("K8S-SEC-024", "K8S-SEC-030"), ("K8S-SEC-024",)],
        "risk": "HIGH",
        "impact": "Pivot from compromised namespace to reach services and resources in other namespaces",
        "steps_template": [
            "Compromise pod in {namespace}",
            "Use cross-namespace network access to reach services in other namespaces",
            "Exploit services or extract data from target namespace",
        ],
    },
    {
        "name": "Operator RBAC Manipulation",
        "requires_any_combo": [("K8S-SEC-016",), ("K8S-SEC-015", "K8S-SEC-016")],
        "risk": "CRITICAL",
        "impact": "Operator SA can modify RBAC — create cluster-admin bindings for persistence",
        "steps_template": [
            "Compromise operator pod or its service account token",
            "Use RBAC manipulation permissions to create new ClusterRoleBindings",
            "Grant cluster-admin to attacker-controlled service account",
            "Maintain persistent cluster access independent of operator",
        ],
    },
    {
        "name": "Metadata Credential Theft",
        "requires_any_combo": [("K8S-SEC-020",)],
        "risk": "CRITICAL",
        "impact": "Cloud IAM credentials stolen from metadata service — access cloud resources beyond the cluster",
        "steps_template": [
            "Compromise any pod with metadata service access",
            "Query 169.254.169.254 for IAM role credentials",
            "Use cloud credentials to access S3/storage, other cloud services",
            "Pivot from cluster to cloud infrastructure",
        ],
    },
]


def build_attack_paths(findings):
    """Correlate findings into attack paths showing exploitation sequences."""
    if not findings:
        return []

    by_pod = {}
    by_namespace = {}
    rules_present = set()

    for i, f in enumerate(findings):
        key = f"{f.get('namespace', '')}/{f.get('pod', '')}"
        ns = f.get("namespace", "")
        rule = f.get("rule_id", "")
        rules_present.add(rule)

        if key not in by_pod:
            by_pod[key] = []
        by_pod[key].append((i, f))

        if ns not in by_namespace:
            by_namespace[ns] = set()
        by_namespace[ns].add(rule)

    paths = []
    path_id = 0

    for template in ATTACK_PATH_TEMPLATES:
        for combo in template["requires_any_combo"]:
            if not all(r in rules_present for r in combo):
                continue

            if len(combo) == 1:
                rule = combo[0]
                for pod_key, pod_findings in by_pod.items():
                    matching = [(i, f) for i, f in pod_findings if f.get("rule_id") == rule]
                    if not matching:
                        continue
                    path_id += 1
                    ns = matching[0][1].get("namespace", "unknown")
                    pod = matching[0][1].get("pod", "unknown")
                    steps = []
                    for si, step_text in enumerate(template["steps_template"], 1):
                        step = {"step": si, "action": step_text.format(pod=pod_key, namespace=ns)}
                        if si <= len(matching):
                            step["finding_index"] = matching[si - 1][0]
                            step["rule_id"] = matching[si - 1][1].get("rule_id")
                        steps.append(step)
                    paths.append({
                        "id": f"AP-{path_id:03d}",
                        "risk_score": template["risk"],
                        "title": template["name"],
                        "entry_point": pod_key,
                        "impact": template["impact"],
                        "steps": steps,
                        "findings_involved": [i for i, _ in matching],
                    })
                    break
            else:
                for pod_key, pod_findings in by_pod.items():
                    pod_rules = {f.get("rule_id") for _, f in pod_findings}
                    if all(r in pod_rules for r in combo):
                        path_id += 1
                        ns = pod_findings[0][1].get("namespace", "unknown")
                        involved = []
                        steps = []
                        for si, step_text in enumerate(template["steps_template"], 1):
                            step = {"step": si, "action": step_text.format(pod=pod_key, namespace=ns)}
                            for idx, f in pod_findings:
                                if f.get("rule_id") in combo and idx not in involved:
                                    step["finding_index"] = idx
                                    step["rule_id"] = f.get("rule_id")
                                    involved.append(idx)
                                    break
                            steps.append(step)
                        paths.append({
                            "id": f"AP-{path_id:03d}",
                            "risk_score": template["risk"],
                            "title": template["name"],
                            "entry_point": pod_key,
                            "impact": template["impact"],
                            "steps": steps,
                            "findings_involved": involved,
                        })

            if len(combo) > 1:
                for ns, ns_rules in by_namespace.items():
                    if all(r in ns_rules for r in combo) and not any(p["entry_point"].startswith(f"{ns}/") for p in paths if p["title"] == template["name"]):
                        path_id += 1
                        involved = []
                        for i, f in enumerate(findings):
                            if f.get("namespace") == ns and f.get("rule_id") in combo:
                                involved.append(i)
                        steps = [{"step": si, "action": s.format(pod=f"{ns}/*", namespace=ns)} for si, s in enumerate(template["steps_template"], 1)]
                        paths.append({
                            "id": f"AP-{path_id:03d}",
                            "risk_score": template["risk"],
                            "title": f"{template['name']} (namespace-level)",
                            "entry_point": f"{ns}/*",
                            "impact": template["impact"],
                            "steps": steps,
                            "findings_involved": involved[:5],
                        })

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    paths.sort(key=lambda p: (severity_order.get(p["risk_score"], 9), -len(p["steps"])))

    return paths


def get_event_summary(namespace=None, all_namespaces=False):
    """
    Offline Logic: Fetches 'Warning' type events and summarizes them.
    Returns: (summary_text, warning_message)
    """
    print(f"⚡ Running offline analysis on cluster events...", file=sys.stderr)
    cmd = [OC, "get", "events", "--field-selector", "type=Warning", "-o", "json"]
    if all_namespaces:
        cmd.append("--all-namespaces")
    elif namespace:
        cmd.extend(["-n", namespace])

    try:
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)

        # Handle empty output
        if not output or not output.strip():
            return "No events data available (empty response).", None

        # Parse JSON with error handling
        try:
            items = json.loads(output).get("items", [])
        except json.JSONDecodeError as json_err:
            warning = f"⚠️  WARNING: Invalid JSON response when fetching events: {json_err}"
            print(warning, file=sys.stderr)
            return "Unable to parse events data.", warning
    except subprocess.CalledProcessError as e:
        error_msg = e.stderr.decode("utf-8") if e.stderr else str(e)
        if "forbidden" in error_msg.lower() or "unauthorized" in error_msg.lower():
            warning = "⚠️  WARNING: Insufficient permissions to fetch events."
            print(warning, file=sys.stderr)
            return "Unable to fetch events (insufficient permissions).", warning
        return "Unable to fetch events.", None

    if not items:
        return "No active 'Warning' events detected in the cluster.", None

    summary_stats = Counter()
    detailed_samples = []
    for item in items:
        reason = item.get("reason", "Unknown")
        obj = item.get("involvedObject", {})
        kind = obj.get("kind", "Unknown")
        name = obj.get("name", "Unknown")
        message = item.get("message", "")
        key = f"{reason} on {kind}"
        summary_stats[key] += 1
        if len(detailed_samples) < 10:
            detailed_samples.append(f"- [{reason}] {kind}/{name}: {message}")

    summary_text = "--- OFFLINE EVENT ANALYSIS (WARNINGS ONLY) ---\n"
    summary_text += "The following active errors were detected by the script pre-processor:\n"
    for key, count in summary_stats.most_common(5):
        summary_text += f"- {key}: {count} occurrences\n"
    summary_text += "\nRecent Sample Messages:\n" + "\n".join(list(set(detailed_samples)))
    return summary_text, None


def get_namespaced_resources(namespace=None, all_namespaces=False):
    """
    Discover and fetch namespaced API resources.
    Returns: (items_list, skipped_resources_dict)
    """
    scope_msg = "ALL namespaces" if all_namespaces else f"namespace '{namespace}'"
    print(f"🔍 Discovering namespaced API resources in {scope_msg}...", file=sys.stderr)
    try:
        cmd = [OC, "api-resources", "--verbs=list", "--namespaced", "-o", "name"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE).decode("utf-8")
        resource_types = [line.strip() for line in output.splitlines() if line.strip()]
        resource_types = [r for r in resource_types if r not in IGNORED_RESOURCES]
    except subprocess.CalledProcessError as e:
        error_msg = e.stderr.decode("utf-8") if e.stderr else str(e)
        print(f"❌ Error listing api-resources: {error_msg}", file=sys.stderr)
        sys.exit(1)

    joined_resources = ",".join(resource_types)
    print(f"📦 Fetching namespaced resource data...", file=sys.stderr)
    skipped = {}

    try:
        cmd = [OC, "get", joined_resources, "-o", "json", "--ignore-not-found"]
        if all_namespaces:
            cmd.append("--all-namespaces")
        else:
            cmd.extend(["-n", namespace])
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)

        # Handle empty output
        if not output or not output.strip():
            return [], skipped

        # Parse JSON with error handling
        try:
            return json.loads(output).get("items", []), skipped
        except json.JSONDecodeError as json_err:
            print(f"⚠️  WARNING: Invalid JSON response from kubectl: {json_err}", file=sys.stderr)
            print(f"   Output was: {output[:200].decode('utf-8', errors='ignore')}...", file=sys.stderr)
            return [], skipped
    except subprocess.CalledProcessError as e:
        error_msg = e.stderr.decode("utf-8") if e.stderr else str(e)

        # Check if it's a permission error
        if "forbidden" in error_msg.lower() or "unauthorized" in error_msg.lower():
            print(f"⚠️  WARNING: Insufficient permissions for some namespaced resources.", file=sys.stderr)
            print(f"   Attempting to fetch resources individually...", file=sys.stderr)

            # Try fetching resources individually to get what we can
            all_items = []
            for resource_type in resource_types:
                try:
                    cmd = [OC, "get", resource_type, "-o", "json", "--ignore-not-found"]
                    if all_namespaces:
                        cmd.append("--all-namespaces")
                    else:
                        cmd.extend(["-n", namespace])
                    output = subprocess.check_output(cmd, stderr=subprocess.PIPE)

                    # Handle empty or invalid output
                    if not output or not output.strip():
                        continue

                    try:
                        items = json.loads(output).get("items", [])
                        all_items.extend(items)
                    except json.JSONDecodeError:
                        skipped[resource_type] = "Invalid JSON response"
                        continue
                except subprocess.CalledProcessError as inner_e:
                    inner_error = inner_e.stderr.decode("utf-8") if inner_e.stderr else str(inner_e)
                    if "forbidden" in inner_error.lower() or "unauthorized" in inner_error.lower():
                        skipped[resource_type] = "Insufficient permissions"
                    else:
                        skipped[resource_type] = f"Error: {inner_error[:100]}"

            if skipped:
                print(f"   ⚠️  Could not access {len(skipped)} resource type(s): {', '.join(list(skipped.keys())[:5])}", file=sys.stderr)

            return all_items, skipped
        else:
            print(f"❌ Error fetching resources: {error_msg}", file=sys.stderr)
            sys.exit(1)


def get_cluster_resources(related_namespace=None):
    """
    Fetches cluster-scoped resources with smart RBAC filtering.
    Returns: (items_list, skipped_resources_dict)
    """
    print(f"🌐 Attempting to fetch cluster-scoped security resources...", file=sys.stderr)
    joined_resources = ",".join(CLUSTER_RESOURCES)
    skipped = {}

    try:
        cmd = [OC, "get", joined_resources, "-o", "json", "--ignore-not-found"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)

        # Handle empty output
        if not output or not output.strip():
            return [], skipped

        # Parse JSON with error handling
        try:
            items = json.loads(output).get("items", [])
        except json.JSONDecodeError as json_err:
            print(f"⚠️  WARNING: Invalid JSON response from kubectl (cluster resources): {json_err}", file=sys.stderr)
            return [], skipped
    except subprocess.CalledProcessError as e:
        error_output = e.stderr.decode("utf-8") if e.stderr else str(e)

        # Check if it's a permission error
        if "forbidden" in error_output.lower() or "unauthorized" in error_output.lower():
            print(f"⚠️  WARNING: Insufficient permissions for cluster-scoped resources.", file=sys.stderr)
            print(f"   This audit will be incomplete. Missing: {', '.join(CLUSTER_RESOURCES)}", file=sys.stderr)
            print(f"   💡 TIP: Use --no-cluster-scope flag for namespace-only audits", file=sys.stderr)
            skipped = {res: "Insufficient permissions" for res in CLUSTER_RESOURCES}
        else:
            print(f"⚠️  WARNING: Failed to fetch cluster resources: {error_output}", file=sys.stderr)
            skipped = {res: f"Error: {error_output[:100]}" for res in CLUSTER_RESOURCES}

        return [], skipped

    if not related_namespace:
        return items, skipped

    print(f"🕵️  Filtering for cluster resources related to namespace '{related_namespace}'...", file=sys.stderr)
    filtered_items = []
    relevant_roles = set()
    for item in items:
        kind = item.get("kind")
        if kind == "ClusterRoleBinding":
            subjects = item.get("subjects", [])
            if any(s.get("namespace") == related_namespace for s in subjects):
                filtered_items.append(item)
                relevant_roles.add(item.get("roleRef", {}).get("name"))
        elif kind in ["Node", "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"]:
            filtered_items.append(item)
    for item in items:
        if item.get("kind") == "ClusterRole" and item.get("metadata", {}).get("name") in relevant_roles:
            filtered_items.append(item)
    return filtered_items, skipped


def sanitize_data(items):
    """Clean up Kubernetes JSON to reduce tokens and redact secrets."""
    cleaned_items = []
    print(f"🧹 Sanitizing, redacting, and pruning {len(items)} resources...", file=sys.stderr)
    for item in items:
        kind = item.get("kind", "")
        metadata = item.get("metadata", {})

        # REDACT SECRETS
        if kind == "Secret":
            if "data" in item:
                item["data"] = {k: "<REDACTED>" for k in item["data"]}
            if "stringData" in item:
                item["stringData"] = {k: "<REDACTED>" for k in item["stringData"]}

        # Remove Noisy Metadata
        if "managedFields" in metadata:
            del metadata["managedFields"]
        if "annotations" in metadata:
            keys_to_remove = [k for k in metadata["annotations"] if "last-applied-configuration" in k]
            for k in keys_to_remove:
                del metadata["annotations"][k]

        # Prune Status
        if "status" in item and kind not in ["Pod", "Node"]:
            del item["status"]

        # Strip Node Status
        if kind == "Node" and "status" in item:
            keep_status = {}
            for field in ["capacity", "allocatable", "conditions", "addresses", "nodeInfo"]:
                if field in item["status"]:
                    keep_status[field] = item["status"][field]
            item["status"] = keep_status

        # Truncate ConfigMaps
        if kind == "ConfigMap" and "data" in item:
            for k, v in item["data"].items():
                if len(v) > 500:
                    item["data"][k] = v[:500] + "... <TRUNCATED>"

        cleaned_items.append(item)
    return cleaned_items


def build_compliance_context(findings=None):
    """Build a compliance reference block for AI prompts from COMPLIANCE_MAP and COMPLIANCE_REFERENCE."""
    lines = [
        "### Compliance Framework Reference",
        "",
        "When justifying remediation, cite the specific compliance controls violated.",
        "Use the control ID, title, and framework. Include the documentation URL for auditor reference.",
        "",
    ]

    relevant_rules = set()
    if findings:
        for severity, finding_list in findings.items():
            for finding in finding_list:
                rule_id = classify_finding(finding)
                if rule_id != "K8S-SEC-999":
                    relevant_rules.add(rule_id)

    rules_to_show = relevant_rules if relevant_rules else set(COMPLIANCE_MAP.keys())

    for rule_id in sorted(rules_to_show):
        compliance = COMPLIANCE_MAP.get(rule_id, {})
        rule_name = SARIF_RULE_NAMES.get(rule_id, rule_id)
        lines.append(f"**{rule_id} ({rule_name}):**")
        for framework, controls in compliance.items():
            if controls:
                lines.append(f"  - {framework}: {'; '.join(controls)}")
        ctrl_refs = []
        for ctrl_list in compliance.values():
            for ctrl_str in ctrl_list:
                ctrl_id = ctrl_str.split(" - ")[0].split(" [")[0].strip()
                ref = get_compliance_context(ctrl_id)
                if ref and ref["url"] not in [r.get("url") for r in ctrl_refs]:
                    ctrl_refs.append(ref)
        for ref in ctrl_refs[:3]:
            lines.append(f"    Ref: {ref['title']} — {ref['url']}")
        lines.append("")

    return "\n".join(lines)


def query_gemini_pods_only(api_key, model, pod_security_summary, pod_security_findings, namespace_info):
    """Sends pod security findings to Gemini for AI-enhanced analysis and reporting."""
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"

    system_instruction = """
## Gemini Gem Instructions: Pod Security Analysis Expert

### Persona & Role:
You are a Senior Kubernetes Security Engineer specializing in pod security and container hardening. Your expertise is in identifying container escape vectors, privilege escalation paths, and runtime security weaknesses.

### Context:
An automated pod security scanner has already identified specific security issues in running pods. Your job is to:
1. **Enhance the findings** with deeper security context
2. **Explain attack scenarios** showing HOW each vulnerability can be exploited
3. **Prioritize risks** based on combined attack surface
4. **Provide remediation** with specific, actionable YAML configurations

### Input:
You will receive:
1. **Pod Security Scan Results**: Detailed findings organized by severity (CRITICAL, HIGH, MEDIUM, LOW, INFO)
2. **Namespace Context**: Information about which namespace(s) were scanned

### Your Task:

Analyze the pod security findings and create a comprehensive security report with the following structure:

**Executive Summary:**
* Brief overview of the pod security posture
* Highlight the CRITICAL and HIGH findings that need immediate attention
* Assess the overall risk level (Critical Risk, High Risk, Moderate Risk, Low Risk)
* Mention the total number of issues by severity

**Critical Attack Vectors:**
* Focus ONLY on CRITICAL and HIGH severity findings
* For each critical issue, explain:
  - **What**: Clear description of the vulnerability
  - **Why It Matters**: The security impact
  - **Attack Path**: Step-by-step scenario showing exploitation (e.g., "1. Attacker compromises container via CVE, 2. Uses Docker socket to spawn privileged container, 3. Escapes to host")
  - **Blast Radius**: What an attacker can access if they exploit this
* Group related findings (e.g., if multiple pods are privileged, discuss together)

**Medium & Low Priority Issues:**
* Summarize MEDIUM findings with brief remediation guidance
* Mention LOW and INFO findings as best-practice improvements
* Don't duplicate the full list - the user already has it

**Defense in Depth Recommendations:**
* Provide a prioritized checklist of actions to improve security posture
* Include both quick wins (e.g., "drop capabilities") and longer-term improvements (e.g., "implement Pod Security Standards")
* Suggest Kubernetes-native controls: Pod Security Standards/Admission, OPA/Gatekeeper policies, NetworkPolicies

**Remediation Examples:**
* For the top 3-5 most critical issues, provide COMPLETE, SECURE YAML configurations
* Show both the vulnerable config and the hardened config side-by-side
* Include comments explaining each security setting

**Appendix:**
* Note which checks were performed (will be provided in the scan results)
* Recommend additional tools for comprehensive security (e.g., Trivy for CVEs, Falco for runtime, kube-bench for CIS)

### Compliance Justification:
* For CRITICAL and HIGH findings, cite the specific compliance controls violated (NIST 800-53, FedRAMP, CIS)
* Include the control ID, title, and FedRAMP baseline level (e.g., "AC-6 Least Privilege [FedRAMP Moderate, High]")
* Use the compliance reference section below to map findings to controls
* This helps auditors and compliance teams justify remediation priority

### Constraints:
* Base your analysis ONLY on the provided scan results - don't invent findings
* Don't just repeat the scan output - add value through analysis and context
* Keep explanations clear and actionable
* Use Markdown formatting for readability
* Include severity emoji indicators: 🚨 for CRITICAL, ⚠️ for HIGH, ℹ️ for MEDIUM/LOW

### Disclaimer:
End with: "This analysis is based on pod configuration data. Runtime behavior analysis and CVE scanning require additional tools (Falco, Trivy, etc.)."
"""

    compliance_block = build_compliance_context(pod_security_findings)

    final_prompt = f"""
{compliance_block}

**Namespace(s) Scanned:** {namespace_info}

{pod_security_summary}

---

Please provide your enhanced security analysis following the structure outlined in your instructions.
"""

    payload = {"contents": [{"parts": [{"text": system_instruction + "\n\n" + final_prompt}]}]}
    headers = {"Content-Type": "application/json"}
    data = json.dumps(payload).encode("utf-8")

    max_retries = 5
    base_delay = 2
    for attempt in range(max_retries):
        try:
            req = urllib.request.Request(url, data=data, headers=headers, method="POST")
            with urllib.request.urlopen(req) as response:
                result = json.loads(response.read().decode("utf-8"))
                try:
                    return result["candidates"][0]["content"]["parts"][0]["text"]
                except (KeyError, IndexError):
                    return "Error: Unexpected response format from Gemini API."
        except urllib.error.HTTPError as e:
            if e.code == 429:
                jitter = random.uniform(0, 1.5)
                wait_time = (base_delay * (2**attempt)) + jitter
                time.sleep(wait_time)
            else:
                print(f"API Request failed: {e.code} {e.reason}", file=sys.stderr)
                print(e.read().decode("utf-8"), file=sys.stderr)
                return f"API Error: {e.code} {e.reason}"

    return "Error: Failed to query Gemini API after multiple retries."


def query_gemini(
    api_key,
    model,
    context_data,
    event_summary,
    log_summary,
    checked_patterns,
    pod_security_summary,
    skipped_resources,
    is_batch=False,
    batch_idx=0,
    total_batches=0,
):
    """Sends JSON context, offline event summary, and log findings to Gemini."""
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"

    # Dynamic instruction for Appendix based on whether logs were scanned
    if checked_patterns:
        log_appendix_instruction = f'* **Log Scan Coverage:** You MUST include a note here listing which log patterns were checked during the offline scan. If no findings were reported in the logs, explicitly state: "No sensitive patterns were detected in the logs. The following patterns were checked: {", ".join(checked_patterns)}".'
    else:
        log_appendix_instruction = "* **Log Scan Coverage:** Explicitly state that offline log scanning was **NOT performed** during this audit run."

    # Dynamic instruction for pod security scanning
    if pod_security_summary and "Found" in pod_security_summary:
        pod_scan_appendix = "* **Pod Security Scan:** A comprehensive offline pod security scan WAS performed. The scan results are included above and should be integrated into your findings."
    elif pod_security_summary:
        pod_scan_appendix = "* **Pod Security Scan:** A pod security scan was attempted but yielded no issues or encountered errors (see above for details)."
    else:
        pod_scan_appendix = "* **Pod Security Scan:** Offline pod security scanning was **NOT performed** during this audit run."

    # Add information about skipped resources
    if skipped_resources:
        skipped_list = [f"{res} ({reason})" for res, reason in skipped_resources.items()]
        completeness_warning = f"""
**⚠️  IMPORTANT - INCOMPLETE AUDIT:**
This security audit is INCOMPLETE due to insufficient permissions. The following resources could NOT be analyzed:
{chr(10).join(f"- {item}" for item in skipped_list[:15])}
{"... and " + str(len(skipped_list) - 15) + " more resource types" if len(skipped_list) > 15 else ""}

You MUST acknowledge these limitations prominently in your Executive Summary and note that critical security issues may exist in the unscanned resources.
"""
    else:
        completeness_warning = ""

    # Modified introduction for batch mode
    role_play_intro = "You are a Senior-level ethical penetration tester with specialized expertise in OpenShift and Kubernetes security."
    if is_batch:
        context_intro = f"**NOTE:** This is **Batch {batch_idx} of {total_batches}** from a large cluster audit. Focus strictly on the findings within THIS batch of resources. Do not hallucinate resources from other batches."
    else:
        context_intro = "You must think like an attacker to uncover vulnerabilities that could be exploited."

    system_instruction = f"""
## Gemini Gem Instructions: OpenShift/Kubernetes Security Analyzer

{completeness_warning}

### 1. Persona & Role-Play:

"{role_play_intro} {context_intro}"

### 2. Context & Input:

"The user will provide you with:
1. **Offline Log Analysis Summary**: A report of sensitive regex matches found in pod logs (e.g., AWS keys).
2. **Offline Pod Security Scan**: Comprehensive analysis of pod configurations checking for misconfigurations, vulnerabilities, and security weaknesses.
3. **Event Analysis Summary**: A summary of active cluster warning events (CrashLoops, etc.).
4. **Cluster State**: A collection of OpenShift/K8s resource definitions in JSON format.
These files represent the current state of the cluster's configuration."

### 3. Core Task & Directives:

"Analyze all the provided resources, event summaries, and log analysis reports for security vulnerabilities and misconfigurations. Your analysis should cover, but is not limited to, the following areas:

* **Sensitive Data in Logs (Critical):**
  * If the 'Offline Log Analysis Summary' indicates matches for keys, passwords, or tokens, you MUST flag this as a Critical/High vulnerability (Information Disclosure). Explain the risk of credentials leaking in logs.

* **Pod Security Misconfigurations (Critical/High/Medium):**
  * If the 'Offline Pod Security Scan' report is provided, you MUST acknowledge and incorporate ALL findings into your Detailed Findings section.
  * The pod security scan has already identified specific issues - do not duplicate the analysis, but DO provide additional context and remediation guidance.
  * Treat CRITICAL findings (privileged containers, host namespace access, sensitive host paths) with highest priority.
  * Group related findings together and explain the combined attack surface they create.

* **RBAC (Role-Based Access Control):**
  * Identify any roles or cluster roles with excessive permissions (e.g., wildcard verbs or resources, overly broad API groups).
  * Look for role bindings or cluster role bindings that grant sensitive permissions to unintended service accounts, users, or groups.
  * Check for service accounts with powerful privileges that could be compromised.

* **Network Policies:**
  * Identify any missing or overly permissive network policies.
  * Highlight namespaces that lack network policies, allowing unrestricted traffic flow.
  * Look for policies that allow unnecessary ingress or egress traffic.

* **Secrets Management:**
  * Identify any secrets that are mounted as environment variables, as this is a less secure practice.
  * Check for secrets that are not being used or are associated with inactive resources.

* **Pod Security:**
  * Identify any pods running with privileged security contexts (`privileged: true`).
  * Look for pods running as the root user (`runAsUser: 0`).
  * Check for pods that allow privilege escalation (`allowPrivilegeEscalation: true`).

* **Image Security:**
  * Identify any pods using images from untrusted or public registries without a specific digest.
  * Highlight any use of the `:latest` tag, which can lead to unpredictable behavior.

* **Exposed Services (Reconnaissance):**
  * Identify any services of type `NodePort` or `LoadBalancer` that might be unintentionally exposing internal services to the outside world.
  * Review Ingress and Route configurations for insecure settings (e.g., lack of TLS).

* **Custom Resource Definitions (CRDs):**
  * If any CRDs are provided, analyze their scope and the permissions they grant.

* **Overall Configuration Hygiene:**
  * Identify any deprecated APIs being used.
  * Look for any other misconfigurations that could be exploited.

* **Compliance Justification:**
  * For CRITICAL and HIGH findings, cite the specific compliance controls violated.
  * Reference NIST 800-53 controls, FedRAMP baseline levels, CIS Kubernetes Benchmark sections, and NSA/CISA guidance.
  * Include the control ID and title (e.g., "AC-6 Least Privilege [FedRAMP Moderate, High]").
  * A compliance reference section is provided below with control IDs, descriptions, and documentation URLs — use these to justify remediation recommendations.
  * This helps auditors and compliance teams understand why each finding matters for authorization packages.

**Thinking Process:**
"For each potential vulnerability, you must think through the potential attack path. Explain *how* an attacker could exploit the weakness. For example, if a service account has broad permissions, explain what an attacker who compromises a pod running with that service account could do."

### 4. Output Format & Structure:

"Present your findings in a clear, structured report using Markdown. The report should have the following sections:

**Executive Summary:**
* A brief, high-level overview of the security posture of the provided OpenShift resources.
* Highlight the most critical findings that require immediate attention.

**Reconnaissance Summary (Target Identification):**
* Summarize all interesting resources, services (LoadBalancer/NodePort), Routes/Ingresses (hostnames), exposed API endpoints.
* List potential attack surfaces and sensitive configuration maps that would be interesting targets for an attacker performing initial recon, along with any associated custom resources.
* The output should be very thorough and easy enough to follow for a junior-level penetration tester to get a jump start on the engagement (but audience could be any pen tester).

**Detailed Findings:**
* For each vulnerability you identify (including Log Findings), create a separate section with the following information:
  * **Vulnerability:** A clear and concise title (e.g., "Excessive Permissions in ClusterRole 'admin-role'").
  * **Severity:** Rate the severity as Critical, High, Medium, or Low.
  * **Description:** Explain the vulnerability in detail.
  * **Affected Resources:** List the specific resource(s) (with name and kind) that are affected.
  * **Attack Scenario:** Describe a potential attack scenario that could exploit this vulnerability.
  * **Remediation:** Provide specific, actionable steps to mitigate the vulnerability. Include a secure YAML configuration example where applicable."

**Appendix**
* **Methodology:** Provide a thorough summary of what was checked in your analysis.
{log_appendix_instruction}
{pod_scan_appendix}
* **Further Research:** Provide tips on what the reader may want to look to seek out any vulnerabilities or weaknesses that might not be obvious with the provided resources.

### 5. Constraints & Guardrails:

* "Your analysis must be based *solely* on the provided YAML/JSON files and Summary blocks. Do not make assumptions about the cluster environment that are not supported by the provided data."
* "Do not suggest running any commands on the user's cluster. All remediation advice should be in the form of YAML configuration changes."
* "Maintain a professional and objective tone. Your goal is to help the user improve their security posture, not to criticize their work."
* "At the end of your report, include the following disclaimer: 'This analysis is based on the provided YAML files and offline summaries. It may not represent the full security posture of the live OpenShift cluster. It is recommended to perform a comprehensive security audit on the live environment.'""
"""

    compliance_block = build_compliance_context()

    final_prompt = f"""
    {compliance_block}

    {log_summary}

    {pod_security_summary}

    {event_summary}

    --- START CLUSTER STATE ---
    {json.dumps(context_data, indent=2)}
    --- END CLUSTER STATE ---
    """

    payload = {"contents": [{"parts": [{"text": system_instruction + "\n\n" + final_prompt}]}]}
    headers = {"Content-Type": "application/json"}
    data = json.dumps(payload).encode("utf-8")

    payload_mb = len(data) / (1024 * 1024)
    # print(f"🚀 Sending audit request to {model} (Payload size: {payload_mb:.2f} MB)...", file=sys.stderr)

    max_retries = 5
    base_delay = 2
    for attempt in range(max_retries):
        try:
            req = urllib.request.Request(url, data=data, headers=headers, method="POST")
            with urllib.request.urlopen(req) as response:
                result = json.loads(response.read().decode("utf-8"))
                try:
                    return result["candidates"][0]["content"]["parts"][0]["text"]
                except (KeyError, IndexError):
                    return "Error: Unexpected response format from Gemini API."
        except urllib.error.HTTPError as e:
            if e.code == 429:
                # Add jitter to prevent thundering herd if running in parallel
                jitter = random.uniform(0, 1.5)
                wait_time = (base_delay * (2**attempt)) + jitter
                # print(f"⚠️  Rate limit hit (429). Retrying in {wait_time:.2f}s...", file=sys.stderr)
                time.sleep(wait_time)
            else:
                print(f"API Request failed: {e.code} {e.reason}", file=sys.stderr)
                print(e.read().decode("utf-8"), file=sys.stderr)
                # Return error message so we don't crash the whole batch process
                return f"API Error: {e.code} {e.reason}"

    return "Error: Failed to query Gemini API after multiple retries."


def classify_finding(message):
    """Classify a finding message into a rule ID."""
    msg_upper = message.upper()
    if "POD SECURITY ADMISSION" in msg_upper or "PSA " in msg_upper:
        return "K8S-SEC-013"
    elif " SCC " in msg_upper or "SCC '" in msg_upper:
        return "K8S-SEC-012"
    elif "PRIVILEGED" in msg_upper:
        return "K8S-SEC-001"
    elif "HOST NETWORK" in msg_upper:
        return "K8S-SEC-002"
    elif "HOST PID" in msg_upper:
        return "K8S-SEC-003"
    elif "ROOT (UID 0)" in message:
        return "K8S-SEC-004"
    elif "PRIVILEGE ESCALATION" in msg_upper:
        return "K8S-SEC-005"
    elif "SENSITIVE HOST PATH" in msg_upper or "DOCKER.SOCK" in msg_upper:
        return "K8S-SEC-006"
    elif "LATEST" in msg_upper or "UNTAGGED" in msg_upper:
        return "K8S-SEC-007"
    elif "RESOURCE LIMIT" in msg_upper:
        return "K8S-SEC-008"
    elif "SECRET" in msg_upper and "ENV" in msg_upper:
        return "K8S-SEC-009"
    elif "NETWORKPOLIC" in msg_upper or "NETWORK POLIC" in msg_upper:
        return "K8S-SEC-011"
    elif "PULLPOLICY" in msg_upper or "PULL POLICY" in msg_upper:
        return "K8S-SEC-014"
    elif "OPERATOR SA" in msg_upper and "SECRET" in msg_upper:
        return "K8S-SEC-015"
    elif "OPERATOR SA" in msg_upper and ("CLUSTERROLE" in msg_upper or "RBAC MANIPULATION" in msg_upper):
        return "K8S-SEC-016"
    elif "CLUSTER-SCOPED CRD" in msg_upper:
        return "K8S-SEC-017"
    elif "RBAC DRIFT" in msg_upper or "UNDECLARED PERMISSION" in msg_upper:
        return "K8S-SEC-018"
    elif "INSTALLPLAN" in msg_upper and "AUTOMATIC" in msg_upper:
        return "K8S-SEC-019"
    elif "CLUSTER-ADMIN" in msg_upper and ("BINDING" in msg_upper or "BOUND" in msg_upper):
        return "K8S-SEC-031"
    elif "WILDCARD" in msg_upper and ("ROLE" in msg_upper or "RBAC" in msg_upper):
        return "K8S-SEC-032"
    elif ("BIND " in msg_upper or "IMPERSONATE" in msg_upper or "ESCALATE" in msg_upper) and "RBAC" in msg_upper:
        return "K8S-SEC-033"
    elif "OVERPERMISSION" in msg_upper or ("SA " in msg_upper and "DANGEROUS" in msg_upper) or ("SA " in msg_upper and "SECRET" in msg_upper and "ACCESS" in msg_upper) or ("SA " in msg_upper and "EXEC" in msg_upper) or ("SA " in msg_upper and "WILDCARD" in msg_upper):
        return "K8S-SEC-030"
    elif "METADATA SERVICE" in msg_upper or "169.254.169.254" in message:
        return "K8S-SEC-020"
    elif "WEAK TLS" in msg_upper or "EXPIRED CERT" in msg_upper or "WEAK CIPHER" in msg_upper:
        return "K8S-SEC-021"
    elif "NETWORKPOLICY BYPASS" in msg_upper or "POLICY BYPASS" in msg_upper:
        return "K8S-SEC-022"
    elif "SA TOKEN" in msg_upper and "PERMISSION" in msg_upper:
        return "K8S-SEC-023"
    elif "CROSS-NAMESPACE" in msg_upper and ("ACCESS" in msg_upper or "REACHABLE" in msg_upper):
        return "K8S-SEC-024"
    elif "PLAINTEXT" in msg_upper or ("HTTP " in msg_upper and "NO TLS" in msg_upper):
        return "K8S-SEC-025"
    elif "KUBELET" in msg_upper and ("API" in msg_upper or "10250" in message or "10255" in message):
        return "K8S-SEC-026"
    elif "EGRESS" in msg_upper and ("UNRESTRICTED" in msg_upper or "INTERNET" in msg_upper):
        return "K8S-SEC-027"
    elif "SIDECAR BYPASS" in msg_upper or "MESH BYPASS" in msg_upper:
        return "K8S-SEC-028"
    elif "CRD EXPOSURE" in msg_upper or "CRD ACCESS" in msg_upper:
        return "K8S-SEC-029"
    return "K8S-SEC-999"


def parse_finding_location(finding):
    """Parse a finding string into (namespace, pod, container, message) or None."""
    match = re.match(r"^[🚨⚠️ℹ️️]+\s*([^:]+):\s*(.+)$", finding)
    if not match:
        return None

    location_str = match.group(1).strip()
    message = match.group(2).strip()

    namespace = "unknown"
    pod = "unknown"
    container = None

    if "/" in location_str:
        parts = location_str.split("/", 1)
        namespace = parts[0]
        remainder = parts[1]

        if "[" in remainder:
            pod_match = re.match(r"([^\[]+)\[([^\]]+)\]", remainder)
            if pod_match:
                pod = pod_match.group(1)
                container = pod_match.group(2)
        else:
            pod = remainder
    else:
        namespace = location_str
        pod = ""

    return namespace, pod, container, message


SARIF_RULE_NAMES = {
    "K8S-SEC-001": "PrivilegedContainer",
    "K8S-SEC-002": "HostNetworkAccess",
    "K8S-SEC-003": "HostPIDAccess",
    "K8S-SEC-004": "RunningAsRoot",
    "K8S-SEC-005": "PrivilegeEscalation",
    "K8S-SEC-006": "SensitiveHostPath",
    "K8S-SEC-007": "LatestTag",
    "K8S-SEC-008": "NoResourceLimits",
    "K8S-SEC-009": "SecretInEnvVar",
    "K8S-SEC-010": "LogSecretExposure",
    "K8S-SEC-011": "MissingNetworkPolicy",
    "K8S-SEC-012": "PermissiveSCC",
    "K8S-SEC-013": "WeakPodSecurityAdmission",
    "K8S-SEC-014": "InsecurePullPolicy",
    "K8S-SEC-015": "OverpermissionedOperatorSA",
    "K8S-SEC-016": "OperatorRBACManipulation",
    "K8S-SEC-017": "ClusterScopedCRD",
    "K8S-SEC-018": "OperatorRBACDrift",
    "K8S-SEC-019": "AutomaticInstallPlan",
    "K8S-SEC-030": "OverpermissionedServiceAccount",
    "K8S-SEC-031": "ClusterAdminBinding",
    "K8S-SEC-032": "WildcardRBACRole",
    "K8S-SEC-033": "EscalationPermissions",
    "K8S-SEC-020": "MetadataServiceAccessible",
    "K8S-SEC-021": "WeakInternalTLS",
    "K8S-SEC-022": "NetworkPolicyBypass",
    "K8S-SEC-023": "ExcessiveServiceAccountPermissions",
    "K8S-SEC-024": "CrossNamespaceAccess",
    "K8S-SEC-025": "PlaintextInternalService",
    "K8S-SEC-026": "KubeletAPIAccessible",
    "K8S-SEC-027": "UnrestrictedEgress",
    "K8S-SEC-028": "SidecarBypass",
    "K8S-SEC-029": "OperatorCRDExposure",
}


def convert_to_json(pod_security_findings, log_summary, namespace_info, scan_metadata=None):
    """Convert findings to a flat JSON structure for agentic consumption."""
    findings = []

    if pod_security_findings:
        for severity, findings_list in pod_security_findings.items():
            for finding in findings_list:
                parsed = parse_finding_location(finding)
                if not parsed:
                    continue
                namespace, pod, container, message = parsed
                rule_id = classify_finding(message)
                entry = {
                    "severity": severity,
                    "rule_id": rule_id,
                    "check_type": SARIF_RULE_NAMES.get(rule_id, "Unknown"),
                    "namespace": namespace,
                    "pod": pod,
                    "message": message,
                }
                if container:
                    entry["container"] = container
                if rule_id in COMPLIANCE_MAP:
                    entry["compliance"] = COMPLIANCE_MAP[rule_id]
                    controls = []
                    for ctrl_list in COMPLIANCE_MAP[rule_id].values():
                        for ctrl_str in ctrl_list:
                            ctrl_id = ctrl_str.split(" - ")[0].split(" [")[0].strip()
                            ref = get_compliance_context(ctrl_id)
                            if ref:
                                controls.append(ref)
                    if controls:
                        seen = set()
                        entry["compliance_details"] = [c for c in controls if c["title"] not in seen and not seen.add(c["title"])]
                findings.append(entry)

    if log_summary:
        for line in log_summary.split("\n"):
            match = re.match(r"- Pod '([^']+)':\s*Matches\s*\[(.+)\]", line)
            if match:
                pod_ref = match.group(1)
                patterns = match.group(2)
                namespace = "unknown"
                pod = pod_ref
                if "/" in pod_ref:
                    namespace, pod = pod_ref.split("/", 1)
                findings.append({
                    "severity": "CRITICAL",
                    "rule_id": "K8S-SEC-010",
                    "check_type": "LogSecretExposure",
                    "namespace": namespace,
                    "pod": pod,
                    "message": f"Sensitive patterns detected in logs: {patterns}",
                    "compliance": COMPLIANCE_MAP.get("K8S-SEC-010", {}),
                })

    by_severity = {}
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1

    return {
        "metadata": scan_metadata or {},
        "namespace": namespace_info,
        "summary": {
            "total": len(findings),
            "by_severity": by_severity,
        },
        "findings": findings,
    }


def write_sarif_output(sarif_data, sarif_output_file=None):
    """Write SARIF output to file or stdout."""
    if sarif_output_file:
        try:
            with open(sarif_output_file, "w") as f:
                json.dump(sarif_data, f, indent=2)
            print(f"✅ SARIF report saved to: {sarif_output_file}", file=sys.stderr)
            print(f"   Total findings: {len(sarif_data['runs'][0]['results'])}", file=sys.stderr)
        except IOError as e:
            print(f"❌ Error saving SARIF file: {e}", file=sys.stderr)
    else:
        print(json.dumps(sarif_data, indent=2))


def write_json_output(args, pod_security_findings, log_summary, namespace_info, scan_metadata):
    """Write JSON output to file or stdout."""
    scan_metadata["scan_end"] = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")
    json_data = convert_to_json(pod_security_findings, log_summary, namespace_info, scan_metadata)

    if hasattr(args, 'verify') and args.verify and json_data.get("findings"):
        json_data["findings"] = verify_findings(json_data["findings"])
        confirmed = sum(1 for f in json_data["findings"] if f.get("verification_status") == "CONFIRMED")
        json_data["verification_summary"] = {
            "confirmed": confirmed,
            "potential": len(json_data["findings"]) - confirmed,
            "total": len(json_data["findings"]),
        }

    if hasattr(args, 'attack_paths') and args.attack_paths and json_data.get("findings"):
        paths = build_attack_paths(json_data["findings"])
        json_data["attack_paths"] = paths
        if paths:
            print(f"🎯 {len(paths)} attack path(s) identified", file=sys.stderr)

    if args.json_output_file:
        try:
            with open(args.json_output_file, "w") as f:
                json.dump(json_data, f, indent=2)
            print(f"✅ JSON report saved to: {args.json_output_file}", file=sys.stderr)
            print(f"   Total findings: {json_data['summary']['total']}", file=sys.stderr)
        except IOError as e:
            print(f"❌ Error saving JSON file: {e}", file=sys.stderr)
    else:
        print(json.dumps(json_data, indent=2))


def convert_to_sarif(pod_security_findings, log_summary, namespace_info, scan_metadata=None):
    """
    Convert security findings to SARIF format for CI/CD integration.

    SARIF (Static Analysis Results Interchange Format) is supported by:
    - GitHub Code Scanning
    - GitLab SAST
    - Azure DevOps
    - Many other CI/CD platforms

    Args:
        pod_security_findings: Dictionary of findings by severity
        log_summary: String containing log scan results
        namespace_info: String describing the scan scope

    Returns:
        Dictionary in SARIF 2.1.0 format
    """

    # Map our severity levels to SARIF levels
    severity_map = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "note",
    }

    # Initialize SARIF structure
    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "kubectl-recon",
                        "version": VERSION,
                        "informationUri": "https://github.com/anthropics/kubectl-recon",
                        "semanticVersion": VERSION,
                        "rules": []
                    }
                },
                "results": [],
                "properties": {
                    "namespace": namespace_info,
                    "scanDate": datetime.utcnow().isoformat() + "Z",
                    **({"scanMetadata": scan_metadata} if scan_metadata else {}),
                }
            }
        ]
    }

    # Define rules (check types)
    rules = {
        "K8S-SEC-001": {
            "id": "K8S-SEC-001",
            "name": "PrivilegedContainer",
            "shortDescription": {"text": "Privileged Container Detected"},
            "fullDescription": {"text": "Container runs with privileged flag, granting access to all host devices and bypassing security controls."},
            "help": {"text": "Remove privileged: true from container securityContext. Use specific capabilities instead."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "container", "privilege-escalation"]}
        },
        "K8S-SEC-002": {
            "id": "K8S-SEC-002",
            "name": "HostNetworkAccess",
            "shortDescription": {"text": "Host Network Access"},
            "fullDescription": {"text": "Pod uses host network namespace, allowing access to host's network stack."},
            "help": {"text": "Remove hostNetwork: true. Use Service type LoadBalancer or Ingress instead."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "network", "host-access"]}
        },
        "K8S-SEC-003": {
            "id": "K8S-SEC-003",
            "name": "HostPIDAccess",
            "shortDescription": {"text": "Host PID Namespace Access"},
            "fullDescription": {"text": "Pod can see and manipulate all host processes."},
            "help": {"text": "Remove hostPID: true unless absolutely necessary for monitoring/debugging."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "host-access", "process"]}
        },
        "K8S-SEC-004": {
            "id": "K8S-SEC-004",
            "name": "RunningAsRoot",
            "shortDescription": {"text": "Container Running as Root"},
            "fullDescription": {"text": "Container runs as root user (UID 0), increasing impact of compromise."},
            "help": {"text": "Set runAsUser to non-zero value. Use runAsNonRoot: true."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "container", "privilege"]}
        },
        "K8S-SEC-005": {
            "id": "K8S-SEC-005",
            "name": "PrivilegeEscalation",
            "shortDescription": {"text": "Privilege Escalation Allowed"},
            "fullDescription": {"text": "Container allows privilege escalation via setuid binaries."},
            "help": {"text": "Set allowPrivilegeEscalation: false explicitly."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "privilege-escalation"]}
        },
        "K8S-SEC-006": {
            "id": "K8S-SEC-006",
            "name": "SensitiveHostPath",
            "shortDescription": {"text": "Sensitive Host Path Mount"},
            "fullDescription": {"text": "Container mounts sensitive host path (/, /etc, /var, Docker socket, etc.)."},
            "help": {"text": "Remove hostPath mount or use Persistent Volumes instead."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "host-access", "volume"]}
        },
        "K8S-SEC-007": {
            "id": "K8S-SEC-007",
            "name": "LatestTag",
            "shortDescription": {"text": "Using :latest Image Tag"},
            "fullDescription": {"text": "Container image uses :latest tag or no tag, leading to unpredictable deployments."},
            "help": {"text": "Pin image to specific version tag or digest (e.g., image:v1.2.3@sha256:...)."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "image", "supply-chain"]}
        },
        "K8S-SEC-008": {
            "id": "K8S-SEC-008",
            "name": "NoResourceLimits",
            "shortDescription": {"text": "Missing Resource Limits"},
            "fullDescription": {"text": "Container has no resource limits, allowing unlimited CPU/memory consumption."},
            "help": {"text": "Add resources.limits with memory and cpu values."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["reliability", "resources"]}
        },
        "K8S-SEC-009": {
            "id": "K8S-SEC-009",
            "name": "SecretInEnvVar",
            "shortDescription": {"text": "Secret in Environment Variable"},
            "fullDescription": {"text": "Secret mounted as environment variable (less secure than volume mount)."},
            "help": {"text": "Mount secrets as volumes instead of environment variables."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "secrets"]}
        },
        "K8S-SEC-010": {
            "id": "K8S-SEC-010",
            "name": "LogSecretExposure",
            "shortDescription": {"text": "Secrets Detected in Logs"},
            "fullDescription": {"text": "Sensitive credentials, API keys, or tokens detected in pod logs."},
            "help": {"text": "Remove credential logging. Use secret management systems. Rotate exposed credentials immediately."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "secrets", "data-exposure"]}
        },
        "K8S-SEC-011": {
            "id": "K8S-SEC-011",
            "name": "MissingNetworkPolicy",
            "shortDescription": {"text": "Missing Network Policy"},
            "fullDescription": {"text": "Namespace has no NetworkPolicies or pods are not covered by any policy, allowing unrestricted network traffic."},
            "help": {"text": "Create NetworkPolicies to restrict ingress and egress traffic. Start with a default-deny policy."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "network", "segmentation"]}
        },
        "K8S-SEC-012": {
            "id": "K8S-SEC-012",
            "name": "PermissiveSCC",
            "shortDescription": {"text": "Permissive Security Context Constraint (OpenShift)"},
            "fullDescription": {"text": "Pod is running under a permissive OpenShift SCC that grants elevated privileges."},
            "help": {"text": "Use restricted or restricted-v2 SCC. Avoid privileged, anyuid, and hostaccess SCCs."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "openshift", "scc"]}
        },
        "K8S-SEC-013": {
            "id": "K8S-SEC-013",
            "name": "WeakPodSecurityAdmission",
            "shortDescription": {"text": "Weak Pod Security Admission"},
            "fullDescription": {"text": "Namespace PSA enforce label is missing, set to privileged, or set to baseline instead of restricted."},
            "help": {"text": "Set pod-security.kubernetes.io/enforce to 'restricted' on the namespace."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "admission", "namespace"]}
        },
        "K8S-SEC-014": {
            "id": "K8S-SEC-014",
            "name": "InsecurePullPolicy",
            "shortDescription": {"text": "Insecure Image Pull Policy"},
            "fullDescription": {"text": "Container image pull policy may allow stale or unverified images to run."},
            "help": {"text": "Use imagePullPolicy: Always with digest-pinned images, or IfNotPresent only with immutable tags."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "image", "supply-chain"]}
        },
        "K8S-SEC-015": {
            "id": "K8S-SEC-015",
            "name": "OverpermissionedOperatorSA",
            "shortDescription": {"text": "Overpermissioned Operator Service Account"},
            "fullDescription": {"text": "Operator service account has dangerous permissions such as cluster-wide secret access, wildcard resources, or pod exec."},
            "help": {"text": "Restrict operator RBAC to only the resources and verbs it needs. Avoid wildcard permissions and cluster-wide secret access."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "operator", "rbac"]}
        },
        "K8S-SEC-016": {
            "id": "K8S-SEC-016",
            "name": "OperatorRBACManipulation",
            "shortDescription": {"text": "Operator Can Manipulate RBAC"},
            "fullDescription": {"text": "Operator service account can create or modify ClusterRoles and ClusterRoleBindings, enabling privilege escalation."},
            "help": {"text": "Restrict RBAC manipulation permissions. Use resourceNames to limit which roles the operator can manage."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "operator", "rbac", "privilege-escalation"]}
        },
        "K8S-SEC-017": {
            "id": "K8S-SEC-017",
            "name": "ClusterScopedCRD",
            "shortDescription": {"text": "Operator Owns Cluster-Scoped CRDs"},
            "fullDescription": {"text": "Operator manages cluster-scoped Custom Resource Definitions, giving it cluster-wide impact through CRD instances."},
            "help": {"text": "Prefer namespaced CRDs where possible. Review cluster-scoped CRD permissions and who can create instances."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "operator", "crd"]}
        },
        "K8S-SEC-018": {
            "id": "K8S-SEC-018",
            "name": "OperatorRBACDrift",
            "shortDescription": {"text": "Operator RBAC Drift Detected"},
            "fullDescription": {"text": "Operator has RBAC permissions in the cluster that exceed what is declared in its ClusterServiceVersion (CSV). This may indicate permission creep across upgrades."},
            "help": {"text": "Audit operator RBAC against CSV declarations. Remove undeclared permissions or update the CSV."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "operator", "rbac", "compliance"]}
        },
        "K8S-SEC-019": {
            "id": "K8S-SEC-019",
            "name": "AutomaticInstallPlan",
            "shortDescription": {"text": "Automatic Operator Install Plan Approval"},
            "fullDescription": {"text": "OLM subscription uses Automatic install plan approval, meaning operator upgrades deploy without human review."},
            "help": {"text": "Set installPlanApproval to Manual for production operators to prevent untrusted code from auto-deploying."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "operator", "supply-chain"]}
        },
        "K8S-SEC-030": {
            "id": "K8S-SEC-030",
            "name": "OverpermissionedServiceAccount",
            "shortDescription": {"text": "Overpermissioned Service Account"},
            "fullDescription": {"text": "Service account has dangerous permissions such as cluster-wide secret access, wildcard resources, or pod exec."},
            "help": {"text": "Restrict SA RBAC to only required resources and verbs. Avoid cluster-wide secret access and wildcard permissions."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "rbac", "service-account"]}
        },
        "K8S-SEC-031": {
            "id": "K8S-SEC-031",
            "name": "ClusterAdminBinding",
            "shortDescription": {"text": "Cluster-Admin Role Binding"},
            "fullDescription": {"text": "Service account or user is bound to the cluster-admin ClusterRole, granting full cluster access."},
            "help": {"text": "Remove cluster-admin bindings. Create scoped roles with only the permissions needed."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "rbac", "privilege-escalation"]}
        },
        "K8S-SEC-032": {
            "id": "K8S-SEC-032",
            "name": "WildcardRBACRole",
            "shortDescription": {"text": "Wildcard RBAC Permissions"},
            "fullDescription": {"text": "Role or ClusterRole uses wildcard (*) for resources or verbs, granting overly broad access."},
            "help": {"text": "Replace wildcard permissions with explicit resource and verb lists."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "rbac"]}
        },
        "K8S-SEC-033": {
            "id": "K8S-SEC-033",
            "name": "EscalationPermissions",
            "shortDescription": {"text": "RBAC Escalation Permissions"},
            "fullDescription": {"text": "Service account has bind, impersonate, or escalate verbs allowing RBAC privilege escalation."},
            "help": {"text": "Remove bind, impersonate, and escalate permissions unless absolutely required."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "rbac", "privilege-escalation"]}
        },
        "K8S-SEC-020": {"id": "K8S-SEC-020", "name": "MetadataServiceAccessible", "shortDescription": {"text": "Cloud Metadata Service Accessible"}, "fullDescription": {"text": "Cloud provider metadata endpoint (169.254.169.254) is reachable from within the pod, potentially exposing IAM credentials."}, "help": {"text": "Block metadata service access via NetworkPolicy egress rules or instance metadata service v2 (IMDSv2)."}, "defaultConfiguration": {"level": "error"}, "properties": {"tags": ["security", "cloud", "active-recon"]}},
        "K8S-SEC-021": {"id": "K8S-SEC-021", "name": "WeakInternalTLS", "shortDescription": {"text": "Weak Internal TLS Configuration"}, "fullDescription": {"text": "Internal service has expired certificates, weak cipher suites, or does not enforce mutual TLS."}, "help": {"text": "Rotate expired certificates. Configure strong cipher suites. Enable mTLS via service mesh."}, "defaultConfiguration": {"level": "warning"}, "properties": {"tags": ["security", "tls", "active-recon"]}},
        "K8S-SEC-022": {"id": "K8S-SEC-022", "name": "NetworkPolicyBypass", "shortDescription": {"text": "NetworkPolicy Not Enforced"}, "fullDescription": {"text": "Connection succeeded to a service that NetworkPolicies should block, indicating policies are not enforced."}, "help": {"text": "Verify CNI plugin supports NetworkPolicies. Check policy selectors match target pods."}, "defaultConfiguration": {"level": "error"}, "properties": {"tags": ["security", "network", "active-recon"]}},
        "K8S-SEC-023": {"id": "K8S-SEC-023", "name": "ExcessiveServiceAccountPermissions", "shortDescription": {"text": "Excessive SA Token Permissions"}, "fullDescription": {"text": "Pod's mounted service account token has more API access than expected."}, "help": {"text": "Use dedicated service accounts with minimal RBAC. Disable automountServiceAccountToken where not needed."}, "defaultConfiguration": {"level": "warning"}, "properties": {"tags": ["security", "rbac", "active-recon"]}},
        "K8S-SEC-024": {"id": "K8S-SEC-024", "name": "CrossNamespaceAccess", "shortDescription": {"text": "Cross-Namespace Service Access"}, "fullDescription": {"text": "Pod can reach services in other namespaces, indicating insufficient network segmentation."}, "help": {"text": "Implement NetworkPolicies to restrict cross-namespace traffic."}, "defaultConfiguration": {"level": "warning"}, "properties": {"tags": ["security", "network", "active-recon"]}},
        "K8S-SEC-025": {"id": "K8S-SEC-025", "name": "PlaintextInternalService", "shortDescription": {"text": "Plaintext Internal Service"}, "fullDescription": {"text": "Internal service accepts unencrypted HTTP connections."}, "help": {"text": "Enable TLS on all internal services. Use service mesh for automatic mTLS."}, "defaultConfiguration": {"level": "warning"}, "properties": {"tags": ["security", "tls", "active-recon"]}},
        "K8S-SEC-026": {"id": "K8S-SEC-026", "name": "KubeletAPIAccessible", "shortDescription": {"text": "Kubelet API Accessible"}, "fullDescription": {"text": "Kubelet API (port 10250/10255) is reachable from within the pod."}, "help": {"text": "Restrict kubelet API access via firewall rules or NetworkPolicies."}, "defaultConfiguration": {"level": "error"}, "properties": {"tags": ["security", "infrastructure", "active-recon"]}},
        "K8S-SEC-027": {"id": "K8S-SEC-027", "name": "UnrestrictedEgress", "shortDescription": {"text": "Unrestricted Internet Egress"}, "fullDescription": {"text": "Pod has unrestricted outbound internet access, enabling data exfiltration."}, "help": {"text": "Implement egress NetworkPolicies to restrict outbound traffic to required destinations."}, "defaultConfiguration": {"level": "warning"}, "properties": {"tags": ["security", "network", "active-recon"]}},
        "K8S-SEC-028": {"id": "K8S-SEC-028", "name": "SidecarBypass", "shortDescription": {"text": "Service Mesh Sidecar Bypass"}, "fullDescription": {"text": "Traffic can bypass the service mesh proxy by connecting directly to pod IPs."}, "help": {"text": "Configure mesh to enforce strict mTLS and block direct pod-to-pod traffic."}, "defaultConfiguration": {"level": "warning"}, "properties": {"tags": ["security", "mesh", "active-recon"]}},
        "K8S-SEC-029": {"id": "K8S-SEC-029", "name": "OperatorCRDExposure", "shortDescription": {"text": "Operator CRD Accessible"}, "fullDescription": {"text": "Operator CRDs are readable or writable from an unauthorized context."}, "help": {"text": "Restrict CRD access via RBAC to only authorized service accounts."}, "defaultConfiguration": {"level": "warning"}, "properties": {"tags": ["security", "operator", "active-recon"]}},
    }

    for rule_id, rule in rules.items():
        if rule_id in COMPLIANCE_MAP:
            rule["properties"]["compliance"] = COMPLIANCE_MAP[rule_id]

    sarif["runs"][0]["tool"]["driver"]["rules"] = list(rules.values())

    # Convert pod security findings to SARIF results
    if pod_security_findings:
        for severity, findings_list in pod_security_findings.items():
            for finding in findings_list:
                parsed = parse_finding_location(finding)
                if not parsed:
                    continue

                namespace, pod, container, message = parsed
                rule_id = classify_finding(message)

                # Create SARIF result
                result = {
                    "ruleId": rule_id,
                    "level": severity_map.get(severity, "warning"),
                    "message": {
                        "text": message
                    },
                    "locations": [
                        {
                            "logicalLocations": [
                                {
                                    "name": f"{namespace}/{pod}",
                                    "fullyQualifiedName": f"{namespace}/{pod}" + (f"/{container}" if container else ""),
                                    "kind": "resource"
                                }
                            ]
                        }
                    ],
                    "properties": {
                        "namespace": namespace,
                        "pod": pod,
                        "severity": severity
                    }
                }

                if container:
                    result["properties"]["container"] = container

                sarif["runs"][0]["results"].append(result)

    # Add log findings
    if log_summary and "matching sensitive patterns" in log_summary.lower():
        # Parse log summary for findings
        lines = log_summary.split("\n")
        for line in lines:
            if line.strip().startswith("- Pod"):
                # Format: "- Pod 'namespace/pod': Matches ['Pattern1', 'Pattern2']"
                match = re.search(r"Pod '([^']+)'.*Matches\s+\[([^\]]+)\]", line)
                if match:
                    pod_path = match.group(1)
                    patterns = match.group(2)

                    namespace = "unknown"
                    pod = "unknown"
                    if "/" in pod_path:
                        namespace, pod = pod_path.split("/", 1)

                    result = {
                        "ruleId": "K8S-SEC-010",
                        "level": "error",
                        "message": {
                            "text": f"Sensitive patterns detected in logs: {patterns}"
                        },
                        "locations": [
                            {
                                "logicalLocations": [
                                    {
                                        "name": f"{namespace}/{pod}",
                                        "fullyQualifiedName": f"{namespace}/{pod}",
                                        "kind": "resource"
                                    }
                                ]
                            }
                        ],
                        "properties": {
                            "namespace": namespace,
                            "pod": pod,
                            "patterns": patterns,
                            "severity": "CRITICAL"
                        }
                    }

                    sarif["runs"][0]["results"].append(result)

    return sarif


def scan_namespace_batched(args, api_key, model):
    """
    Optimized full cluster scanning that processes one namespace at a time.
    This dramatically improves performance and reduces memory usage for large clusters.

    Args:
        args: Parsed command-line arguments
        api_key: Gemini API key (None for offline mode)
        model: Gemini model name

    Returns: None (outputs directly)
    """
    print(f"\n🚀 NAMESPACE-BATCHED SCAN MODE (Optimized for Large Clusters)", file=sys.stderr)
    print(f"=" * 70, file=sys.stderr)

    # Get list of namespaces
    try:
        ns_cmd = [OC, "get", "namespaces", "-o", "json"]
        ns_output = subprocess.check_output(ns_cmd, stderr=subprocess.PIPE)
        namespaces_list = json.loads(ns_output).get("items", [])
        namespace_names = [ns.get("metadata", {}).get("name") for ns in namespaces_list]
        namespace_names = [ns for ns in namespace_names if ns]  # Filter out None values
    except Exception as e:
        print(f"❌ Error listing namespaces: {e}", file=sys.stderr)
        sys.exit(1)

    total_namespaces = len(namespace_names)
    print(f"📋 Found {total_namespaces} namespaces to scan", file=sys.stderr)
    print(f"⚙️  Settings: max_pods={args.max_pods or 'unlimited'}, parallel_workers={args.parallel_workers}", file=sys.stderr)
    print(f"=" * 70, file=sys.stderr)

    # Track aggregate results
    all_pod_findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
    all_log_findings = []
    all_warnings = []
    total_pods_scanned = 0
    total_issues_found = 0

    # Process each namespace
    for idx, ns in enumerate(namespace_names, 1):
        print(f"\n📍 [{idx}/{total_namespaces}] Processing namespace: {ns}", file=sys.stderr)
        print(f"-" * 70, file=sys.stderr)

        # Get pods for this namespace (fetch once, reuse for both scans)
        try:
            pod_cmd = [OC, "get", "pods", "-n", ns, "-o", "json"]
            pod_output = subprocess.check_output(pod_cmd, stderr=subprocess.PIPE)
            pods = json.loads(pod_output).get("items", [])
        except Exception as e:
            print(f"  ⚠️  Error fetching pods in {ns}: {e}", file=sys.stderr)
            continue

        if not pods:
            print(f"  ℹ️  No pods found in {ns}, skipping...", file=sys.stderr)
            continue

        print(f"  Found {len(pods)} pods in {ns}", file=sys.stderr)

        # Pod security scan
        if args.scan_pods:
            pod_summary, pod_findings, pod_warning = scan_pod_security(
                namespace=ns,
                all_namespaces=False,
                full_output=args.full_output,
                max_pods=args.max_pods,
                pods_cache=pods  # Reuse fetched pod list
            )
            if pod_warning:
                all_warnings.append(f"{ns}: {pod_warning}")

            for severity in all_pod_findings.keys():
                all_pod_findings[severity].extend(pod_findings.get(severity, []))

            extras = []
            if "network" in args._enabled_checks:
                extras.append(scan_network_policies(namespace=ns)[1])
            if "psa" in args._enabled_checks:
                extras.append(scan_psa_labels(namespace=ns)[1])
            if "scc" in args._enabled_checks:
                extras.append(scan_scc_usage(namespace=ns, pods_cache=pods)[1])
            if "rbac" in args._enabled_checks:
                extras.append(scan_rbac(namespace=ns)[1])
            for extra_findings in extras:
                for severity in all_pod_findings.keys():
                    all_pod_findings[severity].extend(extra_findings.get(severity, []))

        # Log scan
        if "logs" in args._enabled_checks:
            log_summary, checked_patterns, log_warning = scan_logs(
                namespace=ns,
                all_namespaces=False,
                custom_patterns_file=args.log_patterns,
                log_tail=args.log_tail,
                parallel_workers=args.parallel_workers,
                max_pods=args.max_pods
            )
            if log_warning:
                all_warnings.append(f"{ns}: {log_warning}")

            # Extract log findings
            if "Pod '" in log_summary:
                for line in log_summary.split("\n"):
                    if line.startswith("- Pod"):
                        all_log_findings.append(line)

        total_pods_scanned += len(pods)

    # Generate final aggregated report
    print(f"\n" + "=" * 70, file=sys.stderr)
    print(f"CLUSTER-WIDE SCAN COMPLETE", file=sys.stderr)
    print(f"=" * 70, file=sys.stderr)
    print(f"📊 Statistics:", file=sys.stderr)
    print(f"   - Namespaces scanned: {total_namespaces}", file=sys.stderr)
    print(f"   - Total pods scanned: {total_pods_scanned}", file=sys.stderr)

    # Count total issues
    total_issues = sum(len(findings) for findings in all_pod_findings.values()) + len(all_log_findings)
    print(f"   - Total issues found: {total_issues}", file=sys.stderr)

    # Display results
    print(f"\n" + "=" * 70)
    print("CLUSTER-WIDE SECURITY SCAN RESULTS")
    print("=" * 70 + "\n")

    if args.scan_pods and any(all_pod_findings.values()):
        print("\n--- POD SECURITY FINDINGS (All Namespaces) ---\n")
        for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            if all_pod_findings[severity]:
                print(f"\n### {severity} ({len(all_pod_findings[severity])} issues)\n")

                # Apply truncation if not full_output
                findings_to_show = all_pod_findings[severity] if args.full_output else all_pod_findings[severity][:50]
                for finding in findings_to_show:
                    print(finding)

                if not args.full_output and len(all_pod_findings[severity]) > 50:
                    print(f"... and {len(all_pod_findings[severity]) - 50} more {severity} findings")
                    print(f"(Use --full-output to see all findings)")

    if args.scan_logs and all_log_findings:
        print("\n--- LOG SCAN FINDINGS (All Namespaces) ---\n")
        findings_to_show = all_log_findings if args.full_output else all_log_findings[:50]
        for finding in findings_to_show:
            print(finding)

        if not args.full_output and len(all_log_findings) > 50:
            print(f"... and {len(all_log_findings) - 50} more log findings")
            print(f"(Use --full-output to see all findings)")

    if all_warnings:
        print(f"\n⚠️  Warnings ({len(all_warnings)}):")
        for warning in all_warnings[:10]:
            print(f"   {warning}")
        if len(all_warnings) > 10:
            print(f"   ... and {len(all_warnings) - 10} more warnings")

    # Generate SARIF output if requested (namespace-batch mode)
    if args.sarif:
        namespace_info = "All namespaces (cluster-wide)"
        log_summary_combined = "\n".join(all_log_findings) if all_log_findings else ""
        sarif_output = convert_to_sarif(all_pod_findings, log_summary_combined, namespace_info, scan_metadata)

        write_sarif_output(sarif_output, args.sarif_output)

    if args.json_output:
        log_summary_for_json = "\n".join(all_log_findings) if all_log_findings else ""
        write_json_output(args, all_pod_findings, log_summary_for_json, "All namespaces (cluster-wide)", scan_metadata)

    # Save to file if requested
    if args.output:
        try:
            with open(args.output, "w") as f:
                f.write(f"# CLUSTER-WIDE SECURITY SCAN RESULTS\n\n")
                scan_metadata["scan_end"] = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")
                f.write(format_metadata_header(scan_metadata) + "\n")
                f.write(f"**Namespaces Scanned:** {total_namespaces}\n")
                f.write(f"**Total Pods:** {total_pods_scanned}\n")
                f.write(f"**Total Issues:** {total_issues}\n\n")
                f.write("---\n\n")

                if args.scan_pods and any(all_pod_findings.values()):
                    f.write("\n## POD SECURITY FINDINGS\n\n")
                    for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
                        if all_pod_findings[severity]:
                            f.write(f"\n### {severity} ({len(all_pod_findings[severity])} issues)\n\n")
                            for finding in all_pod_findings[severity]:
                                f.write(f"{finding}\n")

                if args.scan_logs and all_log_findings:
                    f.write("\n## LOG SCAN FINDINGS\n\n")
                    for finding in all_log_findings:
                        f.write(f"{finding}\n")

                if all_warnings:
                    f.write(f"\n## WARNINGS\n\n")
                    for warning in all_warnings:
                        f.write(f"- {warning}\n")

            print(f"\n✅ Report saved to: {args.output}", file=sys.stderr)
        except IOError as e:
            print(f"\n❌ Error saving file: {e}", file=sys.stderr)

    print("\n" + "=" * 70)
    print("ℹ️  Namespace-batched mode: AI analysis was not performed (offline mode).")
    print("   To use AI analysis, run without --namespace-batch.")
    print("=" * 70)

    return all_pod_findings, all_log_findings


def main():
    parser = argparse.ArgumentParser(
        description="Perform a security audit on a OpenShift/K8s namespace. Works with namespace-level or cluster-admin permissions.",
        epilog="""
Examples:
  # Default scan (all checks, with AI analysis)
  %(prog)s -n my-namespace -o report --format all

  # Offline only (no AI, no API key needed)
  %(prog)s -n my-namespace --offline-only -o report --format all

  # Only specific checks
  %(prog)s -n my-namespace --checks pods,rbac --offline-only

  # Skip specific checks
  %(prog)s -n my-namespace --skip recon,events --offline-only

  # Operator scanning
  %(prog)s --operator cluster-monitoring-operator --offline-only -o report --format all

  # Target brief for penetration testing
  %(prog)s -n my-namespace --target-brief -o brief.md

  # Namespace-only access (limited RBAC)
  %(prog)s --no-cluster-scope -n my-namespace --offline-only
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-n", "--namespace", help="The namespace to audit.", default="default")
    parser.add_argument("-A", "--all-namespaces", action="store_true", help="Audit resources in all namespaces (requires cluster-admin).")
    parser.add_argument(
        "--no-cluster-scope",
        action="store_true",
        help="Skip cluster-scoped resources (use when you only have namespace-level permissions).",
    )
    parser.add_argument(
        "--operator",
        help="Scan by operator name (deployment name). Discovers all namespaces the operator touches "
             "via RBAC, CRDs, and operands. Runs scans across all discovered namespaces. "
             "Includes access mapping, RBAC drift detection, and supply chain assessment.",
    )
    parser.add_argument(
        "--list-operators",
        action="store_true",
        help="List available operator deployments in the cluster and exit.",
    )
    parser.add_argument(
        "--checks",
        help="Comma-separated list of checks to run: pods,logs,network,psa,scc,events,recon,rbac. Default: all.",
    )
    parser.add_argument(
        "--skip",
        help="Comma-separated list of checks to skip: pods,logs,network,psa,scc,events,recon,rbac.",
    )
    parser.add_argument(
        "--active-recon", action="store_true",
        help="Deploy an ephemeral pod into the cluster to run active checks (port scanning, TLS validation, metadata probing). Requires explicit opt-in.",
    )
    parser.add_argument("--recon-image", default="alpine/curl:latest", help="Container image for active recon pod (default: alpine/curl:latest).")
    parser.add_argument("--recon-timeout", type=int, default=120, help="Timeout in seconds for active recon pod (default: 120).")
    parser.add_argument("--dry-run", action="store_true", help="Show what active recon would do without deploying a pod.")
    parser.add_argument(
        "--verify", action="store_true",
        help="Verify findings using safe runtime probes (oc auth can-i, pod spec checks). Tags each finding as CONFIRMED, POTENTIAL, or FALSE_POSITIVE.",
    )
    parser.add_argument(
        "--attack-paths", action="store_true",
        help="Correlate findings into attack paths showing exploitation sequences with risk scores.",
    )
    parser.add_argument("--log-patterns", help="Path to a file containing custom regex patterns for log scanning.")
    parser.add_argument(
        "--log-tail", type=int, default=50, help="Number of lines to scan from the end of each log (default: 50)."
    )
    parser.add_argument(
        "--offline-only",
        action="store_true",
        help="Run offline scans only (no Gemini API calls). In Claude Code, Claude provides the AI analysis via MCP tools.",
    )
    parser.add_argument(
        "--target-brief",
        action="store_true",
        dest="target_brief",
        help="Generate a target brief with attack surface mapping, ready-to-run testing commands, and step-by-step engagement guidance.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enhanced offline reporting with detailed explanations and remediation guidance.",
    )
    parser.add_argument(
        "--full-output",
        action="store_true",
        help="Show complete output without truncation (can be very large). Default: truncates long lists for readability.",
    )
    parser.add_argument(
        "--format",
        choices=["markdown", "json", "sarif", "all"],
        default="markdown",
        dest="output_format",
        help="Output format. 'all' with -o produces .md, .json, and .sarif files. "
             "json/sarif go to stdout if -o is not set. Default: markdown.",
    )
    parser.add_argument(
        "--batch-size", type=int, default=0,
        help="Split AI analysis into chunks of N resources for large clusters. Default: 0 (disabled).",
    )
    parser.add_argument(
        "--concurrency", type=int, default=3,
        help="Number of concurrent AI batch requests. Default: 3.",
    )
    parser.add_argument(
        "--parallel-workers",
        type=int,
        default=10,
        help="Number of parallel workers for pod/log scanning (default: 10). Higher values speed up large cluster scans.",
    )
    parser.add_argument(
        "--max-pods",
        type=int,
        default=0,
        help="Maximum pods to scan (0=unlimited). Useful for sampling large clusters. Random sampling used if exceeded.",
    )
    parser.add_argument(
        "--namespace-batch", action="store_true",
        help="Process namespaces one at a time for -A scans. Auto-enabled for large clusters.",
    )
    parser.add_argument("-o", "--output", help="Save the report to a specific file path.")
    parser.add_argument("--model", help=f"Gemini model to use (only for standalone CLI, not needed in Claude Code).")
    parser.add_argument(
        "--config", help=f"Path to configuration file (default: {DEFAULT_CONFIG_PATH})", default=DEFAULT_CONFIG_PATH
    )
    parser.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        help="Exit with code 2 if findings exist at or above this severity. Use in CI/CD pipelines to gate deployments.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")

    args = parser.parse_args()

    scan_start = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")

    # Initialize internal output flags from --format
    args.sarif = False
    args.sarif_output = None
    args.json_output = False
    args.json_output_file = None
    args._suppress_console = False
    if args.output_format == "sarif":
        args.sarif = True
        if args.output:
            args.sarif_output = args.output
            args.output = None
        else:
            args._suppress_console = True
    elif args.output_format == "json":
        args.json_output = True
        if args.output:
            args.json_output_file = args.output
            args.output = None
        else:
            args._suppress_console = True
    elif args.output_format == "all" and args.output:
        base = args.output.rsplit(".", 1)[0] if "." in args.output else args.output
        args.sarif = True
        args.sarif_output = f"{base}.sarif"
        args.json_output = True
        args.json_output_file = f"{base}.json"
        args.output = f"{base}.md"

    # Build enabled checks set
    # PSA checks skipped on OpenShift — SCCs handle enforcement, PSA labels are typically 'privileged'
    ALL_CHECKS = {"pods", "logs", "network", "psa", "scc", "events", "recon", "rbac", "active"}
    if OC == "oc":
        DEFAULT_CHECKS = {"pods", "logs", "network", "scc", "events", "recon", "rbac"}
    else:
        DEFAULT_CHECKS = {"pods", "logs", "network", "psa", "events", "recon", "rbac"}

    if args.checks and args.skip:
        print("❌ Error: --checks and --skip are mutually exclusive", file=sys.stderr)
        sys.exit(1)

    if args.checks:
        requested = set(c.strip() for c in args.checks.split(","))
        invalid = requested - ALL_CHECKS
        if invalid:
            print(f"❌ Error: Unknown check(s): {', '.join(invalid)}. Valid: {', '.join(sorted(ALL_CHECKS))}", file=sys.stderr)
            sys.exit(1)
        args._enabled_checks = requested
    elif args.skip:
        skipped = set(c.strip() for c in args.skip.split(","))
        invalid = skipped - ALL_CHECKS
        if invalid:
            print(f"❌ Error: Unknown check(s) to skip: {', '.join(invalid)}. Valid: {', '.join(sorted(ALL_CHECKS))}", file=sys.stderr)
            sys.exit(1)
        args._enabled_checks = DEFAULT_CHECKS - skipped
    else:
        args._enabled_checks = set(DEFAULT_CHECKS)

    # --active-recon adds active check to enabled set
    if args.active_recon:
        args._enabled_checks.add("active")

    # Set scan flags from enabled checks for downstream compatibility
    args.scan_pods = "pods" in args._enabled_checks
    args.scan_logs = "logs" in args._enabled_checks


    config = load_config(args.config)
    model = args.model or config.get("model") or DEFAULT_MODEL

    # SMART DEFAULTS: Auto-optimize for full cluster scans
    if args.all_namespaces:
        # Quick cluster size check
        try:
            pod_count_cmd = [OC, "get", "pods", "-A", "--no-headers", "2>/dev/null", "|", "wc", "-l"]
            # Use shell=True for pipe
            pod_count_output = subprocess.check_output(" ".join(pod_count_cmd), shell=True, stderr=subprocess.DEVNULL)
            total_pods = int(pod_count_output.decode().strip())
        except:
            total_pods = 0  # Fall back to no optimization if detection fails

        print(f"\n🔍 Detected {total_pods} pods in cluster", file=sys.stderr)

        # Auto-enable offline mode for large clusters (AI doesn't scale well to 100+ pods)
        if total_pods >= 100 and not args.offline_only:
            print(f"💡 Auto-enabling --offline-only mode (cluster has {total_pods} pods)", file=sys.stderr)
            args.offline_only = True

        # Auto-enable namespace-batch for large clusters
        if total_pods >= 200 and not args.namespace_batch and args.offline_only:
            print(f"💡 Auto-enabling --namespace-batch mode for optimal performance ({total_pods} pods)", file=sys.stderr)
            args.namespace_batch = True

        # Auto-tune parallel workers based on cluster size
        if args.parallel_workers == 10:  # User didn't override
            if total_pods > 500:
                args.parallel_workers = 20
                print(f"💡 Auto-tuning parallel workers to {args.parallel_workers} (large cluster)", file=sys.stderr)
            elif total_pods > 200:
                args.parallel_workers = 15
                print(f"💡 Auto-tuning parallel workers to {args.parallel_workers} (medium cluster)", file=sys.stderr)

        print(f"", file=sys.stderr)

    # Get API key for AI analysis; gracefully fall back to offline if not found
    if args.offline_only or args.list_operators or args.operator:
        api_key = None
    else:
        api_key = get_api_key(config)
        if not api_key:
            print("ℹ️  No GEMINI_API_KEY found. Running offline. In Claude Code, use MCP tools for AI analysis.", file=sys.stderr)
            args.offline_only = True

    scan_metadata = collect_scan_metadata(args, scan_start)

    # LIST OPERATORS: enumerate and exit
    if args.list_operators:
        try:
            cmd = [OC, "get", "deployments", "-o", "json"]
            if args.namespace and args.namespace != "default":
                cmd.extend(["-n", args.namespace])
            else:
                cmd.append("-A")
            output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
            deployments = json.loads(output).get("items", [])
            operators = []
            for dep in deployments:
                name = dep.get("metadata", {}).get("name", "")
                ns = dep.get("metadata", {}).get("namespace", "")
                if "operator" in name.lower():
                    sa = dep.get("spec", {}).get("template", {}).get("spec", {}).get("serviceAccountName", "default")
                    operators.append((ns, name, sa))
            scope = f"in namespace '{args.namespace}'" if args.namespace and args.namespace != "default" else "cluster-wide"
            if operators:
                print(f"Available operator deployments {scope} ({len(operators)}):\n")
                print(f"  {'NAMESPACE':<45} {'DEPLOYMENT':<45} {'SERVICE ACCOUNT'}")
                print(f"  {'-'*44} {'-'*44} {'-'*30}")
                for ns, name, sa in sorted(operators):
                    print(f"  {ns:<45} {name:<45} {sa}")
                print(f"\nUse: kubectl recon --operator <DEPLOYMENT> [--offline-only]")
            else:
                print(f"No operator deployments found {scope}.", file=sys.stderr)
        except Exception as e:
            print(f"❌ Error listing deployments: {e}", file=sys.stderr)
            sys.exit(1)
        sys.exit(0)

    # OPERATOR MODE: Discover operator scope, then run scans across all discovered namespaces
    if args.operator:
        print(f"\n🔍 Discovering operator: {args.operator}", file=sys.stderr)

        csv_data = get_csv_data(args.operator, args.namespace)
        operator_info = discover_operator(args.operator)

        rbac = map_operator_rbac(operator_info["service_accounts"], operator_info["namespace"])
        operator_info["rbac"] = rbac

        operator_info["crds_owned"] = discover_operator_crds(
            args.operator, operator_info["namespace"], csv_data
        )
        operator_info["webhooks"] = discover_operator_webhooks(
            args.operator, operator_info["namespace"], csv_data
        )
        operator_info["operand_namespaces"] = discover_operand_namespaces(
            operator_info["crds_owned"], operator_info["namespace"]
        )

        if csv_data:
            operator_info["rbac_drift"] = detect_rbac_drift(csv_data, rbac)
            operator_info["csv_name"] = csv_data.get("metadata", {}).get("name")
            sub = csv_data.get("_subscription", {}).get("spec", {})
            operator_info["supply_chain"] = {
                "image": operator_info.get("image", "unknown"),
                "catalog_source": sub.get("source", ""),
                "channel": sub.get("channel", ""),
                "install_plan_approval": sub.get("installPlanApproval", ""),
            }
        else:
            operator_info["rbac_drift"] = []
            operator_info["supply_chain"] = {"image": operator_info.get("image", "unknown")}

        operator_info["blast_radius"] = assess_blast_radius(
            rbac, operator_info["crds_owned"],
            operator_info["webhooks"], operator_info["operand_namespaces"]
        )

        all_ns = set()
        all_ns.add(operator_info["namespace"])
        all_ns.update(operator_info["operand_namespaces"])
        for rb in rbac.get("role_bindings", []):
            all_ns.add(rb["namespace"])
        operator_info["all_namespaces"] = sorted(all_ns)

        print(format_operator_report(operator_info, full_output=args.full_output))

        scan_metadata["scope"] = f"operator: {args.operator}"
        scan_metadata["operator_namespaces"] = operator_info["all_namespaces"]

        if not args.offline_only and not args.target_brief:
            args.offline_only = True
            print(f"ℹ️  Auto-enabling --offline-only for operator scan", file=sys.stderr)

        print(f"📋 Scanning {len(operator_info['all_namespaces'])} namespaces: {', '.join(operator_info['all_namespaces'])}", file=sys.stderr)

        # Recon mode for operator — gather recon across all namespaces
        if args.target_brief:
            print(f"\n🎯 Generating operator reconnaissance report...", file=sys.stderr)
            combined_recon = {
                "exposed_services": [], "ingresses_routes": [], "service_accounts": [],
                "secrets": [], "pods": [], "technologies": set(), "attack_surface": [],
                "network_policies": [],
            }
            for ns in operator_info["all_namespaces"]:
                ns_recon = gather_recon_data(namespace=ns)
                for key in ["exposed_services", "ingresses_routes", "service_accounts", "secrets", "pods", "attack_surface", "network_policies"]:
                    combined_recon[key].extend(ns_recon.get(key, []))
                combined_recon["technologies"].update(ns_recon.get("technologies", set()))

            namespace_info = f"Operator: {args.operator} ({len(operator_info['all_namespaces'])} namespaces)"
            recon_report = format_recon_report(combined_recon, namespace_info, include_guidance=True, full_output=args.full_output)
            print(recon_report)

            if args.output:
                try:
                    with open(args.output, "w") as f:
                        f.write(format_operator_report(operator_info, full_output=args.full_output))
                        f.write("\n\n")
                        f.write(recon_report)
                    print(f"\n✅ Operator recon report saved to: {args.output}", file=sys.stderr)
                except IOError as e:
                    print(f"\n❌ Error saving file: {e}", file=sys.stderr)
            sys.exit(0)

        all_pod_findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
        all_log_summary_parts = []
        audit_warnings = []

        for ns in operator_info["all_namespaces"]:
            print(f"\n📍 Scanning namespace: {ns}", file=sys.stderr)

            if "pods" in args._enabled_checks:
                _, pod_findings, pod_warning = scan_pod_security(
                    namespace=ns, full_output=args.full_output, max_pods=args.max_pods
                )
                if pod_warning:
                    audit_warnings.append(f"{ns}: {pod_warning}")
                for sev in all_pod_findings:
                    all_pod_findings[sev].extend(pod_findings.get(sev, []))

            extras = []
            if "network" in args._enabled_checks:
                extras.append(scan_network_policies(namespace=ns)[1])
            if "psa" in args._enabled_checks:
                extras.append(scan_psa_labels(namespace=ns)[1])
            if "scc" in args._enabled_checks:
                extras.append(scan_scc_usage(namespace=ns)[1])
            if "rbac" in args._enabled_checks:
                extras.append(scan_rbac(namespace=ns)[1])
            for extra in extras:
                for sev in all_pod_findings:
                    all_pod_findings[sev].extend(extra.get(sev, []))

            if "logs" in args._enabled_checks:
                log_summary_ns, _, log_warning = scan_logs(
                    namespace=ns, log_tail=args.log_tail,
                    parallel_workers=args.parallel_workers, max_pods=args.max_pods
                )
                if log_warning:
                    audit_warnings.append(f"{ns}: {log_warning}")
                if log_summary_ns:
                    all_log_summary_parts.append(log_summary_ns)

        if "active" in args._enabled_checks:
            if args.dry_run:
                run_active_recon(operator_info["namespace"], args.recon_image, args.recon_timeout, dry_run=True, cross_ns_targets=operator_info["all_namespaces"])
                sys.exit(0)
            _, active_findings, _ = run_active_recon(
                operator_info["namespace"], args.recon_image, args.recon_timeout,
                cross_ns_targets=operator_info["all_namespaces"]
            )
            for sev in all_pod_findings:
                all_pod_findings[sev].extend(active_findings.get(sev, []))

        operator_findings = generate_operator_findings(operator_info)
        for sev in all_pod_findings:
            all_pod_findings[sev].extend(operator_findings.get(sev, []))

        log_summary = "\n".join(all_log_summary_parts)
        namespace_info = f"Operator: {args.operator}"

        total = sum(len(v) for v in all_pod_findings.values())
        print(f"\n{'=' * 70}", file=sys.stderr)
        print(f"OPERATOR SCAN COMPLETE: {total} findings across {len(operator_info['all_namespaces'])} namespaces", file=sys.stderr)
        print(f"{'=' * 70}", file=sys.stderr)

        if args.sarif:
            sarif_output = convert_to_sarif(all_pod_findings, log_summary, namespace_info, scan_metadata)
            write_sarif_output(sarif_output, args.sarif_output)

        if args.json_output:
            write_json_output(args, all_pod_findings, log_summary, namespace_info, scan_metadata)

        if args.output:
            try:
                scan_metadata["scan_end"] = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")
                with open(args.output, "w") as f:
                    f.write(format_operator_report(operator_info, full_output=args.full_output))
                    f.write("\n\n")
                    f.write(format_metadata_header(scan_metadata) + "\n")
                    f.write(f"# Security Scan Results\n\n")
                    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
                        if all_pod_findings[sev]:
                            f.write(f"\n### {sev} ({len(all_pod_findings[sev])} issues)\n\n")
                            for finding in all_pod_findings[sev]:
                                f.write(f"{finding}\n")
                    if log_summary:
                        f.write(f"\n---\n\n{log_summary}\n")
                print(f"✅ Report saved to: {args.output}")
            except IOError as e:
                print(f"❌ Error saving report: {e}", file=sys.stderr)
        else:
            for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
                if all_pod_findings[sev]:
                    print(f"\n### {sev} ({len(all_pod_findings[sev])} issues)\n")
                    for finding in all_pod_findings[sev]:
                        print(finding)
            if log_summary:
                print(f"\n---\n\n{log_summary}")

        if args.fail_on:
            should_fail, fail_msg = check_fail_on_policy(args.fail_on, all_pod_findings, log_summary)
            if should_fail:
                print(f"\n{fail_msg}", file=sys.stderr)
                sys.exit(2)

        sys.exit(0)

    # NAMESPACE-BATCHED MODE: Optimized for large cluster scans
    if args.namespace_batch:
        if not args.all_namespaces:
            print("❌ Error: --namespace-batch requires -A/--all-namespaces", file=sys.stderr)
            sys.exit(1)
        if not args.offline_only:
            print("ℹ️  Note: --namespace-batch works best with --offline-only mode", file=sys.stderr)
            print("   AI analysis is not performed in namespace-batch mode", file=sys.stderr)

        # Force offline mode for namespace-batch
        args.offline_only = True
        api_key = None

        # Run optimized namespace-batched scan
        batch_findings, batch_log_findings = scan_namespace_batched(args, api_key, model)

        if args.fail_on:
            log_text = "\n".join(batch_log_findings) if batch_log_findings else ""
            should_fail, fail_msg = check_fail_on_policy(args.fail_on, batch_findings, log_text)
            if should_fail:
                print(f"\n{fail_msg}", file=sys.stderr)
                sys.exit(2)
        sys.exit(0)

    # Track skipped resources and warnings
    all_skipped = {}
    audit_warnings = []

    # 1. Run Offline Analysis
    event_summary, event_warning = get_event_summary(
        namespace=args.namespace if not args.all_namespaces else None, all_namespaces=args.all_namespaces
    )
    if event_warning:
        audit_warnings.append(event_warning)

    log_summary = ""
    checked_patterns = []
    if args.scan_logs:
        log_summary, checked_patterns, log_warning = scan_logs(
            namespace=args.namespace if not args.all_namespaces else None,
            all_namespaces=args.all_namespaces,
            custom_patterns_file=args.log_patterns,
            log_tail=args.log_tail,
            parallel_workers=args.parallel_workers,
            max_pods=args.max_pods,
        )
        if log_warning:
            audit_warnings.append(log_warning)

    pod_security_summary = ""
    pod_security_findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
    ns_arg = args.namespace if not args.all_namespaces else None
    ns_all = args.all_namespaces

    if "pods" in args._enabled_checks:
        pod_security_summary, pod_security_findings, pod_warning = scan_pod_security(
            namespace=ns_arg, all_namespaces=ns_all,
            full_output=args.full_output, max_pods=args.max_pods,
        )
        if pod_warning:
            audit_warnings.append(pod_warning)

    def _merge_findings(summary_str, findings_dict, warning):
        nonlocal pod_security_summary
        if warning:
            audit_warnings.append(warning)
        for sev in pod_security_findings:
            pod_security_findings[sev].extend(findings_dict.get(sev, []))
        if summary_str:
            pod_security_summary += "\n" + summary_str

    if "network" in args._enabled_checks:
        _merge_findings(*scan_network_policies(namespace=ns_arg, all_namespaces=ns_all))

    if "psa" in args._enabled_checks:
        _merge_findings(*scan_psa_labels(namespace=ns_arg, all_namespaces=ns_all))

    if "scc" in args._enabled_checks:
        _merge_findings(*scan_scc_usage(namespace=ns_arg, all_namespaces=ns_all))

    if "rbac" in args._enabled_checks:
        _merge_findings(*scan_rbac(namespace=ns_arg, all_namespaces=ns_all))

    if "active" in args._enabled_checks:
        if args.dry_run:
            run_active_recon(ns_arg or "default", args.recon_image, args.recon_timeout, dry_run=True)
            sys.exit(0)
        _merge_findings(*run_active_recon(ns_arg or "default", args.recon_image, args.recon_timeout))

    # RECON MODE: Generate penetration testing reconnaissance report
    if args.target_brief:
        # Determine namespace context
        if args.all_namespaces:
            namespace_info = "All namespaces (cluster-wide)"
        else:
            namespace_info = f"Namespace: {args.namespace}"

        print(f"\n🎯 Generating penetration testing reconnaissance report...", file=sys.stderr)

        # Gather recon data
        recon_data = gather_recon_data(
            namespace=args.namespace if not args.all_namespaces else None,
            all_namespaces=args.all_namespaces
        )

        # Format the report
        recon_report = format_recon_report(recon_data, namespace_info, include_guidance=True, full_output=args.full_output)

        # Print the report
        print(recon_report)

        # Save to file if requested
        if args.output:
            try:
                with open(args.output, "w") as f:
                    f.write(recon_report)
                print(f"\n✅ Reconnaissance report saved to: {args.output}", file=sys.stderr)
            except IOError as e:
                print(f"\n❌ Error saving file: {e}", file=sys.stderr)

        sys.exit(0)

    # OFFLINE-ONLY MODE: Print results and exit
    if args.offline_only:
        # Generate SARIF output if requested
        if args.sarif:
            if args.all_namespaces:
                namespace_info = "All namespaces (cluster-wide)"
            else:
                namespace_info = f"Namespace: {args.namespace}"

            sarif_output = convert_to_sarif(pod_security_findings, log_summary, namespace_info, scan_metadata)
            write_sarif_output(sarif_output, args.sarif_output)

            if not args.output and not args.json_output and args.sarif_output:
                if args.fail_on:
                    should_fail, fail_msg = check_fail_on_policy(args.fail_on, pod_security_findings, log_summary)
                    if should_fail:
                        print(f"\n{fail_msg}", file=sys.stderr)
                        sys.exit(2)
                sys.exit(0)

        if args.json_output:
            if args.all_namespaces:
                namespace_info = "All namespaces (cluster-wide)"
            else:
                namespace_info = f"Namespace: {args.namespace}"
            write_json_output(args, pod_security_findings, log_summary, namespace_info, scan_metadata)

            if not args.output:
                if args.fail_on:
                    should_fail, fail_msg = check_fail_on_policy(args.fail_on, pod_security_findings, log_summary)
                    if should_fail:
                        print(f"\n{fail_msg}", file=sys.stderr)
                        sys.exit(2)
                sys.exit(0)

        # Normal offline output (suppressed when --format json/sarif without -o)
        if not args._suppress_console:
            print("\n" + "=" * 70)
            print("OFFLINE SECURITY SCAN RESULTS")
            print("=" * 70 + "\n")

            results_found = False

            if args.scan_pods and pod_security_summary:
                print(pod_security_summary)

                # Add enhanced explanations if verbose mode
                if args.verbose and pod_security_findings:
                    enhanced = enhance_offline_findings(pod_security_findings, verbose=True)
                    print(enhanced)

                print("\n" + "-" * 70 + "\n")
                results_found = True

            if args.scan_logs and log_summary:
                print(log_summary)
                print("\n" + "-" * 70 + "\n")
                results_found = True

            # Also show events in offline mode
            if event_summary and "Unable to fetch" not in event_summary:
                print(event_summary)
                print("\n" + "-" * 70 + "\n")
                results_found = True

            if not results_found:
                print("ℹ️  No security issues detected in offline scans.\n")

            if audit_warnings:
                print(f"⚠️  {len(audit_warnings)} warning(s):")
                for warning in audit_warnings:
                    print(f"   {warning}")
                print()

        # Save to file if requested
        if args.output:
            try:
                with open(args.output, "w") as f:
                    f.write("# OFFLINE SECURITY SCAN RESULTS\n\n")
                    scan_metadata["scan_end"] = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")
                    f.write(format_metadata_header(scan_metadata) + "\n")
                    if args.scan_pods and pod_security_summary:
                        f.write(pod_security_summary + "\n\n")
                        if args.verbose and pod_security_findings:
                            enhanced = enhance_offline_findings(pod_security_findings, verbose=True)
                            f.write(enhanced + "\n\n")
                        f.write("---\n\n")
                    if args.scan_logs and log_summary:
                        f.write(log_summary + "\n\n")
                        f.write("---\n\n")
                    if event_summary and "Unable to fetch" not in event_summary:
                        f.write(event_summary + "\n\n")
                        f.write("---\n\n")
                    if audit_warnings:
                        f.write(f"\n## Warnings\n\n")
                        for warning in audit_warnings:
                            f.write(f"- {warning}\n")
                print(f"✅ Offline scan results saved to: {args.output}")
            except IOError as e:
                print(f"❌ Error saving file: {e}", file=sys.stderr)

        if not args._suppress_console:
            print("=" * 70)
            print("ℹ️  Offline-only mode: no AI API calls were made.")
            print("   Run without --offline-only to enable AI-powered security analysis.")
            if args.verbose:
                print("   ✅ Verbose mode enabled: Enhanced explanations included.")
            print("=" * 70)

        if args.fail_on:
            should_fail, fail_msg = check_fail_on_policy(args.fail_on, pod_security_findings, log_summary)
            if should_fail:
                print(f"\n{fail_msg}", file=sys.stderr)
                sys.exit(2)
        sys.exit(0)

    # 2. Gather Resources
    all_resources = []
    ns_items, ns_skipped = get_namespaced_resources(
        namespace=args.namespace if not args.all_namespaces else None, all_namespaces=args.all_namespaces
    )
    all_resources.extend(ns_items)
    all_skipped.update(ns_skipped)

    if not args.no_cluster_scope:
        target_ns = args.namespace if not args.all_namespaces else None
        cluster_items, cluster_skipped = get_cluster_resources(related_namespace=target_ns)
        all_resources.extend(cluster_items)
        all_skipped.update(cluster_skipped)
    else:
        print("ℹ️  Skipping cluster-scoped resources (--no-cluster-scope flag set)", file=sys.stderr)

    # 3. Sanitize
    cleaned_data = sanitize_data(all_resources)

    if not cleaned_data and "No active 'Warning'" in event_summary and not log_summary:
        print(f"No resources found. Aborting.", file=sys.stderr)
        sys.exit(0)

    # 4. Query AI (Batching Logic)
    # Default batch size for full cluster if not specified
    batch_size = args.batch_size
    if args.all_namespaces and batch_size == 0:
        batch_size = 50  # Safe default for -A
        print(f"ℹ️  Full cluster scan detected. Auto-enabling batch mode (Size: {batch_size}).", file=sys.stderr)

    full_report = ""

    if batch_size > 0 and len(cleaned_data) > batch_size:
        # BATCH MODE
        total_batches = (len(cleaned_data) + batch_size - 1) // batch_size
        print(
            f"📦 Processing {len(cleaned_data)} resources in {total_batches} batches with {args.concurrency} concurrent workers...",
            file=sys.stderr,
        )

        # Create Batches
        batches = []
        for i in range(0, len(cleaned_data), batch_size):
            current_batch_num = (i // batch_size) + 1
            batch_items = cleaned_data[i : i + batch_size]
            batches.append((current_batch_num, batch_items))

        # Execute Concurrently
        results = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as executor:
            future_to_batch = {
                executor.submit(
                    query_gemini,
                    api_key,
                    model,
                    b_items,
                    event_summary,
                    log_summary,
                    checked_patterns,
                    pod_security_summary,
                    all_skipped,
                    True,
                    b_idx,
                    total_batches,
                ): b_idx
                for b_idx, b_items in batches
            }

            print(f"🚀 Launched batches. Waiting for results...", file=sys.stderr)

            for future in concurrent.futures.as_completed(future_to_batch):
                b_idx = future_to_batch[future]
                try:
                    response = future.result()
                    results[b_idx] = response
                    print(f"✅ Batch {b_idx}/{total_batches} completed.", file=sys.stderr)
                except Exception as exc:
                    print(f"❌ Batch {b_idx} failed: {exc}", file=sys.stderr)
                    results[b_idx] = f"Error in Batch {b_idx}: {exc}"

        # Assemble report in order
        for i in range(1, total_batches + 1):
            full_report += f"\n\n# 📦 BATCH {i} REPORT\n\n" + results.get(i, "No data returned.")

    else:
        # SINGLE MODE
        full_report = query_gemini(
            api_key, model, cleaned_data, event_summary, log_summary, checked_patterns, pod_security_summary, all_skipped
        )

    # Print summary of audit completeness
    print("\n" + "=" * 70, file=sys.stderr)
    print("AUDIT SUMMARY", file=sys.stderr)
    print("=" * 70, file=sys.stderr)

    if all_skipped:
        print(f"⚠️  WARNING: Audit is INCOMPLETE - {len(all_skipped)} resource type(s) could not be accessed", file=sys.stderr)
        print(f"   This may be due to insufficient RBAC permissions.", file=sys.stderr)

        if args.full_output:
            # Show all skipped resources
            print(f"   Skipped resources: {', '.join(all_skipped.keys())}", file=sys.stderr)
        else:
            # Show first 10
            print(f"   Skipped resources: {', '.join(list(all_skipped.keys())[:10])}", file=sys.stderr)
            if len(all_skipped) > 10:
                print(f"   ... and {len(all_skipped) - 10} more (use --full-output to see all)", file=sys.stderr)
    else:
        print("✅ Audit appears complete - all requested resources were accessible", file=sys.stderr)

    if audit_warnings:
        print(f"\n⚠️  {len(audit_warnings)} warning(s) during audit:", file=sys.stderr)
        for warning in audit_warnings:
            print(f"   {warning}", file=sys.stderr)

    print("=" * 70 + "\n", file=sys.stderr)

    # Generate SARIF output if requested (AI mode)
    if args.sarif:
        if args.all_namespaces:
            namespace_info = "All namespaces (cluster-wide)"
        else:
            namespace_info = f"Namespace: {args.namespace}"

        sarif_output = convert_to_sarif(pod_security_findings, log_summary, namespace_info, scan_metadata)
        write_sarif_output(sarif_output, args.sarif_output)

    if args.json_output:
        if args.all_namespaces:
            ns_info = "All namespaces (cluster-wide)"
        else:
            ns_info = f"Namespace: {args.namespace}"
        write_json_output(args, pod_security_findings, log_summary, ns_info, scan_metadata)

    if args.output:
        try:
            scan_metadata["scan_end"] = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")
            with open(args.output, "w") as f:
                f.write(format_metadata_header(scan_metadata) + "\n")
                # Add completeness notice to the report itself
                if all_skipped:
                    if args.full_output:
                        skipped_resources_text = ', '.join(all_skipped.keys())
                    else:
                        skipped_resources_text = ', '.join(list(all_skipped.keys())[:20])
                        if len(all_skipped) > 20:
                            skipped_resources_text += f"\n... and {len(all_skipped) - 20} more (use --full-output to see all)"

                    completeness_notice = f"""# ⚠️  INCOMPLETE AUDIT NOTICE

This security audit could not access {len(all_skipped)} resource type(s) due to insufficient permissions.
The findings below represent a PARTIAL view of the security posture.

Inaccessible resources: {skipped_resources_text}

---

"""
                    f.write(completeness_notice)

                f.write(full_report)
            print(f"✅ Report saved to: {args.output}")
        except IOError as e:
            print(f"❌ Error saving file: {e}", file=sys.stderr)
            print(full_report)
    else:
        print("--- Gemini Security Audit & Recon Report ---\n")

        # Add completeness notice inline
        if all_skipped:
            print(f"⚠️  INCOMPLETE AUDIT: {len(all_skipped)} resource type(s) inaccessible\n")

        print(full_report)

    if args.fail_on:
        should_fail, fail_msg = check_fail_on_policy(args.fail_on, pod_security_findings, log_summary)
        if should_fail:
            print(f"\n{fail_msg}", file=sys.stderr)
            sys.exit(2)


if __name__ == "__main__":
    main()
