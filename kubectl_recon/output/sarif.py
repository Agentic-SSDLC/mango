"""SARIF output conversion for CI/CD integration."""

import json
import re
import sys
from datetime import datetime, timezone

from kubectl_recon.compliance import COMPLIANCE_MAP
from kubectl_recon.constants import VERSION
from kubectl_recon.exploitability import EXPLOITABILITY_MAP
from kubectl_recon.output.classify import classify_finding, parse_finding_location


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
        "IMPORTANT": "error",
        "MODERATE": "warning",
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
                        "rules": [],
                    }
                },
                "results": [],
                "properties": {
                    "namespace": namespace_info,
                    "scanDate": datetime.now(tz=timezone.utc).isoformat().replace("+00:00", "Z"),
                    **({"scanMetadata": scan_metadata} if scan_metadata else {}),
                },
            }
        ],
    }

    # Define rules (check types)
    rules = {
        "K8S-SEC-001": {
            "id": "K8S-SEC-001",
            "name": "PrivilegedContainer",
            "shortDescription": {"text": "Privileged Container Detected"},
            "fullDescription": {
                "text": "Container runs with privileged flag, granting access to all host devices and bypassing security controls."
            },
            "help": {
                "text": "Remove privileged: true from container securityContext. Use specific capabilities instead."
            },
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "container", "privilege-escalation"]},
        },
        "K8S-SEC-002": {
            "id": "K8S-SEC-002",
            "name": "HostNetworkAccess",
            "shortDescription": {"text": "Host Network Access"},
            "fullDescription": {"text": "Pod uses host network namespace, allowing access to host's network stack."},
            "help": {"text": "Remove hostNetwork: true. Use Service type LoadBalancer or Ingress instead."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "network", "host-access"]},
        },
        "K8S-SEC-003": {
            "id": "K8S-SEC-003",
            "name": "HostPIDAccess",
            "shortDescription": {"text": "Host PID Namespace Access"},
            "fullDescription": {"text": "Pod can see and manipulate all host processes."},
            "help": {"text": "Remove hostPID: true unless absolutely necessary for monitoring/debugging."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "host-access", "process"]},
        },
        "K8S-SEC-004": {
            "id": "K8S-SEC-004",
            "name": "RunningAsRoot",
            "shortDescription": {"text": "Container Running as Root"},
            "fullDescription": {"text": "Container runs as root user (UID 0), increasing impact of compromise."},
            "help": {"text": "Set runAsUser to non-zero value. Use runAsNonRoot: true."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "container", "privilege"]},
        },
        "K8S-SEC-005": {
            "id": "K8S-SEC-005",
            "name": "PrivilegeEscalation",
            "shortDescription": {"text": "Privilege Escalation Allowed"},
            "fullDescription": {"text": "Container allows privilege escalation via setuid binaries."},
            "help": {"text": "Set allowPrivilegeEscalation: false explicitly."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "privilege-escalation"]},
        },
        "K8S-SEC-006": {
            "id": "K8S-SEC-006",
            "name": "SensitiveHostPath",
            "shortDescription": {"text": "Sensitive Host Path Mount"},
            "fullDescription": {"text": "Container mounts sensitive host path (/, /etc, /var, Docker socket, etc.)."},
            "help": {"text": "Remove hostPath mount or use Persistent Volumes instead."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "host-access", "volume"]},
        },
        "K8S-SEC-007": {
            "id": "K8S-SEC-007",
            "name": "LatestTag",
            "shortDescription": {"text": "Using :latest Image Tag"},
            "fullDescription": {
                "text": "Container image uses :latest tag or no tag, leading to unpredictable deployments."
            },
            "help": {"text": "Pin image to specific version tag or digest (e.g., image:v1.2.3@sha256:...)."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "image", "supply-chain"]},
        },
        "K8S-SEC-008": {
            "id": "K8S-SEC-008",
            "name": "NoResourceLimits",
            "shortDescription": {"text": "Missing Resource Limits"},
            "fullDescription": {"text": "Container has no resource limits, allowing unlimited CPU/memory consumption."},
            "help": {"text": "Add resources.limits with memory and cpu values."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["reliability", "resources"]},
        },
        "K8S-SEC-009": {
            "id": "K8S-SEC-009",
            "name": "SecretInEnvVar",
            "shortDescription": {"text": "Secret in Environment Variable"},
            "fullDescription": {"text": "Secret mounted as environment variable (less secure than volume mount)."},
            "help": {"text": "Mount secrets as volumes instead of environment variables."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "secrets"]},
        },
        "K8S-SEC-010": {
            "id": "K8S-SEC-010",
            "name": "LogSecretExposure",
            "shortDescription": {"text": "Secrets Detected in Logs"},
            "fullDescription": {"text": "Sensitive credentials, API keys, or tokens detected in pod logs."},
            "help": {
                "text": "Remove credential logging. Use secret management systems. Rotate exposed credentials immediately."
            },
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "secrets", "data-exposure"]},
        },
        "K8S-SEC-011": {
            "id": "K8S-SEC-011",
            "name": "MissingNetworkPolicy",
            "shortDescription": {"text": "Missing Network Policy"},
            "fullDescription": {
                "text": "Namespace has no NetworkPolicies or pods are not covered by any policy, allowing unrestricted network traffic."
            },
            "help": {
                "text": "Create NetworkPolicies to restrict ingress and egress traffic. Start with a default-deny policy."
            },
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "network", "segmentation"]},
        },
        "K8S-SEC-012": {
            "id": "K8S-SEC-012",
            "name": "PermissiveSCC",
            "shortDescription": {"text": "Permissive Security Context Constraint (OpenShift)"},
            "fullDescription": {
                "text": "Pod is running under a permissive OpenShift SCC that grants elevated privileges."
            },
            "help": {"text": "Use restricted or restricted-v2 SCC. Avoid privileged, anyuid, and hostaccess SCCs."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "openshift", "scc"]},
        },
        "K8S-SEC-013": {
            "id": "K8S-SEC-013",
            "name": "WeakPodSecurityAdmission",
            "shortDescription": {"text": "Weak Pod Security Admission"},
            "fullDescription": {
                "text": "Namespace PSA enforce label is missing, set to privileged, or set to baseline instead of restricted."
            },
            "help": {"text": "Set pod-security.kubernetes.io/enforce to 'restricted' on the namespace."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "admission", "namespace"]},
        },
        "K8S-SEC-014": {
            "id": "K8S-SEC-014",
            "name": "InsecurePullPolicy",
            "shortDescription": {"text": "Insecure Image Pull Policy"},
            "fullDescription": {"text": "Container image pull policy may allow stale or unverified images to run."},
            "help": {
                "text": "Use imagePullPolicy: Always with digest-pinned images, or IfNotPresent only with immutable tags."
            },
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "image", "supply-chain"]},
        },
        "K8S-SEC-015": {
            "id": "K8S-SEC-015",
            "name": "OverpermissionedOperatorSA",
            "shortDescription": {"text": "Overpermissioned Operator Service Account"},
            "fullDescription": {
                "text": "Operator service account has dangerous permissions such as cluster-wide secret access, wildcard resources, or pod exec."
            },
            "help": {
                "text": "Restrict operator RBAC to only the resources and verbs it needs. Avoid wildcard permissions and cluster-wide secret access."
            },
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "operator", "rbac"]},
        },
        "K8S-SEC-016": {
            "id": "K8S-SEC-016",
            "name": "OperatorRBACManipulation",
            "shortDescription": {"text": "Operator Can Manipulate RBAC"},
            "fullDescription": {
                "text": "Operator service account can create or modify ClusterRoles and ClusterRoleBindings, enabling privilege escalation."
            },
            "help": {
                "text": "Restrict RBAC manipulation permissions. Use resourceNames to limit which roles the operator can manage."
            },
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "operator", "rbac", "privilege-escalation"]},
        },
        "K8S-SEC-017": {
            "id": "K8S-SEC-017",
            "name": "ClusterScopedCRD",
            "shortDescription": {"text": "Operator Owns Cluster-Scoped CRDs"},
            "fullDescription": {
                "text": "Operator manages cluster-scoped Custom Resource Definitions, giving it cluster-wide impact through CRD instances."
            },
            "help": {
                "text": "Prefer namespaced CRDs where possible. Review cluster-scoped CRD permissions and who can create instances."
            },
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "operator", "crd"]},
        },
        "K8S-SEC-018": {
            "id": "K8S-SEC-018",
            "name": "OperatorRBACDrift",
            "shortDescription": {"text": "Operator RBAC Drift Detected"},
            "fullDescription": {
                "text": "Operator has RBAC permissions in the cluster that exceed what is declared in its ClusterServiceVersion (CSV). This may indicate permission creep across upgrades."
            },
            "help": {
                "text": "Audit operator RBAC against CSV declarations. Remove undeclared permissions or update the CSV."
            },
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "operator", "rbac", "compliance"]},
        },
        "K8S-SEC-019": {
            "id": "K8S-SEC-019",
            "name": "AutomaticInstallPlan",
            "shortDescription": {"text": "Automatic Operator Install Plan Approval"},
            "fullDescription": {
                "text": "OLM subscription uses Automatic install plan approval, meaning operator upgrades deploy without human review."
            },
            "help": {
                "text": "Set installPlanApproval to Manual for production operators to prevent untrusted code from auto-deploying."
            },
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "operator", "supply-chain"]},
        },
        "K8S-SEC-030": {
            "id": "K8S-SEC-030",
            "name": "OverpermissionedServiceAccount",
            "shortDescription": {"text": "Overpermissioned Service Account"},
            "fullDescription": {
                "text": "Service account has dangerous permissions such as cluster-wide secret access, wildcard resources, or pod exec."
            },
            "help": {
                "text": "Restrict SA RBAC to only required resources and verbs. Avoid cluster-wide secret access and wildcard permissions."
            },
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "rbac", "service-account"]},
        },
        "K8S-SEC-031": {
            "id": "K8S-SEC-031",
            "name": "ClusterAdminBinding",
            "shortDescription": {"text": "Cluster-Admin Role Binding"},
            "fullDescription": {
                "text": "Service account or user is bound to the cluster-admin ClusterRole, granting full cluster access."
            },
            "help": {"text": "Remove cluster-admin bindings. Create scoped roles with only the permissions needed."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "rbac", "privilege-escalation"]},
        },
        "K8S-SEC-032": {
            "id": "K8S-SEC-032",
            "name": "WildcardRBACRole",
            "shortDescription": {"text": "Wildcard RBAC Permissions"},
            "fullDescription": {
                "text": "Role or ClusterRole uses wildcard (*) for resources or verbs, granting overly broad access."
            },
            "help": {"text": "Replace wildcard permissions with explicit resource and verb lists."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "rbac"]},
        },
        "K8S-SEC-033": {
            "id": "K8S-SEC-033",
            "name": "EscalationPermissions",
            "shortDescription": {"text": "RBAC Escalation Permissions"},
            "fullDescription": {
                "text": "Service account has bind, impersonate, or escalate verbs allowing RBAC privilege escalation."
            },
            "help": {"text": "Remove bind, impersonate, and escalate permissions unless absolutely required."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "rbac", "privilege-escalation"]},
        },
        "K8S-SEC-020": {
            "id": "K8S-SEC-020",
            "name": "MetadataServiceAccessible",
            "shortDescription": {"text": "Cloud Metadata Service Accessible"},
            "fullDescription": {
                "text": "Cloud provider metadata endpoint (169.254.169.254) is reachable from within the pod, potentially exposing IAM credentials."
            },
            "help": {
                "text": "Block metadata service access via NetworkPolicy egress rules or instance metadata service v2 (IMDSv2)."
            },
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "cloud", "active-recon"]},
        },
        "K8S-SEC-021": {
            "id": "K8S-SEC-021",
            "name": "WeakInternalTLS",
            "shortDescription": {"text": "Weak Internal TLS Configuration"},
            "fullDescription": {
                "text": "Internal service has expired certificates, weak cipher suites, or does not enforce mutual TLS."
            },
            "help": {
                "text": "Rotate expired certificates. Configure strong cipher suites. Enable mTLS via service mesh."
            },
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "tls", "active-recon"]},
        },
        "K8S-SEC-022": {
            "id": "K8S-SEC-022",
            "name": "NetworkPolicyBypass",
            "shortDescription": {"text": "NetworkPolicy Not Enforced"},
            "fullDescription": {
                "text": "Connection succeeded to a service that NetworkPolicies should block, indicating policies are not enforced."
            },
            "help": {"text": "Verify CNI plugin supports NetworkPolicies. Check policy selectors match target pods."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "network", "active-recon"]},
        },
        "K8S-SEC-023": {
            "id": "K8S-SEC-023",
            "name": "ExcessiveServiceAccountPermissions",
            "shortDescription": {"text": "Excessive SA Token Permissions"},
            "fullDescription": {"text": "Pod's mounted service account token has more API access than expected."},
            "help": {
                "text": "Use dedicated service accounts with minimal RBAC. Disable automountServiceAccountToken where not needed."
            },
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "rbac", "active-recon"]},
        },
        "K8S-SEC-024": {
            "id": "K8S-SEC-024",
            "name": "CrossNamespaceAccess",
            "shortDescription": {"text": "Cross-Namespace Service Access"},
            "fullDescription": {
                "text": "Pod can reach services in other namespaces, indicating insufficient network segmentation."
            },
            "help": {"text": "Implement NetworkPolicies to restrict cross-namespace traffic."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "network", "active-recon"]},
        },
        "K8S-SEC-025": {
            "id": "K8S-SEC-025",
            "name": "PlaintextInternalService",
            "shortDescription": {"text": "Plaintext Internal Service"},
            "fullDescription": {"text": "Internal service accepts unencrypted HTTP connections."},
            "help": {"text": "Enable TLS on all internal services. Use service mesh for automatic mTLS."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "tls", "active-recon"]},
        },
        "K8S-SEC-026": {
            "id": "K8S-SEC-026",
            "name": "KubeletAPIAccessible",
            "shortDescription": {"text": "Kubelet API Accessible"},
            "fullDescription": {"text": "Kubelet API (port 10250/10255) is reachable from within the pod."},
            "help": {"text": "Restrict kubelet API access via firewall rules or NetworkPolicies."},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "infrastructure", "active-recon"]},
        },
        "K8S-SEC-027": {
            "id": "K8S-SEC-027",
            "name": "UnrestrictedEgress",
            "shortDescription": {"text": "Unrestricted Internet Egress"},
            "fullDescription": {"text": "Pod has unrestricted outbound internet access, enabling data exfiltration."},
            "help": {"text": "Implement egress NetworkPolicies to restrict outbound traffic to required destinations."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "network", "active-recon"]},
        },
        "K8S-SEC-028": {
            "id": "K8S-SEC-028",
            "name": "SidecarBypass",
            "shortDescription": {"text": "Service Mesh Sidecar Bypass"},
            "fullDescription": {"text": "Traffic can bypass the service mesh proxy by connecting directly to pod IPs."},
            "help": {"text": "Configure mesh to enforce strict mTLS and block direct pod-to-pod traffic."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "mesh", "active-recon"]},
        },
        "K8S-SEC-029": {
            "id": "K8S-SEC-029",
            "name": "OperatorCRDExposure",
            "shortDescription": {"text": "Operator CRD Accessible"},
            "fullDescription": {"text": "Operator CRDs are readable or writable from an unauthorized context."},
            "help": {"text": "Restrict CRD access via RBAC to only authorized service accounts."},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "operator", "active-recon"]},
        },
    }

    for rule_id, rule in rules.items():
        if rule_id in COMPLIANCE_MAP:
            rule["properties"]["compliance"] = COMPLIANCE_MAP[rule_id]
        if rule_id in EXPLOITABILITY_MAP:
            exp = EXPLOITABILITY_MAP[rule_id]
            rule["properties"]["exploitability"] = {
                "perspectives": exp["perspectives"],
                "prerequisite": exp["prerequisite"],
                "exploit_position": exp["exploit_position"],
            }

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
                    "message": {"text": message},
                    "locations": [
                        {
                            "logicalLocations": [
                                {
                                    "name": f"{namespace}/{pod}",
                                    "fullyQualifiedName": f"{namespace}/{pod}" + (f"/{container}" if container else ""),
                                    "kind": "resource",
                                }
                            ]
                        }
                    ],
                    "properties": {"namespace": namespace, "pod": pod, "severity": severity},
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
                        "message": {"text": f"Sensitive patterns detected in logs: {patterns}"},
                        "locations": [
                            {
                                "logicalLocations": [
                                    {
                                        "name": f"{namespace}/{pod}",
                                        "fullyQualifiedName": f"{namespace}/{pod}",
                                        "kind": "resource",
                                    }
                                ]
                            }
                        ],
                        "properties": {
                            "namespace": namespace,
                            "pod": pod,
                            "patterns": patterns,
                            "severity": "CRITICAL",
                        },
                    }

                    sarif["runs"][0]["results"].append(result)

    return sarif


def write_sarif_output(sarif_data, sarif_output_file=None):
    """Write SARIF output to file or stdout."""
    if sarif_output_file:
        try:
            with open(sarif_output_file, "w") as f:
                json.dump(sarif_data, f, indent=2)
            print(f"✅ SARIF report saved to: {sarif_output_file}", file=sys.stderr)
            print(f"   Total findings: {len(sarif_data['runs'][0]['results'])}", file=sys.stderr)
        except OSError as e:
            print(f"❌ Error saving SARIF file: {e}", file=sys.stderr)
    else:
        print(json.dumps(sarif_data, indent=2))
