"""Attack path chaining — correlate findings into exploitation sequences."""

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
        "risk": "IMPORTANT",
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
        "risk": "IMPORTANT",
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
    {
        "name": "Exposed Pod to CR Privilege Escalation",
        "requires_any_combo": [("K8S-SEC-047", "K8S-SEC-040"), ("K8S-SEC-047", "K8S-SEC-031")],
        "risk": "CRITICAL",
        "impact": "External attacker escalates to operator-level privileges via CR creation — full cluster compromise if operator has cluster-admin",
        "steps_template": [
            "Compromise externally-exposed pod {pod} via web vulnerability or service exploit",
            "Extract mounted SA token from /var/run/secrets/kubernetes.io/serviceaccount/token",
            "Use SA token to create malicious CR for the operator's CRD",
            "Operator reconciles CR with its elevated SA, creating privileged resources",
            "Attacker gains operator-level access — container escape or cluster-admin",
        ],
    },
    {
        "name": "CR-Driven Container Escape",
        "requires_any_combo": [("K8S-SEC-040", "K8S-SEC-001"), ("K8S-SEC-043", "K8S-SEC-006")],
        "risk": "CRITICAL",
        "impact": "CR creation triggers operator to deploy privileged pod with host access — node compromise",
        "steps_template": [
            "Create CR with security-sensitive fields (privileged, hostPath)",
            "Operator creates pod with requested security settings using its elevated SA",
            "Privileged pod escapes container isolation",
            "Attacker gains root on the node via operator-mediated deployment",
        ],
    },
    {
        "name": "Operator Config Injection to RBAC Manipulation",
        "requires_any_combo": [("K8S-SEC-045", "K8S-SEC-016"), ("K8S-SEC-046", "K8S-SEC-016")],
        "risk": "CRITICAL",
        "impact": "Attacker modifies operator config, operator modifies RBAC — persistent cluster access",
        "steps_template": [
            "Modify operator ConfigMap/Secret using compromised SA in {namespace}",
            "Operator reads modified config and changes its behavior",
            "Operator uses its RBAC manipulation permissions to create new bindings",
            "Attacker achieves persistent cluster access through operator-mediated RBAC changes",
        ],
    },
    {
        "name": "Entrypoint to Operator SA Token Theft",
        "requires_any_combo": [("K8S-SEC-047", "K8S-SEC-015")],
        "risk": "CRITICAL",
        "impact": "External attacker steals operator's elevated SA token — inherits all operator permissions",
        "steps_template": [
            "Compromise externally-exposed pod in operator namespace",
            "Use pod exec access to connect to operator pod",
            "Read operator SA token from /var/run/secrets/kubernetes.io/serviceaccount/token",
            "Attacker inherits operator's full RBAC permissions including cluster-admin or wildcard access",
        ],
    },
    {
        "name": "Persistent Cluster Access via RBAC Backdoor",
        "requires_any_combo": [("K8S-SEC-056",), ("K8S-SEC-056", "K8S-SEC-031")],
        "risk": "CRITICAL",
        "impact": "Attacker establishes persistent cluster-admin access that survives pod restart and operator uninstall",
        "steps_template": [
            "Compromise operator pod or extract SA token in {namespace}",
            "Use SA permissions to create backdoor ClusterRoleBinding granting cluster-admin",
            "Create new ServiceAccount in kube-system for persistent access",
            "Access persists through pod deletion, operator uninstall, and namespace cleanup",
        ],
    },
    {
        "name": "Deployment Interception via Webhook Injection",
        "requires_any_combo": [("K8S-SEC-057",)],
        "risk": "CRITICAL",
        "impact": "Attacker intercepts all future deployments via injected webhook — persistent supply chain compromise",
        "steps_template": [
            "Compromise SA with webhook creation permissions in {namespace}",
            "Register MutatingWebhookConfiguration targeting all pod creation",
            "Webhook injects sidecar container or modifies security context in every new pod",
            "All workloads across the cluster are compromised on next deployment",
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
                    paths.append(
                        {
                            "id": f"AP-{path_id:03d}",
                            "risk_score": template["risk"],
                            "title": template["name"],
                            "entry_point": pod_key,
                            "impact": template["impact"],
                            "steps": steps,
                            "findings_involved": [i for i, _ in matching],
                        }
                    )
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
                        paths.append(
                            {
                                "id": f"AP-{path_id:03d}",
                                "risk_score": template["risk"],
                                "title": template["name"],
                                "entry_point": pod_key,
                                "impact": template["impact"],
                                "steps": steps,
                                "findings_involved": involved,
                            }
                        )

            if len(combo) > 1:
                for ns, ns_rules in by_namespace.items():
                    if all(r in ns_rules for r in combo) and not any(
                        p["entry_point"].startswith(f"{ns}/") for p in paths if p["title"] == template["name"]
                    ):
                        path_id += 1
                        involved = []
                        for i, f in enumerate(findings):
                            if f.get("namespace") == ns and f.get("rule_id") in combo:
                                involved.append(i)
                        steps = [
                            {"step": si, "action": s.format(pod=f"{ns}/*", namespace=ns)}
                            for si, s in enumerate(template["steps_template"], 1)
                        ]
                        paths.append(
                            {
                                "id": f"AP-{path_id:03d}",
                                "risk_score": template["risk"],
                                "title": f"{template['name']} (namespace-level)",
                                "entry_point": f"{ns}/*",
                                "impact": template["impact"],
                                "steps": steps,
                                "findings_involved": involved[:5],
                            }
                        )

    severity_order = {"CRITICAL": 0, "IMPORTANT": 1, "MODERATE": 2, "LOW": 3}
    paths.sort(key=lambda p: (severity_order.get(p["risk_score"], 9), -len(p["steps"])))

    return paths
