"""Hypothesis-driven investigation -- generate ranked investigation actions from scan findings."""

HYPOTHESIS_TEMPLATES = [
    {
        "id": "H-001",
        "name": "Operator CR Privilege Escalation",
        "trigger": lambda ctx: (
            ctx.get("operator")
            and ctx["operator"].get("blast_radius") in ("CRITICAL", "IMPORTANT")
            and any(r in ctx["rule_ids"] for r in ("K8S-SEC-040", "K8S-SEC-041", "K8S-SEC-042", "K8S-SEC-043"))
        ),
        "realistic_impact": "CRITICAL -- any user with CR create permissions inherits the operator's elevated SA",
        "description": (
            "The operator's CRD has fields that control pod security settings. "
            "Creating a CR with privileged=true or a hostPath mount causes the operator "
            "to deploy a dangerous workload using its own SA -- which may be cluster-admin."
        ),
        "test_actions": [
            "Call test_operator_escalation(operator_name) to map which SAs on exposed pods can create CRs",
            "Call prove_exploit(operator_name, dry_run=True) to preview the exploitation chain",
            "If user approves, call prove_exploit(operator_name, dry_run=False) to demonstrate and capture evidence",
        ],
        "priority": 1,
    },
    {
        "id": "H-002",
        "name": "Exposed Pod to Cluster Compromise",
        "trigger": lambda ctx: (
            any(r in ctx["rule_ids"] for r in ("K8S-SEC-047",))
            and any(r in ctx["rule_ids"] for r in ("K8S-SEC-031", "K8S-SEC-032"))
        ),
        "realistic_impact": "CRITICAL -- external attacker reaches cluster-admin in 3 steps",
        "description": (
            "A pod reachable via Route/Ingress/NodePort mounts an SA that can create "
            "operator CRs. The operator has cluster-admin. Chain: compromise exposed pod -> "
            "steal SA token -> create malicious CR -> operator grants cluster-admin access."
        ),
        "test_actions": [
            "Call test_operator_escalation(operator_name) to confirm the full SA -> CR -> operator chain",
            "Call active_recon(namespace) to test network reachability from inside the cluster",
            "Call verify(findings_json) on the cluster-admin binding to confirm it's active at runtime",
        ],
        "priority": 1,
    },
    {
        "id": "H-003",
        "name": "Container Escape to Node",
        "trigger": lambda ctx: "K8S-SEC-001" in ctx["rule_ids"] and "K8S-SEC-006" in ctx["rule_ids"],
        "realistic_impact": "CRITICAL -- chroot /host gives full root on the node, no exploit needed",
        "description": (
            "A privileged container with host filesystem mounted at / can escape with a single "
            "command. This is the highest-reliability container escape -- it works 100% of the time "
            "and requires no kernel exploits or CVEs."
        ),
        "test_actions": [
            "Call verify(findings_json) on the privileged and hostPath findings to confirm at runtime",
            "Check if this pod is externally reachable (if so, it's a direct external -> node root path)",
        ],
        "priority": 1,
    },
    {
        "id": "H-004",
        "name": "RBAC Self-Escalation to Cluster Admin",
        "trigger": lambda ctx: "K8S-SEC-033" in ctx["rule_ids"],
        "realistic_impact": "CRITICAL -- SA can grant itself any permission including cluster-admin",
        "description": (
            "A service account has bind, escalate, or impersonate verbs. It can create a "
            "ClusterRoleBinding granting itself cluster-admin. If any pod using this SA is "
            "compromised, the attacker immediately has full cluster control."
        ),
        "test_actions": [
            "Call verify(findings_json) to confirm the escalation verbs are active",
            "Check which pods mount this SA and whether any are externally reachable",
        ],
        "priority": 1,
    },
    {
        "id": "H-005",
        "name": "Kubelet API Node Takeover",
        "trigger": lambda ctx: "K8S-SEC-026" in ctx["rule_ids"],
        "realistic_impact": "CRITICAL -- exec into any pod on the node, steal all SA tokens",
        "description": (
            "The kubelet API on port 10250 is accessible from pods. An attacker can list all "
            "pods on the node and exec into any of them -- including system pods with "
            "powerful SAs. This bypasses all RBAC and namespace isolation."
        ),
        "test_actions": [
            "This was already confirmed by active_recon -- the finding is CONFIRMED",
            "Document which node IPs are accessible and the potential blast radius",
        ],
        "priority": 2,
    },
    {
        "id": "H-006",
        "name": "Cloud IAM Credential Theft",
        "trigger": lambda ctx: "K8S-SEC-020" in ctx["rule_ids"],
        "realistic_impact": "CRITICAL -- cloud credentials enable lateral movement beyond the cluster",
        "description": (
            "Pods can reach the cloud metadata service. On AWS/GCP/Azure this returns "
            "temporary IAM credentials attached to the node role. These credentials often "
            "have access to S3 buckets, databases, and other cloud services."
        ),
        "test_actions": [
            "This was already confirmed by active_recon -- the finding is CONFIRMED",
            "Document the cloud provider and note that IAM role permissions should be audited separately",
        ],
        "priority": 2,
    },
    {
        "id": "H-007",
        "name": "Network Sniffing via Host Network",
        "trigger": lambda ctx: "K8S-SEC-002" in ctx["rule_ids"],
        "realistic_impact": "HIGH -- intercept all traffic on the node including other pods' credentials",
        "description": (
            "A pod with hostNetwork shares the node's network stack. An attacker can run "
            "tcpdump to capture all traffic from other pods on the same node, including "
            "unencrypted database connections, API tokens, and internal service calls."
        ),
        "test_actions": [
            "Call verify(findings_json) to confirm hostNetwork is active at runtime",
            "Check if the pod also has hostPID (enables reading /proc/*/environ for credentials)",
        ],
        "priority": 2,
    },
    {
        "id": "H-008",
        "name": "Operator Config Injection",
        "trigger": lambda ctx: any(r in ctx["rule_ids"] for r in ("K8S-SEC-045", "K8S-SEC-046")),
        "realistic_impact": "HIGH -- alter operator behavior by modifying its config/secrets",
        "description": (
            "Non-operator SAs can modify ConfigMaps or Secrets the operator reads. "
            "Modifying operator config can change watched namespaces, image sources, "
            "credential endpoints, or feature flags -- redirecting operator behavior."
        ),
        "test_actions": [
            "Call test_operator_escalation(operator_name) to identify exactly which SAs have this access",
            "Check if any are on exposed pods (compounds external access with config injection)",
        ],
        "priority": 3,
    },
    {
        "id": "H-009",
        "name": "Secret Exfiltration via Egress",
        "trigger": lambda ctx: (
            any(r in ctx["rule_ids"] for r in ("K8S-SEC-030", "K8S-SEC-031")) and "K8S-SEC-011" in ctx["rule_ids"]
        ),
        "realistic_impact": "HIGH -- read cluster secrets and send them to an attacker-controlled server",
        "description": (
            "An overpermissioned SA with no NetworkPolicies blocking egress can read secrets "
            "and exfiltrate them. No network segmentation means the attacker's traffic "
            "blends with legitimate outbound connections."
        ),
        "test_actions": [
            "Call active_recon(namespace) to test actual egress capability and confirm no NetworkPolicies",
            "Call verify(findings_json) on the SA permission findings",
        ],
        "priority": 3,
    },
    {
        "id": "H-010",
        "name": "Operator Supply Chain Compromise",
        "trigger": lambda ctx: ctx.get("operator") and "K8S-SEC-019" in ctx["rule_ids"],
        "realistic_impact": "CRITICAL -- backdoored operator update auto-deploys without review",
        "description": (
            "The operator uses automatic InstallPlan approval. A compromised catalog source "
            "or operator build pipeline can push a malicious update that deploys automatically. "
            "The backdoored operator runs with all its existing RBAC permissions."
        ),
        "test_actions": [
            "Verify the installPlanApproval setting in the Subscription spec",
            "Check the catalog source -- is it a trusted Red Hat catalog or a custom/community source?",
        ],
        "priority": 3,
    },
    {
        "id": "H-011",
        "name": "DNS Name Squatting for Traffic Interception",
        "trigger": lambda ctx: any(r in ctx["rule_ids"] for r in ("K8S-SEC-054",)),
        "realistic_impact": "HIGH -- attacker intercepts operator traffic by creating a service with a matching short name",
        "description": (
            "A pod references a service by short DNS name and no service with that name exists "
            "in the pod's namespace. An attacker who can create Services in the namespace can "
            "intercept all traffic to that service by creating one with the matching name."
        ),
        "test_actions": [
            "Check which pods use short DNS names and what services they reference",
            "Verify whether the calling pod's SA or any user can create Services in the namespace",
            "If exploitable: attacker creates Service -> DNS resolves to attacker's endpoint -> traffic intercepted",
        ],
        "priority": 2,
    },
]


def generate_hypotheses(findings, operator_info=None, log_exposures=None, attack_paths=None):
    """Generate ranked investigation hypotheses from scan findings.

    Returns list of hypothesis dicts sorted by priority.
    """
    rule_ids = {f.get("rule_id", "") for f in findings}

    ctx = {
        "rule_ids": rule_ids,
        "findings": findings,
        "operator": operator_info,
        "log_exposures": log_exposures or [],
        "attack_paths": attack_paths or [],
    }

    triggered = []
    for template in HYPOTHESIS_TEMPLATES:
        try:
            if template["trigger"](ctx):
                triggered_rules = sorted({f.get("rule_id", "") for f in findings if f.get("rule_id") in rule_ids})
                triggered.append(
                    {
                        "id": template["id"],
                        "name": template["name"],
                        "description": template["description"],
                        "realistic_impact": template["realistic_impact"],
                        "test_actions": template["test_actions"],
                        "priority": template["priority"],
                        "triggered_by": triggered_rules,
                    }
                )
        except Exception:
            continue

    triggered.sort(key=lambda h: h["priority"])
    return triggered


def format_hypotheses_for_agent(hypotheses):
    """Format hypotheses as a markdown investigation plan for the agent."""
    if not hypotheses:
        return "\n## Investigation Hypotheses\n\nNo high-priority investigation hypotheses identified.\n"

    lines = []
    lines.append("\n## Investigation Hypotheses")
    lines.append("")
    lines.append("Based on the scan findings, investigate these attack scenarios in order.")
    lines.append("Each has specific tool calls to make. Stop when you have sufficient evidence.")
    lines.append("")

    for h in hypotheses:
        priority_label = {1: "INVESTIGATE FIRST", 2: "HIGH VALUE", 3: "WORTH TESTING"}.get(h["priority"], "REVIEW")

        lines.append(f"### [{priority_label}] {h['name']}")
        lines.append(f"**Impact:** {h['realistic_impact']}")
        lines.append(f"**Why:** {h['description']}")
        lines.append("**Actions:**")
        for i, action in enumerate(h["test_actions"], 1):
            lines.append(f"  {i}. {action}")
        lines.append("")

    lines.append("### Your Own Hypotheses")
    lines.append("The above are auto-detected patterns. You should also formulate your own")
    lines.append("hypotheses based on the specific resources, technologies, and configurations")
    lines.append("you see in the scan data. Look for:")
    lines.append("- Unusual RBAC bindings or cross-namespace access patterns not covered above")
    lines.append("- Technology-specific risks (e.g., PromQL injection for Prometheus operators,")
    lines.append("  backup exfiltration for database operators, webhook bypass for admission controllers)")
    lines.append("- Combinations of findings that create novel attack chains")
    lines.append("- Operator-specific behavior you can infer from CRD schemas, env vars, or mounted configs")
    lines.append("- Anything that looks wrong but doesn't match a known rule")
    lines.append("")

    lines.append("### When to Stop")
    lines.append("- You have 2-3 CONFIRMED CRITICAL findings with evidence")
    lines.append("- The attack chain from external access to cluster compromise is demonstrated")
    lines.append("- Additional investigation would not change the risk assessment")
    lines.append("")

    return "\n".join(lines)
