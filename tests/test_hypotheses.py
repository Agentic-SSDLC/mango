"""Tests for hypothesis-driven investigation."""

from kubectl_recon.analysis.hypotheses import format_hypotheses_for_agent, generate_hypotheses


class TestGenerateHypotheses:
    def test_empty_findings(self):
        assert generate_hypotheses([]) == []

    def test_container_escape(self):
        findings = [
            {"rule_id": "K8S-SEC-001", "severity": "CRITICAL", "namespace": "ns", "pod": "p"},
            {"rule_id": "K8S-SEC-006", "severity": "CRITICAL", "namespace": "ns", "pod": "p"},
        ]
        result = generate_hypotheses(findings)
        names = [h["name"] for h in result]
        assert "Container Escape to Node" in names

    def test_operator_cr_escalation(self):
        findings = [{"rule_id": "K8S-SEC-040", "severity": "CRITICAL", "namespace": "ns", "pod": "p"}]
        operator_info = {"blast_radius": "CRITICAL", "operator_name": "test-op", "namespace": "ns"}
        result = generate_hypotheses(findings, operator_info=operator_info)
        names = [h["name"] for h in result]
        assert "Operator CR Privilege Escalation" in names

    def test_exposed_to_cluster_admin(self):
        findings = [
            {"rule_id": "K8S-SEC-047", "severity": "CRITICAL", "namespace": "ns", "pod": "p"},
            {"rule_id": "K8S-SEC-031", "severity": "CRITICAL", "namespace": "ns", "pod": "p"},
        ]
        result = generate_hypotheses(findings)
        names = [h["name"] for h in result]
        assert "Exposed Pod to Cluster Compromise" in names

    def test_rbac_self_escalation(self):
        findings = [{"rule_id": "K8S-SEC-033", "severity": "IMPORTANT", "namespace": "ns", "pod": "p"}]
        result = generate_hypotheses(findings)
        names = [h["name"] for h in result]
        assert "RBAC Self-Escalation to Cluster Admin" in names

    def test_kubelet_api(self):
        findings = [{"rule_id": "K8S-SEC-026", "severity": "CRITICAL", "namespace": "ns", "pod": "p"}]
        result = generate_hypotheses(findings)
        names = [h["name"] for h in result]
        assert "Kubelet API Node Takeover" in names

    def test_cloud_metadata(self):
        findings = [{"rule_id": "K8S-SEC-020", "severity": "CRITICAL", "namespace": "ns", "pod": "p"}]
        result = generate_hypotheses(findings)
        names = [h["name"] for h in result]
        assert "Cloud IAM Credential Theft" in names

    def test_host_network_sniffing(self):
        findings = [{"rule_id": "K8S-SEC-002", "severity": "CRITICAL", "namespace": "ns", "pod": "p"}]
        result = generate_hypotheses(findings)
        names = [h["name"] for h in result]
        assert "Network Sniffing via Host Network" in names

    def test_config_injection(self):
        findings = [{"rule_id": "K8S-SEC-045", "severity": "IMPORTANT", "namespace": "ns", "pod": "p"}]
        result = generate_hypotheses(findings)
        names = [h["name"] for h in result]
        assert "Operator Config Injection" in names

    def test_secret_exfiltration(self):
        findings = [
            {"rule_id": "K8S-SEC-030", "severity": "IMPORTANT", "namespace": "ns", "pod": "p"},
            {"rule_id": "K8S-SEC-011", "severity": "MODERATE", "namespace": "ns", "pod": "p"},
        ]
        result = generate_hypotheses(findings)
        names = [h["name"] for h in result]
        assert "Secret Exfiltration via Egress" in names

    def test_supply_chain(self):
        findings = [{"rule_id": "K8S-SEC-019", "severity": "MODERATE", "namespace": "ns", "pod": "p"}]
        operator_info = {"operator_name": "test-op", "namespace": "ns"}
        result = generate_hypotheses(findings, operator_info=operator_info)
        names = [h["name"] for h in result]
        assert "Operator Supply Chain Compromise" in names

    def test_sorted_by_priority(self):
        findings = [
            {"rule_id": "K8S-SEC-001", "severity": "CRITICAL", "namespace": "ns", "pod": "p"},
            {"rule_id": "K8S-SEC-006", "severity": "CRITICAL", "namespace": "ns", "pod": "p"},
            {"rule_id": "K8S-SEC-033", "severity": "IMPORTANT", "namespace": "ns", "pod": "p"},
            {"rule_id": "K8S-SEC-045", "severity": "IMPORTANT", "namespace": "ns", "pod": "p"},
        ]
        result = generate_hypotheses(findings)
        priorities = [h["priority"] for h in result]
        assert priorities == sorted(priorities)

    def test_required_fields(self):
        findings = [
            {"rule_id": "K8S-SEC-001", "severity": "CRITICAL", "namespace": "ns", "pod": "p"},
            {"rule_id": "K8S-SEC-006", "severity": "CRITICAL", "namespace": "ns", "pod": "p"},
        ]
        for h in generate_hypotheses(findings):
            assert "id" in h
            assert "name" in h
            assert "description" in h
            assert "realistic_impact" in h
            assert "test_actions" in h
            assert "priority" in h
            assert "triggered_by" in h
            assert len(h["test_actions"]) >= 2


class TestFormatHypotheses:
    def test_empty(self):
        result = format_hypotheses_for_agent([])
        assert "No high-priority" in result

    def test_formats_with_priority_labels(self):
        hypotheses = [
            {
                "id": "H-001",
                "name": "Test",
                "description": "d",
                "realistic_impact": "CRITICAL",
                "test_actions": ["Action 1", "Action 2"],
                "priority": 1,
                "triggered_by": ["K8S-SEC-001"],
            },
            {
                "id": "H-002",
                "name": "Test2",
                "description": "d",
                "realistic_impact": "IMPORTANT",
                "test_actions": ["Action 1"],
                "priority": 2,
                "triggered_by": [],
            },
            {
                "id": "H-003",
                "name": "Test3",
                "description": "d",
                "realistic_impact": "IMPORTANT",
                "test_actions": ["Action 1"],
                "priority": 3,
                "triggered_by": [],
            },
        ]
        result = format_hypotheses_for_agent(hypotheses)
        assert "INVESTIGATE FIRST" in result
        assert "HIGH VALUE" in result
        assert "WORTH TESTING" in result
        assert "When to Stop" in result
