"""Tests for attack path chaining."""

from kubectl_recon.analysis.attack_paths import build_attack_paths


class TestBuildAttackPaths:
    def test_empty_findings(self):
        assert build_attack_paths([]) == []

    def test_container_escape_path(self):
        findings = [
            {
                "severity": "CRITICAL",
                "rule_id": "K8S-SEC-001",
                "namespace": "ns",
                "pod": "pod1",
                "message": "PRIVILEGED",
            },
            {
                "severity": "CRITICAL",
                "rule_id": "K8S-SEC-006",
                "namespace": "ns",
                "pod": "pod1",
                "message": "SENSITIVE HOST PATH /",
            },
        ]
        paths = build_attack_paths(findings)
        assert len(paths) > 0
        assert any("Container Escape" in p["title"] for p in paths)
        assert paths[0]["risk_score"] == "CRITICAL"

    def test_cluster_admin_path(self):
        findings = [
            {
                "severity": "CRITICAL",
                "rule_id": "K8S-SEC-031",
                "namespace": "ns",
                "pod": "pod1",
                "message": "bound to cluster-admin",
            },
        ]
        paths = build_attack_paths(findings)
        assert len(paths) > 0
        assert any("Cluster Admin" in p["title"] for p in paths)

    def test_no_matching_path(self):
        findings = [
            {
                "severity": "LOW",
                "rule_id": "K8S-SEC-008",
                "namespace": "ns",
                "pod": "pod1",
                "message": "No resource limits",
            },
        ]
        paths = build_attack_paths(findings)
        assert len(paths) == 0

    def test_paths_sorted_by_severity(self):
        findings = [
            {
                "severity": "CRITICAL",
                "rule_id": "K8S-SEC-001",
                "namespace": "ns",
                "pod": "pod1",
                "message": "PRIVILEGED",
            },
            {
                "severity": "CRITICAL",
                "rule_id": "K8S-SEC-006",
                "namespace": "ns",
                "pod": "pod1",
                "message": "SENSITIVE HOST PATH /",
            },
            {"severity": "IMPORTANT", "rule_id": "K8S-SEC-004", "namespace": "ns", "pod": "pod2", "message": "ROOT (UID 0)"},
            {
                "severity": "IMPORTANT",
                "rule_id": "K8S-SEC-030",
                "namespace": "ns",
                "pod": "pod2",
                "message": "SA secret access",
            },
        ]
        paths = build_attack_paths(findings)
        if len(paths) >= 2:
            severity_order = {"CRITICAL": 0, "IMPORTANT": 1}
            for i in range(len(paths) - 1):
                assert severity_order.get(paths[i]["risk_score"], 9) <= severity_order.get(
                    paths[i + 1]["risk_score"], 9
                )

    def test_path_has_required_fields(self):
        findings = [
            {
                "severity": "CRITICAL",
                "rule_id": "K8S-SEC-031",
                "namespace": "ns",
                "pod": "pod1",
                "message": "bound to cluster-admin",
            },
        ]
        paths = build_attack_paths(findings)
        if paths:
            p = paths[0]
            assert "id" in p
            assert "risk_score" in p
            assert "title" in p
            assert "entry_point" in p
            assert "impact" in p
            assert "steps" in p
