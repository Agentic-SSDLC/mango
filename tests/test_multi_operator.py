"""Tests for multi-operator scanning."""

from unittest.mock import patch

from tests.mock_cluster import mock_cluster


class TestDiscoverAllOperators:
    def test_finds_operators(self, mock_cluster):
        from mango.scanners.multi_operator import discover_all_operators

        operators = discover_all_operators()
        assert len(operators) >= 1
        vuln_ops = [op for op in operators if "vuln-operator" in op["name"]]
        assert len(vuln_ops) >= 1

    def test_operator_has_required_fields(self, mock_cluster):
        from mango.scanners.multi_operator import discover_all_operators

        operators = discover_all_operators()
        assert len(operators) >= 1
        op = operators[0]
        assert "name" in op
        assert "namespace" in op
        assert "sa" in op
        assert "image" in op


class TestCrossOperatorRisks:
    def test_shared_namespace_detection(self):
        from mango.scanners.multi_operator import _find_cross_operator_risks

        profiles = [
            {"name": "op-a", "namespace": "ns-a", "sa": ["sa-a"], "crds": [],
             "blast_radius": "IMPORTANT", "all_namespaces": ["ns-a", "shared-ns"]},
            {"name": "op-b", "namespace": "ns-b", "sa": ["sa-b"], "crds": [],
             "blast_radius": "IMPORTANT", "all_namespaces": ["ns-b", "shared-ns"]},
        ]
        namespace_map = {"ns-a": ["op-a"], "ns-b": ["op-b"], "shared-ns": ["op-a", "op-b"]}
        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

        _find_cross_operator_risks(profiles, namespace_map, findings)
        shared_findings = [f for f in findings["MODERATE"] if "shared-ns" in f and "Shared" in f]
        assert len(shared_findings) >= 1

    def test_multiple_cluster_admins(self):
        from mango.scanners.multi_operator import _find_cross_operator_risks

        profiles = [
            {"name": "op-a", "namespace": "ns-a", "sa": ["sa-a"], "crds": [],
             "blast_radius": "CRITICAL", "all_namespaces": ["ns-a"]},
            {"name": "op-b", "namespace": "ns-b", "sa": ["sa-b"], "crds": [],
             "blast_radius": "CRITICAL", "all_namespaces": ["ns-b"]},
        ]
        namespace_map = {"ns-a": ["op-a"], "ns-b": ["op-b"]}
        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

        _find_cross_operator_risks(profiles, namespace_map, findings)
        multi_admin = [f for f in findings["IMPORTANT"] if "Multiple operators" in f]
        assert len(multi_admin) >= 1

    def test_no_false_positives_with_single_operator(self, mock_cluster):
        from mango.scanners.multi_operator import _find_cross_operator_risks

        profiles = [
            {"name": "op-a", "namespace": "ns-a", "sa": ["sa-a"], "crds": [],
             "blast_radius": "MODERATE", "all_namespaces": ["ns-a"]},
        ]
        namespace_map = {"ns-a": ["op-a"]}
        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

        _find_cross_operator_risks(profiles, namespace_map, findings)
        cross_op = [f for f in findings["MODERATE"] if "Shared" in f]
        assert len(cross_op) == 0


class TestFormatReport:
    def test_report_has_required_sections(self):
        from mango.scanners.multi_operator import format_multi_operator_report

        profiles = [
            {"name": "op-a", "namespace": "ns-a", "sa": ["sa-a"],
             "blast_radius": "CRITICAL", "crds": [{"name": "a.example.com"}],
             "all_namespaces": ["ns-a"]},
        ]
        findings = {"CRITICAL": ["🚨 Cross-operator: op-a can CREATE CRs"],
                    "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

        report = format_multi_operator_report(profiles, findings)
        assert "## Multi-Operator Attack Surface" in report
        assert "Operator Census" in report
        assert "Cross-Operator Attack Chains" in report
        assert "op-a" in report
        assert "CRITICAL" in report


class TestScanAllOperators:
    def test_scan_produces_summary(self, mock_cluster):
        from mango.scanners.multi_operator import scan_all_operators

        summary, profiles, findings = scan_all_operators()
        assert "MULTI-OPERATOR" in summary
        assert len(profiles) >= 1

    def test_scan_profiles_have_blast_radius(self, mock_cluster):
        from mango.scanners.multi_operator import scan_all_operators

        _, profiles, _ = scan_all_operators()
        for profile in profiles:
            assert "blast_radius" in profile
            assert profile["blast_radius"] in ("CRITICAL", "IMPORTANT", "MODERATE", "LOW")
