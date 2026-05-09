"""Tests for multi-operator scanning."""

from unittest.mock import patch

from tests.mock_cluster import mock_cluster


class TestDiscoverAllOperators:
    def test_finds_operators(self, mock_cluster):
        from kubectl_recon.scanners.multi_operator import discover_all_operators

        operators = discover_all_operators()
        assert isinstance(operators, list)
        vuln_ops = [op for op in operators if "vuln-operator" in op["name"]]
        assert len(vuln_ops) >= 1

    def test_operator_structure(self, mock_cluster):
        from kubectl_recon.scanners.multi_operator import discover_all_operators

        operators = discover_all_operators()
        if operators:
            op = operators[0]
            assert "name" in op
            assert "namespace" in op
            assert "sa" in op
            assert "image" in op


class TestCrossOperatorRisks:
    def test_shared_namespace_detection(self):
        from kubectl_recon.scanners.multi_operator import _find_cross_operator_risks

        profiles = [
            {
                "name": "op-a",
                "namespace": "ns-a",
                "sa": ["sa-a"],
                "crds": [],
                "blast_radius": "IMPORTANT",
                "all_namespaces": ["ns-a", "shared-ns"],
            },
            {
                "name": "op-b",
                "namespace": "ns-b",
                "sa": ["sa-b"],
                "crds": [],
                "blast_radius": "IMPORTANT",
                "all_namespaces": ["ns-b", "shared-ns"],
            },
        ]
        namespace_map = {"ns-a": ["op-a"], "ns-b": ["op-b"], "shared-ns": ["op-a", "op-b"]}
        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

        _find_cross_operator_risks(profiles, namespace_map, findings)
        assert len(findings["MODERATE"]) >= 1
        assert any("shared-ns" in f and "Shared" in f for f in findings["MODERATE"])

    def test_multiple_cluster_admins(self):
        from kubectl_recon.scanners.multi_operator import _find_cross_operator_risks

        profiles = [
            {
                "name": "op-a",
                "namespace": "ns-a",
                "sa": ["sa-a"],
                "crds": [],
                "blast_radius": "CRITICAL",
                "all_namespaces": ["ns-a"],
            },
            {
                "name": "op-b",
                "namespace": "ns-b",
                "sa": ["sa-b"],
                "crds": [],
                "blast_radius": "CRITICAL",
                "all_namespaces": ["ns-b"],
            },
        ]
        namespace_map = {"ns-a": ["op-a"], "ns-b": ["op-b"]}
        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

        _find_cross_operator_risks(profiles, namespace_map, findings)
        assert len(findings["IMPORTANT"]) >= 1
        assert any("Multiple operators" in f for f in findings["IMPORTANT"])


class TestFormatReport:
    def test_format_report(self):
        from kubectl_recon.scanners.multi_operator import format_multi_operator_report

        profiles = [
            {
                "name": "op-a",
                "namespace": "ns-a",
                "sa": ["sa-a"],
                "blast_radius": "CRITICAL",
                "crds": [{"name": "a.example.com"}],
                "all_namespaces": ["ns-a"],
            },
        ]
        findings = {
            "CRITICAL": ["🚨 Cross-operator: op-a can CREATE CRs for op-b"],
            "IMPORTANT": [],
            "MODERATE": [],
            "LOW": [],
            "INFO": [],
        }

        report = format_multi_operator_report(profiles, findings)
        assert "## Multi-Operator Attack Surface" in report
        assert "Operator Census" in report
        assert "Cross-Operator Attack Chains" in report
        assert "op-a" in report


class TestScanAllOperators:
    def test_scan_returns_results(self, mock_cluster):
        from kubectl_recon.scanners.multi_operator import scan_all_operators

        summary, profiles, findings = scan_all_operators()
        assert isinstance(summary, str)
        assert isinstance(profiles, list)
        assert isinstance(findings, dict)
        assert "MULTI-OPERATOR" in summary
