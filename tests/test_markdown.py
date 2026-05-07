"""Tests for structured markdown report formatter."""

from tests.mock_cluster import mock_cluster


class TestFormatFullReport:
    def test_produces_report_heading(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={
                "scanner": "kubectl-recon",
                "scanner_version": "1.1.0",
                "scan_start": "2026-01-01T00:00:00Z",
                "args": "test",
            },
            pod_security_findings=findings,
            namespace_info="vuln-operator",
        )
        assert report.startswith("# Security Audit Report")

    def test_includes_executive_summary(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
        )
        assert "## Executive Summary" in report
        assert "Overall Risk Level" in report
        assert "CRITICAL" in report

    def test_includes_detailed_findings(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
        )
        assert "## Detailed Findings" in report
        assert "### Privileged Container" in report
        assert "**Attack Scenario:**" in report
        assert "**Remediation:**" in report

    def test_findings_grouped_by_rule(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
        )
        assert report.count("### Privileged Container") == 1
        assert report.count("### Host Network Access") == 1

    def test_includes_yaml_examples(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
        )
        assert "```yaml" in report
        assert "**Insecure Configuration:**" in report
        assert "**Secure Configuration:**" in report

    def test_includes_compliance_refs(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
        )
        assert "**Compliance:**" in report
        assert "CIS:" in report
        assert "FedRAMP:" in report

    def test_includes_appendix(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
        )
        assert "## Appendix" in report
        assert "### Methodology" in report
        assert "### Disclaimer" in report

    def test_includes_metadata_table(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={
                "scanner": "kubectl-recon",
                "scanner_version": "1.1.0",
                "scan_start": "2026-01-01T00:00:00Z",
                "args": "test",
            },
            pod_security_findings=findings,
        )
        assert "## Scan Metadata" in report
        assert "kubectl-recon" in report

    def test_empty_findings_produces_report(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
        )
        assert "# Security Audit Report" in report
        assert "Low" in report  # risk level


class TestOperatorMarkdown:
    def test_operator_report_markdown(self, mock_cluster):
        from kubectl_recon.scanners.operator import discover_operator, format_operator_report, map_operator_rbac

        info = discover_operator("vuln-operator")
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        info["rbac"] = rbac
        info["crds_owned"] = []
        info["supply_chain"] = {}
        info["all_namespaces"] = ["vuln-operator"]

        report = format_operator_report(info, markdown=True)
        assert "## Operator Access Map" in report
        assert "| Property | Value |" in report
        assert "vuln-operator" in report

    def test_operator_report_ascii_default(self, mock_cluster):
        from kubectl_recon.scanners.operator import discover_operator, format_operator_report, map_operator_rbac

        info = discover_operator("vuln-operator")
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        info["rbac"] = rbac
        info["crds_owned"] = []
        info["supply_chain"] = {}

        report = format_operator_report(info)
        assert "=" * 70 in report
        assert "OPERATOR ACCESS MAP" in report


class TestReconMarkdown:
    def test_recon_report_markdown(self, mock_cluster):
        from kubectl_recon.scanners.recon import format_recon_report, gather_recon_data

        recon = gather_recon_data(namespace="vuln-workloads")
        report = format_recon_report(recon, "vuln-workloads", markdown=True)
        assert "## Penetration Testing Reconnaissance Report" in report

    def test_recon_report_ascii_default(self, mock_cluster):
        from kubectl_recon.scanners.recon import format_recon_report, gather_recon_data

        recon = gather_recon_data(namespace="vuln-workloads")
        report = format_recon_report(recon, "vuln-workloads")
        assert "PENETRATION TESTING" in report


class TestFullReportWithOperator:
    def test_operator_in_full_report(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.operator import discover_operator, map_operator_rbac
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        info = discover_operator("vuln-operator")
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        info["rbac"] = rbac
        info["crds_owned"] = []
        info["supply_chain"] = {}
        info["all_namespaces"] = ["vuln-operator"]

        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
            operator_info=info,
        )
        assert "## Operator Access Map" in report
        assert "## Detailed Findings" in report
        assert "## Executive Summary" in report
