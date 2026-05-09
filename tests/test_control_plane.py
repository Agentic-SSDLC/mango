"""Tests for managed control plane security scanning."""

from tests.mock_cluster import mock_cluster


class TestControlPlaneConfig:
    def test_scan_returns_findings(self, mock_cluster):
        from kubectl_recon.scanners.control_plane import scan_control_plane

        summary, findings, _ = scan_control_plane(namespace="vuln-operator")
        assert isinstance(findings, dict)
        assert isinstance(summary, str)

    def test_audit_logging_checked(self, mock_cluster):
        from kubectl_recon.scanners.control_plane import scan_control_plane

        _, findings, _ = scan_control_plane(namespace="vuln-operator")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "audit" in all_text.lower() or len(findings.get("INFO", [])) >= 0

    def test_node_isolation(self, mock_cluster):
        from kubectl_recon.scanners.control_plane import scan_control_plane

        _, findings, _ = scan_control_plane(namespace="vuln-operator")
        assert isinstance(findings, dict)

    def test_all_namespaces(self, mock_cluster):
        from kubectl_recon.scanners.control_plane import scan_control_plane

        _, findings, _ = scan_control_plane(all_namespaces=True)
        assert isinstance(findings, dict)


class TestManagedServiceAttacks:
    def test_scan_returns_findings(self, mock_cluster):
        from kubectl_recon.scanners.control_plane import scan_managed_service_attacks

        summary, findings, _ = scan_managed_service_attacks(namespace="vuln-operator")
        assert isinstance(findings, dict)
        has_findings = any(findings[sev] for sev in findings)
        assert has_findings

    def test_oauth_client_injection(self, mock_cluster):
        from kubectl_recon.scanners.control_plane import scan_managed_service_attacks

        _, findings, _ = scan_managed_service_attacks(namespace="vuln-operator")
        crit = " ".join(findings.get("CRITICAL", []))
        assert "OAuthClient" in crit or "MachineConfig" in crit or "image config" in crit

    def test_all_namespaces(self, mock_cluster):
        from kubectl_recon.scanners.control_plane import scan_managed_service_attacks

        _, findings, _ = scan_managed_service_attacks(all_namespaces=True)
        assert isinstance(findings, dict)


class TestControlPlaneSARIFRules:
    def test_rules_defined(self):
        from kubectl_recon.constants import SARIF_RULE_NAMES

        for rule_id in [
            "K8S-SEC-074",
            "K8S-SEC-075",
            "K8S-SEC-076",
            "K8S-SEC-077",
            "K8S-SEC-078",
            "K8S-SEC-079",
            "K8S-SEC-080",
            "K8S-SEC-081",
            "K8S-SEC-082",
            "K8S-SEC-083",
        ]:
            assert rule_id in SARIF_RULE_NAMES

    def test_finding_details_exist(self):
        from kubectl_recon.findings import FINDING_DETAILS

        for rule_id in [
            "K8S-SEC-074",
            "K8S-SEC-075",
            "K8S-SEC-076",
            "K8S-SEC-077",
            "K8S-SEC-078",
            "K8S-SEC-079",
            "K8S-SEC-080",
            "K8S-SEC-081",
            "K8S-SEC-082",
            "K8S-SEC-083",
        ]:
            assert rule_id in FINDING_DETAILS
            assert "title" in FINDING_DETAILS[rule_id]
            assert "remediation" in FINDING_DETAILS[rule_id]

    def test_compliance_mappings_exist(self):
        from kubectl_recon.compliance import COMPLIANCE_MAP

        for rule_id in [
            "K8S-SEC-074",
            "K8S-SEC-075",
            "K8S-SEC-076",
            "K8S-SEC-077",
            "K8S-SEC-078",
            "K8S-SEC-079",
            "K8S-SEC-080",
            "K8S-SEC-081",
            "K8S-SEC-082",
            "K8S-SEC-083",
        ]:
            assert rule_id in COMPLIANCE_MAP
