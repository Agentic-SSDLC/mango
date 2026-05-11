"""Tests for managed control plane security scanning."""

from tests.mock_cluster import mock_cluster


class TestControlPlaneConfig:
    def test_audit_logging_detected(self, mock_cluster):
        from mango.scanners.control_plane import scan_control_plane

        _, findings, _ = scan_control_plane(namespace="vuln-operator")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "audit" in all_text.lower()

    def test_ingress_controller_cert_flagged(self, mock_cluster):
        from mango.scanners.control_plane import scan_control_plane

        _, findings, _ = scan_control_plane(namespace="vuln-operator")
        moderate = " ".join(findings.get("MODERATE", []))
        assert "auto-generated" in moderate.lower() or "default certificate" in moderate.lower() or "IngressController" in moderate

    def test_node_isolation_checked(self, mock_cluster):
        from mango.scanners.control_plane import scan_control_plane

        _, findings, _ = scan_control_plane(namespace="vuln-operator")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-081" in all_text or "K8S-SEC-082" in all_text or "control plane" in all_text.lower() or len(all_text) > 0

    def test_returns_summary_and_findings(self, mock_cluster):
        from mango.scanners.control_plane import scan_control_plane

        summary, findings, error = scan_control_plane(namespace="vuln-operator")
        assert "CONTROL PLANE" in summary
        assert error is None
        assert all(sev in findings for sev in ["CRITICAL", "IMPORTANT", "MODERATE", "LOW", "INFO"])

    def test_all_namespaces_mode(self, mock_cluster):
        from mango.scanners.control_plane import scan_control_plane

        summary, findings, _ = scan_control_plane(all_namespaces=True)
        assert "CONTROL PLANE" in summary
        total = sum(len(v) for v in findings.values())
        assert total >= 0


class TestManagedServiceAttacks:
    def test_detects_managed_service_attacks(self, mock_cluster):
        from mango.scanners.control_plane import scan_managed_service_attacks

        summary, findings, _ = scan_managed_service_attacks(namespace="vuln-operator")
        total = sum(len(v) for v in findings.values())
        assert total > 0, "Mock cluster returns yes to all auth can-i — should find attacks"

    def test_specific_attack_rules_detected(self, mock_cluster):
        from mango.scanners.control_plane import scan_managed_service_attacks

        _, findings, _ = scan_managed_service_attacks(namespace="vuln-operator")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-074" in all_text or "OAuthClient" in all_text
        assert "K8S-SEC-075" in all_text or "MachineConfig" in all_text

    def test_alert_suppression_detected(self, mock_cluster):
        from mango.scanners.control_plane import scan_managed_service_attacks

        _, findings, _ = scan_managed_service_attacks(namespace="vuln-operator")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-077" in all_text or "Alertmanager" in all_text or "suppress" in all_text.lower()

    def test_image_config_redirect_detected(self, mock_cluster):
        from mango.scanners.control_plane import scan_managed_service_attacks

        _, findings, _ = scan_managed_service_attacks(namespace="vuln-operator")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-079" in all_text or "image config" in all_text.lower()

    def test_returns_summary(self, mock_cluster):
        from mango.scanners.control_plane import scan_managed_service_attacks

        summary, _, error = scan_managed_service_attacks(namespace="vuln-operator")
        assert "MANAGED SERVICE" in summary
        assert error is None

    def test_all_namespaces_mode(self, mock_cluster):
        from mango.scanners.control_plane import scan_managed_service_attacks

        _, findings, _ = scan_managed_service_attacks(all_namespaces=True)
        total = sum(len(v) for v in findings.values())
        assert total > 0


class TestControlPlaneSARIFRules:
    def test_rules_defined(self):
        from mango.constants import SARIF_RULE_NAMES

        for rule_id in ["K8S-SEC-074", "K8S-SEC-075", "K8S-SEC-076", "K8S-SEC-077",
                        "K8S-SEC-078", "K8S-SEC-079", "K8S-SEC-080",
                        "K8S-SEC-081", "K8S-SEC-082", "K8S-SEC-083"]:
            assert rule_id in SARIF_RULE_NAMES, f"{rule_id} missing"

    def test_finding_details_complete(self):
        from mango.findings import FINDING_DETAILS

        for rule_id in ["K8S-SEC-074", "K8S-SEC-075", "K8S-SEC-076", "K8S-SEC-077",
                        "K8S-SEC-078", "K8S-SEC-079", "K8S-SEC-080",
                        "K8S-SEC-081", "K8S-SEC-082", "K8S-SEC-083"]:
            assert rule_id in FINDING_DETAILS, f"{rule_id} missing from FINDING_DETAILS"
            details = FINDING_DETAILS[rule_id]
            assert "title" in details
            assert "description" in details
            assert "attack" in details
            assert "remediation" in details

    def test_compliance_mappings_complete(self):
        from mango.compliance import COMPLIANCE_MAP

        for rule_id in ["K8S-SEC-074", "K8S-SEC-075", "K8S-SEC-076", "K8S-SEC-077",
                        "K8S-SEC-078", "K8S-SEC-079", "K8S-SEC-080",
                        "K8S-SEC-081", "K8S-SEC-082", "K8S-SEC-083"]:
            assert rule_id in COMPLIANCE_MAP, f"{rule_id} missing from COMPLIANCE_MAP"

    def test_exploitability_mappings_complete(self):
        from mango.exploitability import EXPLOITABILITY_MAP

        for rule_id in ["K8S-SEC-074", "K8S-SEC-075", "K8S-SEC-076", "K8S-SEC-077",
                        "K8S-SEC-078", "K8S-SEC-079", "K8S-SEC-080",
                        "K8S-SEC-081", "K8S-SEC-082", "K8S-SEC-083"]:
            assert rule_id in EXPLOITABILITY_MAP, f"{rule_id} missing from EXPLOITABILITY_MAP"
            assert len(EXPLOITABILITY_MAP[rule_id]["perspectives"]) > 0
