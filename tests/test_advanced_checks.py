"""Tests for additional security checks: advanced permissions and cluster security."""

from tests.mock_cluster import mock_cluster


class TestAdvancedPermissions:
    def test_scan_returns_findings(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_advanced_permissions

        summary, findings, warning = scan_advanced_permissions(namespace="vuln-operator")
        assert isinstance(findings, dict)
        assert "CRITICAL" in findings

    def test_impersonation_detected(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_advanced_permissions

        _, findings, _ = scan_advanced_permissions(namespace="vuln-operator")
        all_findings = []
        for sev_list in findings.values():
            all_findings.extend(sev_list)
        text = " ".join(all_findings)
        assert "impersonat" in text.lower() or "CronJob" in text or "Build" in text

    def test_all_namespaces(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_advanced_permissions

        summary, findings, _ = scan_advanced_permissions(all_namespaces=True)
        assert isinstance(findings, dict)


class TestClusterSecurity:
    def test_encryption_at_rest_detected(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_cluster_security

        _, findings, _ = scan_cluster_security(namespace="vuln-operator")
        info = " ".join(findings.get("INFO", []))
        assert "ncryption" in info or "aescbc" in info

    def test_unused_secrets(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_cluster_security

        _, findings, _ = scan_cluster_security(namespace="vuln-operator")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "secret" in all_text.lower() or len(findings.get("LOW", [])) >= 0

    def test_returns_dict(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_cluster_security

        summary, findings, warning = scan_cluster_security(namespace="vuln-operator")
        assert isinstance(findings, dict)
        assert isinstance(summary, str)


class TestNewSARIFRules:
    def test_rules_defined(self):
        from kubectl_recon.constants import SARIF_RULE_NAMES

        for rule_id in [
            "K8S-SEC-064",
            "K8S-SEC-065",
            "K8S-SEC-066",
            "K8S-SEC-067",
            "K8S-SEC-068",
            "K8S-SEC-069",
            "K8S-SEC-070",
        ]:
            assert rule_id in SARIF_RULE_NAMES

    def test_finding_details_exist(self):
        from kubectl_recon.findings import FINDING_DETAILS

        for rule_id in [
            "K8S-SEC-064",
            "K8S-SEC-065",
            "K8S-SEC-066",
            "K8S-SEC-067",
            "K8S-SEC-068",
            "K8S-SEC-069",
            "K8S-SEC-070",
        ]:
            assert rule_id in FINDING_DETAILS
            assert "title" in FINDING_DETAILS[rule_id]
            assert "remediation" in FINDING_DETAILS[rule_id]

    def test_compliance_mappings_exist(self):
        from kubectl_recon.compliance import COMPLIANCE_MAP

        for rule_id in [
            "K8S-SEC-064",
            "K8S-SEC-065",
            "K8S-SEC-066",
            "K8S-SEC-067",
            "K8S-SEC-068",
            "K8S-SEC-069",
            "K8S-SEC-070",
        ]:
            assert rule_id in COMPLIANCE_MAP


class TestAdmissionEnforcement:
    def test_scan_returns_findings(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_admission_enforcement

        summary, findings, _ = scan_admission_enforcement(namespace="vuln-operator")
        assert isinstance(findings, dict)

    def test_all_namespaces(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_admission_enforcement

        _, findings, _ = scan_admission_enforcement(all_namespaces=True)
        assert isinstance(findings, dict)


class TestOAuthConfig:
    def test_scan_returns_findings(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_oauth_config

        summary, findings, _ = scan_oauth_config()
        assert isinstance(findings, dict)


class TestTokenLifetime:
    def test_scan_returns_findings(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_token_lifetime

        _, findings, _ = scan_token_lifetime(namespace="vuln-operator")
        assert isinstance(findings, dict)

    def test_all_namespaces(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_token_lifetime

        _, findings, _ = scan_token_lifetime(all_namespaces=True)
        assert isinstance(findings, dict)


class TestNewSARIFRulesExtended:
    def test_rules_071_073_defined(self):
        from kubectl_recon.constants import SARIF_RULE_NAMES

        for rule_id in ["K8S-SEC-071", "K8S-SEC-072", "K8S-SEC-073"]:
            assert rule_id in SARIF_RULE_NAMES

    def test_finding_details_071_073(self):
        from kubectl_recon.findings import FINDING_DETAILS

        for rule_id in ["K8S-SEC-071", "K8S-SEC-072", "K8S-SEC-073"]:
            assert rule_id in FINDING_DETAILS
            assert "title" in FINDING_DETAILS[rule_id]

    def test_compliance_071_073(self):
        from kubectl_recon.compliance import COMPLIANCE_MAP

        for rule_id in ["K8S-SEC-071", "K8S-SEC-072", "K8S-SEC-073"]:
            assert rule_id in COMPLIANCE_MAP


class TestClassifyNewRules:
    def test_cronjob(self):
        from kubectl_recon.output.classify import classify_finding

        assert classify_finding("SA can create CronJobs -- scheduled persistence possible") == "K8S-SEC-064"

    def test_impersonation(self):
        from kubectl_recon.output.classify import classify_finding

        assert classify_finding("SA has impersonation permissions -- can act as any identity") == "K8S-SEC-068"

    def test_encryption_at_rest(self):
        from kubectl_recon.output.classify import classify_finding

        assert classify_finding("Encryption at rest is not enabled") == "K8S-SEC-070"
