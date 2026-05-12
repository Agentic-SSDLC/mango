"""Tests for container credential hunting.

Tests follow the testing pyramid:
- Unit: classify rule mapping
- Component: scanner behavior against mock cluster
- Negative: clean containers produce no findings
- Completeness: all rules in metadata maps
"""

from tests.mock_cluster import mock_cluster


class TestCloudCredentialDetection:
    def test_detects_aws_credentials(self, mock_cluster):
        from mango.scanners.active import run_active_recon

        _, findings, _ = run_active_recon(namespace="vuln-operator")
        crit = " ".join(findings.get("CRITICAL", []))
        assert "K8S-SEC-102" in crit
        assert ".aws/credentials" in crit

    def test_detects_database_credential_files(self, mock_cluster):
        from mango.scanners.active import run_active_recon

        _, findings, _ = run_active_recon(namespace="vuln-operator")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-107" in all_text
        assert ".pgpass" in all_text


class TestPrivateKeyDetection:
    def test_detects_ssh_keys(self, mock_cluster):
        from mango.scanners.active import run_active_recon

        _, findings, _ = run_active_recon(namespace="vuln-operator")
        crit = " ".join(findings.get("CRITICAL", []))
        assert "K8S-SEC-103" in crit
        assert "id_rsa" in crit


class TestAppConfigDetection:
    def test_detects_env_file_with_credentials(self, mock_cluster):
        from mango.scanners.active import run_active_recon

        _, findings, _ = run_active_recon(namespace="vuln-operator")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-104" in all_text
        assert ".env" in all_text


class TestGitRepoDetection:
    def test_detects_git_directory(self, mock_cluster):
        from mango.scanners.active import run_active_recon

        _, findings, _ = run_active_recon(namespace="vuln-operator")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-106" in all_text
        assert "Git" in all_text or "git" in all_text.lower()


class TestEvidenceStorage:
    def test_credentials_stored_in_evidence(self, mock_cluster):
        from mango.evidence import reset_collector
        from mango.scanners.active import run_active_recon

        reset_collector()
        run_active_recon(namespace="vuln-operator")

        from mango.evidence import get_collector

        collector = get_collector()
        creds = collector.get_credentials()
        assert len(creds) > 0
        assert any(c.sensitive_data.get("type") == "cloud_credential" for c in creds)

    def test_sensitive_data_not_in_report(self, mock_cluster):
        from mango.evidence import reset_collector
        from mango.scanners.active import run_active_recon

        reset_collector()
        run_active_recon(namespace="vuln-operator")

        from mango.evidence import get_collector

        collector = get_collector()
        report = collector.format_for_report()
        assert "AKIAIOSFODNN7EXAMPLE" not in report
        assert "wJalrXUtnFEMI" not in report

    def test_sensitive_data_not_in_to_dict(self, mock_cluster):
        from mango.evidence import reset_collector
        from mango.scanners.active import run_active_recon

        reset_collector()
        run_active_recon(namespace="vuln-operator")

        from mango.evidence import get_collector

        collector = get_collector()
        for ev in collector.to_list():
            assert "sensitive_data" not in ev


class TestNegative:
    def test_no_findings_without_credential_files(self):
        import json
        from unittest.mock import patch

        def _clean_pod(cmd, **kwargs):
            cmd_str = " ".join(str(c) for c in cmd)
            if "CRED:" in cmd_str:
                return b""
            if "find" in cmd_str and "id_rsa" in cmd_str:
                return b""
            if "/var/run/secrets/" in cmd_str and "find" in cmd_str:
                return b""
            if "recon-ok" in cmd_str:
                return b"recon-ok\n"
            if "find / -perm -4000" in cmd_str:
                return b""
            if "CapEff" in cmd_str:
                return b"0000000000000000\n"
            if "getcap" in cmd_str:
                return b""
            if "uname" in cmd_str:
                return b"6.12.0\n"
            return b""

        with patch("subprocess.check_output", side_effect=_clean_pod):
            from mango.scanners.active import _run_privesc_on_pod

            findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
            _run_privesc_on_pod("clean-pod", "clean-ns", findings)
            all_text = " ".join(f for sev in findings.values() for f in sev)
            for rule in ("K8S-SEC-102", "K8S-SEC-103", "K8S-SEC-104", "K8S-SEC-105", "K8S-SEC-106", "K8S-SEC-107"):
                assert rule not in all_text


class TestClassify:
    def test_cloud_credentials(self):
        from mango.output.classify import classify_finding

        assert classify_finding("Cloud credentials accessible at .aws/credentials") == "K8S-SEC-102"

    def test_private_key_exposure(self):
        from mango.output.classify import classify_finding

        assert classify_finding("SSH private key accessible id_rsa exposure") == "K8S-SEC-103"

    def test_app_config_credentials(self):
        from mango.output.classify import classify_finding

        assert classify_finding("App config with embedded credential .env") == "K8S-SEC-104"

    def test_shell_history(self):
        from mango.output.classify import classify_finding

        assert classify_finding("Shell history with credential references") == "K8S-SEC-105"

    def test_git_credential(self):
        from mango.output.classify import classify_finding

        assert classify_finding("Git repo with embedded credential in remote URL") == "K8S-SEC-106"

    def test_database_credentials(self):
        from mango.output.classify import classify_finding

        assert classify_finding("Database credential files .pgpass accessible") == "K8S-SEC-107"


class TestCompleteness:
    def test_sarif_rules_defined(self):
        from mango.constants import SARIF_RULE_NAMES

        for rule_id in ("K8S-SEC-102", "K8S-SEC-103", "K8S-SEC-104", "K8S-SEC-105", "K8S-SEC-106", "K8S-SEC-107"):
            assert rule_id in SARIF_RULE_NAMES

    def test_finding_details_defined(self):
        from mango.findings import FINDING_DETAILS

        for rule_id in ("K8S-SEC-102", "K8S-SEC-103", "K8S-SEC-104", "K8S-SEC-105", "K8S-SEC-106", "K8S-SEC-107"):
            details = FINDING_DETAILS[rule_id]
            assert "title" in details
            assert "description" in details
            assert "attack" in details
            assert "remediation" in details

    def test_exploitability_defined(self):
        from mango.exploitability import EXPLOITABILITY_MAP

        for rule_id in ("K8S-SEC-102", "K8S-SEC-103", "K8S-SEC-104", "K8S-SEC-105", "K8S-SEC-106", "K8S-SEC-107"):
            exp = EXPLOITABILITY_MAP[rule_id]
            assert "compromised_pod" in exp["perspectives"]
            assert exp["prerequisite"] == "pod_compromise"

    def test_compliance_defined(self):
        from mango.compliance import COMPLIANCE_MAP

        for rule_id in ("K8S-SEC-102", "K8S-SEC-103", "K8S-SEC-104", "K8S-SEC-105", "K8S-SEC-106", "K8S-SEC-107"):
            assert rule_id in COMPLIANCE_MAP
