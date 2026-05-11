"""Tests for OpenShift run-level admission bypass detection."""

from tests.mock_cluster import mock_cluster


class TestRunLevelDetection:
    def test_detects_runlevel_on_user_namespace(self, mock_cluster):
        """Non-system namespace with run-level should be CRITICAL."""
        import json
        from unittest.mock import patch

        def _mock_with_runlevel(cmd, **kwargs):
            import subprocess

            cmd_str = " ".join(str(c) for c in cmd)
            if "namespaces" in cmd_str and "-o" in cmd_str and "get" in cmd_str:
                return json.dumps({"items": [
                    {"metadata": {"name": "production", "labels": {"openshift.io/run-level": "0"}}},
                    {"metadata": {"name": "openshift-apiserver", "labels": {"openshift.io/run-level": "1"}}},
                    {"metadata": {"name": "kube-system", "labels": {"openshift.io/run-level": "0"}}},
                ]}).encode()
            if "serviceaccounts" in cmd_str:
                return json.dumps({"items": []}).encode()
            if "auth" in cmd_str and "can-i" in cmd_str:
                raise subprocess.CalledProcessError(1, cmd, output=b"no\n")
            if "apiserver" in cmd_str:
                return json.dumps({"spec": {"audit": {"profile": "Default"}}}).encode()
            if "ingresscontroller" in cmd_str:
                return json.dumps({"items": []}).encode()
            if "proxy" in cmd_str and "cluster" in cmd_str:
                return json.dumps({"spec": {}}).encode()
            if "nodes" in cmd_str:
                return json.dumps({"items": []}).encode()
            if "pods" in cmd_str:
                return json.dumps({"items": []}).encode()
            return json.dumps({"items": []}).encode()

        with patch("subprocess.check_output", side_effect=_mock_with_runlevel):
            from mango.scanners.control_plane import scan_control_plane

            _, findings, _ = scan_control_plane(all_namespaces=True)
            crit = " ".join(findings.get("CRITICAL", []))
            assert "K8S-SEC-099" in crit
            assert "production" in crit

    def test_system_namespace_is_info(self, mock_cluster):
        """System namespaces with run-level should be INFO, not CRITICAL."""
        import json
        from unittest.mock import patch

        def _mock_system_only(cmd, **kwargs):
            import subprocess

            cmd_str = " ".join(str(c) for c in cmd)
            if "namespaces" in cmd_str and "-o" in cmd_str and "get" in cmd_str:
                return json.dumps({"items": [
                    {"metadata": {"name": "openshift-apiserver", "labels": {"openshift.io/run-level": "1"}}},
                    {"metadata": {"name": "kube-system", "labels": {"openshift.io/run-level": "0"}}},
                ]}).encode()
            if "serviceaccounts" in cmd_str:
                return json.dumps({"items": []}).encode()
            if "auth" in cmd_str and "can-i" in cmd_str:
                raise subprocess.CalledProcessError(1, cmd, output=b"no\n")
            if "apiserver" in cmd_str:
                return json.dumps({"spec": {"audit": {"profile": "Default"}}}).encode()
            if "ingresscontroller" in cmd_str:
                return json.dumps({"items": []}).encode()
            if "proxy" in cmd_str:
                return json.dumps({"spec": {}}).encode()
            if "nodes" in cmd_str:
                return json.dumps({"items": []}).encode()
            if "pods" in cmd_str:
                return json.dumps({"items": []}).encode()
            return json.dumps({"items": []}).encode()

        with patch("subprocess.check_output", side_effect=_mock_system_only):
            from mango.scanners.control_plane import scan_control_plane

            _, findings, _ = scan_control_plane(all_namespaces=True)
            crit = " ".join(findings.get("CRITICAL", []))
            info = " ".join(findings.get("INFO", []))
            assert "K8S-SEC-099" not in crit
            assert "run-level" in info


class TestNamespaceEscalation:
    def test_detects_namespace_create_permission(self, mock_cluster):
        """SA that can create namespaces should be flagged."""
        import json
        from unittest.mock import patch

        def _mock_ns_create(cmd, **kwargs):
            import subprocess

            cmd_str = " ".join(str(c) for c in cmd)
            if "namespaces" in cmd_str and "-o" in cmd_str and "get" in cmd_str:
                return json.dumps({"items": [
                    {"metadata": {"name": "vuln-operator", "labels": {}}},
                ]}).encode()
            if "serviceaccounts" in cmd_str:
                return json.dumps({"items": [
                    {"metadata": {"name": "vuln-sa", "namespace": "vuln-operator"}},
                ]}).encode()
            if "auth" in cmd_str and "can-i" in cmd_str and "create" in cmd_str and "namespaces" in cmd_str:
                return b"yes\n"
            if "auth" in cmd_str and "can-i" in cmd_str:
                raise subprocess.CalledProcessError(1, cmd, output=b"no\n")
            if "apiserver" in cmd_str:
                return json.dumps({"spec": {"audit": {"profile": "Default"}}}).encode()
            if "ingresscontroller" in cmd_str:
                return json.dumps({"items": []}).encode()
            if "proxy" in cmd_str:
                return json.dumps({"spec": {}}).encode()
            if "nodes" in cmd_str:
                return json.dumps({"items": []}).encode()
            if "pods" in cmd_str:
                return json.dumps({"items": []}).encode()
            return json.dumps({"items": []}).encode()

        with patch("subprocess.check_output", side_effect=_mock_ns_create):
            from mango.scanners.control_plane import scan_control_plane

            _, findings, _ = scan_control_plane(namespace="vuln-operator")
            crit = " ".join(findings.get("CRITICAL", []))
            assert "K8S-SEC-100" in crit
            assert "vuln-sa" in crit


class TestRunLevelSARIFRules:
    def test_rules_defined(self):
        from mango.constants import SARIF_RULE_NAMES

        assert "K8S-SEC-099" in SARIF_RULE_NAMES
        assert "K8S-SEC-100" in SARIF_RULE_NAMES

    def test_findings_defined(self):
        from mango.findings import FINDING_DETAILS

        assert "K8S-SEC-099" in FINDING_DETAILS
        assert "K8S-SEC-100" in FINDING_DETAILS

    def test_exploitability_defined(self):
        from mango.exploitability import EXPLOITABILITY_MAP

        assert "K8S-SEC-099" in EXPLOITABILITY_MAP
        assert "K8S-SEC-100" in EXPLOITABILITY_MAP

    def test_compliance_defined(self):
        from mango.compliance import COMPLIANCE_MAP

        assert "K8S-SEC-099" in COMPLIANCE_MAP
        assert "K8S-SEC-100" in COMPLIANCE_MAP

    def test_classify_rules(self):
        from mango.output.classify import classify_finding

        assert classify_finding("openshift.io/run-level=0 set on namespace") == "K8S-SEC-099"
        assert classify_finding("SA can create namespaces run-level escalation") == "K8S-SEC-100"
