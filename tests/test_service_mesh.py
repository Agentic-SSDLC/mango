"""Tests for service mesh security scanning."""

import json
from unittest.mock import patch

import pytest


def _mock_mesh_cluster(cmd, **kwargs):
    """Mock cluster with Istio service mesh resources."""
    import subprocess

    if not isinstance(cmd, list):
        raise subprocess.CalledProcessError(1, cmd)

    cmd_str = " ".join(str(c) for c in cmd)

    if "peerauthentications" in cmd_str:
        return json.dumps({"items": [
            {
                "metadata": {"name": "default", "namespace": "production"},
                "spec": {"mtls": {"mode": "PERMISSIVE"}},
            },
            {
                "metadata": {"name": "strict-policy", "namespace": "payments"},
                "spec": {"mtls": {"mode": "STRICT"}, "selector": {"matchLabels": {"app": "api"}}},
            },
            {
                "metadata": {"name": "disabled", "namespace": "legacy"},
                "spec": {"mtls": {"mode": "DISABLE"}},
            },
        ]}).encode()

    if "authorizationpolicies" in cmd_str:
        return json.dumps({"items": [
            {
                "metadata": {"name": "allow-all", "namespace": "production"},
                "spec": {"action": "ALLOW"},
            },
            {
                "metadata": {"name": "open-rule", "namespace": "production"},
                "spec": {"action": "ALLOW", "rules": [{"to": [{"operation": {"paths": ["/api/*"]}}]}]},
            },
            {
                "metadata": {"name": "proper-policy", "namespace": "payments"},
                "spec": {
                    "action": "ALLOW",
                    "rules": [{"from": [{"source": {"principals": ["cluster.local/ns/frontend/sa/web"]}}]}],
                },
            },
        ]}).encode()

    if "namespaces" in cmd_str and "-o" in cmd_str:
        return json.dumps({"items": [
            {"metadata": {"name": "production", "labels": {"istio-injection": "enabled"}}},
            {"metadata": {"name": "payments", "labels": {"istio-injection": "enabled"}}},
            {"metadata": {"name": "legacy", "labels": {}}},
        ]}).encode()

    if "pods" in cmd_str and "-o" in cmd_str:
        ns = None
        for i, arg in enumerate(cmd):
            if arg == "-n" and i + 1 < len(cmd):
                ns = cmd[i + 1]
        if ns == "production":
            return json.dumps({"items": [
                {
                    "metadata": {"name": "api-server-abc", "namespace": "production", "annotations": {}},
                    "spec": {"containers": [{"name": "api"}, {"name": "istio-proxy"}]},
                },
                {
                    "metadata": {"name": "worker-xyz", "namespace": "production", "annotations": {"sidecar.istio.io/inject": "false"}},
                    "spec": {"containers": [{"name": "worker"}]},
                },
                {
                    "metadata": {"name": "batch-job-123", "namespace": "production", "annotations": {}},
                    "spec": {"containers": [{"name": "batch"}]},
                },
            ]}).encode()
        return json.dumps({"items": []}).encode()

    if "auth" in cmd_str and "can-i" in cmd_str:
        return b"yes\n"

    if "version" in cmd_str:
        return json.dumps({"serverVersion": {"major": "1", "minor": "34"}}).encode()

    return json.dumps({"items": []}).encode()


@pytest.fixture
def mock_mesh_cluster():
    with patch("subprocess.check_output", side_effect=_mock_mesh_cluster):
        yield


class TestMTLSEnforcement:
    def test_detects_permissive_mtls(self, mock_mesh_cluster):
        from mango.scanners.service_mesh import scan_service_mesh

        _, findings, _ = scan_service_mesh(namespace="production")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-096" in all_text
        assert "PERMISSIVE" in all_text

    def test_detects_disabled_mtls(self, mock_mesh_cluster):
        from mango.scanners.service_mesh import scan_service_mesh

        _, findings, _ = scan_service_mesh(all_namespaces=True)
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "DISABLE" in all_text or "DISABLED" in all_text

    def test_detects_missing_mesh_wide_strict(self, mock_mesh_cluster):
        from mango.scanners.service_mesh import scan_service_mesh

        _, findings, _ = scan_service_mesh(all_namespaces=True)
        important = " ".join(findings.get("IMPORTANT", []))
        assert "mesh-wide" in important.lower() or "PERMISSIVE" in important


class TestAuthorizationPolicies:
    def test_detects_allow_all_policy(self, mock_mesh_cluster):
        from mango.scanners.service_mesh import scan_service_mesh

        _, findings, _ = scan_service_mesh(namespace="production")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-097" in all_text
        assert "allow-all" in all_text

    def test_detects_empty_from_rule(self, mock_mesh_cluster):
        from mango.scanners.service_mesh import scan_service_mesh

        _, findings, _ = scan_service_mesh(namespace="production")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "empty" in all_text.lower() or "any source" in all_text.lower()


class TestSidecarInjection:
    def test_detects_explicit_injection_disabled(self, mock_mesh_cluster):
        from mango.scanners.service_mesh import scan_service_mesh

        _, findings, _ = scan_service_mesh(namespace="production")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-098" in all_text
        assert "worker" in all_text

    def test_detects_missing_sidecar(self, mock_mesh_cluster):
        from mango.scanners.service_mesh import scan_service_mesh

        _, findings, _ = scan_service_mesh(namespace="production")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "batch" in all_text or "missing" in all_text.lower()

    def test_pod_with_sidecar_not_flagged(self, mock_mesh_cluster):
        from mango.scanners.service_mesh import scan_service_mesh

        _, findings, _ = scan_service_mesh(namespace="production")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "api-server" not in all_text


class TestNoMeshCluster:
    def test_graceful_skip_without_istio(self):
        from tests.mock_cluster import mock_cluster as _fixture

        @pytest.fixture
        def no_mesh(request):
            return _fixture(request)

    def test_returns_empty_without_mesh(self):
        from unittest.mock import patch as _patch

        def _no_mesh(cmd, **kwargs):
            return json.dumps({"items": []}).encode()

        with _patch("subprocess.check_output", side_effect=_no_mesh):
            from mango.scanners.service_mesh import scan_service_mesh

            summary, findings, error = scan_service_mesh(namespace="default")
            assert summary == ""
            assert error is None
            total = sum(len(v) for v in findings.values())
            assert total == 0


class TestServiceMeshSARIFRules:
    def test_rules_defined(self):
        from mango.constants import SARIF_RULE_NAMES

        for rule_id in ("K8S-SEC-096", "K8S-SEC-097", "K8S-SEC-098"):
            assert rule_id in SARIF_RULE_NAMES

    def test_findings_defined(self):
        from mango.findings import FINDING_DETAILS

        for rule_id in ("K8S-SEC-096", "K8S-SEC-097", "K8S-SEC-098"):
            assert rule_id in FINDING_DETAILS

    def test_exploitability_defined(self):
        from mango.exploitability import EXPLOITABILITY_MAP

        for rule_id in ("K8S-SEC-096", "K8S-SEC-097", "K8S-SEC-098"):
            assert rule_id in EXPLOITABILITY_MAP

    def test_compliance_defined(self):
        from mango.compliance import COMPLIANCE_MAP

        for rule_id in ("K8S-SEC-096", "K8S-SEC-097", "K8S-SEC-098"):
            assert rule_id in COMPLIANCE_MAP

    def test_classify_rules(self):
        from mango.output.classify import classify_finding

        assert classify_finding("PeerAuthentication mTLS PERMISSIVE mode") == "K8S-SEC-096"
        assert classify_finding("AuthorizationPolicy ALLOW with no rules") == "K8S-SEC-097"
        assert classify_finding("Sidecar injection explicitly disabled missing istio-proxy") == "K8S-SEC-098"
