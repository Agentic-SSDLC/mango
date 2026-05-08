"""Tests for resource discovery and sanitization (scanners/resources.py).

Uses the mock_cluster fixture for functions that call the cluster, and
direct unit tests for the pure sanitize_data() function.
"""

import subprocess
from unittest.mock import patch

from kubectl_recon.scanners.resources import sanitize_data
from tests.mock_cluster import mock_cluster


class TestSanitizeData:
    def test_redacts_secret_data(self):
        items = [
            {
                "kind": "Secret",
                "metadata": {"name": "db-creds"},
                "data": {"username": "YWRtaW4=", "password": "c3VwZXJzZWNyZXQ="},
            }
        ]
        result = sanitize_data(items)
        assert result[0]["data"]["username"] == "<REDACTED>"
        assert result[0]["data"]["password"] == "<REDACTED>"

    def test_redacts_string_data(self):
        items = [
            {
                "kind": "Secret",
                "metadata": {"name": "api-key"},
                "stringData": {"key": "my-secret-key"},
            }
        ]
        result = sanitize_data(items)
        assert result[0]["stringData"]["key"] == "<REDACTED>"

    def test_removes_managed_fields(self):
        items = [
            {
                "kind": "Deployment",
                "metadata": {
                    "name": "my-deploy",
                    "managedFields": [{"manager": "kubectl", "operation": "Apply"}],
                },
            }
        ]
        result = sanitize_data(items)
        assert "managedFields" not in result[0]["metadata"]

    def test_removes_last_applied_annotation(self):
        items = [
            {
                "kind": "Deployment",
                "metadata": {
                    "name": "my-deploy",
                    "annotations": {
                        "kubectl.kubernetes.io/last-applied-configuration": '{"spec":{}}',
                        "app.kubernetes.io/name": "my-app",
                    },
                },
            }
        ]
        result = sanitize_data(items)
        assert "kubectl.kubernetes.io/last-applied-configuration" not in result[0]["metadata"]["annotations"]
        assert result[0]["metadata"]["annotations"]["app.kubernetes.io/name"] == "my-app"

    def test_removes_status_for_non_pod_non_node(self):
        items = [
            {
                "kind": "Deployment",
                "metadata": {"name": "my-deploy"},
                "status": {"replicas": 1, "availableReplicas": 1},
            }
        ]
        result = sanitize_data(items)
        assert "status" not in result[0]

    def test_keeps_status_for_pod(self):
        items = [
            {
                "kind": "Pod",
                "metadata": {"name": "my-pod"},
                "status": {"phase": "Running"},
            }
        ]
        result = sanitize_data(items)
        assert result[0]["status"]["phase"] == "Running"

    def test_strips_node_status_to_allowed_fields(self):
        items = [
            {
                "kind": "Node",
                "metadata": {"name": "node1"},
                "status": {
                    "capacity": {"cpu": "4"},
                    "allocatable": {"cpu": "3.5"},
                    "conditions": [{"type": "Ready", "status": "True"}],
                    "addresses": [{"type": "InternalIP", "address": "10.0.0.1"}],
                    "nodeInfo": {"kubeletVersion": "v1.34.0"},
                    "images": [{"names": ["busybox"]}],
                    "daemonEndpoints": {"kubeletEndpoint": {"Port": 10250}},
                },
            }
        ]
        result = sanitize_data(items)
        kept = result[0]["status"]
        assert "capacity" in kept
        assert "allocatable" in kept
        assert "conditions" in kept
        assert "addresses" in kept
        assert "nodeInfo" in kept
        assert "images" not in kept
        assert "daemonEndpoints" not in kept

    def test_truncates_large_configmap_data(self):
        long_value = "x" * 1000
        items = [
            {
                "kind": "ConfigMap",
                "metadata": {"name": "big-cm"},
                "data": {"config.yaml": long_value, "short": "ok"},
            }
        ]
        result = sanitize_data(items)
        assert result[0]["data"]["config.yaml"].endswith("... <TRUNCATED>")
        assert len(result[0]["data"]["config.yaml"]) < len(long_value)
        assert result[0]["data"]["short"] == "ok"

    def test_keeps_short_configmap_data(self):
        items = [
            {
                "kind": "ConfigMap",
                "metadata": {"name": "small-cm"},
                "data": {"key": "value"},
            }
        ]
        result = sanitize_data(items)
        assert result[0]["data"]["key"] == "value"

    def test_empty_items_returns_empty(self):
        result = sanitize_data([])
        assert result == []

    def test_mixed_kinds(self):
        items = [
            {
                "kind": "Secret",
                "metadata": {"name": "s1"},
                "data": {"token": "abc123"},
            },
            {
                "kind": "ConfigMap",
                "metadata": {"name": "cm1"},
                "data": {"key": "val"},
            },
            {
                "kind": "Deployment",
                "metadata": {"name": "d1", "managedFields": [{}]},
                "status": {"replicas": 1},
            },
        ]
        result = sanitize_data(items)
        assert len(result) == 3
        assert result[0]["data"]["token"] == "<REDACTED>"
        assert result[1]["data"]["key"] == "val"
        assert "managedFields" not in result[2]["metadata"]
        assert "status" not in result[2]


class TestGetNamespacedResources:
    def test_returns_items_with_mock(self, mock_cluster):
        from kubectl_recon.scanners.resources import get_namespaced_resources

        items, skipped = get_namespaced_resources(namespace="vuln-operator")
        assert isinstance(items, list)
        assert isinstance(skipped, dict)

    def test_returns_items_all_namespaces(self, mock_cluster):
        from kubectl_recon.scanners.resources import get_namespaced_resources

        items, skipped = get_namespaced_resources(all_namespaces=True)
        assert isinstance(items, list)
        assert isinstance(skipped, dict)

    def test_api_resources_failure_exits(self):
        """When api-resources command fails, the function should sys.exit."""
        import pytest

        with (
            patch(
                "kubectl_recon.client.subprocess.check_output",
                side_effect=subprocess.CalledProcessError(1, "oc", stderr=b"forbidden"),
            ),
            pytest.raises(SystemExit),
        ):
            from kubectl_recon.scanners.resources import get_namespaced_resources

            get_namespaced_resources(namespace="default")


class TestGetClusterResources:
    def test_returns_items_with_mock(self, mock_cluster):
        from kubectl_recon.scanners.resources import get_cluster_resources

        items, skipped = get_cluster_resources()
        assert isinstance(items, list)
        assert isinstance(skipped, dict)

    def test_filters_by_namespace(self, mock_cluster):
        from kubectl_recon.scanners.resources import get_cluster_resources

        items, skipped = get_cluster_resources(related_namespace="vuln-operator")
        assert isinstance(items, list)
        # Filtered items should only contain items relevant to vuln-operator
        for item in items:
            kind = item.get("kind")
            if kind == "ClusterRoleBinding":
                subjects = item.get("subjects", [])
                assert any(s.get("namespace") == "vuln-operator" for s in subjects)

    def test_permission_error_returns_skipped(self):
        from kubectl_recon.scanners.resources import get_cluster_resources

        err = subprocess.CalledProcessError(1, "oc", stderr=b"forbidden: access denied")
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=err):
            items, skipped = get_cluster_resources()
        assert items == []
        assert len(skipped) > 0
        assert all("permissions" in v.lower() for v in skipped.values())

    def test_non_permission_error_returns_skipped(self):
        from kubectl_recon.scanners.resources import get_cluster_resources

        err = subprocess.CalledProcessError(1, "oc", stderr=b"connection refused")
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=err):
            items, skipped = get_cluster_resources()
        assert items == []
        assert len(skipped) > 0

    def test_empty_output_returns_empty(self):
        from kubectl_recon.scanners.resources import get_cluster_resources

        with patch("kubectl_recon.client.subprocess.check_output", return_value=b""):
            items, skipped = get_cluster_resources()
        assert items == []
        assert skipped == {}


class TestPermissionDeniedFallback:
    """Tests for the permission-denied fallback path in get_namespaced_resources."""

    def test_permission_denied_fallback(self):
        """When bulk fetch returns 'forbidden', fall back to individual resource fetching."""
        import json

        from kubectl_recon.scanners.resources import get_namespaced_resources

        call_count = {"n": 0}
        api_resources_output = b"pods\nservices\nsecrets\n"
        pods_items = {"items": [{"kind": "Pod", "metadata": {"name": "p1", "namespace": "ns"}}]}
        services_items = {"items": [{"kind": "Service", "metadata": {"name": "s1", "namespace": "ns"}}]}

        def mock_check_output(cmd, **kwargs):
            call_count["n"] += 1
            cmd_str = " ".join(str(c) for c in cmd)

            # First call: api-resources discovery
            if "api-resources" in cmd_str:
                return api_resources_output

            # Second call: bulk GET that fails with forbidden
            if "pods,services,secrets" in cmd_str:
                raise subprocess.CalledProcessError(1, cmd, output=b"", stderr=b"Error: forbidden: access denied")

            # Individual resource fallback calls
            if "get" in cmd_str and "pods" in cmd_str and "services" not in cmd_str:
                return json.dumps(pods_items).encode()
            if "get" in cmd_str and "services" in cmd_str:
                return json.dumps(services_items).encode()
            if "get" in cmd_str and "secrets" in cmd_str:
                raise subprocess.CalledProcessError(1, cmd, output=b"", stderr=b"forbidden: secrets access denied")

            return b'{"items": []}'

        with patch("kubectl_recon.client.subprocess.check_output", side_effect=mock_check_output):
            items, skipped = get_namespaced_resources(namespace="test-ns")

        # Should have recovered pods and services individually
        assert len(items) == 2
        kinds = {item["kind"] for item in items}
        assert "Pod" in kinds
        assert "Service" in kinds

        # Secrets should be in skipped due to permission error
        assert "secrets" in skipped
        assert "permissions" in skipped["secrets"].lower()

    def test_permission_denied_fallback_with_invalid_json(self):
        """Fallback handles invalid JSON from individual resources gracefully."""
        import json

        from kubectl_recon.scanners.resources import get_namespaced_resources

        api_resources_output = b"pods\nservices\n"
        pods_items = {"items": [{"kind": "Pod", "metadata": {"name": "p1", "namespace": "ns"}}]}

        def mock_check_output(cmd, **kwargs):
            cmd_str = " ".join(str(c) for c in cmd)

            if "api-resources" in cmd_str:
                return api_resources_output

            # Bulk GET fails with forbidden
            if "pods,services" in cmd_str:
                raise subprocess.CalledProcessError(1, cmd, output=b"", stderr=b"forbidden: access denied")

            # pods succeeds, services returns garbage
            if "get" in cmd_str and "pods" in cmd_str and "services" not in cmd_str:
                return json.dumps(pods_items).encode()
            if "get" in cmd_str and "services" in cmd_str:
                return b"not valid json at all"

            return b'{"items": []}'

        with patch("kubectl_recon.client.subprocess.check_output", side_effect=mock_check_output):
            items, skipped = get_namespaced_resources(namespace="test-ns")

        assert len(items) == 1
        assert items[0]["kind"] == "Pod"
        assert "services" in skipped
        assert "Invalid JSON" in skipped["services"]
