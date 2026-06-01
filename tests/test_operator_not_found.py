"""Tests for operator not found error handling.

Ensures discover_operator raises RuntimeError (not sys.exit) when the
operator doesn't exist, and that MCP tools return error envelopes
instead of crashing the server.
"""

import json
from unittest.mock import patch

import pytest

from tests.mock_cluster import mock_cluster


class TestDiscoverOperatorNotFound:
    """Unit tests — discover_operator raises RuntimeError."""

    def test_raises_when_no_deployments(self, mock_cluster):
        from mango.scanners.operator import discover_operator

        with patch("mango.scanners.operator.get_json", return_value=[]), pytest.raises(RuntimeError, match="Cannot list deployments"):
            discover_operator("nonexistent-operator")

    def test_raises_when_operator_not_found(self, mock_cluster):
        from mango.scanners.operator import discover_operator

        with pytest.raises(RuntimeError, match="Could not find operator deployment"):
            discover_operator("totally-fake-operator-that-does-not-exist")

    def test_error_lists_available_operators(self, mock_cluster):
        from mango.scanners.operator import discover_operator

        with pytest.raises(RuntimeError, match="vuln-operator"):
            discover_operator("nonexistent-operator")

    def test_succeeds_for_existing_operator(self, mock_cluster):
        from mango.scanners.operator import discover_operator

        info = discover_operator("vuln-operator")
        assert info["operator_name"] == "vuln-operator"
        assert info["namespace"] == "vuln-operator"


class TestMCPScanOperatorNotFound:
    """Component tests — MCP tools return error envelopes."""

    def test_scan_operator_returns_error(self, mock_cluster):
        from mcp_server import scan_operator

        result = json.loads(scan_operator(operator_name="nonexistent-operator"))
        assert "error" in result
        assert "Could not find" in result["error"]
        assert result["data"] == {}

    def test_scan_operator_error_has_metadata(self, mock_cluster):
        from mcp_server import scan_operator

        result = json.loads(scan_operator(operator_name="nonexistent-operator"))
        assert "metadata" in result
        assert "scanner" in result["metadata"]

    def test_scan_operator_lists_available(self, mock_cluster):
        from mcp_server import scan_operator

        result = json.loads(scan_operator(operator_name="nonexistent-operator"))
        assert "vuln-operator" in result["error"]

    def test_scan_operator_succeeds_for_existing(self, mock_cluster):
        from mcp_server import scan_operator

        result = json.loads(scan_operator(operator_name="vuln-operator"))
        assert "error" not in result
        assert result["data"]["operator"]["blast_radius"]


class TestMCPAnalyzeOperatorNotFound:
    """Test analyze() with nonexistent operator."""

    def test_analyze_returns_error(self, mock_cluster):
        from mcp_server import analyze

        result = json.loads(analyze(operator_name="nonexistent-operator"))
        assert "error" in result
        assert "Could not find" in result["error"]

    def test_analyze_without_operator_still_works(self, mock_cluster):
        from mcp_server import analyze

        result = json.loads(analyze(namespace="vuln-operator"))
        assert "error" not in result
        assert "data" in result


class TestMCPExploitToolsNotFound:
    """Test exploitation tools with nonexistent operator."""

    def test_test_operator_escalation_returns_error(self, mock_cluster):
        from mcp_server import test_operator_escalation

        result = json.loads(test_operator_escalation(operator_name="nonexistent-operator"))
        assert "error" in result
        assert "Could not find" in result["error"]

    def test_prove_exploit_returns_error(self, mock_cluster):
        from mcp_server import prove_exploit

        result = json.loads(prove_exploit(operator_name="nonexistent-operator"))
        assert "error" in result
        assert "Could not find" in result["error"]

    def test_test_webhooks_returns_error(self, mock_cluster):
        from mcp_server import test_webhooks

        result = json.loads(test_webhooks(operator_name="nonexistent-operator"))
        assert "error" in result
        assert "Could not find" in result["error"]

    def test_test_persistence_returns_error(self, mock_cluster):
        from mcp_server import test_persistence

        result = json.loads(test_persistence(operator_name="nonexistent-operator"))
        assert "error" in result
        assert "Could not find" in result["error"]


class TestMCPErrorEnvelopeStructure:
    """Verify error envelope has consistent structure."""

    def test_error_envelope_fields(self, mock_cluster):
        from mcp_server import scan_operator

        result = json.loads(scan_operator(operator_name="nonexistent-operator"))
        assert "tool" in result
        assert result["tool"] == "scan_operator"
        assert "error" in result
        assert "metadata" in result
        assert "data" in result
        assert "warnings" in result
        assert isinstance(result["data"], dict)
        assert isinstance(result["warnings"], list)
