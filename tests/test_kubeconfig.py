"""Tests for runtime kubeconfig setting."""

from tests.mock_cluster import mock_cluster


class TestKubeconfigSetting:
    def test_default_is_none(self):
        from mango.client import get_kubeconfig, set_kubeconfig

        set_kubeconfig(None)
        assert get_kubeconfig() is None

    def test_set_and_get(self):
        from mango.client import get_kubeconfig, set_kubeconfig

        set_kubeconfig("/tmp/test-kubeconfig")
        assert get_kubeconfig() == "/tmp/test-kubeconfig"
        set_kubeconfig(None)

    def test_kubeconfig_args_when_set(self):
        from mango.client import _kubeconfig_args, set_kubeconfig

        set_kubeconfig("/tmp/test-kubeconfig")
        assert _kubeconfig_args() == ["--kubeconfig", "/tmp/test-kubeconfig"]
        set_kubeconfig(None)

    def test_kubeconfig_args_when_not_set(self):
        from mango.client import _kubeconfig_args, set_kubeconfig

        set_kubeconfig(None)
        assert _kubeconfig_args() == []

    def test_clear_with_empty_string(self):
        from mango.client import get_kubeconfig, set_kubeconfig

        set_kubeconfig("/tmp/test")
        set_kubeconfig(None)
        assert get_kubeconfig() is None


class TestKubeconfigInCommands:
    def test_run_includes_kubeconfig(self, mock_cluster):
        from unittest.mock import patch

        from mango.client import set_kubeconfig

        set_kubeconfig("/tmp/test-kubeconfig")
        try:
            calls = []
            original_check_output = None

            def _capture(cmd, **kwargs):
                calls.append(cmd)
                return b'{"items": []}'

            with patch("subprocess.check_output", side_effect=_capture):
                import contextlib

                from mango.client import run

                with contextlib.suppress(Exception):
                    run(["get", "pods"])

            assert any("--kubeconfig" in str(c) for c in calls)
            assert any("/tmp/test-kubeconfig" in str(c) for c in calls)
        finally:
            set_kubeconfig(None)


class TestMCPSetKubeconfig:
    def test_mcp_tool_sets_kubeconfig(self, mock_cluster):
        import json

        from mango.client import get_kubeconfig, set_kubeconfig
        from mcp_server import set_kubeconfig as mcp_set_kubeconfig

        try:
            result = json.loads(mcp_set_kubeconfig(kubeconfig_path="/tmp/mcp-test"))
            assert result["kubeconfig"] == "/tmp/mcp-test"
            assert get_kubeconfig() == "/tmp/mcp-test"
        finally:
            set_kubeconfig(None)

    def test_mcp_tool_clears_kubeconfig(self, mock_cluster):
        import json

        from mango.client import get_kubeconfig, set_kubeconfig
        from mcp_server import set_kubeconfig as mcp_set_kubeconfig

        set_kubeconfig("/tmp/something")
        try:
            result = json.loads(mcp_set_kubeconfig(kubeconfig_path=""))
            assert result["kubeconfig"] == "(default)"
            assert get_kubeconfig() is None
        finally:
            set_kubeconfig(None)

    def test_mcp_tool_returns_cluster_context(self, mock_cluster):
        import json

        from mango.client import set_kubeconfig
        from mcp_server import set_kubeconfig as mcp_set_kubeconfig

        try:
            result = json.loads(mcp_set_kubeconfig(kubeconfig_path=""))
            assert "cluster" in result
        finally:
            set_kubeconfig(None)
