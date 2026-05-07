"""Tests for client.py error paths.

Each function in client.py catches specific exceptions and returns a
safe fallback value. These tests verify every error branch by mocking
subprocess.check_output to raise the relevant exception.
"""

import subprocess
from unittest.mock import patch

from kubectl_recon.client import (
    auth_can_i,
    delete_pod,
    exec_in_pod,
    get_json,
    get_logs,
    get_single_json,
    get_text,
    run_pod,
    wait_for_pod,
)


class TestGetJsonErrors:
    def test_returns_empty_list_on_called_process_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "oc")):
            result = get_json("pods", namespace="default")
        assert result == []

    def test_returns_empty_list_on_os_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=OSError("not found")):
            result = get_json("pods", namespace="default")
        assert result == []

    def test_returns_empty_list_on_empty_output(self):
        with patch("kubectl_recon.client.subprocess.check_output", return_value=b""):
            result = get_json("pods", namespace="default")
        assert result == []

    def test_returns_empty_list_on_bad_json(self):
        with patch("kubectl_recon.client.subprocess.check_output", return_value=b"not json"):
            result = get_json("pods", namespace="default")
        assert result == []

    def test_returns_items_on_success(self):
        payload = b'{"items": [{"kind": "Pod"}]}'
        with patch("kubectl_recon.client.subprocess.check_output", return_value=payload):
            result = get_json("pods", namespace="default")
        assert len(result) == 1

    def test_all_namespaces_flag(self):
        payload = b'{"items": [{"kind": "Pod"}]}'
        with patch("kubectl_recon.client.subprocess.check_output", return_value=payload):
            result = get_json("pods", all_namespaces=True)
        assert len(result) == 1

    def test_extra_args_passed(self):
        payload = b'{"items": []}'
        with patch("kubectl_recon.client.subprocess.check_output", return_value=payload) as mock_co:
            get_json("pods", namespace="ns", extra_args=["--field-selector=status.phase=Running"])
            cmd = mock_co.call_args[0][0]
        assert "--field-selector=status.phase=Running" in cmd


class TestGetSingleJsonErrors:
    def test_returns_empty_dict_on_called_process_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "oc")):
            result = get_single_json("pod", "my-pod", namespace="default")
        assert result == {}

    def test_returns_empty_dict_on_os_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=OSError("not found")):
            result = get_single_json("pod", "my-pod")
        assert result == {}

    def test_returns_empty_dict_on_bad_json(self):
        with patch("kubectl_recon.client.subprocess.check_output", return_value=b"not json"):
            result = get_single_json("pod", "my-pod", namespace="default")
        assert result == {}

    def test_returns_dict_on_success(self):
        payload = b'{"kind": "Pod", "metadata": {"name": "my-pod"}}'
        with patch("kubectl_recon.client.subprocess.check_output", return_value=payload):
            result = get_single_json("pod", "my-pod", namespace="default")
        assert result["kind"] == "Pod"


class TestGetTextErrors:
    def test_returns_empty_string_on_called_process_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "oc")):
            result = get_text(["version"])
        assert result == ""

    def test_returns_empty_string_on_timeout(self):
        with patch(
            "kubectl_recon.client.subprocess.check_output",
            side_effect=subprocess.TimeoutExpired("oc", 30),
        ):
            result = get_text(["version"], timeout=30)
        assert result == ""

    def test_returns_empty_string_on_os_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=OSError("not found")):
            result = get_text(["version"])
        assert result == ""

    def test_returns_decoded_text_on_success(self):
        with patch("kubectl_recon.client.subprocess.check_output", return_value=b"v1.34.0"):
            result = get_text(["version"])
        assert result == "v1.34.0"


class TestGetLogsErrors:
    def test_returns_empty_string_on_called_process_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "oc")):
            result = get_logs("my-pod", "default")
        assert result == ""

    def test_returns_empty_string_on_timeout(self):
        with patch(
            "kubectl_recon.client.subprocess.check_output",
            side_effect=subprocess.TimeoutExpired("oc", 30),
        ):
            result = get_logs("my-pod", "default", timeout=30)
        assert result == ""

    def test_returns_empty_string_on_os_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=OSError("not found")):
            result = get_logs("my-pod", "default")
        assert result == ""

    def test_returns_log_text_on_success(self):
        with patch("kubectl_recon.client.subprocess.check_output", return_value=b"log line 1\nlog line 2\n"):
            result = get_logs("my-pod", "default")
        assert "log line 1" in result


class TestAuthCanIErrors:
    def test_returns_false_on_called_process_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "oc")):
            result = auth_can_i("get", "pods")
        assert result is False

    def test_returns_false_on_timeout(self):
        with patch(
            "kubectl_recon.client.subprocess.check_output",
            side_effect=subprocess.TimeoutExpired("oc", 10),
        ):
            result = auth_can_i("get", "pods")
        assert result is False

    def test_returns_false_on_os_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=OSError("not found")):
            result = auth_can_i("get", "pods")
        assert result is False

    def test_returns_true_on_yes(self):
        with patch("kubectl_recon.client.subprocess.check_output", return_value=b"yes\n"):
            result = auth_can_i("get", "pods")
        assert result is True

    def test_returns_false_on_no(self):
        with patch("kubectl_recon.client.subprocess.check_output", return_value=b"no\n"):
            result = auth_can_i("get", "pods")
        assert result is False

    def test_sa_flag_included(self):
        with patch("kubectl_recon.client.subprocess.check_output", return_value=b"yes\n") as mock_co:
            auth_can_i("get", "pods", sa_namespace="ns", sa_name="my-sa")
            cmd = mock_co.call_args[0][0]
        assert "--as=system:serviceaccount:ns:my-sa" in cmd


class TestExecInPodErrors:
    def test_returns_timeout_tuple_on_timeout(self):
        with patch(
            "kubectl_recon.client.subprocess.check_output",
            side_effect=subprocess.TimeoutExpired("oc", 10),
        ):
            code, output = exec_in_pod("my-pod", "default", ["whoami"])
        assert code == -1
        assert output == "timeout"

    def test_returns_os_error_string(self):
        with patch(
            "kubectl_recon.client.subprocess.check_output",
            side_effect=OSError("binary not found"),
        ):
            code, output = exec_in_pod("my-pod", "default", ["whoami"])
        assert code == -1
        assert "binary not found" in output

    def test_returns_error_code_on_called_process_error(self):
        err = subprocess.CalledProcessError(137, "oc", output=b"killed")
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=err):
            code, output = exec_in_pod("my-pod", "default", ["whoami"])
        assert code == 137
        assert output == "killed"

    def test_returns_empty_output_when_error_has_none(self):
        err = subprocess.CalledProcessError(1, "oc", output=None)
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=err):
            code, output = exec_in_pod("my-pod", "default", ["whoami"])
        assert code == 1
        assert output == ""

    def test_returns_zero_on_success(self):
        with patch("kubectl_recon.client.subprocess.check_output", return_value=b"root\n"):
            code, output = exec_in_pod("my-pod", "default", ["whoami"])
        assert code == 0
        assert output == "root"


class TestRunPodErrors:
    def test_returns_false_on_called_process_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "oc")):
            result = run_pod("test-probe", "default", "busybox:latest", "{}")
        assert result is False

    def test_returns_false_on_timeout(self):
        with patch(
            "kubectl_recon.client.subprocess.check_output",
            side_effect=subprocess.TimeoutExpired("oc", 30),
        ):
            result = run_pod("test-probe", "default", "busybox:latest", "{}")
        assert result is False

    def test_returns_false_on_os_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=OSError("not found")):
            result = run_pod("test-probe", "default", "busybox:latest", "{}")
        assert result is False

    def test_returns_true_on_success(self):
        with patch("kubectl_recon.client.subprocess.check_output", return_value=b""):
            result = run_pod("test-probe", "default", "busybox:latest", "{}")
        assert result is True


class TestWaitForPodErrors:
    def test_returns_false_on_called_process_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "oc")):
            result = wait_for_pod("test-probe", "default")
        assert result is False

    def test_returns_false_on_timeout(self):
        with patch(
            "kubectl_recon.client.subprocess.check_output",
            side_effect=subprocess.TimeoutExpired("oc", 65),
        ):
            result = wait_for_pod("test-probe", "default", timeout=60)
        assert result is False

    def test_returns_false_on_os_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=OSError("not found")):
            result = wait_for_pod("test-probe", "default")
        assert result is False

    def test_returns_true_on_success(self):
        with patch("kubectl_recon.client.subprocess.check_output", return_value=b""):
            result = wait_for_pod("test-probe", "default")
        assert result is True


class TestDeletePodErrors:
    def test_returns_false_on_called_process_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "oc")):
            result = delete_pod("test-probe", "default")
        assert result is False

    def test_returns_false_on_timeout(self):
        with patch(
            "kubectl_recon.client.subprocess.check_output",
            side_effect=subprocess.TimeoutExpired("oc", 15),
        ):
            result = delete_pod("test-probe", "default")
        assert result is False

    def test_returns_false_on_os_error(self):
        with patch("kubectl_recon.client.subprocess.check_output", side_effect=OSError("not found")):
            result = delete_pod("test-probe", "default")
        assert result is False

    def test_returns_true_on_success(self):
        with patch("kubectl_recon.client.subprocess.check_output", return_value=b""):
            result = delete_pod("test-probe", "default")
        assert result is True
