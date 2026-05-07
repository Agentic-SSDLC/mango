"""Pytest configuration and shared fixtures."""

import subprocess
import pytest


def pytest_addoption(parser):
    parser.addoption("--namespace", default="default", help="Target namespace for integration tests")
    parser.addoption("--operator", default="cluster-monitoring-operator", help="Operator name for integration tests")


@pytest.fixture
def namespace(request):
    return request.config.getoption("--namespace")


@pytest.fixture
def operator_name(request):
    return request.config.getoption("--operator")


def _cluster_available():
    try:
        subprocess.check_output(["oc", "whoami"], stderr=subprocess.PIPE, timeout=5)
        return True
    except Exception:
        try:
            subprocess.check_output(["kubectl", "cluster-info"], stderr=subprocess.PIPE, timeout=5)
            return True
        except Exception:
            return False


requires_cluster = pytest.mark.skipif(
    not _cluster_available(),
    reason="No cluster connection available"
)
