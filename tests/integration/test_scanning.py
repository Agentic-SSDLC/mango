"""Integration tests that require a live cluster connection."""

import json
import os
import subprocess

import pytest

from conftest import requires_cluster


@requires_cluster
class TestPodScanning:
    def test_scan_pod_security(self, namespace):
        from kubectl_recon.scanners.pods import scan_pod_security

        summary, findings, warning = scan_pod_security(namespace=namespace)
        assert isinstance(findings, dict)
        assert "CRITICAL" in findings
        assert "IMPORTANT" in findings

    def test_scan_logs(self, namespace):
        from kubectl_recon.scanners.logs import scan_logs

        summary, patterns, warning = scan_logs(namespace=namespace)
        assert isinstance(summary, str)
        assert isinstance(patterns, list)


@requires_cluster
class TestNetworkScanning:
    def test_scan_network_policies(self, namespace):
        from kubectl_recon.scanners.network import scan_network_policies

        summary, findings, warning = scan_network_policies(namespace=namespace)
        assert isinstance(findings, dict)

    def test_scan_scc_usage(self, namespace):
        from kubectl_recon.scanners.network import scan_scc_usage

        summary, findings, warning = scan_scc_usage(namespace=namespace)
        assert isinstance(findings, dict)


@requires_cluster
class TestRBACScanning:
    def test_scan_rbac(self, namespace):
        from kubectl_recon.scanners.rbac import scan_rbac

        summary, findings, warning = scan_rbac(namespace=namespace)
        assert isinstance(findings, dict)
        assert "CRITICAL" in findings


@requires_cluster
class TestEvents:
    def test_get_event_summary(self, namespace):
        from kubectl_recon.scanners.events import get_event_summary

        summary, warning = get_event_summary(namespace=namespace)
        assert isinstance(summary, str)


@requires_cluster
class TestOperatorScanning:
    def test_discover_operator(self, operator_name):
        from kubectl_recon.scanners.operator import discover_operator

        info = discover_operator(operator_name)
        assert info["operator_name"] == operator_name
        assert "namespace" in info
        assert "service_accounts" in info
        assert "availability" in info

    def test_operator_availability(self, operator_name):
        from kubectl_recon.scanners.operator import discover_operator

        info = discover_operator(operator_name)
        avail = info["availability"]
        assert "replicas" in avail
        assert "has_pdb" in avail
        assert "has_resource_limits" in avail


@requires_cluster
class TestVerification:
    def test_verify_findings(self, namespace):
        from kubectl_recon.analysis.verify import verify_findings
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace=namespace)
        json_result = convert_to_json(findings, "", f"Namespace: {namespace}")
        if json_result["findings"]:
            verified = verify_findings(json_result["findings"][:5])
            assert len(verified) > 0
            assert all("verification_status" in f for f in verified)


@requires_cluster
class TestActiveRecon:
    def test_dry_run(self):
        from kubectl_recon.scanners.active import run_active_recon

        summary, findings, warning = run_active_recon("default", dry_run=True)
        assert isinstance(findings, dict)


@requires_cluster
class TestCLI:
    def test_full_scan_json(self, namespace):
        result = subprocess.run(
            ["python3", "kubectl-recon.py", "-n", namespace, "--offline-only", "--checks", "pods", "--format", "json"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        data = json.loads(result.stdout)
        assert data["summary"]["total"] >= 0

    def test_fail_on_exit_code(self, namespace):
        result = subprocess.run(
            ["python3", "kubectl-recon.py", "-n", namespace, "--offline-only", "--checks", "pods", "--fail-on", "LOW"],
            capture_output=True,
            timeout=120,
        )
        # Should exit 2 if any LOW+ findings exist, 0 otherwise
        assert result.returncode in (0, 2)

    def test_list_operators(self):
        result = subprocess.run(
            ["python3", "kubectl-recon.py", "--list-operators"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 0
        assert "DEPLOYMENT" in result.stdout

    def test_format_all(self, namespace):
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            base = os.path.join(tmpdir, "report")
            result = subprocess.run(
                [
                    "python3",
                    "kubectl-recon.py",
                    "-n",
                    namespace,
                    "--offline-only",
                    "--checks",
                    "pods",
                    "--format",
                    "all",
                    "-o",
                    base,
                ],
                capture_output=True,
                timeout=120,
            )
            assert result.returncode == 0
            assert os.path.exists(f"{base}.md")
            assert os.path.exists(f"{base}.json")
            assert os.path.exists(f"{base}.sarif")

    def test_attack_paths_json(self, namespace):
        result = subprocess.run(
            [
                "python3",
                "kubectl-recon.py",
                "-n",
                namespace,
                "--offline-only",
                "--checks",
                "pods",
                "--attack-paths",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        data = json.loads(result.stdout)
        assert "attack_paths" in data

    def test_verify_json(self, namespace):
        result = subprocess.run(
            [
                "python3",
                "kubectl-recon.py",
                "-n",
                namespace,
                "--offline-only",
                "--checks",
                "pods",
                "--verify",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        data = json.loads(result.stdout)
        assert "verification_summary" in data
        assert data["verification_summary"]["total"] > 0

    def test_target_brief(self, namespace):
        result = subprocess.run(
            ["python3", "kubectl-recon.py", "-n", namespace, "--offline-only", "--target-brief", "--checks", "pods"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0
        assert "TESTING WORKFLOW" in result.stdout


@requires_cluster
class TestMCPTools:
    def test_mcp_analyze(self, namespace):
        from mcp_server import analyze

        result = json.loads(analyze(namespace=namespace))
        assert result["tool"] == "analyze"
        assert "attack_paths" in result["data"]
        assert "analysis_framework" in result["data"]
        assert result["data"]["scan_results"]["total_findings"] > 0

    def test_mcp_verify(self, namespace):
        from mcp_server import scan_pods, verify

        scan_result = json.loads(scan_pods(namespace=namespace))
        findings = json.dumps(scan_result["data"]["findings"][:5])
        verify_result = json.loads(verify(findings_json=findings))
        assert "verified_findings" in verify_result["data"]
        assert len(verify_result["data"]["verified_findings"]) > 0

    def test_mcp_scan_operator(self, operator_name):
        from mcp_server import scan_operator

        result = json.loads(scan_operator(operator_name=operator_name))
        assert result["data"]["operator"]["blast_radius"]
        assert result["data"]["pod_security"]["total_findings"] >= 0


requires_gemini = pytest.mark.skipif(not os.environ.get("GEMINI_API_KEY"), reason="GEMINI_API_KEY not set")


@requires_cluster
@requires_gemini
class TestGeminiAI:
    def test_gemini_pods_only(self, namespace):
        result = subprocess.run(
            ["python3", "kubectl-recon.py", "-n", namespace, "--checks", "pods", "-o", "/tmp/gemini-test.md"],
            capture_output=True,
            text=True,
            timeout=300,
        )
        assert result.returncode == 0
        import os

        assert os.path.exists("/tmp/gemini-test.md")
        content = open("/tmp/gemini-test.md").read()
        assert len(content) > 500
