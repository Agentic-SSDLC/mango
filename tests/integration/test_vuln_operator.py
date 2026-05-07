"""Integration tests using the vulnerable test operator.

Deploy first: ./test-operator/deploy.sh
Tear down after: ./test-operator/teardown.sh
"""

import json
import os
import subprocess

import pytest

from conftest import requires_cluster

OPERATOR_NS = "vuln-operator"
OPERAND_NS = "vuln-workloads"
OPERATOR_NAME = "vuln-operator"


def _vuln_operator_deployed():
    try:
        result = subprocess.run(
            ["oc", "get", "deployment", "vuln-operator", "-n", OPERATOR_NS, "--no-headers"],
            capture_output=True,
            timeout=10,
        )
        return result.returncode == 0
    except Exception:
        return False


requires_vuln_operator = pytest.mark.skipif(
    not _vuln_operator_deployed(), reason="Vulnerable test operator not deployed (run ./test-operator/deploy.sh)"
)


@requires_cluster
@requires_vuln_operator
class TestVulnOperatorFindings:
    """Test that the vulnerable operator triggers expected SARIF rules."""

    def test_pod_security_findings(self):
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace=OPERATOR_NS)
        json_result = convert_to_json(findings, "", f"Namespace: {OPERATOR_NS}")
        rules_found = {f["rule_id"] for f in json_result["findings"]}

        assert "K8S-SEC-001" in rules_found, "Expected PrivilegedContainer"
        assert "K8S-SEC-002" in rules_found, "Expected HostNetworkAccess"
        assert "K8S-SEC-003" in rules_found, "Expected HostPIDAccess"
        assert "K8S-SEC-004" in rules_found, "Expected RunningAsRoot"
        assert "K8S-SEC-006" in rules_found, "Expected SensitiveHostPath"
        assert "K8S-SEC-007" in rules_found, "Expected LatestTag"
        assert "K8S-SEC-008" in rules_found, "Expected NoResourceLimits"

    def test_secret_in_env(self):
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace=OPERATOR_NS)
        json_result = convert_to_json(findings, "", "test")
        rules_found = {f["rule_id"] for f in json_result["findings"]}

        assert "K8S-SEC-009" in rules_found, "Expected SecretInEnvVar (DB_PASSWORD)"

    def test_log_secret_exposure(self):
        from kubectl_recon.scanners.logs import scan_logs

        summary, patterns, _ = scan_logs(namespace=OPERATOR_NS, log_tail=100)
        assert "AKIA" in summary or "Generic Password" in summary or "No sensitive" in summary

    def test_network_policy_missing(self):
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.network import scan_network_policies

        _, findings, _ = scan_network_policies(namespace=OPERATOR_NS)
        json_result = convert_to_json(findings, "", "test")
        rules_found = {f["rule_id"] for f in json_result["findings"]}

        assert "K8S-SEC-011" in rules_found, "Expected MissingNetworkPolicy"

    def test_rbac_findings(self):
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.rbac import scan_rbac

        _, findings, _ = scan_rbac(namespace=OPERATOR_NS)
        json_result = convert_to_json(findings, "", "test")
        rules_found = {f["rule_id"] for f in json_result["findings"]}

        assert "K8S-SEC-031" in rules_found or "K8S-SEC-030" in rules_found, (
            "Expected ClusterAdminBinding or OverpermissionedSA"
        )


@requires_cluster
@requires_vuln_operator
class TestVulnOperatorScanning:
    """Test operator-aware scanning against the vulnerable operator."""

    def test_operator_discovery(self):
        from kubectl_recon.scanners.operator import discover_operator

        info = discover_operator(OPERATOR_NAME)
        assert info["namespace"] == OPERATOR_NS
        assert "vuln-operator-sa" in info["service_accounts"]
        assert info["availability"]["replicas"] == 1
        assert info["availability"]["has_resource_limits"] is False

    def test_operator_rbac_mapping(self):
        from kubectl_recon.scanners.operator import discover_operator, map_operator_rbac

        info = discover_operator(OPERATOR_NAME)
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])

        assert len(rbac["cluster_role_bindings"]) > 0, "Expected cluster role bindings"
        assert len(rbac["dangerous_permissions"]) > 0, "Expected dangerous permissions"
        assert any(p["severity"] == "CRITICAL" for p in rbac["dangerous_permissions"]), (
            "Expected CRITICAL dangerous permission"
        )

    def test_operator_blast_radius(self):
        from kubectl_recon.scanners.operator import (
            assess_blast_radius,
            discover_operand_namespaces,
            discover_operator,
            discover_operator_crds,
            discover_operator_webhooks,
            map_operator_rbac,
        )

        info = discover_operator(OPERATOR_NAME)
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        crds = discover_operator_crds(OPERATOR_NAME, info["namespace"], None)
        webhooks = discover_operator_webhooks(OPERATOR_NAME, info["namespace"], None)
        operand_ns = discover_operand_namespaces(crds, info["namespace"])

        radius = assess_blast_radius(rbac, crds, webhooks, operand_ns)
        assert radius == "CRITICAL", f"Expected CRITICAL blast radius, got {radius}"

    def test_crd_discovery(self):
        from kubectl_recon.scanners.operator import discover_operator, discover_operator_crds

        info = discover_operator(OPERATOR_NAME)
        crds = discover_operator_crds(OPERATOR_NAME, info["namespace"], None)

        assert len(crds) > 0, "Expected CRD discovered via label heuristic"
        crd_names = [c["name"] for c in crds]
        assert any("vulnapp" in n.lower() for n in crd_names), f"Expected vulnapps CRD, found: {crd_names}"

    def test_operand_namespace_discovery(self):
        from kubectl_recon.scanners.operator import (
            discover_operand_namespaces,
            discover_operator,
            discover_operator_crds,
        )

        info = discover_operator(OPERATOR_NAME)
        crds = discover_operator_crds(OPERATOR_NAME, info["namespace"], None)
        operand_ns = discover_operand_namespaces(crds, info["namespace"])

        assert OPERAND_NS in operand_ns, f"Expected {OPERAND_NS} in operand namespaces, found: {operand_ns}"

    def test_escalation_path_via_cr(self):
        """Verify the escalation path: user creates CR → operator acts with elevated SA."""
        from kubectl_recon.scanners.operator import (
            assess_blast_radius,
            discover_operand_namespaces,
            discover_operator,
            discover_operator_crds,
            discover_operator_webhooks,
            generate_operator_findings,
            map_operator_rbac,
        )

        info = discover_operator(OPERATOR_NAME)
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        info["rbac"] = rbac
        info["crds_owned"] = discover_operator_crds(OPERATOR_NAME, info["namespace"], None)
        info["webhooks"] = discover_operator_webhooks(OPERATOR_NAME, info["namespace"], None)
        info["operand_namespaces"] = discover_operand_namespaces(info["crds_owned"], info["namespace"])
        info["rbac_drift"] = []
        info["supply_chain"] = {}
        info["blast_radius"] = assess_blast_radius(
            rbac, info["crds_owned"], info["webhooks"], info["operand_namespaces"]
        )

        findings = generate_operator_findings(info)
        all_findings = []
        for sev_list in findings.values():
            all_findings.extend(sev_list)

        # The operator has cluster-admin + wildcard RBAC + CRD
        # This means any user who can create VulnApp CRs triggers the operator
        # to act with cluster-admin, creating an escalation path
        assert len(all_findings) > 0, "Expected operator findings"
        assert any("RBAC" in f or "secret" in f.lower() or "wildcard" in f.lower() for f in all_findings), (
            "Expected RBAC/secret/wildcard findings showing escalation capability"
        )


@requires_cluster
@requires_vuln_operator
class TestVulnOperatorVerification:
    """Test verification against the vulnerable operator."""

    def test_verify_confirms_privileged(self):
        from kubectl_recon.analysis.verify import verify_findings
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace=OPERATOR_NS)
        json_result = convert_to_json(findings, "", "test")

        privileged = [f for f in json_result["findings"] if f["rule_id"] == "K8S-SEC-001"]
        if privileged:
            verified = verify_findings(privileged[:1])
            assert verified[0]["verification_status"] == "CONFIRMED"

    def test_verify_rbac_findings(self):
        from kubectl_recon.analysis.verify import verify_findings
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.rbac import scan_rbac

        _, findings, _ = scan_rbac(namespace=OPERATOR_NS)
        json_result = convert_to_json(findings, "", "test")

        assert len(json_result["findings"]) > 0, "Expected RBAC findings"
        verified = verify_findings(json_result["findings"][:3])
        assert all("verification_status" in v for v in verified), "All findings should have verification status"


@requires_cluster
@requires_vuln_operator
class TestVulnOperatorAttackPaths:
    """Test attack path chaining against the vulnerable operator."""

    def test_attack_paths_detected(self):
        from kubectl_recon.analysis.attack_paths import build_attack_paths
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace=OPERATOR_NS)
        json_result = convert_to_json(findings, "", "test")
        paths = build_attack_paths(json_result["findings"])

        assert len(paths) > 0, "Expected at least one attack path"
        assert any("Container Escape" in p["title"] for p in paths), "Expected container escape attack path"

    def test_cluster_admin_path(self):
        from kubectl_recon.analysis.attack_paths import build_attack_paths
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.rbac import scan_rbac

        _, findings, _ = scan_rbac(namespace=OPERATOR_NS)
        json_result = convert_to_json(findings, "", "test")
        paths = build_attack_paths(json_result["findings"])

        assert any("Cluster Admin" in p["title"] for p in paths), "Expected cluster admin attack path"


@requires_cluster
@requires_vuln_operator
class TestVulnOperatorExploitation:
    """Test operator-specific exploitation analysis."""

    def test_crd_schema_analysis(self):
        from kubectl_recon.scanners.operator_exploit import analyze_crd_schema

        exploitable = analyze_crd_schema("vulnapps.vuln.example.com")
        assert len(exploitable) > 0, "Expected exploitable fields in VulnApp CRD"
        fields = {e["field"] for e in exploitable}
        assert any("privileged" in f for f in fields), "Expected privileged field"
        assert any("image" in f for f in fields), "Expected image field"
        assert any("command" in f for f in fields), "Expected command field"

    def test_exposed_entrypoints(self):
        from kubectl_recon.scanners.operator_exploit import map_exposed_entrypoints

        entrypoints = map_exposed_entrypoints([OPERATOR_NS, OPERAND_NS])
        assert len(entrypoints) > 0, "Expected exposed entrypoints (vuln-app has Route + NodePort)"
        vuln_app_ep = [ep for ep in entrypoints if "vuln-app" in ep["pod"]]
        assert len(vuln_app_ep) > 0, "Expected vuln-app to be exposed"

    def test_sa_permission_tracing(self):
        from kubectl_recon.scanners.operator import discover_operator, discover_operator_crds, map_operator_rbac
        from kubectl_recon.scanners.operator_exploit import trace_sa_permissions

        info = discover_operator(OPERATOR_NAME)
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        info["rbac"] = rbac
        info["crds_owned"] = discover_operator_crds(OPERATOR_NAME, info["namespace"], None)

        results = trace_sa_permissions("default", OPERAND_NS, info)
        assert isinstance(results, list)

    def test_full_exploit_analysis(self):
        from kubectl_recon.scanners.operator import (
            assess_blast_radius,
            discover_operand_namespaces,
            discover_operator,
            discover_operator_crds,
            map_operator_rbac,
        )
        from kubectl_recon.scanners.operator_exploit import run_operator_exploit_analysis

        info = discover_operator(OPERATOR_NAME)
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        info["rbac"] = rbac
        info["crds_owned"] = discover_operator_crds(OPERATOR_NAME, info["namespace"], None)
        info["operand_namespaces"] = discover_operand_namespaces(info["crds_owned"], info["namespace"])
        info["all_namespaces"] = sorted({info["namespace"]} | set(info["operand_namespaces"]))
        info["blast_radius"] = assess_blast_radius(rbac, info["crds_owned"], {}, info["operand_namespaces"])

        findings = run_operator_exploit_analysis(info)
        total = sum(len(v) for v in findings.values())
        assert total > 0, "Expected operator exploitation findings"

    def test_exploit_demo_dry_run(self):
        from kubectl_recon.scanners.exploit_demo import run_exploit_demonstrations
        from kubectl_recon.scanners.operator import (
            discover_operand_namespaces,
            discover_operator,
            discover_operator_crds,
            map_operator_rbac,
        )

        info = discover_operator(OPERATOR_NAME)
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        info["rbac"] = rbac
        info["crds_owned"] = discover_operator_crds(OPERATOR_NAME, info["namespace"], None)
        info["operand_namespaces"] = discover_operand_namespaces(info["crds_owned"], info["namespace"])
        info["all_namespaces"] = sorted({info["namespace"]} | set(info["operand_namespaces"]))
        info["blast_radius"] = "CRITICAL"

        results = run_exploit_demonstrations(info, dry_run=True)
        assert len(results) > 0, "Expected dry-run exploit demonstrations"
        assert all("DRY RUN" in r["chain"] for r in results)

    def test_mcp_test_operator_escalation(self):
        from mcp_server import test_operator_escalation

        result = json.loads(test_operator_escalation(operator_name=OPERATOR_NAME))
        assert result["tool"] == "test_operator_escalation"
        assert result["data"]["blast_radius"] == "CRITICAL"
        assert len(result["data"]["exploitable_crd_fields"]) > 0

    def test_mcp_prove_exploit_dry_run(self):
        from mcp_server import prove_exploit

        result = json.loads(prove_exploit(operator_name=OPERATOR_NAME, dry_run=True))
        assert result["tool"] == "prove_exploit"
        assert result["data"]["dry_run"] is True
        assert result["data"]["total_tests"] > 0


@requires_cluster
@requires_vuln_operator
class TestVulnOperatorCLI:
    """Test full CLI workflow against the vulnerable operator."""

    def test_full_scan_all_formats(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            base = os.path.join(tmpdir, "vuln")
            result = subprocess.run(
                [
                    "python3",
                    "kubectl-recon.py",
                    "--operator",
                    OPERATOR_NAME,
                    "--offline-only",
                    "--verify",
                    "--attack-paths",
                    "--format",
                    "all",
                    "-o",
                    base,
                ],
                capture_output=True,
                text=True,
                timeout=300,
            )
            assert result.returncode == 0

            assert os.path.exists(f"{base}.md"), "Missing markdown report"
            assert os.path.exists(f"{base}.json"), "Missing JSON report"
            assert os.path.exists(f"{base}.sarif"), "Missing SARIF report"

            with open(f"{base}.json") as f:
                data = json.load(f)
            assert data["summary"]["total"] > 10, "Expected 10+ findings"

            with open(f"{base}.sarif") as f:
                sarif = json.load(f)
            assert len(sarif["runs"][0]["results"]) > 10

    def test_mcp_analyze(self):
        from mcp_server import analyze

        result = json.loads(analyze(namespace=OPERATOR_NS))

        assert result["data"]["scan_results"]["total_findings"] > 10
        assert "attack_paths" in result["data"]
        assert "compliance_context" in result["data"]
        assert "analysis_framework" in result["data"]
