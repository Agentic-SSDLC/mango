"""Scanner tests using mocked cluster fixtures.

These tests exercise the full scanner code paths without a live cluster
by intercepting subprocess calls and returning fixture data from the
vulnerable test operator.
"""

from unittest.mock import patch

from tests.mock_cluster import mock_cluster


class TestPodScannerMocked:
    def test_scan_pod_security(self, mock_cluster):
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.pods import scan_pod_security

        summary, findings, warning = scan_pod_security(namespace="vuln-operator")
        json_result = convert_to_json(findings, "", "test")

        assert json_result["summary"]["total"] > 0
        rules = {f["rule_id"] for f in json_result["findings"]}
        assert "K8S-SEC-001" in rules, "Expected PrivilegedContainer"
        assert "K8S-SEC-002" in rules, "Expected HostNetworkAccess"
        assert "K8S-SEC-003" in rules, "Expected HostPIDAccess"
        assert "K8S-SEC-004" in rules, "Expected RunningAsRoot"
        assert "K8S-SEC-006" in rules, "Expected SensitiveHostPath"
        assert "K8S-SEC-007" in rules, "Expected LatestTag"

    def test_scan_pod_security_operand(self, mock_cluster):
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.pods import scan_pod_security

        summary, findings, warning = scan_pod_security(namespace="vuln-workloads")
        json_result = convert_to_json(findings, "", "test")
        assert json_result["summary"]["total"] > 0

    def test_findings_have_compliance(self, mock_cluster):
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        json_result = convert_to_json(findings, "", "test")
        for f in json_result["findings"]:
            if f["rule_id"] != "K8S-SEC-999":
                assert "compliance" in f, f"Missing compliance for {f['rule_id']}"
                assert "fedramp" in f["compliance"]


class TestNetworkScannerMocked:
    def test_no_network_policies(self, mock_cluster):
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.network import scan_network_policies

        _, findings, _ = scan_network_policies(namespace="vuln-operator")
        json_result = convert_to_json(findings, "", "test")
        rules = {f["rule_id"] for f in json_result["findings"]}
        assert "K8S-SEC-011" in rules, "Expected MissingNetworkPolicy"

    def test_scc_usage(self, mock_cluster):
        from kubectl_recon.scanners.network import scan_scc_usage

        summary, findings, warning = scan_scc_usage(namespace="vuln-operator")
        assert isinstance(findings, dict)

    def test_psa_labels(self, mock_cluster):
        from kubectl_recon.scanners.network import scan_psa_labels

        summary, findings, warning = scan_psa_labels(namespace="vuln-operator")
        assert isinstance(findings, dict)
        assert "PSA" in summary

    def test_scc_with_pod_cache(self, mock_cluster):
        from kubectl_recon.scanners.network import scan_scc_usage

        pods_cache = [
            {
                "metadata": {
                    "name": "test-pod",
                    "namespace": "vuln-operator",
                    "annotations": {"openshift.io/scc": "privileged"},
                },
            }
        ]
        summary, findings, _ = scan_scc_usage(pods_cache=pods_cache)
        assert len(findings["CRITICAL"]) > 0
        assert "privileged" in findings["CRITICAL"][0]

    def test_psa_labels_all_namespaces(self, mock_cluster):
        """scan_psa_labels with all_namespaces fetches and checks multiple namespaces."""
        from kubectl_recon.scanners.network import scan_psa_labels

        summary, findings, warning = scan_psa_labels(all_namespaces=True)
        assert "PSA" in summary
        total = sum(len(v) for v in findings.values())
        # Both vuln-operator and vuln-workloads lack enforce label, so at least 2 HIGH findings
        assert total >= 2, f"Expected at least 2 PSA findings across namespaces, got {total}"
        assert len(findings["IMPORTANT"]) >= 2

    def test_scc_finds_permissive(self):
        """scan_scc_usage detects multiple permissive SCC types via pods_cache."""
        from kubectl_recon.scanners.network import scan_scc_usage

        pods_cache = [
            {
                "metadata": {
                    "name": "anyuid-pod",
                    "namespace": "test-ns",
                    "annotations": {"openshift.io/scc": "anyuid"},
                },
            },
            {
                "metadata": {
                    "name": "hostnetwork-pod",
                    "namespace": "test-ns",
                    "annotations": {"openshift.io/scc": "hostnetwork"},
                },
            },
            {
                "metadata": {
                    "name": "restricted-pod",
                    "namespace": "test-ns",
                    "annotations": {"openshift.io/scc": "restricted"},
                },
            },
        ]
        summary, findings, _ = scan_scc_usage(pods_cache=pods_cache)
        assert len(findings["IMPORTANT"]) >= 1, "Expected HIGH finding for anyuid SCC"
        assert any("anyuid" in f for f in findings["IMPORTANT"])
        assert len(findings["MODERATE"]) >= 1, "Expected MEDIUM finding for hostnetwork SCC"
        assert any("hostnetwork" in f for f in findings["MODERATE"])
        # restricted SCC should NOT appear in any severity
        all_findings_text = " ".join(
            f for sev_list in [findings["CRITICAL"], findings["IMPORTANT"], findings["MODERATE"]] for f in sev_list
        )
        assert "restricted-pod" not in all_findings_text
        assert "SCC" in summary

    def test_network_policies_no_default_deny(self):
        """Policies exist but none match all pods -- reports no default-deny."""
        from kubectl_recon.scanners.network import scan_network_policies

        mock_policies = [
            {
                "metadata": {"name": "specific-policy"},
                "spec": {
                    "podSelector": {"matchLabels": {"app": "web"}},
                    "ingress": [],
                },
            }
        ]

        with patch("kubectl_recon.scanners.network.get_json", return_value=mock_policies):
            summary, findings, _ = scan_network_policies(namespace="test")

        assert len(findings["MODERATE"]) >= 1
        assert any("default-deny" in f for f in findings["MODERATE"])

    def test_network_policies_with_default_deny(self):
        """A policy with empty podSelector is treated as default-deny -- no findings."""
        from kubectl_recon.scanners.network import scan_network_policies

        mock_policies = [
            {
                "metadata": {"name": "default-deny"},
                "spec": {
                    "podSelector": {},
                    "policyTypes": ["Ingress", "Egress"],
                },
            }
        ]

        with patch("kubectl_recon.scanners.network.get_json", return_value=mock_policies):
            summary, findings, _ = scan_network_policies(namespace="test")

        total = sum(len(v) for v in findings.values())
        assert total == 0
        assert "OK" in summary

    def test_network_policies_all_namespaces(self):
        """scan_network_policies with all_namespaces sets scope to 'cluster'."""
        from kubectl_recon.scanners.network import scan_network_policies

        with patch("kubectl_recon.scanners.network.get_json", return_value=[]):
            summary, findings, _ = scan_network_policies(all_namespaces=True)

        assert any("cluster" in f for f in findings["MODERATE"])

    def test_psa_privileged_enforce(self):
        """Namespace with enforce='privileged' triggers MEDIUM finding."""
        from kubectl_recon.scanners.network import scan_psa_labels

        mock_ns = {
            "metadata": {
                "name": "risky-ns",
                "labels": {"pod-security.kubernetes.io/enforce": "privileged"},
            }
        }

        with patch("kubectl_recon.scanners.network.get_single_json", return_value=mock_ns):
            summary, findings, _ = scan_psa_labels(namespace="risky-ns")

        assert len(findings["MODERATE"]) >= 1
        assert any("privileged" in f for f in findings["MODERATE"])

    def test_psa_baseline_enforce(self):
        """Namespace with enforce='baseline' triggers LOW finding."""
        from kubectl_recon.scanners.network import scan_psa_labels

        mock_ns = {
            "metadata": {
                "name": "baseline-ns",
                "labels": {"pod-security.kubernetes.io/enforce": "baseline"},
            }
        }

        with patch("kubectl_recon.scanners.network.get_single_json", return_value=mock_ns):
            summary, findings, _ = scan_psa_labels(namespace="baseline-ns")

        assert len(findings["LOW"]) >= 1
        assert any("baseline" in f for f in findings["LOW"])


class TestRBACScannerMocked:
    def test_scan_rbac(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_rbac

        summary, findings, warning = scan_rbac(namespace="vuln-operator")
        total = sum(len(v) for v in findings.values())
        assert total >= 3, f"Expected at least 3 RBAC findings, got {total}"
        assert isinstance(summary, str)
        assert "RBAC SCAN" in summary

    def test_rbac_cluster_admin(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_rbac

        _, findings, _ = scan_rbac(namespace="vuln-operator")
        assert len(findings["CRITICAL"]) >= 1
        assert any("cluster-admin" in f for f in findings["CRITICAL"])

    def test_rbac_wildcard_role(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_rbac

        _, findings, _ = scan_rbac(namespace="vuln-operator")
        assert len(findings["IMPORTANT"]) >= 1
        assert any("Wildcard" in f for f in findings["IMPORTANT"])

    def test_rbac_escalation_verbs(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_rbac

        _, findings, _ = scan_rbac(namespace="vuln-operator")
        assert len(findings["MODERATE"]) >= 1
        assert any("escalat" in f.lower() for f in findings["MODERATE"])


class TestEventScannerMocked:
    def test_get_event_summary(self, mock_cluster):
        from kubectl_recon.scanners.events import get_event_summary

        summary, warning = get_event_summary(namespace="vuln-operator")
        assert isinstance(summary, str)

    def test_event_warning_details(self, mock_cluster):
        from kubectl_recon.scanners.events import get_event_summary

        summary, warning = get_event_summary(namespace="vuln-operator")
        assert "BackOff" in summary
        assert "FailedScheduling" in summary


class TestLogScannerMocked:
    def test_scan_logs(self, mock_cluster):
        from kubectl_recon.scanners.logs import scan_logs

        summary, patterns, warning = scan_logs(namespace="vuln-operator")
        assert isinstance(summary, str)
        assert isinstance(patterns, list)
        assert len(patterns) > 0

    def test_scan_logs_detects_secrets(self, mock_cluster):
        from kubectl_recon.scanners.logs import scan_logs

        summary, patterns, warning = scan_logs(namespace="vuln-operator")
        assert "AKIA" in summary or "password" in summary.lower() or "sensitive" in summary.lower()


class TestReconScannerMocked:
    def test_gather_recon_data(self, mock_cluster):
        from kubectl_recon.scanners.recon import gather_recon_data

        recon = gather_recon_data(namespace="vuln-workloads")
        assert isinstance(recon, dict)
        assert "exposed_services" in recon
        assert "service_accounts" in recon
        assert "secrets" in recon

    def test_recon_finds_services(self, mock_cluster):
        from kubectl_recon.scanners.recon import gather_recon_data

        recon = gather_recon_data(namespace="vuln-workloads")
        assert len(recon["exposed_services"]) > 0 or len(recon["ingresses_routes"]) > 0

    def test_format_recon_report(self, mock_cluster):
        from kubectl_recon.scanners.recon import format_recon_report, gather_recon_data

        recon = gather_recon_data(namespace="vuln-workloads")
        report = format_recon_report(recon, "vuln-workloads")
        assert "PENETRATION TESTING" in report
        assert "vuln-workloads" in report

    def test_recon_detects_technologies(self, mock_cluster):
        from kubectl_recon.scanners.recon import gather_recon_data

        recon = gather_recon_data(namespace="vuln-workloads")
        assert isinstance(recon["technologies"], set)


class TestOperatorScannerMocked:
    def test_discover_operator(self, mock_cluster):
        from kubectl_recon.scanners.operator import discover_operator

        info = discover_operator("vuln-operator")
        assert info["namespace"] == "vuln-operator"
        assert "vuln-operator-sa" in info["service_accounts"]

    def test_map_operator_rbac(self, mock_cluster):
        from kubectl_recon.scanners.operator import discover_operator, map_operator_rbac

        info = discover_operator("vuln-operator")
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        assert len(rbac["cluster_role_bindings"]) > 0
        assert len(rbac["dangerous_permissions"]) > 0

    def test_blast_radius(self, mock_cluster):
        from kubectl_recon.scanners.operator import (
            assess_blast_radius,
            discover_operand_namespaces,
            discover_operator,
            discover_operator_crds,
            discover_operator_webhooks,
            map_operator_rbac,
        )

        info = discover_operator("vuln-operator")
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        crds = discover_operator_crds("vuln-operator", info["namespace"], None)
        webhooks = discover_operator_webhooks("vuln-operator", info["namespace"], None)
        operand_ns = discover_operand_namespaces(crds, info["namespace"])

        radius = assess_blast_radius(rbac, crds, webhooks, operand_ns)
        assert radius == "CRITICAL"

    def test_generate_findings(self, mock_cluster):
        from kubectl_recon.scanners.operator import (
            discover_operator,
            generate_operator_findings,
            map_operator_rbac,
        )

        info = discover_operator("vuln-operator")
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        info["rbac"] = rbac
        info["crds_owned"] = []
        info["rbac_drift"] = []
        info["supply_chain"] = {}

        findings = generate_operator_findings(info)
        total = sum(len(v) for v in findings.values())
        assert total > 0


class TestVerificationMocked:
    def test_verify_pod_findings(self, mock_cluster):
        from kubectl_recon.analysis.verify import verify_findings
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        json_result = convert_to_json(findings, "", "test")

        verified = verify_findings(json_result["findings"][:5])
        assert len(verified) > 0
        assert all("verification_status" in v for v in verified)
        assert all("verification_evidence" in v for v in verified)
        statuses = {v["verification_status"] for v in verified}
        assert statuses.issubset({"CONFIRMED", "POTENTIAL", "FALSE_POSITIVE"})


class TestAttackPathsMocked:
    def test_attack_paths_from_scan(self, mock_cluster):
        from kubectl_recon.analysis.attack_paths import build_attack_paths
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        json_result = convert_to_json(findings, "", "test")
        paths = build_attack_paths(json_result["findings"])

        assert len(paths) > 0, "Expected attack paths"
        assert any("Container Escape" in p["title"] for p in paths)


class TestSARIFOutputMocked:
    def test_sarif_from_scan(self, mock_cluster):
        from kubectl_recon.output.sarif import convert_to_sarif
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        sarif = convert_to_sarif(findings, "", "test")

        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) > 0
        assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) > 30


class TestEnhanceMocked:
    def test_enhance_findings_verbose(self, mock_cluster):
        from kubectl_recon.analysis.enhance import enhance_offline_findings
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        enhanced = enhance_offline_findings(findings, verbose=True)
        assert "DETAILED FINDING EXPLANATIONS" in enhanced
        assert "REMEDIATION CHECKLIST" in enhanced
        assert "CRITICAL" in enhanced

    def test_enhance_findings_non_verbose(self, mock_cluster):
        from kubectl_recon.analysis.enhance import enhance_offline_findings
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        enhanced = enhance_offline_findings(findings, verbose=False)
        assert "DETAILED FINDING EXPLANATIONS" in enhanced
        assert "REMEDIATION CHECKLIST" not in enhanced

    def test_enhance_empty_findings(self):
        from kubectl_recon.analysis.enhance import enhance_offline_findings

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        enhanced = enhance_offline_findings(findings)
        assert enhanced == ""

    def test_check_fail_on_critical(self, mock_cluster):
        from kubectl_recon.analysis.enhance import check_fail_on_policy
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        should_fail, msg = check_fail_on_policy("CRITICAL", findings)
        assert should_fail
        assert "CRITICAL" in msg

    def test_check_fail_on_low_threshold(self, mock_cluster):
        from kubectl_recon.analysis.enhance import check_fail_on_policy
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        should_fail, msg = check_fail_on_policy("LOW", findings)
        assert should_fail

    def test_check_fail_on_clean(self):
        from kubectl_recon.analysis.enhance import check_fail_on_policy

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        should_fail, msg = check_fail_on_policy("CRITICAL", findings)
        assert not should_fail
        assert msg == ""


class TestMetadataMocked:
    def test_collect_metadata(self, mock_cluster):
        from types import SimpleNamespace

        from kubectl_recon.output.metadata import collect_scan_metadata

        args = SimpleNamespace(
            namespace="vuln-operator",
            all_namespaces=False,
        )
        metadata = collect_scan_metadata(args, "2026-01-01T00:00:00Z")
        assert metadata["scanner"] == "kubectl-recon"
        assert metadata["k8s_version"] == "1.34"
        assert metadata["node_count"] == 2
        assert metadata["scope"] == "namespace: vuln-operator"

    def test_format_metadata_header(self):
        from kubectl_recon.output.metadata import format_metadata_header

        metadata = {
            "scanner": "kubectl-recon",
            "scanner_version": "0.1.0",
            "scan_start": "2026-01-01T00:00:00Z",
            "scan_end": "2026-01-01T00:05:00Z",
            "k8s_version": "1.34",
            "node_count": 2,
            "scope": "namespace: vuln-operator",
            "args": "-n vuln-operator",
        }
        header = format_metadata_header(metadata)
        assert "Scan Metadata" in header
        assert "kubectl-recon" in header
        assert "1.34" in header

    def test_metadata_all_namespaces(self, mock_cluster):
        from types import SimpleNamespace

        from kubectl_recon.output.metadata import collect_scan_metadata

        args = SimpleNamespace(
            namespace=None,
            all_namespaces=True,
        )
        metadata = collect_scan_metadata(args, "2026-01-01T00:00:00Z")
        assert metadata["scope"] == "cluster-wide"


class TestFullPipelineMocked:
    """Test the complete scan -> convert -> verify -> attack paths pipeline."""

    def test_full_pipeline(self, mock_cluster):
        from kubectl_recon.analysis.attack_paths import build_attack_paths
        from kubectl_recon.analysis.enhance import check_fail_on_policy
        from kubectl_recon.analysis.verify import verify_findings
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.output.sarif import convert_to_sarif
        from kubectl_recon.scanners.network import scan_network_policies
        from kubectl_recon.scanners.pods import scan_pod_security
        from kubectl_recon.scanners.rbac import scan_rbac

        # Scan
        _, pod_findings, _ = scan_pod_security(namespace="vuln-operator")
        _, netpol_findings, _ = scan_network_policies(namespace="vuln-operator")
        _, rbac_findings, _ = scan_rbac(namespace="vuln-operator")

        # Merge
        for sev in pod_findings:
            pod_findings[sev].extend(netpol_findings.get(sev, []))
            pod_findings[sev].extend(rbac_findings.get(sev, []))

        # Convert
        json_result = convert_to_json(pod_findings, "", "test")
        sarif_result = convert_to_sarif(pod_findings, "", "test")

        assert json_result["summary"]["total"] > 10
        assert len(sarif_result["runs"][0]["results"]) > 10

        # Verify
        verified = verify_findings(json_result["findings"][:10])
        assert len(verified) == 10
        assert all("verification_status" in v for v in verified)

        # Attack paths
        paths = build_attack_paths(json_result["findings"])
        assert len(paths) > 0

        # Policy check
        should_fail, msg = check_fail_on_policy("CRITICAL", pod_findings)
        assert should_fail, "Expected CRITICAL findings"


class TestActiveReconMocked:
    def test_dry_run(self, mock_cluster):
        from kubectl_recon.scanners.active import run_active_recon

        summary, findings, warning = run_active_recon(namespace="vuln-operator", dry_run=True)
        assert summary == ""
        assert all(len(v) == 0 for v in findings.values())

    def test_active_recon_runs(self, mock_cluster):
        from kubectl_recon.scanners.active import run_active_recon

        summary, findings, warning = run_active_recon(namespace="vuln-operator")
        assert isinstance(summary, str)
        assert isinstance(findings, dict)
        assert "ACTIVE RECON" in summary

    def test_port_scan_none(self, mock_cluster):
        from kubectl_recon.scanners.active import run_active_recon

        summary, findings, warning = run_active_recon(namespace="vuln-operator", port_scan_scope="none")
        assert isinstance(findings, dict)

    def test_port_scan_full(self, mock_cluster):
        from kubectl_recon.scanners.active import run_active_recon

        summary, findings, warning = run_active_recon(namespace="vuln-operator", port_scan_scope="full")
        assert isinstance(findings, dict)

    def test_get_services_for_recon(self, mock_cluster):
        from kubectl_recon.scanners.active import _get_services_for_recon

        services = _get_services_for_recon("vuln-operator")
        assert isinstance(services, list)

    def test_exec_in_pod(self, mock_cluster):
        from kubectl_recon.scanners.active import _exec_in_pod

        rc, out = _exec_in_pod("test-pod", "vuln-operator", ["echo", "hello"])
        assert isinstance(rc, int)
        assert isinstance(out, str)


class TestClassifyMocked:
    def test_classify_known_findings(self):
        from kubectl_recon.output.classify import classify_finding

        assert classify_finding("🚨 ns/pod: PRIVILEGED container") == "K8S-SEC-001"
        assert classify_finding("🚨 ns/pod: Uses HOST NETWORK") == "K8S-SEC-002"
        assert classify_finding("🚨 ns/pod: Uses HOST PID") == "K8S-SEC-003"
        assert classify_finding("⚠️  ns/pod: Running as ROOT (UID 0)") == "K8S-SEC-004"

    def test_classify_unknown_finding(self):
        from kubectl_recon.output.classify import classify_finding

        result = classify_finding("some unknown finding text")
        assert result == "K8S-SEC-999"


class TestJSONOutputMocked:
    def test_convert_to_json_structure(self, mock_cluster):
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        result = convert_to_json(findings, "", "test")
        assert "summary" in result
        assert "findings" in result
        assert "total" in result["summary"]
        assert isinstance(result["findings"], list)

    def test_json_finding_fields(self, mock_cluster):
        from kubectl_recon.output.json_output import convert_to_json
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        result = convert_to_json(findings, "", "test")
        for f in result["findings"]:
            assert "rule_id" in f
            assert "severity" in f
            assert "message" in f
