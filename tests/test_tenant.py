"""Tests for multi-tenancy isolation assessment."""

from tests.mock_cluster import mock_cluster


class TestSAIsolationMatrix:
    def test_detects_cross_tenant_access(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_sa_isolation_matrix

        summary, findings, _ = scan_sa_isolation_matrix("team-alpha", ["team-beta"])
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-084" in all_text
        assert "deployer-sa" in all_text

    def test_bidirectional_check(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_sa_isolation_matrix

        summary, findings, _ = scan_sa_isolation_matrix("team-beta", ["team-alpha"])
        # team-alpha's deployer-sa can still access team-beta — matrix is bidirectional
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "deployer-sa" in all_text
        assert "team-beta" in all_text

    def test_matrix_output_contains_table(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_sa_isolation_matrix

        summary, _, _ = scan_sa_isolation_matrix("team-alpha", ["team-beta"])
        assert "ISOLATION MATRIX" in summary or "SA:" in summary

    def test_returns_correct_structure(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_sa_isolation_matrix

        summary, findings, error = scan_sa_isolation_matrix("team-alpha", ["team-beta"])
        assert isinstance(summary, str)
        assert isinstance(findings, dict)
        assert all(sev in findings for sev in ["CRITICAL", "IMPORTANT", "MODERATE", "LOW", "INFO"])
        assert error is None


class TestWebhookTenantScope:
    def test_detects_cluster_wide_tenant_webhook(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_webhook_tenant_scope

        _, findings, _ = scan_webhook_tenant_scope(["team-alpha", "team-beta"])
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-087" in all_text
        assert "cluster-wide" in all_text.lower() or "tenant scope" in all_text.lower()

    def test_ignores_system_namespace_webhook(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_webhook_tenant_scope

        _, findings, _ = scan_webhook_tenant_scope(["team-alpha", "team-beta"])
        # beta-webhook is in kube-system, should NOT be flagged
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "kube-system" not in all_text

    def test_returns_correct_structure(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_webhook_tenant_scope

        summary, findings, error = scan_webhook_tenant_scope(["team-alpha"])
        assert isinstance(summary, str)
        assert error is None


class TestResourceQuotas:
    def test_detects_missing_quota(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_resource_quotas

        _, findings, _ = scan_resource_quotas(["team-alpha"])
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-088" in all_text
        assert "team-alpha" in all_text

    def test_no_finding_when_quota_present(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_resource_quotas

        _, findings, _ = scan_resource_quotas(["team-beta"])
        medium = " ".join(findings.get("MODERATE", []))
        assert "K8S-SEC-088" not in medium

    def test_detects_missing_limit_range(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_resource_quotas

        _, findings, _ = scan_resource_quotas(["team-alpha"])
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-089" in all_text


class TestNodeSchedulingIsolation:
    def test_detects_no_constraints(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_node_scheduling_isolation

        _, findings, _ = scan_node_scheduling_isolation(["team-alpha"])
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-090" in all_text

    def test_no_finding_when_constrained(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_node_scheduling_isolation

        _, findings, _ = scan_node_scheduling_isolation(["team-beta"])
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-090" not in all_text


class TestDataPlaneIsolation:
    def test_detects_missing_default_deny(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_data_plane_isolation

        _, findings, _ = scan_data_plane_isolation(["team-alpha"])
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-093" in all_text

    def test_no_finding_when_default_deny_present(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_data_plane_isolation

        _, findings, _ = scan_data_plane_isolation(["team-beta"])
        high = " ".join(findings.get("IMPORTANT", []))
        assert "K8S-SEC-093" not in high


class TestCrossNamespaceReferences:
    def test_detects_dangerous_annotations(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_cross_namespace_references

        _, findings, _ = scan_cross_namespace_references(["team-alpha"])
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-092" in all_text
        assert "configuration-snippet" in all_text

    def test_no_finding_when_clean(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_cross_namespace_references

        _, findings, _ = scan_cross_namespace_references(["team-beta"])
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "K8S-SEC-092" not in all_text


class TestTenantIsolationOrchestrator:
    def test_full_scan(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_tenant_isolation

        summary, findings, error = scan_tenant_isolation(
            namespace="team-alpha",
            tenant_namespaces="team-beta",
        )
        assert isinstance(summary, str)
        assert error is None
        total = sum(len(v) for v in findings.values())
        assert total > 0

    def test_no_tenants_discovered(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_tenant_isolation

        # With explicit empty list
        summary, findings, _ = scan_tenant_isolation(
            namespace="team-alpha",
            tenant_namespaces="team-alpha",
        )
        assert "No tenant namespaces" in summary

    def test_explicit_tenant_list(self, mock_cluster):
        from kubectl_recon.scanners.tenant import scan_tenant_isolation

        summary, findings, _ = scan_tenant_isolation(
            namespace="team-alpha",
            tenant_namespaces="team-beta",
        )
        assert "team-beta" in summary or any("team-beta" in f for sev in findings.values() for f in sev)


class TestSimulatedAttackerTenant:
    def test_dry_run(self, mock_cluster):
        from kubectl_recon.scanners.tenant import run_simulated_attacker_tenant

        summary, findings, error = run_simulated_attacker_tenant(
            target_ns="team-beta",
            tenant_ns="team-alpha",
            dry_run=True,
        )
        assert error is None
        total = sum(len(v) for v in findings.values())
        assert total == 0

    def test_returns_correct_structure(self, mock_cluster):
        from kubectl_recon.scanners.tenant import run_simulated_attacker_tenant

        summary, findings, error = run_simulated_attacker_tenant(
            target_ns="team-beta",
            tenant_ns="team-alpha",
        )
        assert isinstance(summary, str)
        assert isinstance(findings, dict)

    def test_nonexistent_tenant_ns(self, mock_cluster):
        from kubectl_recon.scanners.tenant import run_simulated_attacker_tenant

        _, _, error = run_simulated_attacker_tenant(
            target_ns="team-beta",
            tenant_ns="nonexistent-ns",
        )
        assert error is not None
        assert "not found" in error


class TestTenantNamespaceDiscovery:
    def test_excludes_system_namespaces(self):
        from kubectl_recon.scanners.tenant import _is_system_namespace

        assert _is_system_namespace("kube-system")
        assert _is_system_namespace("kube-public")
        assert _is_system_namespace("openshift-monitoring")
        assert not _is_system_namespace("team-alpha")
        assert not _is_system_namespace("production")

    def test_explicit_list_filters_target(self, mock_cluster):
        from kubectl_recon.scanners.tenant import _discover_tenant_namespaces

        result = _discover_tenant_namespaces("team-alpha", explicit_list=["team-alpha", "team-beta"])
        assert "team-alpha" not in result
        assert "team-beta" in result


class TestTenantSARIFRules:
    def test_rules_defined(self):
        from kubectl_recon.constants import SARIF_RULE_NAMES

        for i in range(84, 95):
            rule_id = f"K8S-SEC-{i:03d}"
            assert rule_id in SARIF_RULE_NAMES, f"{rule_id} missing from SARIF_RULE_NAMES"

    def test_findings_defined(self):
        from kubectl_recon.findings import FINDING_DETAILS

        for i in range(84, 95):
            rule_id = f"K8S-SEC-{i:03d}"
            assert rule_id in FINDING_DETAILS, f"{rule_id} missing from FINDING_DETAILS"

    def test_compliance_mappings_defined(self):
        from kubectl_recon.compliance import COMPLIANCE_MAP

        for i in range(84, 95):
            rule_id = f"K8S-SEC-{i:03d}"
            assert rule_id in COMPLIANCE_MAP, f"{rule_id} missing from COMPLIANCE_MAP"

    def test_classify_rules(self):
        from kubectl_recon.output.classify import classify_finding

        assert classify_finding("Cross-tenant resource access isolation failure") == "K8S-SEC-084"
        assert classify_finding("No ResourceQuota configured") == "K8S-SEC-088"
        assert classify_finding("No default-deny for tenant namespace") == "K8S-SEC-093"
