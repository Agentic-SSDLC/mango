"""Tests for extended RBAC scanning: group/user subjects, configmap content, finalizers."""

from unittest.mock import patch

from tests.mock_cluster import mock_cluster


class TestGroupSubjectAnalysis:
    def test_scan_rbac_returns_dict(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_rbac

        summary, findings, warning = scan_rbac(namespace="vuln-operator")
        assert isinstance(findings, dict)
        assert "CRITICAL" in findings

    def test_existing_sa_findings_still_work(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_rbac

        _, findings, _ = scan_rbac(namespace="vuln-operator")
        assert len(findings["CRITICAL"]) >= 1
        assert any("cluster-admin" in f for f in findings["CRITICAL"])

    def test_group_binding_with_write_permissions(self):
        """CRB with Group subject + write verbs triggers HIGH finding."""
        from kubectl_recon.scanners.rbac import scan_rbac

        mock_crbs = [
            {
                "metadata": {"name": "wide-group-binding"},
                "roleRef": {"kind": "ClusterRole", "name": "deploy-manager"},
                "subjects": [{"kind": "Group", "name": "system:authenticated"}],
            }
        ]
        mock_roles = [
            {
                "metadata": {"name": "deploy-manager"},
                "rules": [
                    {"resources": ["deployments"], "verbs": ["get", "list", "create", "update", "delete"]},
                ],
            }
        ]
        mock_sas = [{"metadata": {"name": "default", "namespace": "test"}}]

        def mock_get_json(resource, **kwargs):
            if "clusterrolebinding" in resource:
                return mock_crbs
            if "clusterrole" in resource:
                return mock_roles
            if "rolebinding" in resource:
                return []
            if "serviceaccount" in resource:
                return mock_sas
            return []

        with patch("kubectl_recon.scanners.rbac.get_json", side_effect=mock_get_json):
            _, findings, _ = scan_rbac(namespace="test")

        assert len(findings["IMPORTANT"]) >= 1
        assert any("system:authenticated" in f and "write permissions" in f for f in findings["IMPORTANT"])

    def test_unauthenticated_group_binding(self):
        """CRB with system:unauthenticated group triggers HIGH finding."""
        from kubectl_recon.scanners.rbac import scan_rbac

        mock_crbs = [
            {
                "metadata": {"name": "unauth-binding"},
                "roleRef": {"kind": "ClusterRole", "name": "readonly"},
                "subjects": [{"kind": "Group", "name": "system:unauthenticated"}],
            }
        ]
        mock_roles = [
            {
                "metadata": {"name": "readonly"},
                "rules": [
                    {"resources": ["pods"], "verbs": ["get", "list"]},
                ],
            }
        ]
        mock_sas = [{"metadata": {"name": "default", "namespace": "test"}}]

        def mock_get_json(resource, **kwargs):
            if "clusterrolebinding" in resource:
                return mock_crbs
            if "clusterrole" in resource:
                return mock_roles
            if "rolebinding" in resource:
                return []
            if "serviceaccount" in resource:
                return mock_sas
            return []

        with patch("kubectl_recon.scanners.rbac.get_json", side_effect=mock_get_json):
            _, findings, _ = scan_rbac(namespace="test")

        assert len(findings["IMPORTANT"]) >= 1
        assert any("system:unauthenticated" in f and "Unauthenticated" in f for f in findings["IMPORTANT"])

    def test_user_cluster_admin_binding(self):
        """CRB with User subject bound to cluster-admin triggers HIGH finding."""
        from kubectl_recon.scanners.rbac import scan_rbac

        mock_crbs = [
            {
                "metadata": {"name": "user-admin-binding"},
                "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                "subjects": [{"kind": "User", "name": "rogue-admin@example.com"}],
            }
        ]
        mock_roles = [
            {
                "metadata": {"name": "cluster-admin"},
                "rules": [{"resources": ["*"], "verbs": ["*"]}],
            }
        ]
        mock_sas = [{"metadata": {"name": "default", "namespace": "test"}}]

        def mock_get_json(resource, **kwargs):
            if "clusterrolebinding" in resource:
                return mock_crbs
            if "clusterrole" in resource:
                return mock_roles
            if "rolebinding" in resource:
                return []
            if "serviceaccount" in resource:
                return mock_sas
            return []

        with patch("kubectl_recon.scanners.rbac.get_json", side_effect=mock_get_json):
            _, findings, _ = scan_rbac(namespace="test")

        assert len(findings["IMPORTANT"]) >= 1
        assert any("rogue-admin@example.com" in f and "cluster-admin" in f for f in findings["IMPORTANT"])

    def test_rolebinding_cluster_admin_escalation(self):
        """RoleBinding referencing cluster-admin ClusterRole triggers CRITICAL finding."""
        from kubectl_recon.scanners.rbac import scan_rbac

        mock_rbs = [
            {
                "metadata": {"name": "admin-rb", "namespace": "prod"},
                "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                "subjects": [{"kind": "ServiceAccount", "name": "deployer-sa", "namespace": "prod"}],
            }
        ]
        mock_sas = [{"metadata": {"name": "deployer-sa", "namespace": "prod"}}]

        def mock_get_json(resource, **kwargs):
            if "clusterrolebinding" in resource:
                return []
            if "clusterrole" in resource:
                return [{"metadata": {"name": "cluster-admin"}, "rules": [{"resources": ["*"], "verbs": ["*"]}]}]
            if "rolebinding" in resource:
                return mock_rbs
            if "serviceaccount" in resource:
                return mock_sas
            return []

        with patch("kubectl_recon.scanners.rbac.get_json", side_effect=mock_get_json):
            _, findings, _ = scan_rbac(namespace="prod")

        assert len(findings["CRITICAL"]) >= 1
        assert any("cluster-admin" in f and "RoleBinding" in f for f in findings["CRITICAL"])

    def test_default_sa_non_default_rolebinding(self):
        """Default SA with a non-system RoleBinding triggers MEDIUM finding."""
        from kubectl_recon.scanners.rbac import scan_rbac

        mock_rbs = [
            {
                "metadata": {"name": "custom-rb", "namespace": "prod"},
                "roleRef": {"kind": "Role", "name": "custom-role"},
                "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "prod"}],
            }
        ]
        mock_sas = [{"metadata": {"name": "default", "namespace": "prod"}}]

        def mock_get_json(resource, **kwargs):
            if "clusterrolebinding" in resource:
                return []
            if "clusterrole" in resource:
                return []
            if "rolebinding" in resource:
                return mock_rbs
            if "serviceaccount" in resource:
                return mock_sas
            return []

        with patch("kubectl_recon.scanners.rbac.get_json", side_effect=mock_get_json):
            _, findings, _ = scan_rbac(namespace="prod")

        assert len(findings["MODERATE"]) >= 1
        assert any("default" in f and "custom-rb" in f for f in findings["MODERATE"])

    def test_group_in_rolebinding(self):
        """Group subject in RoleBinding triggers MEDIUM finding."""
        from kubectl_recon.scanners.rbac import scan_rbac

        mock_rbs = [
            {
                "metadata": {"name": "group-rb", "namespace": "dev"},
                "roleRef": {"kind": "Role", "name": "dev-role"},
                "subjects": [{"kind": "Group", "name": "system:authenticated"}],
            }
        ]
        mock_sas = [{"metadata": {"name": "default", "namespace": "dev"}}]

        def mock_get_json(resource, **kwargs):
            if "clusterrolebinding" in resource:
                return []
            if "clusterrole" in resource:
                return []
            if "rolebinding" in resource:
                return mock_rbs
            if "serviceaccount" in resource:
                return mock_sas
            return []

        with patch("kubectl_recon.scanners.rbac.get_json", side_effect=mock_get_json):
            _, findings, _ = scan_rbac(namespace="dev")

        assert len(findings["MODERATE"]) >= 1
        assert any("system:authenticated" in f and "namespace-level" in f for f in findings["MODERATE"])


class TestConfigMapContentScan:
    def test_empty_configmaps(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_configmap_content

        summary, findings, warning = scan_configmap_content(namespace="vuln-operator")
        assert isinstance(findings, dict)
        assert "CONFIGMAP" in summary

    def test_detects_connection_string(self):
        from unittest.mock import patch

        from kubectl_recon.scanners.rbac import scan_configmap_content

        mock_cms = [
            {
                "metadata": {"name": "db-config", "namespace": "test"},
                "data": {"DATABASE_URL": "postgres://user:pass@db.example.com:5432/mydb"},
            }
        ]

        with patch("kubectl_recon.scanners.rbac.get_json", return_value=mock_cms):
            summary, findings, _ = scan_configmap_content(namespace="test")
            assert len(findings["IMPORTANT"]) >= 1
            assert any("connection string" in f for f in findings["IMPORTANT"])

    def test_detects_password_key(self):
        from unittest.mock import patch

        from kubectl_recon.scanners.rbac import scan_configmap_content

        mock_cms = [
            {
                "metadata": {"name": "app-config", "namespace": "test"},
                "data": {"db_password": "supersecret123"},
            }
        ]

        with patch("kubectl_recon.scanners.rbac.get_json", return_value=mock_cms):
            summary, findings, _ = scan_configmap_content(namespace="test")
            assert len(findings["MODERATE"]) >= 1
            assert any("PASSWORD" in f for f in findings["MODERATE"])

    def test_configmap_with_multiple_patterns(self):
        """A single ConfigMap with multiple sensitive keys produces multiple findings."""
        from unittest.mock import patch

        from kubectl_recon.scanners.rbac import scan_configmap_content

        mock_cms = [
            {
                "metadata": {"name": "multi-sensitive", "namespace": "test"},
                "data": {
                    "db_password": "hunter2",
                    "api_token": "tok-abc123",
                    "redis_url": "redis://cache.internal:6379/0",
                },
            }
        ]

        with patch("kubectl_recon.scanners.rbac.get_json", return_value=mock_cms):
            summary, findings, _ = scan_configmap_content(namespace="test")

        total = sum(len(v) for v in findings.values())
        assert total >= 2, f"Expected at least 2 findings for multiple sensitive keys, got {total}"
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "PASSWORD" in all_text or "password" in all_text.lower()
        assert "TOKEN" in all_text or "REDIS" in all_text

    def test_ignores_safe_configmaps(self):
        from unittest.mock import patch

        from kubectl_recon.scanners.rbac import scan_configmap_content

        mock_cms = [
            {
                "metadata": {"name": "app-config", "namespace": "test"},
                "data": {"log_level": "info", "replicas": "3"},
            }
        ]

        with patch("kubectl_recon.scanners.rbac.get_json", return_value=mock_cms):
            summary, findings, _ = scan_configmap_content(namespace="test")
            total = sum(len(v) for v in findings.values())
            assert total == 0


class TestFinalizerAndLeaseScan:
    def test_empty_results(self, mock_cluster):
        from kubectl_recon.scanners.rbac import scan_finalizers_and_leases

        summary, findings, warning = scan_finalizers_and_leases(namespace="vuln-operator")
        assert isinstance(findings, dict)

    def test_detects_finalizers(self):
        from unittest.mock import patch

        from kubectl_recon.scanners.rbac import scan_finalizers_and_leases

        mock_pods = [
            {
                "metadata": {
                    "name": "test-pod",
                    "namespace": "test",
                    "finalizers": ["kubernetes.io/pv-protection"],
                },
            }
        ]

        def mock_get_json(resource, **kwargs):
            if "pod" in resource:
                return mock_pods
            return []

        with patch("kubectl_recon.scanners.rbac.get_json", side_effect=mock_get_json):
            summary, findings, _ = scan_finalizers_and_leases(namespace="test")
            assert len(findings["INFO"]) >= 1
            assert any("finalizer" in f.lower() for f in findings["INFO"])

    def test_detects_leader_leases(self):
        from unittest.mock import patch

        from kubectl_recon.scanners.rbac import scan_finalizers_and_leases

        mock_leases = [
            {
                "metadata": {"name": "operator-controller-leader", "namespace": "test"},
                "spec": {"holderIdentity": "operator-pod-abc123"},
            }
        ]

        def mock_get_json(resource, **kwargs):
            if "lease" in resource:
                return mock_leases
            if "namespace" in resource:
                return [{"metadata": {"name": "test"}}]
            return []

        with patch("kubectl_recon.scanners.rbac.get_json", side_effect=mock_get_json):
            summary, findings, _ = scan_finalizers_and_leases(namespace="test", all_namespaces=True)
            assert any("leader election" in f.lower() for f in findings.get("INFO", []))
