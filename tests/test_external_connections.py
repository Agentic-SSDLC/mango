"""Tests for external connection mapping."""

from unittest.mock import patch

from tests.mock_cluster import mock_cluster


class TestExtractConnections:
    def test_detects_postgres_url(self):
        from kubectl_recon.scanners.external_connections import _extract_connections

        connections = []
        _extract_connections("postgres://admin:pass@db.example.com:5432/mydb", "pod/test", "env:DB", connections)
        assert len(connections) >= 1
        assert any(c["hostname"] == "db.example.com" for c in connections)

    def test_detects_redis_url(self):
        from kubectl_recon.scanners.external_connections import _extract_connections

        connections = []
        _extract_connections("redis://cache.prod.internal:6379", "pod/test", "env:REDIS", connections)
        assert len(connections) >= 1

    def test_ignores_internal_fqdn(self):
        from kubectl_recon.scanners.external_connections import _extract_connections

        connections = []
        _extract_connections("http://svc.ns.svc.cluster.local:8080", "pod/test", "env:URL", connections)
        assert len(connections) == 0

    def test_ignores_short_name(self):
        from kubectl_recon.scanners.external_connections import _extract_connections

        connections = []
        _extract_connections("redis://cache:6379", "pod/test", "env:REDIS", connections)
        assert len(connections) == 0

    def test_detects_aws_rds(self):
        from kubectl_recon.scanners.external_connections import _extract_connections

        connections = []
        _extract_connections(
            "postgres://mydb.abc123.us-east-1.rds.amazonaws.com:5432/app", "pod/test", "env:DB", connections
        )
        assert len(connections) >= 1
        assert any(c.get("cloud_service") == "AWS RDS" for c in connections)

    def test_detects_azure_sql(self):
        from kubectl_recon.scanners.external_connections import _extract_connections

        connections = []
        _extract_connections("postgres://myserver.database.windows.net:5432/db", "pod/test", "env:DB", connections)
        assert len(connections) >= 1
        assert any(c.get("cloud_service") == "Azure SQL" for c in connections)

    def test_ignores_localhost(self):
        from kubectl_recon.scanners.external_connections import _extract_connections

        connections = []
        _extract_connections("http://localhost:8080/api", "pod/test", "env:URL", connections)
        assert len(connections) == 0


class TestScanExternalConnections:
    def test_empty_namespace(self, mock_cluster):
        from kubectl_recon.scanners.external_connections import scan_external_connections

        summary, findings, _ = scan_external_connections(namespace="vuln-operator")
        assert isinstance(findings, dict)
        assert "EXTERNAL CONNECTION" in summary

    def test_detects_connections_in_configmap(self):
        from kubectl_recon.scanners.external_connections import scan_external_connections

        mock_cms = [
            {
                "metadata": {"name": "app-config", "namespace": "test"},
                "data": {
                    "DB_URL": "postgres://admin:pass@mydb.abc123.us-east-1.rds.amazonaws.com:5432/app",
                    "API": "https://api.partner.com/v2",
                },
            }
        ]

        def mock_get_json(resource, **kwargs):
            if "configmap" in resource:
                return mock_cms
            return []

        with patch("kubectl_recon.scanners.external_connections.get_json", side_effect=mock_get_json):
            summary, findings, _ = scan_external_connections(namespace="test")
            all_findings = [f for sev in findings.values() for f in sev]
            assert any("AWS RDS" in f for f in all_findings)
            assert any("partner.com" in f for f in all_findings)
