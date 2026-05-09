"""Tests for DNS name squatting detection."""

from unittest.mock import patch

from tests.mock_cluster import mock_cluster


class TestExtractServiceRefs:
    def test_short_url_reference(self):
        from kubectl_recon.scanners.dns_interception import _extract_service_refs

        refs = _extract_service_refs("postgres://redis:6379/db")
        assert len(refs) >= 1
        assert any(r["hostname"] == "redis" for r in refs)
        assert any(r["type"] == "short" for r in refs)

    def test_fqdn_not_flagged(self):
        from kubectl_recon.scanners.dns_interception import _extract_service_refs

        refs = _extract_service_refs("postgres://redis.other-ns.svc.cluster.local:6379/db")
        assert len(refs) == 0

    def test_localhost_ignored(self):
        from kubectl_recon.scanners.dns_interception import _extract_service_refs

        refs = _extract_service_refs("http://localhost:8080/api")
        assert len(refs) == 0

    def test_short_host_port(self):
        from kubectl_recon.scanners.dns_interception import _extract_service_refs

        refs = _extract_service_refs("redis:6379")
        assert len(refs) >= 1
        assert refs[0]["hostname"] == "redis"
        assert refs[0]["port"] == "6379"
        assert refs[0]["type"] == "short"

    def test_multiple_refs(self):
        from kubectl_recon.scanners.dns_interception import _extract_service_refs

        refs = _extract_service_refs("redis://cache:6379 mongodb://mongo:27017/db")
        assert len(refs) >= 2

    def test_empty_string(self):
        from kubectl_recon.scanners.dns_interception import _extract_service_refs

        assert _extract_service_refs("") == []

    def test_non_string(self):
        from kubectl_recon.scanners.dns_interception import _extract_service_refs

        assert _extract_service_refs(None) == []
        assert _extract_service_refs(42) == []

    def test_dotted_name_detected(self):
        from kubectl_recon.scanners.dns_interception import _extract_service_refs

        refs = _extract_service_refs("postgres://db.staging:5432/mydb")
        assert len(refs) >= 1
        dotted = [r for r in refs if r["type"] == "dotted"]
        assert len(dotted) >= 1
        assert dotted[0]["service_name"] == "db"
        assert dotted[0]["target_namespace"] == "staging"

    def test_three_part_domain_ignored(self):
        from kubectl_recon.scanners.dns_interception import _extract_service_refs

        refs = _extract_service_refs("https://api.example.com/v1")
        assert len(refs) == 0

    def test_dotted_tld_still_flagged(self):
        from kubectl_recon.scanners.dns_interception import _extract_service_refs

        refs = _extract_service_refs("https://myservice.io:443/api")
        dotted = [r for r in refs if r["type"] == "dotted"]
        assert len(dotted) >= 1
        assert dotted[0]["target_namespace"] == "io"


class TestScanDNSInterception:
    def test_empty_namespace(self, mock_cluster):
        from kubectl_recon.scanners.dns_interception import scan_dns_interception

        summary, findings, warning = scan_dns_interception(namespace="vuln-operator")
        assert isinstance(findings, dict)
        assert "DNS INTERCEPTION" in summary

    def test_detects_short_reference_in_env(self):
        from kubectl_recon.scanners.dns_interception import scan_dns_interception

        mock_pods = [
            {
                "metadata": {"name": "app-pod", "namespace": "test"},
                "spec": {
                    "containers": [
                        {
                            "name": "app",
                            "env": [{"name": "DATABASE_URL", "value": "postgres://db:5432/mydb"}],
                        }
                    ],
                },
            }
        ]

        def mock_get_json(resource, **kwargs):
            if "pod" in resource:
                return mock_pods
            if "service" in resource:
                return []
            if "configmap" in resource:
                return []
            if "namespace" in resource:
                return [{"metadata": {"name": "test"}}]
            return []

        with patch("kubectl_recon.scanners.dns_interception.get_json", side_effect=mock_get_json):
            summary, findings, _ = scan_dns_interception(namespace="test")
            assert len(findings["IMPORTANT"]) >= 1
            assert any("short name" in f and "db" in f for f in findings["IMPORTANT"])

    def test_detects_short_reference_in_configmap(self):
        from kubectl_recon.scanners.dns_interception import scan_dns_interception

        mock_cms = [
            {
                "metadata": {"name": "app-config", "namespace": "test"},
                "data": {"REDIS_URL": "redis://cache:6379"},
            }
        ]

        def mock_get_json(resource, **kwargs):
            if "configmap" in resource:
                return mock_cms
            if "service" in resource:
                return []
            if "pod" in resource:
                return []
            return []

        with patch("kubectl_recon.scanners.dns_interception.get_json", side_effect=mock_get_json):
            summary, findings, _ = scan_dns_interception(namespace="test")
            assert len(findings["IMPORTANT"]) >= 1
            assert any("cache" in f for f in findings["IMPORTANT"])

    def test_existing_service_is_medium(self):
        from kubectl_recon.scanners.dns_interception import scan_dns_interception

        mock_pods = [
            {
                "metadata": {"name": "app-pod", "namespace": "test"},
                "spec": {
                    "containers": [
                        {
                            "name": "app",
                            "env": [{"name": "REDIS_URL", "value": "redis://myredis:6379"}],
                        }
                    ],
                },
            }
        ]
        mock_services = [{"metadata": {"name": "myredis", "namespace": "test"}}]

        def mock_get_json(resource, **kwargs):
            if "pod" in resource:
                return mock_pods
            if "service" in resource:
                return mock_services
            if "configmap" in resource:
                return []
            return []

        with patch("kubectl_recon.scanners.dns_interception.get_json", side_effect=mock_get_json):
            summary, findings, _ = scan_dns_interception(namespace="test")
            assert len(findings["MODERATE"]) >= 1
            assert any("FQDN" in f for f in findings["MODERATE"])

    def test_dotted_name_namespace_exists(self):
        from kubectl_recon.scanners.dns_interception import scan_dns_interception

        mock_pods = [
            {
                "metadata": {"name": "app-pod", "namespace": "test"},
                "spec": {
                    "containers": [
                        {
                            "name": "app",
                            "env": [{"name": "DB_URL", "value": "postgres://db.staging:5432/mydb"}],
                        }
                    ],
                },
            }
        ]

        def mock_get_json(resource, **kwargs):
            if "pod" in resource:
                return mock_pods
            if "namespace" in resource:
                return [{"metadata": {"name": "test"}}, {"metadata": {"name": "staging"}}]
            return []

        with patch("kubectl_recon.scanners.dns_interception.get_json", side_effect=mock_get_json):
            summary, findings, _ = scan_dns_interception(namespace="test")
            assert len(findings["IMPORTANT"]) >= 1
            assert any("staging" in f and "search domain" in f for f in findings["IMPORTANT"])

    def test_fqdn_not_flagged(self):
        from kubectl_recon.scanners.dns_interception import scan_dns_interception

        mock_pods = [
            {
                "metadata": {"name": "app-pod", "namespace": "test"},
                "spec": {
                    "containers": [
                        {
                            "name": "app",
                            "env": [
                                {
                                    "name": "DB_URL",
                                    "value": "postgres://db.other-ns.svc.cluster.local:5432/mydb",
                                }
                            ],
                        }
                    ],
                },
            }
        ]

        def mock_get_json(resource, **kwargs):
            if "pod" in resource:
                return mock_pods
            return []

        with patch("kubectl_recon.scanners.dns_interception.get_json", side_effect=mock_get_json):
            summary, findings, _ = scan_dns_interception(namespace="test")
            total = sum(len(v) for v in findings.values())
            assert total == 0
