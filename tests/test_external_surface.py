"""Tests for external attack surface intelligence."""

from tests.mock_cluster import mock_cluster


class TestExternalSurface:
    def test_scan_returns_surface(self, mock_cluster):
        from kubectl_recon.scanners.external_surface import scan_external_surface

        surface = scan_external_surface(namespace="vuln-operator")
        assert "routes" in surface
        assert "nodeport_services" in surface
        assert "loadbalancer_services" in surface
        assert "cluster_endpoints" in surface
        assert "technology_endpoints" in surface

    def test_cluster_wide_includes_endpoints(self, mock_cluster):
        from kubectl_recon.scanners.external_surface import scan_external_surface

        surface = scan_external_surface(namespace="vuln-operator", cluster_wide=True)
        assert len(surface["cluster_endpoints"]) > 0
        names = [ep["name"] for ep in surface["cluster_endpoints"]]
        assert "Console" in names or "API Server" in names

    def test_namespace_scoped_no_cluster_endpoints(self, mock_cluster):
        from kubectl_recon.scanners.external_surface import scan_external_surface

        surface = scan_external_surface(namespace="vuln-operator", cluster_wide=False)
        assert len(surface["cluster_endpoints"]) == 0


class TestExternalSurfaceFormatting:
    def test_format_markdown(self, mock_cluster):
        from kubectl_recon.scanners.external_surface import format_external_surface, scan_external_surface

        surface = scan_external_surface(namespace="vuln-workloads")
        output = format_external_surface(surface)
        assert "## External Attack Surface" in output

    def test_format_tools(self, mock_cluster):
        from kubectl_recon.scanners.external_surface import format_for_tools, scan_external_surface

        surface = scan_external_surface(namespace="vuln-workloads")
        output = format_for_tools(surface)
        assert "Tool-Ready Output" in output

    def test_cluster_wide_format(self, mock_cluster):
        from kubectl_recon.scanners.external_surface import format_external_surface, scan_external_surface

        surface = scan_external_surface(all_namespaces=True, cluster_wide=True)
        output = format_external_surface(surface)
        assert "Cluster-Wide Endpoints" in output


class TestTechnologyMatching:
    def test_prometheus_matched(self):
        from kubectl_recon.scanners.external_surface import _match_technology

        surface = {"technology_endpoints": []}
        _match_technology("prometheus-k8s.apps.example.com", "prometheus-route", surface)
        assert len(surface["technology_endpoints"]) == 1
        assert surface["technology_endpoints"][0]["technology"] == "Prometheus"

    def test_no_match(self):
        from kubectl_recon.scanners.external_surface import _match_technology

        surface = {"technology_endpoints": []}
        _match_technology("myapp.apps.example.com", "myapp-route", surface)
        assert len(surface["technology_endpoints"]) == 0
