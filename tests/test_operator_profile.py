"""Tests for operator understanding and profile inference."""

from tests.mock_cluster import mock_cluster


class TestBuildOperatorProfile:
    def test_profile_from_csv_metadata(self):
        from kubectl_recon.scanners.operator import build_operator_profile

        csv_data = {
            "spec": {
                "displayName": "PostgreSQL Operator",
                "description": "Manages PostgreSQL databases",
                "keywords": ["database", "postgresql"],
                "provider": {"name": "CrunchyData"},
                "maturity": "stable",
                "links": [{"name": "Docs", "url": "https://example.com"}],
            }
        }
        operator_info = {"image": "postgres-operator:latest", "operator_name": "postgres-op"}
        profile = build_operator_profile(operator_info, csv_data)
        assert profile["display_name"] == "PostgreSQL Operator"
        assert profile["provider"] == "CrunchyData"
        assert profile["maturity"] == "stable"
        assert profile["inferred_category"] == "database"
        assert profile["data_sensitivity"] == "IMPORTANT"

    def test_profile_without_csv(self):
        from kubectl_recon.scanners.operator import build_operator_profile

        operator_info = {"image": "postgres-operator:latest", "operator_name": "postgres-operator"}
        profile = build_operator_profile(operator_info)
        assert profile["display_name"] == ""
        assert profile["inferred_category"] == "database"
        assert profile["inferred_purpose"] == "Database"
        assert profile["data_sensitivity"] == "IMPORTANT"

    def test_purpose_inference_from_image(self):
        from kubectl_recon.scanners.operator import build_operator_profile

        operator_info = {"image": "quay.io/org/cert-manager-controller:v1.0", "operator_name": "cert-manager"}
        profile = build_operator_profile(operator_info)
        assert profile["inferred_category"] == "certificate"
        assert profile["data_sensitivity"] == "CRITICAL"

    def test_purpose_inference_from_keywords(self):
        from kubectl_recon.scanners.operator import build_operator_profile

        csv_data = {"spec": {"keywords": ["monitoring", "prometheus", "metrics"]}}
        operator_info = {"image": "some-image:latest", "operator_name": "some-operator"}
        profile = build_operator_profile(operator_info, csv_data)
        assert profile["inferred_category"] == "monitoring"

    def test_purpose_inference_from_crd_descriptions(self):
        from kubectl_recon.scanners.operator import build_operator_profile

        operator_info = {"image": "my-operator:latest", "operator_name": "my-operator"}
        crd_descs = [
            {"field": "spec.databaseSize", "description": "Size of the database instance"},
            {"field": "spec.backupSchedule", "description": "Cron schedule for database backups"},
        ]
        profile = build_operator_profile(operator_info, crd_field_descriptions=crd_descs)
        assert profile["inferred_category"] == "database"

    def test_purpose_inference_from_env_vars(self):
        from kubectl_recon.scanners.operator import build_operator_profile

        operator_info = {
            "image": "my-operator:latest",
            "operator_name": "my-operator",
            "all_env_vars": {"KAFKA_BROKER": "kafka:9092", "KAFKA_TOPIC": "events"},
        }
        profile = build_operator_profile(operator_info)
        assert profile["inferred_category"] == "messaging"

    def test_data_sensitivity_mapping(self):
        from kubectl_recon.scanners.operator import build_operator_profile

        operator_info = {"image": "vault-operator:latest", "operator_name": "vault-operator"}
        profile = build_operator_profile(operator_info)
        assert profile["data_sensitivity"] == "CRITICAL"
        assert "authentication" in profile["business_impact"]

    def test_business_impact_with_cluster_admin(self):
        from kubectl_recon.scanners.operator import build_operator_profile

        operator_info = {
            "image": "postgres-operator:latest",
            "operator_name": "postgres-op",
            "rbac": {"dangerous_permissions": [{"resources": "*", "verbs": "*"}]},
        }
        profile = build_operator_profile(operator_info)
        assert "cluster-admin" in profile["business_impact"]

    def test_business_impact_fallback(self):
        from kubectl_recon.scanners.operator import build_operator_profile

        operator_info = {"image": "custom-thing:latest", "operator_name": "custom-thing"}
        profile = build_operator_profile(operator_info)
        assert profile["inferred_purpose"] == "General workload management"
        assert profile["data_sensitivity"] == "MODERATE"

    def test_manages_from_crd_descriptions(self):
        from kubectl_recon.scanners.operator import build_operator_profile

        operator_info = {"image": "op:latest", "operator_name": "op"}
        crd_descs = [
            {"field": "spec.replicas", "description": "Number of replicas"},
            {"field": "spec.image", "description": "Container image to deploy"},
        ]
        profile = build_operator_profile(operator_info, crd_field_descriptions=crd_descs)
        assert len(profile["manages"]) == 2
        assert "Number of replicas" in profile["manages"]

    def test_profile_wired_into_operator_info(self, mock_cluster):
        from kubectl_recon.scanners.operator import (
            build_operator_profile,
            discover_operator,
            discover_operator_crds,
            get_csv_data,
            map_operator_rbac,
        )
        from kubectl_recon.scanners.operator_exploit import extract_crd_descriptions

        csv_data = get_csv_data("vuln-operator")
        info = discover_operator("vuln-operator")
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        info["rbac"] = rbac
        info["crds_owned"] = discover_operator_crds("vuln-operator", info["namespace"], csv_data)

        crd_descs = []
        for crd in info["crds_owned"]:
            crd_descs.extend(extract_crd_descriptions(crd["name"]))
        info["operator_profile"] = build_operator_profile(info, csv_data, crd_descs)

        assert "operator_profile" in info
        profile = info["operator_profile"]
        assert profile["display_name"] == "VulnApp Operator"
        assert profile["provider"] == "Security Testing Inc"
        assert len(profile["manages"]) > 0


class TestExtractCrdDescriptions:
    def test_extract_descriptions(self, mock_cluster):
        from kubectl_recon.scanners.operator_exploit import extract_crd_descriptions

        descs = extract_crd_descriptions("vulnapps.vuln.example.com")
        assert len(descs) > 0
        fields = {d["field"] for d in descs}
        assert any("image" in f for f in fields)
        assert all(d.get("description") for d in descs)

    def test_empty_crd(self, mock_cluster):
        from kubectl_recon.scanners.operator_exploit import extract_crd_descriptions

        descs = extract_crd_descriptions("nonexistent.example.com")
        assert descs == []

    def test_descriptions_have_content(self, mock_cluster):
        from kubectl_recon.scanners.operator_exploit import extract_crd_descriptions

        descs = extract_crd_descriptions("vulnapps.vuln.example.com")
        for d in descs:
            assert "field" in d
            assert "description" in d
            assert len(d["description"]) > 0


class TestProfileInReport:
    def test_profile_in_markdown_report(self, mock_cluster):
        from kubectl_recon.scanners.operator import (
            build_operator_profile,
            discover_operator,
            discover_operator_crds,
            format_operator_report,
            get_csv_data,
            map_operator_rbac,
        )

        csv_data = get_csv_data("vuln-operator")
        info = discover_operator("vuln-operator")
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        info["rbac"] = rbac
        info["crds_owned"] = discover_operator_crds("vuln-operator", info["namespace"], csv_data)
        info["webhooks"] = {}
        info["operand_namespaces"] = []
        info["blast_radius"] = "CRITICAL"
        info["operator_profile"] = build_operator_profile(info, csv_data)

        report = format_operator_report(info, markdown=True)
        assert "### Operator Profile" in report
        assert "VulnApp Operator" in report
        assert "Security Testing Inc" in report

    def test_profile_in_ascii_report(self, mock_cluster):
        from kubectl_recon.scanners.operator import (
            build_operator_profile,
            discover_operator,
            discover_operator_crds,
            format_operator_report,
            get_csv_data,
            map_operator_rbac,
        )

        csv_data = get_csv_data("vuln-operator")
        info = discover_operator("vuln-operator")
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        info["rbac"] = rbac
        info["crds_owned"] = discover_operator_crds("vuln-operator", info["namespace"], csv_data)
        info["webhooks"] = {}
        info["operand_namespaces"] = []
        info["blast_radius"] = "CRITICAL"
        info["operator_profile"] = build_operator_profile(info, csv_data)

        report = format_operator_report(info, markdown=False)
        assert "Operator Profile" in report
        assert "VulnApp Operator" in report

    def test_no_profile_when_absent(self, mock_cluster):
        from kubectl_recon.scanners.operator import (
            discover_operator,
            format_operator_report,
            map_operator_rbac,
        )

        info = discover_operator("vuln-operator")
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        info["rbac"] = rbac
        info["crds_owned"] = []
        info["webhooks"] = {}
        info["operand_namespaces"] = []
        info["blast_radius"] = "CRITICAL"

        report = format_operator_report(info, markdown=True)
        assert "### Operator Profile" not in report
