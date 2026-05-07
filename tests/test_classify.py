"""Tests for finding classification and location parsing."""

from kubectl_recon.output.classify import classify_finding, parse_finding_location


class TestClassifyFinding:
    def test_privileged(self):
        assert classify_finding("PRIVILEGED container - full access") == "K8S-SEC-001"

    def test_host_network(self):
        assert classify_finding("Uses HOST NETWORK - sniff traffic") == "K8S-SEC-002"

    def test_host_pid(self):
        assert classify_finding("Uses HOST PID namespace") == "K8S-SEC-003"

    def test_root_uid(self):
        assert classify_finding("Running as ROOT (UID 0)") == "K8S-SEC-004"

    def test_privilege_escalation(self):
        assert classify_finding("PRIVILEGE ESCALATION allowed") == "K8S-SEC-005"

    def test_sensitive_host_path(self):
        assert classify_finding("Mounts SENSITIVE HOST PATH /etc") == "K8S-SEC-006"

    def test_docker_sock(self):
        assert classify_finding("Mounts DOCKER.SOCK") == "K8S-SEC-006"

    def test_latest_tag(self):
        assert classify_finding("Using LATEST tag") == "K8S-SEC-007"

    def test_resource_limits(self):
        assert classify_finding("No RESOURCE LIMITS set") == "K8S-SEC-008"

    def test_secret_env(self):
        assert classify_finding("SECRET mounted as ENV var") == "K8S-SEC-009"

    def test_network_policy(self):
        assert classify_finding("No NetworkPolicies found") == "K8S-SEC-011"

    def test_psa(self):
        assert classify_finding("Pod Security Admission enforce=privileged") == "K8S-SEC-013"

    def test_scc(self):
        assert classify_finding("Using SCC 'privileged'") == "K8S-SEC-012"

    def test_pull_policy(self):
        assert classify_finding("imagePullPolicy Never") == "K8S-SEC-014"

    def test_operator_sa_secret(self):
        assert classify_finding("SA has cluster-wide secret read access") == "K8S-SEC-030"

    def test_cluster_admin_binding(self):
        assert classify_finding("SA bound to cluster-admin via ClusterRoleBinding") == "K8S-SEC-031"

    def test_wildcard_rbac(self):
        assert classify_finding("Wildcard RBAC role grants * resources") == "K8S-SEC-032"

    def test_escalation_perms(self):
        assert classify_finding("SA has RBAC escalation verbs (bind, impersonate)") == "K8S-SEC-033"

    def test_metadata_service(self):
        assert classify_finding("Metadata service accessible at 169.254.169.254") == "K8S-SEC-020"

    def test_egress(self):
        assert classify_finding("Unrestricted egress - Pod can reach internet") == "K8S-SEC-027"

    def test_unknown_falls_through(self):
        assert classify_finding("some random finding") == "K8S-SEC-999"


class TestParseLocation:
    def test_namespace_pod_container(self):
        result = parse_finding_location("🚨 ns/pod[container]: message here")
        assert result is not None
        ns, pod, container, msg = result
        assert ns == "ns"
        assert pod == "pod"
        assert container == "container"
        assert msg == "message here"

    def test_namespace_pod_no_container(self):
        result = parse_finding_location("⚠️  ns/pod: some message")
        assert result is not None
        ns, pod, container, msg = result
        assert ns == "ns"
        assert pod == "pod"
        assert container is None

    def test_namespace_only(self):
        result = parse_finding_location("⚠️  openshift-monitoring: No NetworkPolicies")
        assert result is not None
        ns, pod, container, msg = result
        assert ns == "openshift-monitoring"
        assert pod == ""

    def test_invalid_format(self):
        result = parse_finding_location("not a finding")
        assert result is None
