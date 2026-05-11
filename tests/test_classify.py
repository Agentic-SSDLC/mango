"""Tests for finding classification and location parsing."""

from mango.output.classify import classify_finding, parse_finding_location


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


class TestClassifyNewRules:
    """Ensure newer SARIF rules (084+) are classified correctly."""

    def test_cross_tenant_resource_access(self):
        assert classify_finding("Cross-tenant resource access isolation failure") == "K8S-SEC-084"

    def test_tenant_network_reach(self):
        assert classify_finding("Tenant network reach to target services") == "K8S-SEC-085"

    def test_tenant_api_access(self):
        assert classify_finding("Tenant API access to target namespace") == "K8S-SEC-086"

    def test_webhook_cross_tenant_scope(self):
        assert classify_finding("Webhook has cluster-wide tenant scope") == "K8S-SEC-087"

    def test_missing_resource_quota(self):
        assert classify_finding("No ResourceQuota configured") == "K8S-SEC-088"

    def test_missing_limit_range(self):
        assert classify_finding("No LimitRange configured") == "K8S-SEC-089"

    def test_no_node_scheduling_isolation(self):
        assert classify_finding("No node scheduling isolation constraints") == "K8S-SEC-090"

    def test_cross_namespace_crd_reference(self):
        assert classify_finding("Cross-namespace CRD reference to other tenant") == "K8S-SEC-091"

    def test_ingress_annotation_interference(self):
        assert classify_finding("Ingress annotation interference via snippet") == "K8S-SEC-092"

    def test_missing_default_deny_tenant(self):
        assert classify_finding("No default-deny for tenant namespace") == "K8S-SEC-093"

    def test_cross_tenant_network_allowed(self):
        assert classify_finding("Cross-tenant network traffic allowed by policy") == "K8S-SEC-094"

    def test_kernel_cve(self):
        assert classify_finding("Kernel vulnerable to container escape CVE") == "K8S-SEC-095"

    def test_mtls_permissive(self):
        assert classify_finding("PeerAuthentication mTLS PERMISSIVE mode") == "K8S-SEC-096"

    def test_authz_policy_allow(self):
        assert classify_finding("AuthorizationPolicy ALLOW with no rules") == "K8S-SEC-097"

    def test_sidecar_injection(self):
        assert classify_finding("Sidecar injection disabled missing istio-proxy") == "K8S-SEC-098"

    def test_runlevel_bypass(self):
        assert classify_finding("openshift.io/run-level=0 set on namespace") == "K8S-SEC-099"

    def test_runlevel_escalation(self):
        assert classify_finding("SA can create namespaces run-level escalation") == "K8S-SEC-100"

    def test_file_capabilities(self):
        assert classify_finding("File capabilities enabling privesc") == "K8S-SEC-101"

    def test_unknown_still_catches(self):
        assert classify_finding("some completely unknown finding text") == "K8S-SEC-999"
