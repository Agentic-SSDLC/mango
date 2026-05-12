"""Mock cluster responses for offline unit testing.

Intercepts subprocess.check_output calls to oc/kubectl and returns
fixture data instead of making real API calls. This allows testing
all scanner modules without a live cluster.

Usage:
    from tests.mock_cluster import mock_cluster

    def test_something(mock_cluster):
        from mango.scanners.pods import scan_pod_security
        summary, findings, warning = scan_pod_security(namespace="vuln-operator")
        assert "CRITICAL" in findings
"""

import json
import os
import subprocess
from unittest.mock import patch

import pytest

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures")


def _load_fixture(name):
    path = os.path.join(FIXTURES_DIR, name)
    if os.path.exists(path):
        with open(path) as f:
            return json.dumps(json.load(f)).encode()
    return json.dumps({"items": []}).encode()


def _mock_check_output(cmd, **kwargs):
    """Route oc/kubectl commands to fixture data."""
    if not isinstance(cmd, list):
        raise subprocess.CalledProcessError(1, cmd)

    cmd_str = " ".join(str(c) for c in cmd)

    # oc/kubectl get <resource> ... -o json
    if "get" in cmd and ("-o" in cmd or "--no-headers" in cmd):
        resource = None
        namespace = None
        all_ns = "-A" in cmd or "--all-namespaces" in cmd

        for i, arg in enumerate(cmd):
            if arg == "get" and i + 1 < len(cmd) and not cmd[i + 1].startswith("-"):
                resource = cmd[i + 1]
            if arg == "-n" and i + 1 < len(cmd):
                namespace = cmd[i + 1]

        if resource:
            return _route_get(resource, namespace, all_ns, cmd_str, cmd)

    # oc/kubectl auth can-i
    if "auth" in cmd and "can-i" in cmd:
        # Cross-tenant isolation: deployer-sa in team-alpha can access team-beta secrets
        if "deployer-sa" in cmd_str and "team-beta" in cmd_str and "secrets" in cmd_str:
            return b"yes\n"
        # deployer-sa can access team-beta configmaps
        if "deployer-sa" in cmd_str and "team-beta" in cmd_str and "configmaps" in cmd_str:
            return b"yes\n"
        # deployer-sa cannot access team-beta pods/exec
        if "deployer-sa" in cmd_str and "team-beta" in cmd_str and ("pods" in cmd_str or "exec" in cmd_str):
            raise subprocess.CalledProcessError(1, cmd, output=b"no\n")
        # Default SA in team-alpha has no custom bindings (returns yes for general can-i)
        if "-n" in cmd and "team-" in cmd_str:
            raise subprocess.CalledProcessError(1, cmd, output=b"no\n")
        return b"yes\n"

    # oc/kubectl wait
    if "wait" in cmd:
        return b""

    # oc/kubectl version
    if "version" in cmd:
        return json.dumps({"serverVersion": {"major": "1", "minor": "34"}}).encode()

    # oc whoami
    if "whoami" in cmd:
        return b"cluster-admin\n"

    # oc get nodes
    if "nodes" in cmd and "--no-headers" in cmd:
        return b"node1 Ready master 5d v1.34.0\nnode2 Ready worker 5d v1.34.0\n"

    # oc api-resources
    if "api-resources" in cmd:
        return b"pods\nservices\ndeployments\nsecrets\nconfigmaps\nserviceaccounts\nnetworkpolicies\n"

    # oc/kubectl logs
    if "logs" in cmd:
        if "vuln-operator" in cmd_str:
            return b"2026-01-01T00:00:00Z Starting operator\n2026-01-01T00:00:01Z API_KEY=AKIA1234567890ABCDEF\n2026-01-01T00:00:02Z password=supersecret123\n"
        return b"2026-01-01T00:00:00Z Normal startup\n"

    # oc run / exec / delete (for active recon)
    if "run" in cmd or "delete" in cmd:
        return b""
    if "exec" in cmd:
        if "recon-ok" in cmd_str:
            return b"recon-ok\n"
        if "ss -tlnp" in cmd_str or "netstat -tlnp" in cmd_str:
            return b"State  Recv-Q Send-Q Local Address:Port\nLISTEN 0      128    0.0.0.0:8080\n"
        if "169.254.169.254" in cmd_str:
            return b"404 Not Found"
        if "ifconfig.me" in cmd_str:
            return b"1.2.3.4"
        if "kubernetes.default" in cmd_str:
            return b'{"kind":"Status","code":403}'
        if "find / -perm -4000" in cmd_str:
            return b"/usr/bin/passwd\n/usr/bin/su\n/usr/bin/find\n/usr/bin/vim\n"
        if "CapEff" in cmd_str:
            return b"00000000a80435fb\n"
        if "getcap" in cmd_str:
            return b"/usr/bin/python3.11 cap_setuid+ep\n/usr/bin/ping cap_net_raw+ep\n"
        if "CRED:" in cmd_str:
            return b"CRED:/root/.aws/credentials\nCRED:/root/.pgpass\n"
        if "id_rsa" in cmd_str and "find" in cmd_str:
            return b"/root/.ssh/id_rsa\n/app/.env\n/app/.git\n"
        if "grep -il" in cmd_str and "password" in cmd_str:
            return b"/app/.env\n"
        if "grep -icE" in cmd_str and "bash_history" in cmd_str:
            return b"0\n"
        if "/var/run/secrets/" in cmd_str and "find" in cmd_str:
            return b"/var/run/secrets/kubernetes.io/serviceaccount/token\n/var/run/secrets/kubernetes.io/serviceaccount/ca.crt\n"
        if "head -c 500" in cmd_str and ".aws" in cmd_str:
            return b"[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        if ".git/config" in cmd_str:
            return b"[remote \"origin\"]\n\turl = https://github.com/example/repo.git\n"
        if "WRITABLE:" in cmd_str:
            return b""
        if "docker.sock" in cmd_str or "crio.sock" in cmd_str:
            return b""
        if "uname" in cmd_str:
            return b"5.15.0-1234.el8.x86_64\n"
        if "pass|key|token" in cmd_str or "PASS|KEY|TOKEN" in cmd_str.upper():
            return b"3\n"
        if "ESCAPE:" in cmd_str:
            return b""
        if "/dev/sda" in cmd_str or "/dev/vda" in cmd_str:
            return b""
        if "debugfs" in cmd_str or "tracefs" in cmd_str:
            return b""
        if "dmesg" in cmd_str:
            return b""
        if "release_agent" in cmd_str:
            return b""
        if "nosuid" in cmd_str:
            return b""
        if "/proc/self/attr/current" in cmd_str:
            return b"system_u:system_r:container_t:s0:c1,c2\x00"
        if "Seccomp" in cmd_str:
            return b"Seccomp:\t2\nSeccomp_filters:\t1\n"
        if "/proc/*/cmdline" in cmd_str:
            return b"15\n"
        if "/proc/net/tcp" in cmd_str:
            return b"5\n"
        if "serviceaccount/token" in cmd_str:
            return b"eyJhbGciOiJSUzI1NiIs"
        if "/proc/1/cgroup" in cmd_str:
            return b"0::/kubepods.slice/kubepods-burstable.slice/crio-abc123.scope\n"
        return b""

    raise subprocess.CalledProcessError(1, cmd, output=b"", stderr=b"mock: unknown command")


def _route_get(resource, namespace, all_ns, cmd_str, cmd=None):
    """Route GET requests to fixtures."""
    if cmd is None:
        cmd = cmd_str.split()

    if resource.lower() == "nodes":
        return b"node1 Ready master 5d v1.34.0\nnode2 Ready worker 5d v1.34.0\n"

    resource = resource.lower().rstrip("s") if resource not in ("nodes",) else resource

    # Namespace-specific
    if namespace == "vuln-operator":
        mapping = {
            "pod": "vuln_operator_pods.json",
            "deployment": "vuln_operator_deployments.json",
            "serviceaccount": "vuln_operator_serviceaccounts.json",
            "service": "vuln_operator_services.json",
            "secret": "vuln_operator_secrets.json",
            "networkpolicie": "vuln_operator_networkpolicies.json",
            "networkpolicy": "vuln_operator_networkpolicies.json",
            "namespace": "vuln_operator_namespace.json",
            "event": "vuln_operator_events.json",
        }
        for key, fixture in mapping.items():
            if key in resource:
                return _load_fixture(fixture)

    elif namespace == "vuln-workloads":
        mapping = {
            "pod": "vuln_workloads_pods.json",
            "serviceaccount": "vuln_workloads_serviceaccounts.json",
            "service": "vuln_workloads_services.json",
            "secret": "vuln_workloads_secrets.json",
            "networkpolicie": "vuln_workloads_networkpolicies.json",
            "networkpolicy": "vuln_workloads_networkpolicies.json",
            "namespace": "vuln_workloads_namespace.json",
            "route": "vuln_workloads_routes.json",
            "vulnapp": "vuln_workloads_vulnapps.json",
        }
        for key, fixture in mapping.items():
            if key in resource:
                return _load_fixture(fixture)

    # Tenant-specific namespace mocking
    if namespace == "team-alpha":
        if "rolebinding" in resource:
            return json.dumps({"items": [
                {"metadata": {"name": "deployer-binding"},
                 "roleRef": {"kind": "Role", "name": "deployer-role"},
                 "subjects": [{"kind": "ServiceAccount", "name": "deployer-sa", "namespace": "team-alpha"}]},
            ]}).encode()
        if "serviceaccount" in resource:
            return json.dumps({"items": [
                {"metadata": {"name": "default", "namespace": "team-alpha"}},
                {"metadata": {"name": "deployer-sa", "namespace": "team-alpha"}},
            ]}).encode()
        if "resourcequota" in resource:
            return json.dumps({"items": []}).encode()
        if "limitrange" in resource:
            return json.dumps({"items": []}).encode()
        if "networkpolicie" in resource or "networkpolicy" in resource:
            return json.dumps({"items": []}).encode()
        if "pod" in resource:
            return json.dumps({"items": [
                {"metadata": {"name": "alpha-app-1", "namespace": "team-alpha"},
                 "spec": {"containers": [{"name": "app"}]}},
            ]}).encode()
        if "service" in resource:
            return json.dumps({"items": [
                {"metadata": {"name": "alpha-api", "namespace": "team-alpha"},
                 "spec": {"type": "ClusterIP", "ports": [{"port": 8080}]}},
            ]}).encode()
        if "ingress" in resource:
            return json.dumps({"items": [
                {"metadata": {"name": "alpha-ingress", "namespace": "team-alpha",
                              "annotations": {"nginx.ingress.kubernetes.io/configuration-snippet": "proxy_set_header X-Hack true;"}},
                 "spec": {"rules": [{"http": {"paths": [{"backend": {"service": {"name": "alpha-api"}}}]}}]}},
            ]}).encode()

    if namespace == "team-beta":
        if "rolebinding" in resource:
            return json.dumps({"items": []}).encode()
        if "serviceaccount" in resource:
            return json.dumps({"items": [
                {"metadata": {"name": "default", "namespace": "team-beta"}},
            ]}).encode()
        if "resourcequota" in resource:
            return json.dumps({"items": [
                {"metadata": {"name": "beta-quota"}, "spec": {"hard": {
                    "requests.cpu": "4", "requests.memory": "8Gi", "limits.cpu": "8", "limits.memory": "16Gi", "pods": "20",
                }}},
            ]}).encode()
        if "limitrange" in resource:
            return json.dumps({"items": [
                {"metadata": {"name": "beta-limits"}, "spec": {"limits": [{"type": "Container", "default": {"cpu": "500m", "memory": "512Mi"}}]}},
            ]}).encode()
        if "networkpolicie" in resource or "networkpolicy" in resource:
            return json.dumps({"items": [
                {"metadata": {"name": "default-deny"}, "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}},
            ]}).encode()
        if "pod" in resource:
            return json.dumps({"items": [
                {"metadata": {"name": "beta-app-1", "namespace": "team-beta"},
                 "spec": {"containers": [{"name": "app"}], "nodeSelector": {"pool": "team-beta"}}},
            ]}).encode()
        if "service" in resource:
            return json.dumps({"items": [
                {"metadata": {"name": "beta-api", "namespace": "team-beta"},
                 "spec": {"type": "ClusterIP", "ports": [{"port": 8080}]}},
            ]}).encode()
        if "ingress" in resource:
            return json.dumps({"items": []}).encode()

    # Single resource by name
    if "namespace" in resource and "nonexistent" in cmd_str:
        raise subprocess.CalledProcessError(1, cmd, output=b"", stderr=b"not found")
    if "namespace" in resource and "team-alpha" in cmd_str:
        return json.dumps({"metadata": {"name": "team-alpha", "labels": {}}}).encode()
    if "namespace" in resource and "team-beta" in cmd_str:
        return json.dumps({"metadata": {"name": "team-beta", "labels": {}}}).encode()

    if "mutatingwebhookconfiguration" in resource:
        return json.dumps({"items": [
            {"metadata": {"name": "alpha-webhook"},
             "webhooks": [{
                 "name": "alpha-mutating.example.com",
                 "clientConfig": {"service": {"name": "webhook-svc", "namespace": "team-alpha"}},
             }]},
        ]}).encode()
    if "validatingwebhookconfiguration" in resource:
        return json.dumps({"items": [
            {"metadata": {"name": "beta-webhook"},
             "webhooks": [{
                 "name": "beta-validating.example.com",
                 "clientConfig": {"service": {"name": "webhook-svc", "namespace": "kube-system"}},
             }]},
        ]}).encode()

    if "namespace" in resource and "vuln-operator" in cmd_str:
        return _load_fixture("vuln_operator_namespace.json")
    if "namespace" in resource and "vuln-workloads" in cmd_str:
        return _load_fixture("vuln_workloads_namespace.json")
    if "proxy" in resource and "cluster" in cmd_str:
        return json.dumps({"spec": {"httpProxy": "", "httpsProxy": "", "noProxy": ""}}).encode()
    if "ingresscontroller" in resource:
        return json.dumps({"items": [{"metadata": {"name": "default"}, "spec": {}}]}).encode()
    if "console" in resource and "cluster" in cmd_str:
        return json.dumps({"status": {"consoleURL": "https://console.test.example.com"}}).encode()
    if "oauth" in resource:
        return json.dumps(
            {
                "spec": {
                    "identityProviders": [{"name": "htpasswd", "type": "HTPasswd", "mappingMethod": "claim"}],
                    "tokenConfig": {"accessTokenMaxAgeSeconds": 86400},
                },
            }
        ).encode()
    if "apiserver" in resource:
        return json.dumps({"spec": {"encryption": {"type": "aescbc"}}}).encode()
    if "clusterversion" in resource:
        return json.dumps(
            {
                "status": {"desired": {"version": "4.19.30"}},
            }
        ).encode()
    if "infrastructure" in resource:
        return json.dumps(
            {
                "status": {
                    "platformStatus": {"type": "AWS"},
                    "controlPlaneTopology": "External",
                    "etcdDiscoveryDomain": "rosa.test.example.com",
                    "infrastructureName": "test-infra-123",
                },
            }
        ).encode()
    if ("crd" in resource or "customresourcedefinition" in resource) and "vulnapps" in cmd_str:
        return _load_fixture("vuln_crd_schema.json")
    if "crd" in resource or "customresourcedefinition" in resource:
        return _load_fixture("vuln_crd.json")

    # Cluster-scoped (all namespaces or no namespace)
    if all_ns or namespace is None:
        if "clusterrolebinding" in resource:
            return _load_fixture("filtered_clusterrolebindings.json")
        if "clusterrole" in resource:
            return _load_fixture("filtered_clusterroles.json")
        if "rolebinding" in resource:
            return _load_fixture("filtered_rolebindings.json")
        if "deployment" in resource:
            return _load_fixture("filtered_deployments.json")
        if "namespace" in resource:
            return json.dumps(
                {
                    "items": [
                        {"metadata": {"name": "vuln-operator", "labels": {}}},
                        {"metadata": {"name": "vuln-workloads", "labels": {}}},
                        {"metadata": {"name": "team-alpha", "labels": {}}},
                        {"metadata": {"name": "team-beta", "labels": {}}},
                    ]
                }
            ).encode()
        if "csv" in resource:
            return _load_fixture("vuln_csv.json")
        if "subscription" in resource:
            return json.dumps({"items": []}).encode()
        if "pod" in resource:
            pods_op = json.loads(_load_fixture("vuln_operator_pods.json"))
            pods_wl = json.loads(_load_fixture("vuln_workloads_pods.json"))
            return json.dumps({"items": pods_op.get("items", []) + pods_wl.get("items", [])}).encode()

    # Single resource GET (oc get pod POD_NAME -n NS -o json)
    if resource and not all_ns and namespace:
        # Check if there's a specific name after the resource type
        resource_idx = cmd.index("get") + 1 if "get" in cmd else -1
        if resource_idx > 0 and resource_idx + 1 < len(cmd):
            potential_name = cmd[resource_idx + 1]
            if not potential_name.startswith("-"):
                # Single resource by name — return matching item from fixture
                if "pod" in resource:
                    fixture = f"vuln_{namespace.replace('-', '_')}_pods.json"
                    data = json.loads(_load_fixture(fixture))
                    for item in data.get("items", []):
                        if item.get("metadata", {}).get("name", "").startswith(potential_name.split("-")[0]):
                            return json.dumps(item).encode()

    # Fallback
    return json.dumps({"items": []}).encode()


@pytest.fixture
def mock_cluster():
    """Fixture that mocks subprocess.check_output to return fixture data."""
    with (
        patch("subprocess.check_output", side_effect=_mock_check_output),
        patch("subprocess.check_output", side_effect=_mock_check_output),
    ):
        patches = [
            # Single patch point — all scanners use client.py
            patch("mango.client.subprocess.check_output", side_effect=_mock_check_output),
        ]
        for p in patches:
            p.start()
        yield
        for p in patches:
            p.stop()
