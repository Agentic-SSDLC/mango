"""External attack surface intelligence — gather data for targeted external testing."""

import sys

from kubectl_recon.client import get_json, get_single_json, get_text

TECHNOLOGY_ENDPOINTS = {
    "prometheus": ["/api/v1/query", "/federate", "/metrics", "/graph"],
    "grafana": ["/api/dashboards", "/api/org", "/login"],
    "alertmanager": ["/api/v1/alerts", "/api/v1/silences"],
    "kibana": ["/api/status", "/app/kibana"],
    "console": ["/oauth/authorize", "/oauth/token"],
    "argocd": ["/api/v1/applications", "/auth/login"],
    "jenkins": ["/api/json", "/login"],
}


def scan_external_surface(namespace=None, all_namespaces=False, cluster_wide=False):
    """Gather external attack surface intelligence for targeted external testing.

    When cluster_wide is True (via -A or --external-surface), includes
    API server, console, OAuth, registry, and all Routes cluster-wide.
    Otherwise only shows in-scope namespace exposure.
    """
    surface = {
        "routes": [],
        "ingresses": [],
        "nodeport_services": [],
        "loadbalancer_services": [],
        "cluster_endpoints": [],
        "technology_endpoints": [],
    }

    print("🌐 Gathering external attack surface...", file=sys.stderr)

    if all_namespaces or cluster_wide:
        _collect_cluster_endpoints(surface)
        routes = get_json("routes", all_namespaces=True)
        ingresses = get_json("ingresses", all_namespaces=True)
        services = get_json("services", all_namespaces=True)
    else:
        routes = get_json("routes", namespace=namespace)
        ingresses = get_json("ingresses", namespace=namespace)
        services = get_json("services", namespace=namespace)

    for route in routes:
        host = route.get("spec", {}).get("host", "")
        tls = route.get("spec", {}).get("tls", {})
        ns = route.get("metadata", {}).get("namespace", "")
        name = route.get("metadata", {}).get("name", "")
        termination = tls.get("termination", "none") if tls else "none"
        scheme = "https" if tls else "http"
        surface["routes"].append(
            {
                "name": f"{ns}/{name}",
                "url": f"{scheme}://{host}",
                "host": host,
                "tls": termination,
            }
        )
        _match_technology(host, name, surface)

    for ing in ingresses:
        ns = ing.get("metadata", {}).get("namespace", "")
        name = ing.get("metadata", {}).get("name", "")
        for rule in ing.get("spec", {}).get("rules", []):
            host = rule.get("host", "")
            tls_hosts = [t.get("hosts", []) for t in ing.get("spec", {}).get("tls", [])]
            has_tls = any(host in hosts for hosts in tls_hosts)
            scheme = "https" if has_tls else "http"
            surface["ingresses"].append(
                {
                    "name": f"{ns}/{name}",
                    "url": f"{scheme}://{host}",
                    "host": host,
                    "tls": has_tls,
                }
            )

    node_ips = _get_node_external_ips()

    for svc in services:
        svc_type = svc.get("spec", {}).get("type", "")
        ns = svc.get("metadata", {}).get("namespace", "")
        name = svc.get("metadata", {}).get("name", "")

        if svc_type == "NodePort":
            for port in svc.get("spec", {}).get("ports", []):
                node_port = port.get("nodePort")
                if node_port:
                    surface["nodeport_services"].append(
                        {
                            "name": f"{ns}/{name}",
                            "port": node_port,
                            "target_port": port.get("targetPort"),
                            "protocol": port.get("protocol", "TCP"),
                            "node_ips": node_ips,
                        }
                    )

        elif svc_type == "LoadBalancer":
            ingress_list = svc.get("status", {}).get("loadBalancer", {}).get("ingress", [])
            for ing in ingress_list:
                external = ing.get("hostname", ing.get("ip", ""))
                if external:
                    for port in svc.get("spec", {}).get("ports", []):
                        surface["loadbalancer_services"].append(
                            {
                                "name": f"{ns}/{name}",
                                "external": external,
                                "port": port.get("port"),
                                "protocol": port.get("protocol", "TCP"),
                            }
                        )

    return surface


def format_external_surface(surface):
    """Format external surface as markdown for the report."""
    lines = []
    lines.append("## External Attack Surface\n")

    total = (
        len(surface["routes"])
        + len(surface["ingresses"])
        + len(surface["nodeport_services"])
        + len(surface["loadbalancer_services"])
        + len(surface["cluster_endpoints"])
    )
    lines.append(f"**{total} external endpoint(s) discovered**\n")

    if surface["cluster_endpoints"]:
        lines.append("### Cluster-Wide Endpoints\n")
        lines.append("| Endpoint | URL |")
        lines.append("|----------|-----|")
        for ep in surface["cluster_endpoints"]:
            lines.append(f"| {ep['name']} | {ep['url']} |")
        lines.append("")

    if surface["routes"]:
        lines.append("### Routes\n")
        lines.append("| Route | URL | TLS |")
        lines.append("|-------|-----|-----|")
        for r in surface["routes"]:
            lines.append(f"| {r['name']} | {r['url']} | {r['tls']} |")
        lines.append("")

    if surface["ingresses"]:
        lines.append("### Ingresses\n")
        lines.append("| Ingress | URL | TLS |")
        lines.append("|---------|-----|-----|")
        for i in surface["ingresses"]:
            lines.append(f"| {i['name']} | {i['url']} | {i['tls']} |")
        lines.append("")

    if surface["nodeport_services"]:
        lines.append("### NodePort Services\n")
        lines.append("| Service | NodePort | Node IPs |")
        lines.append("|---------|----------|----------|")
        for s in surface["nodeport_services"]:
            ips = ", ".join(s["node_ips"][:3]) if s["node_ips"] else "unknown"
            lines.append(f"| {s['name']} | {s['port']} | {ips} |")
        lines.append("")

    if surface["loadbalancer_services"]:
        lines.append("### LoadBalancer Services\n")
        lines.append("| Service | External | Port |")
        lines.append("|---------|----------|------|")
        for s in surface["loadbalancer_services"]:
            lines.append(f"| {s['name']} | {s['external']} | {s['port']} |")
        lines.append("")

    if surface["technology_endpoints"]:
        lines.append("### Technology-Specific Unauthenticated Endpoints\n")
        lines.append("Test these paths for unauthenticated access:\n")
        for tech in surface["technology_endpoints"]:
            lines.append(f"**{tech['technology']}** ({tech['host']}):")
            for path in tech["paths"]:
                lines.append(f"- `curl -sk {tech['scheme']}://{tech['host']}{path}`")
            lines.append("")

    return "\n".join(lines)


def format_for_tools(surface):
    """Format external surface as tool-ready lists."""
    lines = []
    lines.append("### Tool-Ready Output\n")

    all_hosts = set()
    all_urls = []
    nmap_targets = set()

    for r in surface["routes"]:
        all_hosts.add(r["host"])
        all_urls.append(r["url"])
    for i in surface["ingresses"]:
        all_hosts.add(i["host"])
        all_urls.append(i["url"])
    for ep in surface["cluster_endpoints"]:
        all_urls.append(ep["url"])
    for s in surface["nodeport_services"]:
        for ip in s.get("node_ips", []):
            nmap_targets.add(f"{ip}:{s['port']}")
    for s in surface["loadbalancer_services"]:
        nmap_targets.add(f"{s['external']}:{s['port']}")

    if all_hosts:
        lines.append("**Hostnames** (for Nuclei/ffuf/gobuster):\n")
        lines.append("```")
        for host in sorted(all_hosts):
            lines.append(host)
        lines.append("```\n")

    if nmap_targets:
        lines.append("**nmap targets:**\n")
        lines.append("```bash")
        ips = set()
        ports = set()
        for t in nmap_targets:
            ip, port = t.rsplit(":", 1)
            ips.add(ip)
            ports.add(port)
        lines.append(f"nmap -sV -p {','.join(sorted(ports))} {' '.join(sorted(ips))}")
        lines.append("```\n")

    if all_urls:
        lines.append("**URLs** (for Burp Suite import):\n")
        lines.append("```")
        for url in sorted(all_urls):
            lines.append(url)
        lines.append("```\n")

    return "\n".join(lines)


def _collect_cluster_endpoints(surface):
    server = get_text(["whoami", "--show-server"], timeout=5)
    if server:
        surface["cluster_endpoints"].append({"name": "API Server", "url": server})

    console = get_single_json("console", "cluster")
    if console:
        console_url = console.get("status", {}).get("consoleURL", "")
        if console_url:
            surface["cluster_endpoints"].append({"name": "Console", "url": console_url})

    oauth_route = get_json("routes", namespace="openshift-authentication")
    for r in oauth_route:
        host = r.get("spec", {}).get("host", "")
        if host:
            surface["cluster_endpoints"].append({"name": "OAuth Server", "url": f"https://{host}"})
            break

    registry_route = get_json("routes", namespace="openshift-image-registry")
    for r in registry_route:
        host = r.get("spec", {}).get("host", "")
        if host:
            surface["cluster_endpoints"].append({"name": "Image Registry", "url": f"https://{host}"})
            break


def _get_node_external_ips():
    ips = []
    for node in get_json("nodes"):
        for addr in node.get("status", {}).get("addresses", []):
            if addr.get("type") in ("ExternalIP", "InternalIP"):
                ips.append(addr["address"])
    return ips


def _match_technology(host, name, surface):
    host_lower = (host + name).lower()
    for tech, paths in TECHNOLOGY_ENDPOINTS.items():
        if tech in host_lower:
            scheme = "https"
            surface["technology_endpoints"].append(
                {
                    "technology": tech.title(),
                    "host": host,
                    "scheme": scheme,
                    "paths": paths,
                }
            )
            break
