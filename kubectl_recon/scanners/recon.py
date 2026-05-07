"""Penetration testing reconnaissance and target brief."""

import json
import subprocess
import sys
import time

from kubectl_recon.constants import OC


def gather_recon_data(namespace=None, all_namespaces=False):
    """
    Gathers reconnaissance data for penetration testing.
    Returns: (recon_summary, recon_details_dict)
    """
    print("🔍 Gathering reconnaissance data for penetration testing...", file=sys.stderr)

    recon = {
        "exposed_services": [],
        "ingresses_routes": [],
        "service_accounts": [],
        "secrets": [],
        "configmaps": [],
        "deployments": [],
        "pods": [],
        "network_policies": [],
        "roles": [],
        "technologies": set(),
        "attack_surface": [],
    }

    # Build namespace filter
    ns_args = []
    if all_namespaces:
        ns_args = ["--all-namespaces"]
    elif namespace:
        ns_args = ["-n", namespace]

    # Get exposed services (LoadBalancer, NodePort)
    try:
        cmd = [OC, "get", "services", "-o", "json"] + ns_args
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        if output and output.strip():
            services = json.loads(output).get("items", [])
            for svc in services:
                svc_type = svc.get("spec", {}).get("type")
                if svc_type in ["LoadBalancer", "NodePort"]:
                    name = svc.get("metadata", {}).get("name")
                    ns = svc.get("metadata", {}).get("namespace", namespace or "default")
                    ports = svc.get("spec", {}).get("ports", [])

                    if svc_type == "LoadBalancer":
                        ingress_list = svc.get("status", {}).get("loadBalancer", {}).get("ingress", [])
                        for ing in ingress_list:
                            ip = ing.get("ip") or ing.get("hostname")
                            if ip:
                                for port in ports:
                                    recon["exposed_services"].append(
                                        {
                                            "name": f"{ns}/{name}",
                                            "type": "LoadBalancer",
                                            "endpoint": f"{ip}:{port.get('port')}",
                                            "protocol": port.get("protocol", "TCP"),
                                            "targetPort": port.get("targetPort"),
                                        }
                                    )
                    else:  # NodePort
                        for port in ports:
                            node_port = port.get("nodePort")
                            if node_port:
                                recon["exposed_services"].append(
                                    {
                                        "name": f"{ns}/{name}",
                                        "type": "NodePort",
                                        "endpoint": f"<any-node-ip>:{node_port}",
                                        "protocol": port.get("protocol", "TCP"),
                                        "targetPort": port.get("targetPort"),
                                    }
                                )
    except subprocess.CalledProcessError:
        pass

    # Get Ingresses
    try:
        cmd = [OC, "get", "ingresses", "-o", "json"] + ns_args
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        if output and output.strip():
            ingresses = json.loads(output).get("items", [])
            for ing in ingresses:
                name = ing.get("metadata", {}).get("name")
                ns = ing.get("metadata", {}).get("namespace", namespace or "default")
                rules = ing.get("spec", {}).get("rules", [])
                tls = ing.get("spec", {}).get("tls", [])

                for rule in rules:
                    host = rule.get("host", "*")
                    paths = rule.get("http", {}).get("paths", [])
                    for path_obj in paths:
                        path = path_obj.get("path", "/")
                        backend = path_obj.get("backend", {}).get("service", {}).get("name", "unknown")
                        protocol = "https" if tls else "http"
                        recon["ingresses_routes"].append(
                            {
                                "name": f"{ns}/{name}",
                                "type": "Ingress",
                                "url": f"{protocol}://{host}{path}",
                                "backend": backend,
                                "tls": bool(tls),
                            }
                        )
    except subprocess.CalledProcessError:
        pass

    # Get Routes (OpenShift)
    try:
        cmd = [OC, "get", "routes", "-o", "json"] + ns_args
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        if output and output.strip():
            routes = json.loads(output).get("items", [])
            for route in routes:
                name = route.get("metadata", {}).get("name")
                ns = route.get("metadata", {}).get("namespace", namespace or "default")
                host = route.get("spec", {}).get("host", "")
                path = route.get("spec", {}).get("path", "/")
                tls = route.get("spec", {}).get("tls")
                protocol = "https" if tls else "http"

                recon["ingresses_routes"].append(
                    {
                        "name": f"{ns}/{name}",
                        "type": "Route",
                        "url": f"{protocol}://{host}{path}",
                        "backend": route.get("spec", {}).get("to", {}).get("name", "unknown"),
                        "tls": bool(tls),
                    }
                )
    except subprocess.CalledProcessError:
        pass

    # Get ServiceAccounts
    try:
        cmd = [OC, "get", "serviceaccounts", "-o", "json"] + ns_args
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        if output and output.strip():
            sas = json.loads(output).get("items", [])
            for sa in sas:
                name = sa.get("metadata", {}).get("name")
                ns = sa.get("metadata", {}).get("namespace", namespace or "default")
                secrets = sa.get("secrets", [])
                if name != "default":  # Skip default SA unless it has extra secrets
                    recon["service_accounts"].append(
                        {
                            "name": f"{ns}/{name}",
                            "secrets": len(secrets),
                        }
                    )
    except subprocess.CalledProcessError:
        pass

    # Get Secrets (names only, not data)
    try:
        cmd = [OC, "get", "secrets", "-o", "json"] + ns_args
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        if output and output.strip():
            secrets = json.loads(output).get("items", [])
            for secret in secrets:
                name = secret.get("metadata", {}).get("name")
                ns = secret.get("metadata", {}).get("namespace", namespace or "default")
                secret_type = secret.get("type", "Opaque")

                # Skip service account tokens
                if "service-account-token" not in secret_type.lower():
                    recon["secrets"].append(
                        {
                            "name": f"{ns}/{name}",
                            "type": secret_type,
                        }
                    )
    except subprocess.CalledProcessError:
        pass

    # Get Pods and detect technologies
    try:
        cmd = [OC, "get", "pods", "-o", "json"] + ns_args
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        if output and output.strip():
            pods = json.loads(output).get("items", [])
            for pod in pods:
                name = pod.get("metadata", {}).get("name")
                ns = pod.get("metadata", {}).get("namespace", namespace or "default")
                phase = pod.get("status", {}).get("phase")

                if phase == "Running":
                    containers = pod.get("spec", {}).get("containers", [])
                    for container in containers:
                        image = container.get("image", "")

                        # Detect technologies from images
                        image_lower = image.lower()
                        if "nginx" in image_lower:
                            recon["technologies"].add("Nginx")
                        if "postgres" in image_lower or "postgresql" in image_lower:
                            recon["technologies"].add("PostgreSQL")
                        if "mysql" in image_lower or "mariadb" in image_lower:
                            recon["technologies"].add("MySQL/MariaDB")
                        if "redis" in image_lower:
                            recon["technologies"].add("Redis")
                        if "mongodb" in image_lower or "mongo:" in image_lower:
                            recon["technologies"].add("MongoDB")
                        if "elasticsearch" in image_lower or "elastic" in image_lower:
                            recon["technologies"].add("Elasticsearch")
                        if "rabbitmq" in image_lower:
                            recon["technologies"].add("RabbitMQ")
                        if "kafka" in image_lower:
                            recon["technologies"].add("Kafka")
                        if "node" in image_lower or "nodejs" in image_lower:
                            recon["technologies"].add("Node.js")
                        if "python" in image_lower:
                            recon["technologies"].add("Python")
                        if "java" in image_lower or "openjdk" in image_lower:
                            recon["technologies"].add("Java")
                        if "tomcat" in image_lower:
                            recon["technologies"].add("Tomcat")
                        if "apache" in image_lower and "httpd" in image_lower:
                            recon["technologies"].add("Apache HTTP")

                        recon["pods"].append(
                            {
                                "name": f"{ns}/{name}",
                                "image": image,
                            }
                        )
    except subprocess.CalledProcessError:
        pass

    # Generate attack surface summary
    if recon["exposed_services"]:
        recon["attack_surface"].append(
            {
                "vector": "External Services",
                "count": len(recon["exposed_services"]),
                "risk": "HIGH",
                "description": "LoadBalancer/NodePort services exposed to network",
            }
        )

    if recon["ingresses_routes"]:
        recon["attack_surface"].append(
            {
                "vector": "HTTP/HTTPS Endpoints",
                "count": len(recon["ingresses_routes"]),
                "risk": "HIGH",
                "description": "Web applications accessible via Ingress/Route",
            }
        )

    if recon["secrets"]:
        recon["attack_surface"].append(
            {
                "vector": "Secrets",
                "count": len(recon["secrets"]),
                "risk": "MEDIUM",
                "description": "Kubernetes secrets that may contain credentials",
            }
        )

    return recon


def format_recon_report(recon, namespace_info, include_guidance=True, full_output=False, markdown=False):
    """
    Format reconnaissance data into a penetration testing report.

    Args:
        recon: Dictionary of reconnaissance data
        namespace_info: String describing target namespace(s)
        include_guidance: Include testing guidance and commands
        full_output: If True, show all items without truncation
        markdown: If True, use proper markdown formatting for file output

    Returns: Formatted report string
    """
    if markdown:
        return _format_recon_markdown(recon, namespace_info, include_guidance, full_output)

    report = f"""
{"=" * 80}
PENETRATION TESTING RECONNAISSANCE REPORT
{"=" * 80}

Target: {namespace_info}
Date: {time.strftime("%Y-%m-%d %H:%M:%S")}

{"=" * 80}
EXECUTIVE SUMMARY
{"=" * 80}

This report provides reconnaissance data for penetration testing of the target
OpenShift/Kubernetes environment. Information is organized for efficient testing
by junior to mid-level penetration testers.

Attack Surface Overview:
"""

    for item in recon.get("attack_surface", []):
        report += f"  • {item['vector']}: {item['count']} instances [{item['risk']} RISK]\n"

    report += f"\nTechnologies Detected: {', '.join(sorted(recon['technologies'])) if recon['technologies'] else 'None identified'}\n"

    # External Attack Surface
    report += f"""
{"=" * 80}
1. EXTERNAL ATTACK SURFACE
{"=" * 80}

These are the services and endpoints accessible from outside the cluster.
Start your testing here for external penetration tests.

"""

    if recon.get("exposed_services"):
        report += "## Exposed Services (LoadBalancer / NodePort)\n\n"
        for svc in recon["exposed_services"]:
            report += f"📡 {svc['name']}\n"
            report += f"   Type: {svc['type']}\n"
            report += f"   Endpoint: {svc['endpoint']}\n"
            report += f"   Protocol: {svc['protocol']}\n"
            report += f"   Target Port: {svc['targetPort']}\n"

            if include_guidance:
                report += "\n   Testing Guidance:\n"
                if svc["protocol"] == "TCP":
                    report += f"   • Nmap: nmap -p {svc['endpoint'].split(':')[1] if ':' in svc['endpoint'] else 'PORT'} -sV -sC <target>\n"
                    report += f"   • Banner grab: nc -v {svc['endpoint'].replace(':', ' ')}\n"
                report += "   • Check for unauthenticated access\n"
                report += "   • Test default credentials\n"
                report += "   • Enumerate service version for CVEs\n"
            report += "\n"
    else:
        report += "No LoadBalancer or NodePort services found.\n\n"

    if recon.get("ingresses_routes"):
        report += "## HTTP/HTTPS Endpoints (Ingress / Routes)\n\n"
        for ing in recon["ingresses_routes"]:
            report += f"🌐 {ing['name']}\n"
            report += f"   URL: {ing['url']}\n"
            report += f"   Backend: {ing['backend']}\n"
            report += f"   TLS: {'Yes' if ing['tls'] else 'No (HTTP only - vulnerable to MitM)'}\n"

            if include_guidance:
                report += "\n   Testing Guidance:\n"
                url = ing["url"]
                report += f"   • Check auth: curl -sk {url} -v (look for OAuth proxy 403 vs unauthenticated 200)\n"
                report += f"   • Test API: curl -sk {url}/api/v1/status/config\n"
                report += f"   • Test metrics: curl -sk {url.rsplit('/', 1)[0]}/metrics\n"
                report += f"   • Vulnerability scan: nuclei -u {url}\n"
                if not ing["tls"]:
                    report += "   • ⚠️  No TLS - traffic is unencrypted and sniffable\n"
                backend = ing.get("backend", "").lower()
                if "prometheus" in backend:
                    report += f"   • Prometheus-specific: curl -sk {url}/v1/query?query=up\n"
                    report += f'   • Federation: curl -sk {url.rsplit("/", 1)[0]}/federate?match[]={{__name__=~".+"}}\n'
                elif "alertmanager" in backend:
                    report += f"   • Alertmanager-specific: curl -sk {url}/v2/alerts\n"
                    report += "   • Silence creation: test if unauthenticated POST to /api/v2/silences works\n"
                elif "thanos" in backend or "querier" in backend:
                    report += f"   • Thanos-specific: curl -sk {url}/v1/query?query=up\n"
                    report += f"   • Store info: curl -sk {url.rsplit('/', 1)[0]}/api/v1/stores\n"
            report += "\n"
    else:
        report += "No Ingress or Route endpoints found.\n\n"

    # Internal reconnaissance
    report += f"""
{"=" * 80}
2. INTERNAL RECONNAISSANCE
{"=" * 80}

Information about internal cluster resources. Useful after initial foothold.

"""

    if recon.get("service_accounts"):
        report += f"## Service Accounts ({len(recon['service_accounts'])} found)\n\n"
        report += "Service accounts can be used for lateral movement and privilege escalation.\n\n"

        if full_output:
            # Show all service accounts
            for sa in recon["service_accounts"]:
                report += f"  • {sa['name']} ({sa['secrets']} secrets)\n"
        else:
            # Show first 10
            for sa in recon["service_accounts"][:10]:
                report += f"  • {sa['name']} ({sa['secrets']} secrets)\n"

            if len(recon["service_accounts"]) > 10:
                report += f"  ... and {len(recon['service_accounts']) - 10} more\n"
                report += "  (Use --full-output to see all service accounts)\n"

        if include_guidance:
            report += "\nTesting Guidance:\n"
            report += "  • Check which SA your pod uses: oc get pod <name> -o yaml | grep serviceAccount\n"
            report += "  • List SA permissions: oc auth can-i --list --as=system:serviceaccount:<ns>:<sa>\n"
            report += "  • SA token location: /var/run/secrets/kubernetes.io/serviceaccount/token\n"
            report += '  • Test API access: curl -k -H "Authorization: Bearer $(cat /var/run/secrets/kubernetes.io/serviceaccount/token)" https://kubernetes.default.svc/api/v1/namespaces\n'
        report += "\n"

    if recon.get("secrets"):
        report += f"## Secrets ({len(recon['secrets'])} found)\n\n"
        report += "Secrets may contain credentials, API keys, certificates.\n\n"

        if full_output:
            # Show all secrets
            for secret in recon["secrets"]:
                report += f"  • {secret['name']} ({secret['type']})\n"
        else:
            # Show first 15
            for secret in recon["secrets"][:15]:
                report += f"  • {secret['name']} ({secret['type']})\n"

            if len(recon["secrets"]) > 15:
                report += f"  ... and {len(recon['secrets']) - 15} more\n"
                report += "  (Use --full-output to see all secrets)\n"

        if include_guidance:
            report += "\nTesting Guidance:\n"
            report += "  • If you compromise a pod, check mounted secrets: ls /var/run/secrets/\n"
            report += "  • Check environment variables: env | grep -i secret\n"
            report += "  • Attempt to read secrets via API (requires permissions):\n"
            report += "    oc get secret <name> -o jsonpath='{.data}'\n"
            report += "  • Decode base64: echo '<value>' | base64 -d\n"
        report += "\n"

    if recon.get("technologies"):
        report += "## Detected Technologies\n\n"
        for tech in sorted(recon["technologies"]):
            report += f"  • {tech}\n"

        if include_guidance:
            report += "\nTesting Guidance:\n"
            report += "  • Search for CVEs: searchsploit <technology>\n"
            report += "  • Check exploit-db.com and nvd.nist.gov\n"
            report += "  • For databases, test for:\n"
            report += "    - Default credentials\n"
            report += "    - Unauthenticated access\n"
            report += "    - SQL injection (if web app frontend exists)\n"
            report += "  • For message queues, test for:\n"
            report += "    - Unauthenticated access\n"
            report += "    - Message injection/tampering\n"
        report += "\n"

    # Penetration Testing Workflow
    if include_guidance:
        report += f"""
{"=" * 80}
3. OPERATOR & CLUSTER TESTING WORKFLOW
{"=" * 80}

Phase 1: External Attack Surface
---------------------------------
1. Route/Ingress Testing
   • Browse all exposed routes for authentication requirements
   • Check OAuth proxy configuration: curl -sk <url> -v (look for 403 vs 200)
   • Test API endpoints: /api, /metrics, /healthz, /federate, /graph
   • Check for unauthenticated access to monitoring data (Prometheus, Alertmanager)
   • Verify TLS certificates: echo | openssl s_client -connect <host>:443

2. Service Exposure
   • Scan exposed LoadBalancer/NodePort services: nmap -sV -p <port> <ip>
   • Check for management interfaces on non-standard ports

Phase 2: Post-Foothold (After Getting Pod Access)
--------------------------------------------------
3. Situational Awareness
   • Identify your context: hostname, id, cat /proc/self/cgroup
   • Read SA token: cat /var/run/secrets/kubernetes.io/serviceaccount/token
   • Read namespace: cat /var/run/secrets/kubernetes.io/serviceaccount/namespace
   • Check SCC: oc get pod $HOSTNAME -o jsonpath='{{.metadata.annotations.openshift\\.io/scc}}'
   • Check capabilities: cat /proc/self/status | grep CapEff

4. Service Account Exploitation
   • List permissions: oc auth can-i --list
   • Test secret access: oc get secrets -o yaml
   • Test cross-namespace: oc get pods -n <other-namespace>
   • Test RBAC escalation: oc auth can-i create clusterrolebindings

5. Container Escape
   • Privileged + hostPath: chroot /host /bin/bash
   • CRI-O socket: if /var/run/crio/crio.sock is mounted
   • Host PID: inspect /proc/*/environ for credentials
   • Check capabilities: capsh --print

6. Operator-Specific Attacks
   • Check which operator manages this namespace: oc get csv
   • Test CR creation: can you create CRs that trigger the operator to act with its elevated SA?
   • Check operator config: oc get configmaps (operator reads config from these)
   • Test webhook bypass: check if admission webhooks can be circumvented
   • Check OLM subscription: oc get subscription -o yaml (Automatic approval = supply chain risk)

7. Lateral Movement
   • Internal service discovery: oc get services -A
   • Cross-namespace network access: curl -s http://<svc>.<ns>.svc:port
   • Cloud metadata: curl -s http://169.254.169.254/latest/meta-data/
   • Kubelet API: curl -sk https://<node-ip>:10250/pods

8. Data Exfiltration
   • Extract secrets: oc get secrets -o jsonpath='{{.data}}' | base64 -d
   • Test egress: curl -s https://ifconfig.me (can you reach the internet?)
   • Extract ConfigMaps with credentials: oc get configmaps -o yaml

{"=" * 80}
4. OPENSHIFT/KUBERNETES TOOLS
{"=" * 80}

Cluster Testing:
  • oc / kubectl - CLI (oc preferred on OpenShift)
  • peirates - Kubernetes pentesting framework
  • kubeletctl - Kubelet API exploitation
  • kube-hunter - Automated cluster pentesting

Container Escape:
  • deepce - Container enumeration and escape
  • CDK - Container escape toolkit
  • botb - Break out the box

Reconnaissance:
  • nmap - Port/service scanning
  • nuclei - Vulnerability scanner
  • gobuster / ffuf - Directory brute forcing

Post-Exploitation:
  • LinPEAS - Privilege escalation enumeration
  • pspy - Process monitoring without root

{"=" * 80}
5. REPORTING GUIDELINES
{"=" * 80}

For each vulnerability found, document:
1. Title (e.g., "Unauthenticated Redis Access")
2. Severity (Critical/High/Medium/Low)
3. Description (what is the issue?)
4. Impact (what can attacker do?)
5. Steps to Reproduce (exact commands)
6. Evidence (screenshots, command output)
7. Remediation (how to fix?)

Example Finding:
----------------
Title: Privileged Container with Docker Socket Mount
Severity: CRITICAL
Description: The 'monitoring/prometheus' pod runs with privileged: true and
             mounts the Docker socket (/var/run/docker.sock).
Impact: Any attacker who compromises this container can escape to the host
        with root privileges and potentially compromise the entire cluster.
Steps to Reproduce:
  1. kubectl exec -it prometheus-<id> -- /bin/sh
  2. docker -H unix:///var/run/docker.sock run -it --privileged alpine
  3. Now running on host with full privileges
Evidence: [Screenshot of docker ps output showing host containers]
Remediation: Remove privileged: true and remove Docker socket mount. Use
             Kubernetes API for container metrics instead.

{"=" * 80}
7. LEGAL AND ETHICAL CONSIDERATIONS
{"=" * 80}

⚠️  IMPORTANT REMINDERS:

• Only test systems you have EXPLICIT WRITTEN PERMISSION to test
• Stay within the scope defined in your engagement agreement
• Do not cause service disruption or data loss
• Do not access data beyond what's necessary to prove vulnerability
• Report all findings to the client responsibly
• Maintain confidentiality of discovered information
• Follow responsible disclosure practices

Unauthorized access to computer systems is illegal under:
• Computer Fraud and Abuse Act (CFAA) - USA
• Computer Misuse Act - UK
• Similar laws in other jurisdictions

{"=" * 80}
END OF RECONNAISSANCE REPORT
{"=" * 80}
"""

    return report


def _format_recon_markdown(recon, namespace_info, include_guidance=True, full_output=False):
    """Format reconnaissance data as proper markdown."""
    lines = []
    lines.append("## Penetration Testing Reconnaissance Report\n")
    lines.append(f"**Target:** {namespace_info}  ")
    lines.append(f"**Date:** {time.strftime('%Y-%m-%d %H:%M:%S')}\n")

    lines.append("### Attack Surface Overview\n")
    if recon.get("attack_surface"):
        lines.append("| Vector | Count | Risk |")
        lines.append("|--------|-------|------|")
        for item in recon["attack_surface"]:
            lines.append(f"| {item['vector']} | {item['count']} | {item['risk']} |")
        lines.append("")
    else:
        lines.append("No significant attack surface identified.\n")

    techs = recon.get("technologies", set())
    lines.append(f"**Technologies Detected:** {', '.join(sorted(techs)) if techs else 'None identified'}\n")

    lines.append("### External Attack Surface\n")

    if recon.get("exposed_services"):
        lines.append("#### Exposed Services (LoadBalancer / NodePort)\n")
        lines.append("| Service | Type | Endpoint | Protocol | Target Port |")
        lines.append("|---------|------|----------|----------|-------------|")
        for svc in recon["exposed_services"]:
            lines.append(
                f"| {svc['name']} | {svc['type']} | `{svc['endpoint']}` | {svc['protocol']} | {svc['targetPort']} |"
            )
        lines.append("")
        if include_guidance:
            lines.append("**Testing Guidance:**\n")
            for svc in recon["exposed_services"][:3]:
                port = svc["endpoint"].split(":")[1] if ":" in svc["endpoint"] else "PORT"
                lines.append(f"- Nmap: `nmap -p {port} -sV -sC <target>`")
            lines.append("- Check for unauthenticated access")
            lines.append("- Test default credentials")
            lines.append("- Enumerate service version for CVEs\n")
    else:
        lines.append("No LoadBalancer or NodePort services found.\n")

    if recon.get("ingresses_routes"):
        lines.append("#### HTTP/HTTPS Endpoints (Ingress / Routes)\n")
        lines.append("| Name | URL | Backend | TLS |")
        lines.append("|------|-----|---------|-----|")
        for ing in recon["ingresses_routes"]:
            tls_status = "Yes" if ing["tls"] else "**No** (HTTP only)"
            lines.append(f"| {ing['name']} | {ing['url']} | {ing['backend']} | {tls_status} |")
        lines.append("")
        if include_guidance:
            lines.append("**Testing Guidance:**\n")
            for ing in recon["ingresses_routes"][:3]:
                url = ing["url"]
                lines.append(f"- Auth check: `curl -sk {url} -v`")
                lines.append(f"- API probe: `curl -sk {url}/api/v1/status/config`")
                lines.append(f"- Metrics: `curl -sk {url.rsplit('/', 1)[0]}/metrics`")
                if not ing["tls"]:
                    lines.append("- **No TLS** — traffic is unencrypted and sniffable")
            lines.append("")
    else:
        lines.append("No Ingress or Route endpoints found.\n")

    lines.append("### Internal Reconnaissance\n")

    if recon.get("service_accounts"):
        lines.append(f"#### Service Accounts ({len(recon['service_accounts'])} found)\n")
        limit = len(recon["service_accounts"]) if full_output else 10
        lines.append("| Service Account | Secrets |")
        lines.append("|-----------------|---------|")
        for sa in recon["service_accounts"][:limit]:
            lines.append(f"| {sa['name']} | {sa['secrets']} |")
        if not full_output and len(recon["service_accounts"]) > 10:
            lines.append(f"\n*... and {len(recon['service_accounts']) - 10} more (use --full-output)*\n")
        lines.append("")
        if include_guidance:
            lines.append("**Testing Guidance:**\n")
            lines.append("- Check SA permissions: `oc auth can-i --list --as=system:serviceaccount:<ns>:<sa>`")
            lines.append("- SA token path: `/var/run/secrets/kubernetes.io/serviceaccount/token`\n")

    if recon.get("secrets"):
        lines.append(f"#### Secrets ({len(recon['secrets'])} found)\n")
        limit = len(recon["secrets"]) if full_output else 15
        lines.append("| Secret | Type |")
        lines.append("|--------|------|")
        for secret in recon["secrets"][:limit]:
            lines.append(f"| {secret['name']} | {secret['type']} |")
        if not full_output and len(recon["secrets"]) > 15:
            lines.append(f"\n*... and {len(recon['secrets']) - 15} more (use --full-output)*\n")
        lines.append("")
        if include_guidance:
            lines.append("**Testing Guidance:**\n")
            lines.append("- Read secrets: `oc get secret <name> -o jsonpath='{.data}'`")
            lines.append("- Decode: `echo '<value>' | base64 -d`\n")

    if recon.get("technologies") and include_guidance:
        lines.append("#### Detected Technologies\n")
        for tech in sorted(recon["technologies"]):
            lines.append(f"- {tech}")
        lines.append("")

    if include_guidance:
        lines.append("### Operator & Cluster Testing Workflow\n")
        lines.append("**Phase 1 — External Attack Surface:**\n")
        lines.append("1. Browse all exposed routes for authentication requirements")
        lines.append("2. Test API endpoints: `/api`, `/metrics`, `/healthz`")
        lines.append("3. Scan exposed services: `nmap -sV -p <port> <ip>`\n")
        lines.append("**Phase 2 — Post-Foothold:**\n")
        lines.append("1. Read SA token: `cat /var/run/secrets/kubernetes.io/serviceaccount/token`")
        lines.append("2. List permissions: `oc auth can-i --list`")
        lines.append("3. Test cross-namespace: `oc get pods -n <other-namespace>`")
        lines.append("4. Test container escape: `chroot /host /bin/bash` (if hostPath `/` is mounted)\n")
        lines.append("**Phase 3 — Lateral Movement:**\n")
        lines.append("1. Internal service discovery: `oc get services -A`")
        lines.append("2. Cloud metadata: `curl -s http://169.254.169.254/latest/meta-data/`")
        lines.append("3. Kubelet API: `curl -sk https://<node-ip>:10250/pods`\n")

    return "\n".join(lines)
