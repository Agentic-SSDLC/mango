# Reconnaissance Mode for Penetration Testing

The `--recon` flag generates a comprehensive reconnaissance report specifically designed for penetration testers, especially junior testers who need detailed guidance.

## Overview

Recon mode gathers intelligence about the target Kubernetes/OpenShift environment and presents it in a format optimized for penetration testing workflows. It includes:

- 🎯 External attack surface mapping
- 🔍 Internal resource enumeration
- 🛠️ Technology stack detection
- 📋 Step-by-step testing guidance
- 🔧 Recommended tools and commands
- 📖 Kubernetes-specific attack techniques

## Usage

```bash
# Generate recon report for a namespace
kubectl recon -n production --recon

# Cluster-wide recon
kubectl recon -A --recon

# Save to file
kubectl recon -n production --recon -o recon-report.txt

# Complete output (show all service accounts, secrets - no truncation)
kubectl recon -n production --recon --full-output -o full-recon.txt

# Works with limited permissions
kubectl recon -n my-namespace --recon --no-cluster-scope
```

**Note:** By default, lists are truncated (10 service accounts, 15 secrets, etc.) for readability. Use `--full-output` to see everything. [Learn more →](OUTPUT_TRUNCATION.md)

## What Gets Gathered

### 1. External Attack Surface

**Exposed Services (LoadBalancer/NodePort)**
- IP addresses and ports
- Protocol information
- Target port mapping
- Testing commands (nmap, nc, etc.)

**HTTP/HTTPS Endpoints (Ingress/Routes)**
- Full URLs
- TLS status
- Backend services
- Directory brute force commands
- Vulnerability scanning commands

### 2. Internal Reconnaissance

**Service Accounts**
- Names and namespaces
- Associated secrets
- Permission enumeration commands

**Secrets**
- Secret names and types
- Access methods
- Decoding instructions

**Technologies Detected**
- Web servers (Nginx, Apache)
- Databases (PostgreSQL, MySQL, MongoDB, Redis)
- Message queues (RabbitMQ, Kafka)
- Frameworks (Node.js, Python, Java)
- CVE search guidance

### 3. Attack Surface Summary

Risk-rated summary of:
- External services (HIGH risk)
- HTTP endpoints (HIGH risk)
- Secrets (MEDIUM risk)

## Example Output

```
================================================================================
PENETRATION TESTING RECONNAISSANCE REPORT
================================================================================

Target: Namespace: production
Date: 2024-01-15 14:30:00

================================================================================
EXECUTIVE SUMMARY
================================================================================

This report provides reconnaissance data for penetration testing of the target
Kubernetes/OpenShift environment. Information is organized for efficient testing
by junior to mid-level penetration testers.

Attack Surface Overview:
  • External Services: 3 instances [HIGH RISK]
  • HTTP/HTTPS Endpoints: 5 instances [HIGH RISK]
  • Secrets: 12 instances [MEDIUM RISK]

Technologies Detected: Nginx, PostgreSQL, Redis, Node.js

================================================================================
1. EXTERNAL ATTACK SURFACE
================================================================================

## Exposed Services (LoadBalancer / NodePort)

📡 production/api-gateway
   Type: LoadBalancer
   Endpoint: 54.123.45.67:443
   Protocol: TCP
   Target Port: 8443

   Testing Guidance:
   • Nmap: nmap -p 443 -sV -sC 54.123.45.67
   • Banner grab: nc -v 54.123.45.67 443
   • Check for unauthenticated access
   • Test default credentials
   • Enumerate service version for CVEs

📡 production/metrics
   Type: NodePort
   Endpoint: <any-node-ip>:30090
   Protocol: TCP
   Target Port: 9090

   Testing Guidance:
   • Nmap: nmap -p 30090 -sV -sC <node-ip>
   • Prometheus metrics often exposed without auth
   • Check for sensitive data in metrics
   • Look for /targets endpoint showing internal topology

## HTTP/HTTPS Endpoints (Ingress / Routes)

🌐 production/web-app
   URL: https://app.example.com/
   Backend: web-frontend
   TLS: Yes

   Testing Guidance:
   • Browse: https://app.example.com/
   • Directory brute force: gobuster dir -u https://app.example.com/ -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt
   • Web scan: nikto -h https://app.example.com/
   • Vulnerability scan: nuclei -u https://app.example.com/
   • Check for:
     - Authentication bypass
     - SQL injection
     - XSS, CSRF
     - API endpoints (/api, /v1, /graphql)
     - Admin panels (/admin, /dashboard)
     - Exposed secrets in JS/HTML

🌐 production/api
   URL: http://api-internal.example.com/v1
   Backend: api-backend
   TLS: No (HTTP only - vulnerable to MitM)

   Testing Guidance:
   • Browse: http://api-internal.example.com/v1
   • ⚠️  No TLS - traffic is unencrypted and sniffable
   • Check for API authentication
   • Test for excessive data exposure
   • Look for IDOR vulnerabilities

================================================================================
2. INTERNAL RECONNAISSANCE
================================================================================

## Service Accounts (8 found)

Service accounts can be used for lateral movement and privilege escalation.

  • production/api-service (2 secrets)
  • production/monitoring (1 secrets)
  • production/backup-sa (3 secrets)
  ...

Testing Guidance:
  • Check which SA your pod uses: kubectl get pod <name> -o yaml | grep serviceAccount
  • List SA permissions: kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa>
  • SA token location: /var/run/secrets/kubernetes.io/serviceaccount/token
  • Test API access: curl -k -H "Authorization: Bearer $(cat /var/run/secrets/kubernetes.io/serviceaccount/token)" https://kubernetes.default.svc/api/v1/namespaces

## Secrets (12 found)

Secrets may contain credentials, API keys, certificates.

  • production/db-credentials (Opaque)
  • production/api-keys (Opaque)
  • production/tls-cert (kubernetes.io/tls)
  ...

Testing Guidance:
  • If you compromise a pod, check mounted secrets: ls /var/run/secrets/
  • Check environment variables: env | grep -i secret
  • Attempt to read secrets via API (requires permissions):
    kubectl get secret <name> -o jsonpath='{.data}'
  • Decode base64: echo '<value>' | base64 -d

## Detected Technologies

  • Nginx
  • Node.js
  • PostgreSQL
  • Redis

Testing Guidance:
  • Search for CVEs: searchsploit <technology>
  • Check exploit-db.com and nvd.nist.gov
  • For databases, test for:
    - Default credentials
    - Unauthenticated access
    - SQL injection (if web app frontend exists)
  • For message queues, test for:
    - Unauthenticated access
    - Message injection/tampering

================================================================================
3. SUGGESTED TESTING WORKFLOW
================================================================================

Phase 1: External Reconnaissance (No Access Required)
------------------------------------------------------
1. Port Scanning
   • Scan all exposed services with nmap
   • Identify service versions
   • Search for CVEs in identified versions

2. Web Application Testing
   • Browse all HTTP/HTTPS endpoints
   • Run automated scanners (Nikto, Burp Suite)
   • Manual testing for OWASP Top 10
   • Check for exposed:
     - .git directories (tool: git-dumper)
     - .env files
     - Backup files (.bak, .old, ~)
     - API documentation (/swagger, /api-docs)

3. Subdomain Enumeration
   • Use tools: amass, subfinder, assetfinder
   • Check for forgotten/staging subdomains

Phase 2: Initial Access
-----------------------
4. Exploit Web Vulnerabilities
   • SQL injection → database access
   • RCE vulnerabilities → shell access
   • File upload → webshell
   • SSRF → internal network access

[... continues with 12 phases total ...]

================================================================================
4. KUBERNETES-SPECIFIC ATTACK TECHNIQUES
================================================================================

Container Escape Methods:
-------------------------
1. Privileged Container + Host Path Mount
   • If privileged: true and hostPath: / is mounted
   • Simply chroot /host to access host filesystem
   • Command: chroot /host /bin/bash

2. Docker Socket Mount
   • If /var/run/docker.sock is mounted
   • Spawn new privileged container:
     docker -H unix:///var/run/docker.sock run -it --privileged --pid=host alpine chroot /proc/1/root

[... continues with detailed techniques ...]

================================================================================
5. RECOMMENDED TOOLS
================================================================================

Reconnaissance:
  • nmap - Port scanning
  • masscan - Fast port scanning
  • amass / subfinder - Subdomain enumeration
  • gobuster / ffuf - Directory brute forcing

[... continues with categorized tools ...]

================================================================================
END OF RECONNAISSANCE REPORT
================================================================================
```

## Use Cases

### 1. Junior Penetration Tester Onboarding

New testers can use the recon report as a comprehensive guide:
- Pre-filled commands ready to execute
- Step-by-step testing workflow
- Tool recommendations
- Technique explanations

### 2. Red Team Exercises

Quick target profiling before engagement:
- Identify external attack surface
- Map internal resources
- Detect technologies for CVE research

### 3. Bug Bounty Hunting

Efficient reconnaissance for Kubernetes targets:
- Find exposed endpoints
- Identify testing priorities
- Get testing commands

### 4. Security Assessment Documentation

Generate baseline reconnaissance for:
- Compliance audits
- Security posture assessments
- Attack surface mapping

## Comparison with Other Modes

| Feature | --recon | --offline-only | --pods-only | Full Audit |
|---------|---------|----------------|-------------|------------|
| **Target Audience** | Pentesters | DevOps | Security team | Compliance |
| **Output Format** | Testing guide | Security findings | Pod security | Complete audit |
| **Attack Surface** | ✅ Detailed | ❌ No | ❌ No | ✅ Yes |
| **Testing Commands** | ✅ Yes | ❌ No | ❌ No | ❌ No |
| **Workflow Guidance** | ✅ Yes | ❌ No | ⚠️ Remediation only | ⚠️ Remediation only |
| **Technology Detection** | ✅ Yes | ❌ No | ❌ No | ⚠️ In AI analysis |
| **API Key Required** | ❌ No | ❌ No | ✅ Yes | ✅ Yes |
| **Speed** | ⚡⚡ Fast | ⚡⚡⚡ Fastest | ⚡⚡ Fast | 🐢 Slow |

## Tips for Effective Reconnaissance

### 1. Start Broad, Then Focus

```bash
# First, get the big picture
kubectl recon -A --recon -o cluster-recon.txt

# Then focus on high-value namespaces
kubectl recon -n production --recon -o prod-recon.txt
```

### 2. Combine with Pod Scanning

```bash
# Get recon data
kubectl recon -n prod --recon -o recon.txt

# Then check pod security
kubectl recon -n prod --scan-pods --offline-only --verbose -o pod-scan.txt
```

### 3. Update Regularly

```bash
# Automated recon updates
#!/bin/bash
DATE=$(date +%Y%m%d)
for ns in prod staging dev; do
  kubectl recon -n $ns --recon -o "recon-$ns-$DATE.txt"
done
```

### 4. Use with Limited Permissions

Even with namespace-only access, you get valuable intel:

```bash
kubectl recon -n my-namespace --recon --no-cluster-scope
```

## What's NOT Included

Recon mode is **passive reconnaissance only**. It does NOT:

- ❌ Run active scans (no nmap, no exploitation)
- ❌ Test for vulnerabilities
- ❌ Attempt authentication
- ❌ Generate traffic
- ❌ Modify any resources

It only **lists and describes** what exists and suggests **how to test it**.

## Security and Legal Considerations

⚠️ **IMPORTANT**:

The recon report includes detailed attack techniques and exploitation guidance. This is intended for:

- ✅ Authorized penetration testing
- ✅ Security research and education
- ✅ Red team exercises with permission
- ✅ Bug bounty programs
- ✅ CTF competitions

**DO NOT use this for:**
- ❌ Unauthorized access attempts
- ❌ Testing systems you don't own
- ❌ Violating terms of service
- ❌ Any illegal activity

Always ensure you have **explicit written permission** before conducting penetration tests.

## Integration Examples

### Automated Recon in CI/CD

```yaml
# .github/workflows/recon.yml
name: Security Recon
on:
  schedule:
    - cron: '0 0 * * 0'  # Weekly

jobs:
  recon:
    runs-on: ubuntu-latest
    steps:
      - uses: azure/k8s-set-context@v1
        with:
          kubeconfig: ${{ secrets.KUBE_CONFIG }}
      - name: Generate recon report
        run: |
          kubectl recon -n production --recon -o recon-report.txt
      - uses: actions/upload-artifact@v2
        with:
          name: recon-report
          path: recon-report.txt
```

### Bash Script for Multiple Namespaces

```bash
#!/bin/bash
# multi-namespace-recon.sh

NAMESPACES="production staging development"
OUTPUT_DIR="./recon-reports"
DATE=$(date +%Y%m%d-%H%M%S)

mkdir -p "$OUTPUT_DIR"

for ns in $NAMESPACES; do
    echo "Scanning namespace: $ns"
    kubectl recon -n "$ns" --recon -o "$OUTPUT_DIR/${ns}-recon-${DATE}.txt"

    # Extract just the attack surface summary
    grep -A 20 "Attack Surface Overview" "$OUTPUT_DIR/${ns}-recon-${DATE}.txt" > "$OUTPUT_DIR/${ns}-summary-${DATE}.txt"
done

echo "Recon complete. Reports saved to $OUTPUT_DIR"
```

## FAQ

**Q: Do I need an API key for recon mode?**
A: No, recon mode is completely offline and free.

**Q: Does it perform active scanning?**
A: No, it only gathers data from Kubernetes API. No network scanning.

**Q: Will it alert defenders?**
A: No more than normal kubectl commands. It's passive reconnaissance.

**Q: Can I use this for CTF competitions?**
A: Yes! It's perfect for Kubernetes CTF challenges.

**Q: How is this different from kube-hunter?**
A: kube-hunter performs active scanning. Recon mode is passive enumeration with testing guidance.

**Q: Can I customize the output?**
A: Currently no, but you can parse the text output. Feature requests welcome!

**Q: Does it work with OpenShift?**
A: Yes, it detects OpenShift Routes in addition to Kubernetes Ingresses.

## Troubleshooting

**Issue: "No exposed services found"**
- Check if Services exist: `kubectl get services`
- Ensure they're type LoadBalancer or NodePort
- Try cluster-wide scan: `--recon -A`

**Issue: "No ingresses found"**
- Check if Ingresses exist: `kubectl get ingresses`
- For OpenShift, check Routes: `kubectl get routes`
- May not have external HTTP access

**Issue: "Insufficient permissions"**
- Use `--no-cluster-scope` for namespace-only access
- Some data may be incomplete but report still useful
- Warnings will indicate what couldn't be accessed

## Related Resources

- [OWASP Kubernetes Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html)
- [Kubernetes Pentest Methodology](https://www.inguardians.com/kubernetes-security/)
- [HackTricks - Kubernetes](https://book.hacktricks.xyz/cloud-security/kubernetes-security)
- [Peirates - K8s Pentest Framework](https://github.com/inguardians/peirates)

## Contributing

Have suggestions for the recon report? Want to add:
- More attack techniques?
- Additional tool recommendations?
- Better testing workflows?
- Technology detection patterns?

Contributions welcome!
