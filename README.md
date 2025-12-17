# operator-recon

**kubectl-gemini** is a kubectl plugin that leverages Google's Gemini models to perform intelligent, automated security audits and reconnaissance on your Kubernetes clusters.  
It gathers resource manifests from your cluster, sanitizes them, performs offline checks (logs & events), and packages everything into a prompt for Gemini to analyze against industry best practices (NSA/CISA guidelines).

## **🚀 Features**

* **Automated Security Audits:** Detects privileged containers, missing network policies, insecure capabilities, and resource limit issues.  
* **Reconnaissance Summary:** Automatically generates a dedicated section for ethical hacking recon, listing exposed services, ingress routes, and attack surfaces.  
* **Offline Log Scanning:** Locally scans pod logs for sensitive patterns (AWS Keys, Private Keys, generic passwords) using regex. Only the *findings* are sent to the AI, protecting your actual secrets.  
* **Offline Event Analysis:** Locally scans Kubernetes Events to identify active failures (CrashLoops, OOMKilled) without wasting tokens.  
* **Smart Batching:** **(New)** Automatically chunks resources into smaller batches for full-cluster scans (-A) to avoid API rate limits and context window overflows.  
* **Token Optimized:** Aggressively prunes status and managedFields to fit large clusters into the context window.  
* **Privacy First:** Secrets are redacted, and log data is scanned locally.  
* **Resilient:** Built-in exponential backoff for API rate limits.

## **📋 Prerequisites**

* Python 3.6+  
* kubectl configured with access to a cluster  
* A [Google Gemini API Key](https://aistudio.google.com/app/apikey)  
* (Optional) pip install pyyaml (For YAML config files)

## **🛠 Installation**

1. Download and make executable:  
   curl \-O \[https://raw.githubusercontent.com/your-repo/kubectl-gemini/main/kubectl-gemini.py\](https://raw.githubusercontent.com/your-repo/kubectl-gemini/main/kubectl-gemini.py)  
   chmod \+x kubectl-gemini.py

2. Install to path:  
   sudo mv kubectl-gemini.py /usr/local/bin/kubectl-gemini

## **⚙️ Configuration**

Set your API Key:  
export GEMINI\_API\_KEY="your\_actual\_api\_key\_here"

## **📖 Usage**

### **1\. Audit with Log Scanning**

Scan resources AND check recent logs for sensitive data (AWS keys, passwords).  
You can configure the scan depth using \--log-tail.  
kubectl gemini \-n payment-service \--scan-logs \--log-tail 100

### **2\. Full Cluster Audit (Batch Mode)**

Audit all namespaces. The tool will automatically split resources into batches (default 50\) to respect rate limits.  
kubectl gemini \-A

*To customize batch size manually:*  
kubectl gemini \-A \--batch-size 30

### **3\. Save Report to File**

kubectl gemini \-n production \-o audit-report.md

## **🛡 Security & Privacy**

* **Log Scanning:** Happens **offline** on your machine. The script regex-matches for secrets locally. It sends a summary (e.g., "Found AWS Key pattern in pod X") to Gemini, **never** the actual key itself.  
* **Secret Redaction:** Kubernetes Secret objects have their data fields replaced with \<REDACTED\>.  
* **Data Transmission:** Data is sent directly to Google Gemini API via HTTPS.

## **⚠️ Disclaimer**

This tool sends cluster configuration metadata to a third-party API. Use at your own risk.