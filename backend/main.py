from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import requests
import hashlib
import re

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Models ---
class AlertRequest(BaseModel):
    alert: str

class LogRequest(BaseModel):
    log: str

class IPRequest(BaseModel):
    ip: str

class HashRequest(BaseModel):
    text: str

class ShiftLog(BaseModel):
    note: str

# --- Alert Triage ---
@app.post("/analyze-alert")
def analyze_alert(request: AlertRequest):
    alert = request.alert.lower()
    severity = "LOW"
    tags = []
    suggestion = "Monitor and log the activity."

    if any(w in alert for w in ["failed login", "brute force", "multiple attempts"]):
        severity = "HIGH"
        tags.append("Brute Force")
        suggestion = "Block the source IP immediately and review authentication logs."

    if any(w in alert for w in ["malware", "ransomware", "virus", "trojan"]):
        severity = "CRITICAL"
        tags.append("Malware")
        suggestion = "Isolate the affected system and escalate to incident response."

    if any(w in alert for w in ["port scan", "nmap", "scan detected"]):
        severity = "MEDIUM"
        tags.append("Reconnaissance")
        suggestion = "Block scanning IP and review firewall rules."

    if any(w in alert for w in ["phishing", "suspicious email", "spoofed"]):
        severity = "HIGH"
        tags.append("Phishing")
        suggestion = "Quarantine the email and warn users immediately."

    if any(w in alert for w in ["unauthorized access", "privilege escalation", "root access"]):
        severity = "CRITICAL"
        tags.append("Unauthorized Access")
        suggestion = "Revoke access immediately and audit user permissions."

    if any(w in alert for w in ["ddos", "denial of service", "flood"]):
        severity = "HIGH"
        tags.append("DDoS")
        suggestion = "Enable rate limiting and contact your ISP or DDoS protection service."

    return {
        "severity": severity,
        "tags": tags if tags else ["General Alert"],
        "suggestion": suggestion
    }

# --- Log Analyzer ---
@app.post("/analyze-log")
def analyze_log(request: LogRequest):
    log = request.log.lower()
    findings = []

    if "error" in log:
        findings.append("⚠️ Error detected in log")
    if "failed" in log:
        findings.append("🔴 Failure event found")
    if "unauthorized" in log:
        findings.append("🚨 Unauthorized access attempt")
    if "root" in log or "sudo" in log:
        findings.append("⚡ Privilege usage detected")
    if "connection refused" in log:
        findings.append("🔌 Connection refused — possible service issue")
    if "timeout" in log:
        findings.append("⏱️ Timeout detected")

    ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', request.log)

    return {
        "findings": findings if findings else ["✅ No suspicious activity found"],
        "ips_found": list(set(ips))
    }

# --- IP Lookup ---
@app.post("/ip-lookup")
def ip_lookup(request: IPRequest):
    try:
        response = requests.get(f"http://ip-api.com/json/{request.ip}")
        data = response.json()
        return {
            "ip": request.ip,
            "country": data.get("country", "Unknown"),
            "city": data.get("city", "Unknown"),
            "isp": data.get("isp", "Unknown"),
            "org": data.get("org", "Unknown"),
            "status": data.get("status", "unknown")
        }
    except:
        return {"error": "Could not fetch IP info"}

# --- Hash Generator ---
@app.post("/generate-hash")
def generate_hash(request: HashRequest):
    text = request.text.encode()
    return {
        "md5": hashlib.md5(text).hexdigest(),
        "sha1": hashlib.sha1(text).hexdigest(),
        "sha256": hashlib.sha256(text).hexdigest()
    }

# --- Quick Reference ---
@app.get("/quick-reference")
def quick_reference():
    return {
        "common_ports": {
            "21": "FTP", "22": "SSH", "23": "Telnet",
            "25": "SMTP", "53": "DNS", "80": "HTTP",
            "110": "POP3", "143": "IMAP", "443": "HTTPS",
            "445": "SMB", "3306": "MySQL", "3389": "RDP",
            "8080": "HTTP Alt", "8443": "HTTPS Alt"
        },
        "severity_levels": {
            "CRITICAL": "Immediate action required",
            "HIGH": "Investigate within 1 hour",
            "MEDIUM": "Investigate within 24 hours",
            "LOW": "Monitor and log"
        },
        "common_attacks": [
            "Brute Force", "Phishing", "SQL Injection",
            "XSS", "DDoS", "Man-in-the-Middle",
            "Ransomware", "Port Scanning", "Social Engineering"
        ]
    }

@app.get("/")
def root():
    return {"message": "SOC Helper API is running"}

Instead of my neural network im going to use this as most complex code you write this my project soc helper
