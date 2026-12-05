# AegisAI SOC — AI-Powered Security Operations & Threat Intelligence Platform

AegisAI SOC is a full-stack, Python-native Security Operations Center (SOC), Threat Intelligence, and SOAR platform built for real-world enterprise attack detection, multi-stage incident correlation, AI-assisted triage, and automated containment.

## Core Capabilities

- **Live Telemetry Ingestion & Correlation**: Normalizes Okta/Entra ID, CrowdStrike/Sysmon EDR, AWS CloudTrail, Zeek DNS, and CI/CD logs; extracts entities (users, hosts, IPs, domains, SHA256 hashes, IAM roles, packages); matches Threat Intel IOCs; maps MITRE ATT&CK tactics/techniques; and correlates multi-stage alerts into Incidents.
- **4 Pre-Loaded Real-World Enterprise Scenarios**:
  1. `SCN-IDENTITY-ATO` — Credential Stuffing, Impossible Travel & MFA Fatigue Bypass + OAuth/Inbox Persistence
  2. `SCN-ENDPOINT-RANSOM` — Spearphishing Macro -> Encoded PowerShell -> LSASS Dump -> Lateral Movement -> Shadow Copy Wipe
  3. `SCN-CLOUD-EXFIL` — AWS IAM Privilege Escalation -> Cross-Account Role Assumption -> Bulk S3 PII Exfiltration
  4. `SCN-SUPPLY-C2` — Trojanized Dependency Post-Install -> `.env` Secret Theft -> Low-Jitter C2 Beaconing
- **Threat Intelligence & MITRE ATT&CK Heatmap**: Pre-seeded IOC repository, raw-text IOC extractor/enricher, custom IOC submission, and live MITRE ATT&CK coverage heatmap.
- **Automated SOAR Playbooks**: Dry-run and simulated live containment playbooks (`PB-IDENTITY-LOCKDOWN`, `PB-ENDPOINT-ISOLATE`, `PB-CLOUD-IAM-CONTAIN`, `PB-NET-C2-SINKHOLE`) that update tracked asset/identity states and write immutable audit logs.
- **Pluggable AI Engine**: Works out of the box with a zero-dependency deterministic AI Analyst, or connects to **Google Gemini**, **OpenAI**, or **Ollama** with automatic fallback.

## Quick Start

```powershell
cd C:\Users\aades\.gemini\antigravity\scratch\aegis-ai-soc
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` in your browser.

## Run Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
