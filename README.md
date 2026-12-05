# SentinelAI — AI-Powered Security Operations & Splunk Threat Intelligence Platform

SentinelAI is an AI-powered SOC analyst, Splunk SIEM intelligence, and SOAR platform that collects security telemetry, runs rule-based + `scikit-learn` IsolationForest ML anomaly detection, correlates multi-stage incidents, retrieves RAG security knowledge & SPL hunting queries, and executes human-approved containment playbooks.

## Core Architecture

- **Splunk SIEM Collector** (`app/engine/splunk_connector.py`): Connects to Splunk Enterprise / Cloud REST API (`/services/search/jobs`) via Bearer Token or runs the built-in Splunk Enterprise lab (`WinEventLog:Security` EventCode 4625/4624/4688/4663, `linux_secure`, `aws:cloudtrail`, `stream:dns`).
- **ML Anomaly Detection** (`app/engine/ml_detector.py`): Unsupervised `IsolationForest` anomaly scoring (`scikit-learn` with pure-Python IsolationForest fallback) blended with deterministic behavioral rules and Threat Intel IOC matching.
- **RAG Security Knowledge Base & OWASP LLM01 Guardrails** (`app/engine/rag_kb.py`): Retrieves MITRE ATT&CK STIX-style guidance and Splunk SPL hunting queries; scans and isolates untrusted log payloads to prevent prompt injection.
- **Human-Approved SOAR Playbooks & Multi-Tenancy** (`app/engine/soar.py`): Multi-tenant (`tenant_id`) alert/incident isolation, dry-run simulation, `POST /api/playbooks/{id}/approve` human-approval workflow, and immutable audit logs.
- **Multi-Theme Enterprise UI**: Switchable **Obsidian**, **Cyber**, and **Daylight** themes, `Ctrl+K` Command Palette, SVG Risk Velocity & Attack Topology Graphs, and live Splunk pull.

## Live Demo & API

- **Health Check:** `GET /api/health`
- **Splunk SIEM Pull:** `POST /api/splunk/pull`
- **Event Ingestion:** `POST /api/events` (and `POST /api/ingest`)
- **AI Investigation:** `POST /api/investigate/{incident_id}`
- **Human Playbook Approval:** `POST /api/playbooks/{playbook_id}/approve`
- **SOC Metrics:** `GET /api/metrics`

## Run Locally & Test

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
.\.venv\Scripts\python.exe -m pytest -v
```
