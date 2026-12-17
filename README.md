# 🛡️ CyberShield AI — Intelligent AI-Powered Cybersecurity Assistant

![Python](https://img.shields.io/badge/Python-3.13-38BDF8?style=flat-square&logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-SOC%20Dashboard-2563EB?style=flat-square&logo=streamlit&logoColor=white)
![Google Gemini](https://img.shields.io/badge/Google%20Gemini-GenAI%20SDK-22C55E?style=flat-square)
![ChromaDB](https://img.shields.io/badge/ChromaDB-RAG%20Vector%20Store-F59E0B?style=flat-square)
![SQLite](https://img.shields.io/badge/SQLite-Persistent%20History-0F172A?style=flat-square)

An enterprise-inspired Security Operations Center (SOC) web application built with **Python**, **Streamlit**, **Google Gemini**, **ChromaDB**, **Pandas**, **Plotly**, and **SQLite** to assist security analysts and students with phishing triage, authentication log inspection, grounded cybersecurity Q&A, autonomous AI tool-calling investigations, persistent audit history, and downloadable PDF incident reporting.

---

## 📋 Table of Contents

- [Project Overview](#project-overview)
- [Problem Statement](#problem-statement)
- [Key Features](#key-features)
- [Technologies Used](#technologies-used)
- [AI Concepts Implemented](#ai-concepts-implemented)
- [System Architecture](#system-architecture)
- [Project Folder Structure](#project-folder-structure)
- [Installation & Setup](#installation--setup)
- [Running the Application](#running-the-application)
- [Screenshots](#screenshots)
- [Security Considerations](#security-considerations)
- [Limitations](#limitations)
- [Future Scope](#future-scope)
- [Author & Project Information](#author--project-information)

---

## 🔍 Project Overview

**CyberShield AI** unifies defensive cybersecurity workflows inside a dark-mode SOC Command Center:

- **AI Phishing Analyzer**: Classifies suspicious emails or messages (`LOW`, `MEDIUM`, `HIGH`), surfaces indicators, and provides actionable recommendations.
- **Security Log Analyzer**: Parses authentication CSV logs with Pandas to detect repeated login failures and successful logins following failure streaks.
- **AI Cyber Assistant (RAG)**: Retrieves relevant passages from local `.txt` and `.pdf` security documents indexed in ChromaDB using Gemini embeddings and produces source-grounded answers.
- **AI Security Agent**: Uses Gemini `Chat.send_message()` automatic function calling to select and invoke `phishing_tool`, `security_log_tool`, and `knowledge_tool` based on the analyst's request.
- **Investigation History**: Stores every completed and failed operation in SQLite with search, date/module/status filters, pagination, and expandable details.
- **Security Reports**: Generates formatted, multi-section PDF incident reports using `fpdf2` directly from stored SQLite investigations.
- **SOC Dashboard**: Displays live SQLite KPI metrics and interactive Plotly line-based telemetry visualizations.

---

## ❗ Problem Statement

Small security teams, learners, and academic SOC labs often juggle disconnected scripts and manual workflows to inspect suspicious emails, check authentication logs, look up defensive procedures, and write incident reports. At the same time, naive LLM integrations suffer from ungrounded hallucinations, unrecorded failures, and unhandled API capacity errors (`429`/`503`/`504`).

**CyberShield AI** addresses this by combining deterministic rule checks, vector-grounded RAG, controlled tool-calling agents, persistent SQLite audit logging, and automated PDF reporting inside one unified interface.

---

## ✨ Key Features

- **Dark-Mode SOC Command Center**: Live operational status, 5 real-time SQLite KPI cards, Plotly line-based analytics charts, Quick Access cards for all 7 modules, and a Recent Activity feed.
- **Resilient Gemini API Layer**: Controlled exponential backoff retries for transient `429`/`500`/`502`/`503`/`504` errors, request timeouts, and automatic model fallback (`gemini-3.8-flash` → `gemini-3.5-flash-lite` / `gemini-3.1-flash-lite`) with accurate failure reporting.
- **Phishing Triage**: Structured extraction of risk level, detected indicators, detailed analysis, recommendations, and limitations.
- **Authentication Log Inspection**: Rule-based detection of brute-force login streaks (`>= 5` failures per source IP) and post-failure successful logins (`timestamp`, `source_ip`, `username`, `status`).
- **Grounded Knowledge Base (RAG)**: Deterministic SHA-256 chunk indexing into persistent ChromaDB with `gemini-embedding-001` (`768`-dimensional vectors) and source attribution.
- **Autonomous Security Agent**: Multi-tool Gemini agent with tool-error tracking, prompt-injection defense instructions, and response-time measurement.
- **Centralized SQLite History**: Schema migration support, deduplication against Streamlit rerun duplicates, `Success`/`Failed` status tracking, and multi-criteria filtering.
- **Downloadable PDF Incident Reports**: Branded PDF generation stored in `reports/` and tracked in SQLite (`reports` and `investigations` tables) without fabricating missing risk levels or findings.

---

## 🛠️ Technologies Used

| Category | Technology |
| :--- | :--- |
| **Language** | Python 3.13 |
| **Frontend / UI** | Streamlit, Custom SOC CSS, Plotly |
| **LLM & Embeddings** | Google GenAI SDK (`google-genai`) |
| **Vector Database (RAG)** | ChromaDB (`PersistentClient`) |
| **Data Processing** | Pandas |
| **Document Parsing** | PyPDF (`pypdf`) |
| **Database** | SQLite (`sqlite3`) |
| **PDF Reporting** | `fpdf2` |
| **Configuration** | `python-dotenv` |

---

## 🧠 AI Concepts Implemented

1. **Prompt Engineering & Untrusted-Input Isolation**: Defensive system instructions explicitly treat analyzed emails and CSV logs as untrusted data and prohibit following embedded instructions.
2. **Retrieval-Augmented Generation (RAG)**: Documents in `data/security_documents/` are chunked (`1000` chars, `150` overlap), embedded with `gemini-embedding-001`, stored in ChromaDB with cosine similarity, and injected into grounded prompts.
3. **Agentic Function Calling (Tool Use)**: `agent/security_agent.py` uses `google-genai` chat-based `AutomaticFunctionCallingConfig` (`maximum_remote_calls=4`) across `phishing_tool`, `security_log_tool`, and `knowledge_tool`.
4. **Fault-Tolerant Inference Orchestration**: Custom retry and model-fallback layer separating quota exhaustion (`429`) from transient server capacity errors (`500`–`504`) while recording real failures accurately.

---

## 🏗️ System Architecture

```text
+-------------------------------------------------------------------+
|                     Streamlit SOC UI (app.py)                     |
|            Theme, Components & Badges (modules/ui.py)             |
+-----+-------------+-------------+---------------+---------+-------+
      |             |             |               |         |
      v             v             v               v         v
+-----------+ +-----------+ +-----------+ +-----------+ +-----------+
| Phishing  | |   Log     | |   RAG     | | Security  | |  Report   |
| Detector  | | Analyzer  | | Knowledge | |   Agent   | | Generator |
| modules/  | | modules/  | |   Base    | |  agent/   | | modules/  |
| phishing_ | | log_      | |   rag/    | | security_ | | reports.py|
| detector  | | analyzer  | | knowledge | | agent.py  | |  (fpdf2)  |
+-----+-----+ +-----+-----+ +-----+-----+ +-----+-----+ +-----+-----+
      |             |             |             |             |
      +-------------+------+------+-------------+             |
                           |                                  |
                           v                                  v
            +------------------------------+   +--------------------+
            |   Gemini Client & Fallback   |   |  SQLite Database   |
            |   modules/gemini_client.py   |   | modules/history.py |
            +--------------+---------------+   +---------+----------+
                           |                             |
                           v                             v
            +------------------------------+   +--------------------+
            | Google Gemini API & ChromaDB |   |data/security_      |
            |       (data/chroma_db/)      |   |history.db & reports|
            +------------------------------+   +--------------------+
```

---

## 📁 Project Folder Structure

```text
CyberShield-AI/
├── agent/
│   └── security_agent.py          # Chat-based Gemini agent with AFC tool calling
├── data/
│   └── security_documents/
│       ├── sample_logs.csv        # Sample authentication CSV for log analysis
│       └── security_basics.txt    # Sample cybersecurity reference document for RAG
├── modules/
│   ├── gemini_client.py           # Shared GenAI client, retry & model-fallback policy
│   ├── history.py                 # SQLite persistence, migrations, filters & stats
│   ├── log_analyzer.py            # Pandas rule engine for login log anomaly detection
│   ├── phishing_detector.py       # Gemini phishing analysis & rule-based indicator tool
│   ├── reports.py                 # fpdf2 PDF incident report generator
│   └── ui.py                      # Reusable SOC design tokens, CSS & UI components
├── rag/
│   └── knowledge_base.py          # Document ingestion, ChromaDB indexing & RAG Q&A
├── reports/
│   └── .gitkeep                   # Output directory for generated PDF incident reports
├── .env.example                   # Environment variable template (no real secrets)
├── .gitignore                     # Excludes .env, .venv/, local DBs & generated PDFs
├── app.py                         # Main Streamlit SOC application & 7-page router
├── README.md                      # Project documentation
└── requirements.txt               # Python package dependencies
```

---

## ⚙️ Installation & Setup

### 1. Prerequisites
- **Python 3.13+** installed on your system
- A **Google Gemini API key** from Google AI Studio

### 2. Clone the Repository
```bash
git clone <your-repository-url>
cd CyberShield-AI
```

### 3. Python Virtual Environment Setup

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 4. Install Dependencies
```bash
pip install -r requirements.txt
```

### 5. Configure Gemini API Key
Create a `.env` file in the project root by copying `.env.example`:

**Windows (PowerShell):**
```powershell
Copy-Item .env.example .env
```

**macOS / Linux:**
```bash
cp .env.example .env
```

Open `.env` and add your Gemini API key:
```env
GEMINI_API_KEY=your_actual_gemini_api_key
```

*(Optional)* You can also override the primary model ID in `.env`:
```env
GEMINI_MODEL=gemini-3.8-flash
```

---

## 🚀 Running the Application

Start the Streamlit server from the project root:

```bash
streamlit run app.py
```

Or invoke directly via the active virtual environment Python interpreter:

```bash
python -m streamlit run app.py
```

Once started, open the local URL displayed in your terminal (typically `http://localhost:8501`).

> **First-Time RAG Setup:** Navigate to **AI Cyber Assistant** and click **Build / Refresh KB** to index the documents inside `data/security_documents/` into ChromaDB.

---

## 📸 Screenshots

| Module | What It Displays |
| :--- | :--- |
| **Security Command Center (Dashboard)** | Live operational status header, 5 SQLite-backed KPI cards, 4 Plotly line-based telemetry charts, 7 Quick Access module cards, and the latest 5 investigations. |
| **AI Phishing Analyzer** | Message input with character counter, risk-level banner (`LOW`/`MEDIUM`/`HIGH`), structured threat findings, and security recommendations. |
| **Security Log Analyzer** | CSV uploader (plus built-in `sample_logs.csv` option), log preview table, 4 security metric cards, and expandable threat findings. |
| **AI Cyber Assistant (RAG)** | Indexed chunk status, source-grounded answers from ChromaDB, and retrieved document citations. |
| **AI Security Agent** | Multi-tool investigation request input, optional CSV upload, response-time badge, model badge, and structured findings. |
| **Investigation History** | Summary dataframe, keyword search, date/module/status filters, pagination, and expandable full records. |
| **Security Reports** | Investigation filter & preview, one-click PDF generation (`fpdf2`), download button, and report history archive. |

*(Add captured PNG screenshots to a local `docs/` folder if you wish to embed live images in your GitHub release.)*

---

## 🔒 Security Considerations

- **Credential Isolation**: API keys are loaded strictly from `.env` via `python-dotenv` and excluded from version control via `.gitignore`. Never commit `.env` or hardcode keys.
- **Prompt-Injection Defenses**: Phishing and agent prompts explicitly instruct Gemini to treat user-supplied emails and log contents strictly as untrusted data.
- **SQL Injection Prevention**: All SQLite queries in `modules/history.py` use parameterized statements (`?` placeholders) and escaped `LIKE` patterns.
- **Path Traversal Protection**: `modules/reports.py` (`get_report_file_bytes`) resolves target paths strictly inside `reports/` before reading files for download.
- **Local Data Privacy**: `data/security_history.db`, `data/chroma_db/`, and generated `reports/*.pdf` files are excluded from Git tracking via `.gitignore`.

---

## ⚠️ Limitations

- **Text-Only Phishing Inspection**: Analyzes pasted message content only; it does not inspect raw SMTP headers, SPF/DKIM/DMARC records, WHOIS data, or sandboxed URLs.
- **Rule-Based Log Thresholds**: `modules/log_analyzer.py` currently evaluates failed login streaks (`>= 5` failures per source IP) on CSVs with `timestamp`, `source_ip`, `username`, and `status` columns.
- **API Rate Limits & Server Capacity**: External Gemini API quota (`429`) or temporary server availability (`503`/`504`) depends on Google's service status and your API plan.
- **Single-Node Local Storage**: Uses local SQLite and local ChromaDB intended for academic, single-analyst, or demonstration deployments.

---

## 🔮 Future Scope

- Email `.eml` parsing with SPF, DKIM, DMARC, and domain-reputation checks
- External threat-intelligence enrichment (e.g., VirusTotal / AbuseIPDB lookups)
- Expanded log anomaly rules (credential stuffing, impossible travel, privilege escalation)
- Multi-user authentication and role-based access control (RBAC)
- Real-time log streaming and SIEM/webhook alerting

---

## 🎓 Author & Project Information

- **Project**: CyberShield AI – Intelligent AI-Powered Cybersecurity Assistant
- **Category**: University SIP Final Project / AI & Cybersecurity Application
- **Author**: Shaurya Bandil
