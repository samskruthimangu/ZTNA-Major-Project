# Zero Trust Network Access Framework with AI-Based Anomaly Detection for Enterprise Networks

> **Research Integrity Statement:** This project implements controlled CICIDS2017 network-flow feature replay combined with actual real-time application-request monitoring and Zero Trust access enforcement. It does not perform live network packet capture.

---

## 1. Project Overview & Problem Statement

Traditional perimeter-based ("castle-and-moat") security models implicitly trust internal users and sessions after initial login, leaving enterprise resources vulnerable to stolen credentials, insider threats, lateral movement, and delayed incident response.

This project implements a functional **Zero Trust Network Access (ZTNA)** prototype combining:
- **Policy Enforcement Point (PEP):** Node.js + Express.js ZTNA Gateway enforcing JWT + server-side session checks, RBAC, TOTP MFA, session revocation, and fail-closed policies.
- **Policy Decision Point (PDP):** Python FastAPI AI Anomaly & Trust Engine running an **Isolation Forest** model trained exclusively on benign CICIDS2017 network-flow records, combined with deterministic application contextual risk.
- **Controlled Telemetry Replay:** Dispatches held-out CICIDS2017 network-flow records to authenticated sessions on administrator assignment (without ever transmitting dataset labels).
- **Real-Time SOC Dashboard & Audit System:** MongoDB persistence + authenticated Socket.IO live monitoring.

## 2. Four Primary Objectives

1. **Framework Design:** Design and implement a functional ZTNA framework for protected enterprise applications.
2. **Anomaly Detection:** Use Isolation Forest for network-flow anomaly detection alongside actual authenticated application-request monitoring.
3. **Dynamic Access Control:** Evaluate identity, role, resource permissions, session validity, network-flow anomaly indicators, application behaviour, authentication history, and contextual risk.
4. **Automated Response:** Automatically `ALLOW` low-risk access, `CHALLENGE` medium-risk access via TOTP MFA (HTTP 428), and `DENY` high-risk access (HTTP 403) with immediate session revocation and SOC alerting.

## 3. Technology Stack

- **AI & ML:** Python 3.13, Pandas, NumPy, Scikit-learn (`IsolationForest`, `StandardScaler`), Joblib, FastAPI, Uvicorn
- **Gateway & Resources:** Node.js v22, Express.js, Axios, MongoDB, Mongoose, JWT, bcryptjs, RFC 6238 TOTP, Socket.IO
- **Frontends:** React 18, Vite 6, HTML5, CSS3, JavaScript ES6+
- **Testing & Evaluation:** Pytest, Jest + Supertest, Apache JMeter (`.jmx` test plan)

## 4. Folder Structure

```text
ztna_ai_major_project/
├── .venv/                     # Mandatory shared Python virtual environment
├── ai-service/                # ML preprocessing, training, evaluation & FastAPI PDP
├── telemetry-replay/          # Controlled CICIDS2017 replay service
├── gateway/                   # ZTNA Gateway (PEP), Mongoose models, Auth & MFA
├── protected-resources/       # Internal enterprise resource service (gateway-only)
├── employee-portal/           # React Employee Portal (port 5173)
├── admin-dashboard/           # React Dark SOC Dashboard (port 5174)
├── evaluation/                # Static vs AI policy & fixed-rule comparison scripts
├── tests/                     # Unit, E2E integration & JMeter performance tests
├── scripts/                   # setup.ps1, start_all.ps1, stop_all.ps1
├── requirements.txt
├── ARCHITECTURE.md
└── VERIFICATION_REPORT.md
```

## 5. Setup Instructions (Windows PowerShell)

### Prerequisites
- Python 3.10+ (verified with Python 3.13.2)
- Node.js 18+ & npm (verified with Node v22.14.0, npm 10.9.2)
- MongoDB Server running locally on `127.0.0.1:27017`
- Genuine CICIDS2017 CSV files in `D:\ZTNAmajorProject\Datasets\`

### Automated Setup
```powershell
cd D:\ZTNAmajorProject\ztna_ai_major_project
.\scripts\setup.ps1
```

### Manual Setup (Step-by-Step)
```powershell
cd D:\ZTNAmajorProject\ztna_ai_major_project
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Install Node.js dependencies in each service:
```powershell
cd D:\ZTNAmajorProject\ztna_ai_major_project\protected-resources; npm install
cd D:\ZTNAmajorProject\ztna_ai_major_project\gateway; npm install
cd D:\ZTNAmajorProject\ztna_ai_major_project\employee-portal; npm install
cd D:\ZTNAmajorProject\ztna_ai_major_project\admin-dashboard; npm install
```

## 6. Dataset Preparation, Training & Database Seeding

```powershell
cd D:\ZTNAmajorProject\ztna_ai_major_project
.\.venv\Scripts\python.exe ai-service\preprocess.py
.\.venv\Scripts\python.exe ai-service\train.py
.\.venv\Scripts\python.exe ai-service\evaluate.py

cd D:\ZTNAmajorProject\ztna_ai_major_project\gateway
node scripts\seedUsers.js
```

Seeded demo accounts (for local prototype demonstration):
- Employee: `alice` / `Employee@2026!` (`EMPLOYEE`)
- Manager: `bob` / `Manager@2026!` (`MANAGER`)
- SOC Admin: `socadmin` / `Admin@2026!` (`ADMIN`)

## 7. Running the Application

### Start All Services
```powershell
cd D:\ZTNAmajorProject\ztna_ai_major_project
.\scripts\start_all.ps1
```

### Stop All Services
```powershell
cd D:\ZTNAmajorProject\ztna_ai_major_project
.\scripts\stop_all.ps1
```

### Individual Service Startup (Manual Fallback)
```powershell
# 1. AI Service (port 8000)
cd D:\ZTNAmajorProject\ztna_ai_major_project\ai-service
..\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000

# 2. Protected Resources (port 4001)
cd D:\ZTNAmajorProject\ztna_ai_major_project\protected-resources; node server.js

# 3. Telemetry Replay Service (port 8010)
cd D:\ZTNAmajorProject\ztna_ai_major_project\telemetry-replay
..\.venv\Scripts\python.exe -m uvicorn replay:app --host 127.0.0.1 --port 8010

# 4. ZTNA Gateway (port 5000)
cd D:\ZTNAmajorProject\ztna_ai_major_project\gateway; node src\server.js

# 5. Employee Portal (port 5173)
cd D:\ZTNAmajorProject\ztna_ai_major_project\employee-portal; npm run dev

# 6. Admin SOC Dashboard (port 5174)
cd D:\ZTNAmajorProject\ztna_ai_major_project\admin-dashboard; npm run dev
```

## 8. Demonstration Workflow

1. Open the **SOC Admin Dashboard** (`http://127.0.0.1:5174`) and sign in as `socadmin`.
2. Open the **Employee Portal** (`http://127.0.0.1:5173`) and sign in as `alice`.
3. In the SOC Dashboard **Controlled Replay Control** tab, select Alice's active session, choose `NORMAL`, and click **Start Controlled Replay**.
4. In the Employee Portal, click **Access Resource** on *Enterprise Security & Zero Trust Handbook* -> observes `ALLOW` (HTTP 200) and displays actual resource content.
5. Switch Alice's replay scenario to `MODERATE_ANOMALY` (or increase request frequency) -> observes `CHALLENGE` (HTTP 428) requiring genuine TOTP MFA verification.
6. Switch Alice's replay scenario to `HIGH_ANOMALY` or `NORMAL_TO_SUSPICIOUS` -> observes `DENY` (HTTP 403), automatic session revocation, security alert creation, and live counter updates on the SOC Dashboard.

## 9. Testing & Evaluation Commands

```powershell
# Python unit tests
.\.venv\Scripts\python.exe -m pytest tests\unit\test_ml_and_ai.py -v

# Gateway integration & security tests
cd gateway; npm test

# End-to-End integration test
cd D:\ZTNAmajorProject\ztna_ai_major_project
.\.venv\Scripts\python.exe -m pytest tests\integration\test_e2e_flow.py -v

# Research & policy evaluations
.\.venv\Scripts\python.exe evaluation\compare_policies.py

# Apache JMeter scalability test (requires JMeter installed)
jmeter -n -t tests\performance\ztna_load_test.jmx -Jusers=20 -Jduration=30 -Jtoken=<JWT> -l evaluation\results\jmeter_results.jtl
```

## 10. Troubleshooting

- **MongoDB connection error:** Ensure `MongoDB` Windows service is running (`Get-Service *mongo*`).
- **HTTP 403 `TELEMETRY_MISSING`:** Expected fail-closed behaviour when no replay assignment has been started for the employee session. Start a replay assignment from the SOC Dashboard.
- **HTTP 503 `AI_SERVICE_UNAVAILABLE`:** Expected fail-closed behaviour when `ai-service` (port 8000) is stopped or unreachable.
