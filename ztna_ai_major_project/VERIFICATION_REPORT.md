# Verification Report — ZTNA AI Major Project

**Generated:** 2026-12-04  
**Environment:** Windows 11, Python 3.13.2 (`.venv`), Node.js v22.14.0, npm 10.9.2, MongoDB Server (local)

---

## 1. Environment & Build Checks

| Check | Command | Status | Observed Result |
|---|---|---|---|
| Python `.venv` interpreter | `.\.venv\Scripts\python.exe -c "import sys; print(sys.executable)"` | **PASS** | `D:\ZTNAmajorProject\ztna_ai_major_project\.venv\Scripts\python.exe` |
| Python source compilation | `.\.venv\Scripts\python.exe -m compileall -q ai-service telemetry-replay evaluation tests` | **PASS** | Exit code `0` |
| Employee Portal Vite build | `cd employee-portal; npm run build` | **PASS** | Built `dist/` in 699 ms (87 modules) |
| Admin SOC Dashboard Vite build | `cd admin-dashboard; npm run build` | **PASS** | Built `dist/` in 822 ms (116 modules) |
| MongoDB user seeding | `cd gateway; node scripts/seedUsers.js` | **PASS** | Seeded `alice`, `bob`, `socadmin` |

## 2. Dataset & Machine Learning Pipeline (Genuine CICIDS2017)

| Step | Command | Status | Observed Result |
|---|---|---|---|
| Preprocessing & leakage-free split | `.\.venv\Scripts\python.exe ai-service\preprocess.py` | **PASS** | `train`: 369,607 (100% benign); `val`: 548,628; `test`: 691,549; `replay`: 10,000 |
| Isolation Forest training & calibration | `.\.venv\Scripts\python.exe ai-service\train.py` | **PASS** | Fit on 250,000 benign rows; val threshold `0.23` (val ROC-AUC `0.6567`) |
| Offline test evaluation | `.\.venv\Scripts\python.exe ai-service\evaluate.py` | **PASS** | Untouched `test.csv` (691,549 rows): Accuracy `0.7425`, Precision `0.5128`, Recall `0.9325`, F1 `0.6617`, FPR `0.3278`, FNR `0.0675`, ROC-AUC `0.9177` |

## 3. Automated Test Suites

| Suite | Command | Status | Observed Result |
|---|---|---|---|
| Python Unit & API Tests | `.\.venv\Scripts\python.exe -m pytest tests\unit\test_ml_and_ai.py -v` | **PASS** | **5 passed** in 2.66 s |
| Gateway Integration & Security Tests | `cd gateway; npm test` | **PASS** | **14 passed** in 5.433 s (real MongoDB + real `protected-resources`; `aiClient` mocked for deterministic failure/threshold paths) |
| End-to-End Live Stack Test | `.\.venv\Scripts\python.exe -m pytest tests\integration\test_e2e_flow.py -v` | **PASS** | **1 passed** in 10.70 s (live `ai-service`, `protected-resources`, `telemetry-replay`, `gateway`, and MongoDB) |

## 4. Research & Performance Evaluations

| Evaluation | Command | Status | Observed Result |
|---|---|---|---|
| Static RBAC vs AI-Assisted ZTNA | `.\.venv\Scripts\python.exe evaluation\compare_policies.py` | **PASS** | Baseline suspicious allowed: `1.0` vs AI ZTNA suspicious restricted: `0.53`, avg latency `33.569 ms`, p95 `36.988 ms` |
| Fixed-Rule vs Isolation Forest | `.\.venv\Scripts\python.exe evaluation\compare_policies.py` | **PASS** | Fixed-rule F1 `0.7671` / Recall `0.8624` vs Isolation Forest F1 `0.6617` / Recall `0.9325` / ROC-AUC `0.9177` |
| Explainability Examples | `.\.venv\Scripts\python.exe evaluation\compare_policies.py` | **PASS** | Saved `evaluation/results/explainability_examples.json` |
| Apache JMeter Load Test | `tests\performance\ztna_load_test.jmx` | **NOT EXECUTED** | Test plan created and parameterized; `jmeter` CLI binary is not installed on this host |

## 5. Known Limitations & Scope Boundaries

1. **4-Feature Flow Subset:** Using only 4 CICIDS2017 flow features (`flow_duration`, `total_fwd_packets`, `flow_bytes_s`, `packet_length_mean`) keeps inference lightweight and reproducible but yields a `0.3278` false-positive rate on cross-day benign flows in `test.csv`.
2. **Controlled Replay:** Network-flow telemetry uses held-out CICIDS2017 records replayed to sessions rather than live packet capture.
3. **Apache JMeter:** Performance test plan is provided in `tests/performance/ztna_load_test.jmx`, awaiting execution in an environment with JMeter installed.
