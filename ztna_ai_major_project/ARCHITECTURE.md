# System Architecture — ZTNA Framework with AI-Based Anomaly Detection

## 1. Architectural Overview

The system separates **Policy Enforcement** from **Policy Decision**:
- **Policy Enforcement Point (PEP) — `gateway/` (Node.js + Express.js, port 5000):**
  - Authenticates employees and administrators (bcrypt + signed JWT + server-side `Session` collection).
  - Enforces RBAC (`EMPLOYEE`, `MANAGER`, `ADMIN`) and resource-level permissions.
  - Collects actual HTTP application telemetry in a 10-second sliding window (`appTelemetryService.js`).
  - Validates telemetry freshness and calls the AI PDP (`aiClient.js`).
  - Enforces `ALLOW` (HTTP 200), `CHALLENGE` (HTTP 428 — project MFA convention), `DENY` (HTTP 403 + session revocation), and fail-closed `503` when essential services are unavailable.
  - Persists `AuditLog` and `SecurityAlert` documents to MongoDB *before* emitting Socket.IO updates to authenticated administrators.

- **Policy Decision Point (PDP) — `ai-service/` (Python FastAPI, port 8000):**
  - Loads `IsolationForest`, `StandardScaler`, `score_calibration.json`, `policy_config.json`, and `model_metadata.json` once at startup.
  - Computes raw anomaly score `-model.score_samples(X_scaled)` and normalizes it to `[0, 1]` using validation-derived percentile bounds.
  - Computes deterministic contextual risk `C` in `[0, 1]` from 10s request frequency, failed auth attempts, failed MFA attempts, unfamiliar device, and observed IP changes.
  - Combines anomaly indicator `A` and contextual risk `C` via:
    $$R = A + (1 - A) \times C$$
  - Recommends `ALLOW` (`R < 0.40`), `CHALLENGE` (`0.40 <= R < 0.70`), or `DENY` (`R >= 0.70`), along with sensitivity-based feature explanations.

## 2. Telemetry Separation

| Measurement Source | Purpose | Examples |
|---|---|---|
| **Network-Flow Telemetry (`CICIDS2017_REPLAY`)** | ML training, offline evaluation, and controlled runtime replay | `flow_duration`, `total_fwd_packets`, `flow_bytes_s`, `packet_length_mean` |
| **Application Telemetry (Live HTTP)** | Real-time gateway contextual risk & SOC stream | `requestsIn10sWindow`, `appByteRate`, endpoint, failed auth/MFA, device ID, IP changes |

Dataset labels (`BENIGN`, attack names) are never transmitted to `/internal/telemetry/replay` or `/predict-risk`.

## 3. Continuous Verification & Concurrency Control

Incoming replay events at `POST /internal/telemetry/replay` trigger `reassessSessionOnTelemetry()` inside `sessionLockService.runExclusive(sessionId, ...)`. If a session becomes high-risk (`DENY`), the gateway atomically revokes the session, stops the replay assignment, logs a `CRITICAL` security alert, and pushes real-time updates to the SOC dashboard. Per-session serialization prevents concurrent requests from acting on stale authorization state.

## 4. Objective-to-Module Mapping

| Project Objective / Criterion | Implemented Module(s) | Verification / Evidence |
|---|---|---|
| **Obj 1: Framework Design** | `gateway/`, `protected-resources/`, `employee-portal/`, `admin-dashboard/` | Direct bypass blocked (403); full PEP/PDP flow verified in `gateway.integration.test.js` and `test_e2e_flow.py` |
| **Obj 2: Anomaly Detection** | `ai-service/preprocess.py`, `train.py`, `evaluate.py`, `inference.py` | Leakage-free source-day splits; Isolation Forest ROC-AUC `0.9177` on 691,549 untouched test flows |
| **Obj 3: Dynamic Access Control** | `ai-service/risk_engine.py`, `gateway/src/services/policyEngine.js` | Deterministic contextual + anomaly risk formula `R = A + (1 - A) * C`; `compare_policies.py` |
| **Obj 4: Automated Response** | `gateway/src/routes/authRoutes.js`, `policyEngine.js`, `auditService.js` | TOTP MFA (HTTP 428), high-risk DENY (HTTP 403), session revocation, continuous verification, Socket.IO alerts |
