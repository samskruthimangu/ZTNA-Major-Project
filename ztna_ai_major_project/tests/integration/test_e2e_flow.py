"""
End-to-End Integration Test across:
    - FastAPI AI Service (port 8000)
    - Protected Resources Service (port 4001)
    - ZTNA Gateway + MongoDB (port 5000)
    - Controlled Telemetry Replay Service (port 8010)
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[2]
VENV_PYTHON = str(ROOT / ".venv" / "Scripts" / "python.exe")


def _wait_for_health(url: str, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = httpx.get(url, timeout=2.0)
            if r.status_code == 200:
                return
        except Exception:
            pass
        time.sleep(0.4)
    raise TimeoutError(f"Service did not become healthy at {url}")


@pytest.fixture(scope="module")
def live_stack():
    env = os.environ.copy()
    env["MONGO_URI"] = "mongodb://127.0.0.1:27017/ztna_ai_db"

    procs = [
        subprocess.Popen(
            [VENV_PYTHON, "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", "8000"],
            cwd=str(ROOT / "ai-service"),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ),
        subprocess.Popen(
            ["node", "server.js"],
            cwd=str(ROOT / "protected-resources"),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ),
        subprocess.Popen(
            [VENV_PYTHON, "-m", "uvicorn", "replay:app", "--host", "127.0.0.1", "--port", "8010"],
            cwd=str(ROOT / "telemetry-replay"),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ),
        subprocess.Popen(
            ["node", "src/server.js"],
            cwd=str(ROOT / "gateway"),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ),
    ]

    try:
        _wait_for_health("http://127.0.0.1:8000/health")
        _wait_for_health("http://127.0.0.1:4001/health")
        _wait_for_health("http://127.0.0.1:8010/health")
        _wait_for_health("http://127.0.0.1:5000/health")
        yield
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


def test_end_to_end_ztna_flow(live_stack):
    with httpx.Client(timeout=8.0) as client:
        # 1. Direct access to protected-resources must be blocked
        direct = client.get("http://127.0.0.1:4001/api/resources/employee-handbook")
        assert direct.status_code == 403

        # 2. Employee and Admin login
        emp_login = client.post(
            "http://127.0.0.1:5000/api/auth/login",
            json={
                "username": "alice",
                "password": "Employee@2026!",
                "deviceId": "workstation-alice-01",
            },
        )
        assert emp_login.status_code == 200
        emp_token = emp_login.json()["token"]
        emp_session_id = emp_login.json()["session"]["sessionId"]

        adm_login = client.post(
            "http://127.0.0.1:5000/api/auth/login",
            json={
                "username": "socadmin",
                "password": "Admin@2026!",
                "deviceId": "soc-console-01",
            },
        )
        assert adm_login.status_code == 200
        adm_token = adm_login.json()["token"]

        # 3. Admin starts controlled NORMAL replay for Alice's session
        start_rpl = client.post(
            "http://127.0.0.1:5000/api/admin/replay/start",
            headers={"Authorization": f"Bearer {adm_token}"},
            json={"sessionId": emp_session_id, "scenario": "NORMAL", "intervalMs": 1000},
        )
        assert start_rpl.status_code == 201
        assignment_id = start_rpl.json()["assignment"]["assignmentId"]

        # Wait briefly for first replay event to arrive
        time.sleep(1.5)

        # 4. Alice accesses protected resource -> ALLOW (200)
        res_ok = client.get(
            "http://127.0.0.1:5000/api/resources/employee-handbook",
            headers={
                "Authorization": f"Bearer {emp_token}",
                "X-Device-Id": "workstation-alice-01",
            },
        )
        assert res_ok.status_code == 200
        assert res_ok.json()["policyAction"] == "ALLOW"
        assert res_ok.json()["resource"]["id"] == "employee-handbook"

        # 5. Admin switches replay to HIGH_ANOMALY -> triggers continuous verification DENY + revocation
        start_high = client.post(
            "http://127.0.0.1:5000/api/admin/replay/start",
            headers={"Authorization": f"Bearer {adm_token}"},
            json={"sessionId": emp_session_id, "scenario": "HIGH_ANOMALY", "intervalMs": 800},
        )
        assert start_high.status_code == 201
        time.sleep(2.0)

        # 6. Alice's subsequent request must be blocked (401 SESSION_REVOKED or 403 DENY)
        res_blocked = client.get(
            "http://127.0.0.1:5000/api/resources/employee-handbook",
            headers={
                "Authorization": f"Bearer {emp_token}",
                "X-Device-Id": "workstation-alice-01",
            },
        )
        assert res_blocked.status_code in (401, 403)

        # 7. Admin overview shows persisted counters & alerts in MongoDB
        ov = client.get(
            "http://127.0.0.1:5000/api/admin/overview",
            headers={"Authorization": f"Bearer {adm_token}"},
        )
        assert ov.status_code == 200
        counters = ov.json()["counters"]
        assert counters["totalInspected"] >= 2
        assert counters["allowedCount"] >= 1
        assert counters["deniedCount"] >= 1
        assert len(ov.json()["alerts"]) >= 1
