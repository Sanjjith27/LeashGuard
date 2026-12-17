"""Smoke check for the metrics endpoint. Usage: python scripts/check_metrics.py"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["LEASHGUARD_DB_PATH"] = str(Path(tempfile.gettempdir()) / "leashguard_metrics.db")

from fastapi.testclient import TestClient  # noqa: E402

from backend.main import app  # noqa: E402
from data.seed_data import connect, init_db, seed  # noqa: E402

connection = connect(os.environ["LEASHGUARD_DB_PATH"])
init_db(connection)
seed(connection)
connection.close()

response = TestClient(app).get("/api/metrics")
print("status:", response.status_code)
payload = response.json()
print(json.dumps({k: v for k, v in payload.items() if k != "attack_classes"}, indent=2))
