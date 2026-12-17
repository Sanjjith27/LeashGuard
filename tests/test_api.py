"""Smoke tests for the API surface."""

from __future__ import annotations

from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def test_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_contract_endpoint_is_stubbed() -> None:
    response = client.post("/api/contract", json={"user_prompt": "Reply to Priya"})
    assert response.status_code == 501
