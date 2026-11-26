from fastapi.testclient import TestClient
from sentinelx_security.app import app

client = TestClient(app)


def test_health_endpoint_returns_up() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "UP"


def test_engines_endpoint_lists_five_subsystems() -> None:
    response = client.get("/api/v1/engines")
    assert response.status_code == 200
    assert len(response.json()["engines"]) == 5


def test_scope_validation_allows_local_lab_and_blocks_external_hosts() -> None:
    allowed = client.post("/api/v1/scope/validate", json={"target_url": "http://localhost:3001"})
    assert allowed.status_code == 200
    assert allowed.json()["authorized"] is True

    blocked = client.post("/api/v1/scope/validate", json={"target_url": "https://example.com"})
    assert blocked.status_code == 403

