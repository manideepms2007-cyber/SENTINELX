from fastapi.testclient import TestClient
from sentinelx_security.app import app

client = TestClient(app)


def test_health_endpoint_returns_up() -> None:
    response = client.get("/health", headers={"X-Correlation-ID": "sec-health-check"})
    assert response.status_code == 200
    assert response.headers["X-Correlation-ID"] == "sec-health-check"
    assert response.json()["status"] == "UP"


def test_engines_endpoint_lists_five_subsystems() -> None:
    response = client.get("/api/v1/engines")
    assert response.status_code == 200
    assert len(response.json()["engines"]) == 5


def test_scope_validation_allows_local_lab_and_blocks_external_and_metadata_hosts() -> None:
    allowed = client.post("/api/v1/scope/validate", json={"target_url": "http://localhost:3001"})
    assert allowed.status_code == 200
    assert allowed.json()["authorized"] is True

    blocked = client.post("/api/v1/scope/validate", json={"target_url": "https://example.com"})
    assert blocked.status_code == 403

    spoofed = client.post(
        "/api/v1/scope/validate", json={"target_url": "http://localhost.evil.test:3001"}
    )
    assert spoofed.status_code == 403

    metadata = client.post(
        "/api/v1/scope/validate", json={"target_url": "http://169.254.169.254/latest/meta-data"}
    )
    assert metadata.status_code == 403

    creds = client.post(
        "/api/v1/scope/validate", json={"target_url": "http://admin:secret@localhost:3001"}
    )
    assert creds.status_code == 403

    synced_blocked = client.post(
        "/api/v1/scope/validate",
        json={
            "target_url": "http://169.254.169.254/",
            "authorized_targets": ["http://169.254.169.254"],
        },
    )
    assert synced_blocked.status_code == 403
