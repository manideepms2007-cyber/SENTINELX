import pytest
from fastapi.testclient import TestClient
from sentinelx_security.app import DEFAULT_WORKER_DEV_TOKEN, app

client = TestClient(app, headers={"X-SentinelX-Worker-Token": DEFAULT_WORKER_DEV_TOKEN})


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


def test_worker_token_authentication_and_prod_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    anon_client = TestClient(app)
    assert anon_client.get("/health").status_code == 200
    assert anon_client.get("/api/v1/engines").status_code == 200

    for path, payload in (
        ("/api/v1/scope/validate", {"target_url": "http://localhost:3001"}),
        (
            "/api/v1/scans/whitebox",
            {"repository_url": "http://localhost:3001/repo.git", "project_key": "AUTH_T"},
        ),
        (
            "/api/v1/scans/blackbox",
            {"target_url": "http://localhost:3001", "project_key": "AUTH_T"},
        ),
        ("/api/v1/ai/threats", {"project_key": "AUTH_T"}),
    ):
        assert anon_client.post(path, json=payload).status_code == 401
        bad = anon_client.post(
            path,
            json=payload,
            headers={"X-SentinelX-Worker-Token": "wrong-shared-secret"},
        )
        assert bad.status_code == 401

    monkeypatch.setenv("SENTINELX_ENV", "production")
    monkeypatch.setenv("SENTINELX_WORKER_SHARED_TOKEN", DEFAULT_WORKER_DEV_TOKEN)
    prod_res = client.post("/api/v1/scope/validate", json={"target_url": "http://localhost:3001"})
    assert prod_res.status_code == 503

    monkeypatch.setenv("SENTINELX_WORKER_SHARED_TOKEN", "strong-prod-token-987654321")
    assert (
        anon_client.post(
            "/api/v1/scope/validate",
            json={"target_url": "http://localhost:3001"},
            headers={"X-SentinelX-Worker-Token": "strong-prod-token-987654321"},
        ).status_code
        == 200
    )


def test_scope_guard_enforces_exact_scheme_port_and_blocks_obfuscated_ips() -> None:
    wrong_port = client.post(
        "/api/v1/scope/validate",
        json={
            "target_url": "http://localhost:9999/admin",
            "authorized_targets": ["http://localhost:3001"],
        },
    )
    assert wrong_port.status_code == 403

    wrong_scheme = client.post(
        "/api/v1/scope/validate",
        json={
            "target_url": "https://localhost:3001/",
            "authorized_targets": ["http://localhost:3001"],
        },
    )
    assert wrong_scheme.status_code == 403

    for bypass_url in (
        "http://0x7f000001:3001/",
        "http://2130706433:3001/",
        "http://[::ffff:169.254.169.254]/latest/meta-data",
    ):
        res = client.post(
            "/api/v1/scope/validate",
            json={"target_url": bypass_url, "authorized_targets": [bypass_url]},
        )
        assert res.status_code == 403
